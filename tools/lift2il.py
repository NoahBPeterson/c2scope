"""lift2il: retail x86 machine code -> c2's IL at Lower's entry, in c2il's dump format (milestone 1).

usage: lift2il.py il CORPUS.jsonl VA            print the lifted IL of one function
       lift2il.py check CORPUS.jsonl [--sample N] [--max-size B] [--jobs J] [--json OUT]
             lifted IL vs the real source's traced IL at Lower's entry (il2c.trace_il), compared as lift.lift_il
             tokens: per function the agreement (matched tokens / the longer stream), and the unmatched runs

The pipeline (docs/c2/lift2il.md):
  1. capstone, then the CFG: leaders at the entry, every branch target, and after every jcc / jmp / ret;
  2. the stack: esp tracked from the entry (push / pop / sub / add esp / call cleanup), so `[esp+d]` and `[ebp+d]`
     name one frame offset: >= 4 an incoming argument `_aN`, < 0 a local `_lN`;
  3. register webs: reaching definitions over the CFG, a use unions every definition that reaches it; one web is
     one IL variable (`_vN`; ecx read from the entry is `_this`). Calls define eax, ecx and edx;
  4. one tuple per instruction pattern: OPASSIGN (mov, movzx, movsx), add/sub/and/or/xor/shl/shr/sar, OPMUL,
     neg/not, inc/dec as add/sub 1, lea as an add, OPCMP + OPBRANCH (cmp, test, or the arithmetic that set the
     flags), OPGOTO, OPARG + OPCALL (the pushes since the previous call, ecx when it was written for the call),
     OPRET (eax's web). The prologue and epilogue (callee-saved pushes and pops, frame setup) leave no tuples.
Globals and callees are named by address (`?g_<va>@@3HA`, `?FUN_<va>@@YAXXZ`): token class F, as real IL's named
globals are. Types: 1004 for registers; memory by operand size (1 -> 2001, 2 -> 2002, 4 -> 1004, 8 -> 1008).
"""
import argparse, bisect, collections, heapq, itertools, json, os, sys, types
import textmemo
import textre as re
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import capstone
from capstone import x86 as X
import simd
import sysins
import x87flow

GPR = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
XMM = tuple("xmm%d" % n for n in range(8))
MMX = tuple("mm%d" % n for n in range(8))
SSE_OPS = {"addss": ("add", "e004"), "subss": ("sub", "e004"), "mulss": ("OPMUL", "e004"), "divss": ("OPDIV", "e004"),
           "addsd": ("add", "e008"), "subsd": ("sub", "e008"), "mulsd": ("OPMUL", "e008"), "divsd": ("OPDIV", "e008")}
SSE_MOVES = {"movss": "e004", "movsd": "e008", "movaps": "e004", "movapd": "e008", "movups": "e004"}
# 4-float vectors (__m128, type e016): the intrinsic each packed instruction is
PS2 = {"mulps": "mul_ps", "addps": "add_ps", "subps": "sub_ps", "divps": "div_ps", "maxps": "max_ps", "minps": "min_ps",
       "andps": "and_ps", "orps": "or_ps", "xorps": "xor_ps", "andnps": "andnot_ps", "unpcklps": "unpacklo_ps",
       "unpckhps": "unpackhi_ps", "movhlps": "movehl_ps", "movlhps": "movelh_ps"}
PS1 = {"sqrtps": "sqrt_ps", "rsqrtps": "rsqrt_ps", "rcpps": "rcp_ps", "sqrtss": "sqrt_ss", "rsqrtss": "rsqrt_ss",
       "rcpss": "rcp_ss"}
PSS = {"addss": "add_ss", "subss": "sub_ss", "mulss": "mul_ss", "divss": "div_ss", "minss": "min_ss", "maxss": "max_ss"}
PCMP = {"cmp%sps" % c: "cmp%s_ps" % c for c in ("eq", "lt", "le", "neq", "nlt", "nle", "ord", "unord")}
SCMP = {"cmp%s%s" % (c, x): (c, w) for c in ("eq", "lt", "le", "neq", "nlt", "nle", "ord", "unord") for x, w in (("ss", 4), ("sd", 8))}
PBIT = ("andps", "orps", "xorps", "andnps")
# instructions only a vector has (the bitwise ones are scalar abs / negation too)
PONLY = (set(PS2) - set(PBIT)) | {"sqrtps", "rsqrtps", "rcpps", "rsqrtss", "rcpss", "shufps", "movmskps", "movntps"} | set(PCMP)
SUB = {"al": "eax", "ah": "eax", "ax": "eax", "cl": "ecx", "ch": "ecx", "cx": "ecx", "dl": "edx", "dh": "edx",
       "dx": "edx", "bl": "ebx", "bh": "ebx", "bx": "ebx", "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp"}
CALLEE_SAVED = ("ebx", "esi", "edi", "ebp")
INVCC = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "le": "g", "g": "le", "b": "ae", "ae": "b", "be": "a", "a": "be"}
CCOF = {"je": "e", "jz": "e", "jne": "ne", "jnz": "ne", "jl": "l", "jle": "le", "jg": "g", "jge": "ge",
        "jb": "b", "jbe": "be", "ja": "a", "jae": "ae", "js": "l", "jns": "ge"}
CCINV = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "le": "g", "g": "le", "b": "ae", "ae": "b", "be": "a", "a": "be"}
ARITH = {"add": "add", "sub": "sub", "and": "and", "or": "or", "xor": "xor", "shl": "shl", "sal": "shl",
         "shr": "shr", "sar": "sar"}
MTY = {1: "2001", 2: "2002", 4: "1004", 8: "1008"}
# x87 at Lower's entry is plain IL with float types: 5004/5008 on 14.00 and 15.00, 4004/4008 on 12.x/13.x (canon_il)
F4, F8 = ("4004", "4008") if os.environ.get("C2_BUILD", "").startswith(("12", "13", "8966", "vc6stock")) else ("5004", "5008")
PRECISE = [False]                          # il2c_lift.unit: the code is cl 14.00's or later without /fp:fast
FOPS = {"fadd": "add", "fsub": "sub", "fmul": "OPMUL", "fdiv": "OPDIV", "fsubr": "subr", "fdivr": "divr"}
# fcom* + fnstsw ax + test ah, MASK + jcc: (mask, jcc) -> the IL condition of `st0 cmp operand`
# (C0 = st0 < x, C3 = st0 == x; C2 = unordered)
# a branch taken on unordered (NaN sets C0, C2 and C3) is the negation of an ordered compare, "!": cl writes
# `if (x >= c)` as `test ah, 1; jne else` (checked by compiling every form, cl 13.10 and 15.00)
FCC = {(0x41, "jne"): "!g", (0x41, "je"): "g", (0x01, "jne"): "!ge", (0x01, "je"): "ge",
       (0x40, "jne"): "e", (0x40, "je"): "ne", (0x05, "jnp"): "l", (0x05, "jp"): "!l",
       (0x44, "jp"): "ne", (0x44, "jnp"): "e",
       # `test ah, 0x41; jp` (C0 and C3 alike: greater, or unordered) is !(st0 <= x): cl's `if (a >= b)` with the
       # operands loaded the other way; `jnp` is st0 <= x, false on NaN. "!" marks the NaN-inclusive negation
       (0x41, "jp"): "!le", (0x41, "jnp"): "le",
       # fcomi / fcomip / fucomip set ZF, PF, CF as an unsigned compare of st0 with x; unordered sets all three
       ("fcomi", "ja"): "g", ("fcomi", "jae"): "ge", ("fcomi", "jb"): "!ge", ("fcomi", "jbe"): "!g",
       ("fcomi", "jnb"): "ge", ("fcomi", "jnbe"): "g", ("fcomi", "jna"): "!g", ("fcomi", "jnae"): "!ge"}
FIOPS = {"fiadd": "fadd", "fisub": "fsub", "fimul": "fmul", "fidiv": "fdiv", "fisubr": "fsubr", "fidivr": "fdivr"}
FUNARY = {"fsin": "sin", "fcos": "cos"}
for _j, _c in (("je", "e"), ("jne", "ne"), ("jp", "unord"), ("jnp", "ord")):
    FCC[("fcomi", _j)] = _c
def status_cc(mask, j):
    """The condition of `test ah, mask; j`: C0 (1), C2 (4) and C3 (0x40) of the status word are none for greater, C0 for
    less, C3 for equal, all three for unordered; je / jne ask whether none of the masked bits is set, jp / jnp whether
    their number is even. "lg": less or greater, "eu": equal or unordered. None: it always jumps, or never."""
    if not isinstance(mask, int):
        return None
    n = {c: bin(b & mask).count("1") for c, b in (("g", 0), ("l", 1), ("e", 0x40), ("u", 0x45))}
    to = "".join(c for c in "gleu" if {"je": n[c] == 0, "jne": n[c] > 0, "jp": n[c] % 2 == 0, "jnp": n[c] % 2 == 1}.get(j))
    return {"g": "g", "l": "l", "e": "e", "u": "unord", "gl": "lg", "ge": "ge", "le": "le", "gle": "ord", "leu": "!g",
            "geu": "!l", "glu": "ne", "eu": "eu", "lu": "!ge", "gu": "!le"}.get(to)


FCC[(0x05, "jne")], FCC[(0x05, "je")] = "!ge", "ge"        # unordered sets C0 as well: the same as mask 1
# x87 instructions with no IL operator, each a helper of its own: (operands taken off the stack, results)
X87FN = {"frndint": (1, 1), "f2xm1": (1, 1), "fyl2x": (2, 1), "fyl2xp1": (2, 1), "fprem": (2, 2), "fprem1": (2, 2),
         "fscale": (2, 2), "fldpi": (0, 1), "fldl2e": (0, 1), "fldl2t": (0, 1), "fldlg2": (0, 1), "fldln2": (0, 1)}
# the instructions Lifter.extra lifts
EXTRA = {"rol", "ror", "rcl", "rcr", "shld", "shrd", "bt", "bts", "btr", "btc", "bsf", "bsr", "xchg", "cwd", "sahf", "lahf", "jecxz", "jcxz",
         "lock inc", "lock dec", "lock add", "lock sub", "lodsb", "lodsw", "lodsd", "stosb", "stosw", "stosd", "movsb",
         "movsw", "cmpsb", "cmpsw", "cmpsd", "scasb", "scasw", "scasd", "rep movsw", "rep stosw", "repe cmpsb",
         "repe cmpsw", "repe cmpsd", "repne scasb"}
XSSE = {"andps", "andnps", "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd", "minsd", "maxsd", "sqrtsd", "sqrtss", "cvtsd2si",
        "cvtps2pd", "cvtpd2ps", "cvtdq2ps", "cvtdq2pd", "movd", "movq", "movlpd", "movlps", "movhps"}


class Flags(tuple):
    """What the flags compare, (a, b), and what set them: kind "cmp" / "logic" / "sub" / "add" / "incdec" / "neg" /
    "shift" / "carry"; x, y: the operands before the operation (kept only when a reader needs them)."""
    def __new__(cls, a, b, kind, x=None, y=None):
        t = tuple.__new__(cls, (a, b))
        t.kind, t.x, t.y = kind, x, y
        return t


def frame_overlap(d, tok, own):
    """Does a write of the frame place d change what tok reads, another frame place than the argument slot `own` itself
    (`fld [esp+20h]; ..; fstp [esp]; movss [esp+2Ch], xmm4; call f`: the parameter written again, Spore 00cadc20)?"""
    p, q = (re.match(r"^_([al])(\d+):\w*(\w\w)$", x) for x in (d, tok))
    if not p or not q:
        return False
    a, b = (int(m.group(2)) * (1 if m.group(1) == "a" else -1) for m in (p, q))
    return b != own and a < b + (int(q.group(3), 16) or 4) and b < a + (int(p.group(3), 16) or 4)


def overwrites(d, tok):
    """Can a write of the token d change what the token tok reads? A register's variable: tok is it, or goes through it.
    Memory: the same place, or a place nobody can tell apart from it."""
    def place(x):
        m = re.match(r"^\[(.*?)(?:\+(-?\d+))?\]$", x)
        if m:
            return m.group(1), int(m.group(2) or 0)
        m = re.match(r"^\?g_([0-9a-f]{8})@", x)
        return ("global", int(m.group(1), 16)) if m else None
    (d, dt), (x, xt) = d.rsplit(":", 1), tok.rsplit(":", 1)
    if d[0] not in "[?":
        return d == x and not re.match(r"_[al]\d+$", d) or x[0] == "[" and \
            d in re.findall(r"[A-Za-z_][\w$]*(?=:)", x)
    p, q = place(d), place(x)
    if p is None or q is None:
        return False
    size = lambda t: int(t[-2:], 16) or 4
    return p[0] != q[0] or p[1] < q[1] + size(xt) and q[1] < p[1] + size(dt)


def full(name):
    return SUB.get(name, name)


class Unsupported(Exception):
    pass


def code_end(img):
    """The end of an image's first section (its code), 0 when unknown."""
    e = getattr(img, "_code_end", None)
    if e is None:
        e = 0
        try:
            lo = getattr(img, "lo", 0) or getattr(img, "base", 0)
            secs = getattr(img, "sections", None) or getattr(getattr(img, "pe", None), "sections", None)
            s0 = min(secs, key=lambda x: x.VirtualAddress)
            e = img.pe.OPTIONAL_HEADER.ImageBase + s0.VirtualAddress + s0.Misc_VirtualSize
        except Exception:
            pass
        try:
            img._code_end = e
        except Exception:
            pass
    return e


def number_imm(mnemonic, v, code_end):
    """An immediate inside the image's range that is a number, not an address (a mask guessed for an image without
    .reloc covers it): masked or multiplied ones (`or [m], 0x1000000`, `and eax, 0xff00ff`), and round ones or ones
    added / compared / subtracted in the code section (a hash, a colour, a flag: Spore 006c1ae0, 00927860). Nothing
    adds to or compares with the address of code, and a function at a 64K boundary is one of 4096."""
    if mnemonic in ("and", "or", "xor", "test", "imul"):
        return True
    if v < code_end:
        return v & 0xFFFF == 0 or mnemonic in ("add", "sub", "adc", "sbb") or (mnemonic == "cmp" and v & 15 != 0)
    return False


ACC = ("add", "sub", "or", "and", "xor", "inc", "dec", "shl", "shr", "sar", "neg", "not", "imul")
VOID_RET = os.environ.get("L2C_VOIDRET", "")         # Lifter.leftover_eax ("0": off); il2c_lift.unit sets it


class Lifter:
    # what is known of the functions this one calls, by address
    OF_CALLEES = ("_callee_pop", "_throws", "_callee_ecx", "_callee_edx", "_callee_reads", "_reads_guess", "_reads_named", "_callee_named", "_ecx_deep", "_no_stack_args", "_callee_this",
                  "_callee_reads_arg", "_custom_regs", "_is_ftol", "_dvrm_kind")

    @staticmethod
    def _cut_padding(ins):
        """The instructions up to int3 padding after a ret / jmp that nothing before it branches past or indexes a
        table beyond: a row whose size runs into the next function (Spore 010fd0a0: padding, then an adjacent
        `jmp` thunk to this function)."""
        for k in range(1, len(ins)):
            if ins[k].mnemonic != "int3" or ins[k - 1].mnemonic not in ("ret", "jmp"):
                continue
            cut = ins[k].address
            past = False
            for i in ins[:k]:
                for o in i.operands:
                    v = o.imm if o.type == X.X86_OP_IMM else o.mem.disp if o.type == X.X86_OP_MEM else None
                    if v is not None and cut <= (v & 0xFFFFFFFF) <= ins[-1].address:
                        past = True
            if not past:
                return ins[:k]
            return ins
        return ins

    def __init__(self, img, va, size, mask=None, partial=False, ins=None, prolog=None):
        self.prolog = prolog                # the runtime prolog the entry calls, written out in `ins` (ehlift.py)
        self.img, self.va, self.size = img, va, size
        self.partial = partial              # an unsupported instruction becomes an OPUNSUP marker, not an error
        self.given = ins is not None        # the instructions chosen by the caller (ehlift.py)
        self.ins = list(ins) if self.given else img.insns(va, size)
        if not self.ins:
            raise Unsupported("no code")
        if not self.given:
            self.ins = self._cut_padding(self.ins)
        self.md = img.md
        self.chkstk = None                 # (index of the __chkstk call, frame size): run() fills it
        self._ecx_deep = {}                # the same -> True: that it reads no ecx is known from all it calls, not from it alone
        self._callee_named = {}            # callee with `...` -> the bytes of its named arguments (callee_reads)
        self.mem_slots = set()                   # .. and which of its dwords (_lN) a call takes
        self.memargs, self.mem_base = False, 0    # outgoing arguments as the frame's memory (mem_push, mem_args)
        self.balance, self.balanced = {}, False   # call -> bytes its callee pops, by the stack's balance (callpops.py)
        self.indexed = {}                  # frame offset of a register-indexed local array -> its scale
        self.switches = {}                 # jmp address -> dict(idx=reg, cases=[(value, target)], default, skip)
        self.find_switches()
        if not self.given:
            self.read_past_data()
            self.cut_tail()
        e = self.ins[-1]
        if not self.given and e.mnemonic not in ("ret", "jmp", "call", "int3", "ud2", "hlt", "nop", "leave") and e.address + e.size < va + size and \
                e.mnemonic[0] != "j" and not img.insns(e.address + e.size, min(15, va + size - e.address - e.size)):
            # the code runs into bytes that do not decode (`lock mov cr0, eax`, __writecr8): the rest is not seen
            raise Unsupported("an instruction the disassembler does not know at %x" % (e.address + e.size))
        self.eh = None                     # the C++ EH frame: node offset, state slot, unwind map (find_eh)
        self.eh_ins = set()                # instruction indices of the EH registration / unregistration
        self.eh_slot_vals = {}             # frame offset a funclet reads -> the token the code stored there
        self.consts = {}                   # name -> its constant value (one constant definition), else None
        self.skip = set()                  # instructions folded into an earlier one (a division by a constant)
        self.tls_base = set()
        self.esp_alias = {}                # instruction index of `mov r, esp` -> esp's delta there
        self.kept_out = set()              # the plain walk: slots kept over a call for the next one
        self.kept_by = None                # .. that call
        self.took = {}                     # {call: the end of the arguments it had after all}, and what the walk before found
        self.took_known = {}
        self.narrow_out = {}               # outgoing offset -> the type of the byte or word stored there, else None
        self.alias_written = set()         # outgoing offsets stored through such a copy (a by-value struct)
        self.slot_esp = {}                 # /Od: frame slot holding esp (an inline constructor's this) -> esp there
        self.inplace_alias = set()         # instruction indices of reloads of such a slot
        self.inplace_written = {}          # outgoing offset -> (store order, type): stores through those reloads
        self.inplace_at = None             # esp where the in-place object starts
        self.inplace_ats = []              # every in-place object's start for the pending call (several Vector3s)
        self.inplace_slots = set()         # every such slot (the emitted constructor's own temporaries)
        self.frame_addr = {}               # variable -> the frame offset it holds the address of (a lea)
        self.aggregates = set()            # (frame offset, bytes): one object (a block copy's source / destination)
        self.bvctor = {}                   # outgoing offset -> (copy constructor va, bytes): a by-value class
        self.sret_block = {}               # outgoing offset -> bytes: a struct a call returned there (sret)
        self.bvwrap = set()                # by-value class slots whose copy constructor is inline around C
        self.load_src = {}                 # temp -> (base token, disp) of the load that defined it
        self.bv_block = {}                 # outgoing offset -> bytes of a struct copied there by rep movsd
        self.bn_block = {}                 # outgoing offset -> member signature of a nested copy built in place
        self.byval = []                    # the last call's by-value structs: (first argument index, address, bytes)
        # catch funclets inside the function's bytes are not its code; a resume target only a handler reaches
        # starts the catch block's own code (`catch (...) { return false; }`)
        self.resumes = set()
        self.try_esp = None                # esp at the first state store (a catch resumes with that frame)
        self.start = (0, None)             # esp and ebp at the first instruction (ehlift.py: a handler has the frame's)
        self.flow_end = set()              # instructions nothing runs after (a throw, a handler's end)
        self.eh_into = set()               # those of them that go into another handler's code instead
        self.eh_goto = {}                  # instruction index -> where a handler's `mov eax, L; ret` goes on
        self.eh_unsupported = None
        self.bias = self.frame_bias(self.ins)
        try:
            self.find_eh()
        except Unsupported as ex:
            if not partial:
                raise
            self.eh, self.eh_ins, self.eh_unsupported = None, set(), str(ex)   # lifted without its EH frame
        if self.eh and not self.given:
            for k, i in enumerate(self.ins):
                if any(lo <= i.address < hi for lo, hi in getattr(self, "handler_spans", [])):
                    self.skip.add(k)
            for t in self.eh["tries"]:
                for c in t["catches"]:
                    if c["handler"]["kind"] == "resume":
                        self.resumes.add(c["handler"]["to"])
        self.mask = mask                   # byte offsets inside the function that retail relocates (an address)
        self.max_ret_pop = max([i.operands[0].imm for i in self.ins if i.mnemonic == "ret" and i.operands] + [0])
        self.this_at_entry = False         # set after webs(): `_this` read somewhere
        self.lines = []
        self.ntemp = 0
        self.out_args, self.out_top = {}, None   # outgoing argument area: offset -> (token, bytes); its top
        self.args_read = set()             # incoming argument offsets read (4 = the first)
        self.room_toks = set()             # pushed registers that hold nothing (pushes_room)
        self.custom_calls = {}             # callee with a convention of its own -> the registers it takes
        self.reg_callees = {}              # the same of regcallee.takes' callees (il2c_lift puts their C++ beside the caller)
        self.call_regs = {}                # call's address -> the register each argument is in ("": the stack)
        self.arg_types = {}                # argument offset -> the type of its first use (a float read: 5004)
        self.fpu = []                      # the x87 stack: operand tokens, top last
        self.x87_f4 = set()                # addresses of floats x87 instructions read (`fmul dword [g]`)
        self.fcmp = None                   # (st0, operand) of the last fcom*
        self.fmask = None                  # the `test ah, MASK` after fnstsw
        self.fax = None                    # fcmp as fnstsw put it in ax
        self.ftest = None                  # fax as the `test ah` took it
        self.float_ret = False             # some ret returns st0
        self.len_skip = set()              # the loop of an inlined strlen (find_strlens)
        self.arg_cells = set()             # variables an argument pushed on more than one path is in (merged_calls)
        self.returns_value = False         # known to return a value (run_checked, returns_object)
        self.depth_known = {}              # run_checked: {block address: esp there}, of blocks only later code jumps to
        self.depth_late = {}               # .. and what this walk found of them
        self.fpu_force = {}                # run_checked: {block address: {x87 slot held in a variable: type}}
        self.byte_rets = self.value_rets = 0     # rets whose eax came from byte writes (al): a bool function
        self.call_rets = []                      # self.lines indexes of OPRETs of a call's eax (`return f();`)
        self.pop0_calls = set()                  # callees whose call left the pending pushes to a later call
        self.bool01 = set()                      # `neg; sbb; inc` (x == 0 as 0 / 1): a bool return's value too
        self.and1_rets = 0                       # value rets of an `and eax, 1` (see run: a bool beside al rets)
        self.ret_pop = 0                   # `ret N`
        self.value_ret = False             # some OPRET returns eax
        self.od_ret = False                # /Od mode: a return value is computed right before the epilogue (od_tail);
        #                                    ecx written by a bit test and a jcc is no `this`
        self.strict = 0                    # run_checked: 1 = argument counts from what callees pop, 2 = arguments
        #                                    pushed on one side of a branch held in variables
        self.i64_ret = False               # some OPRET returns edx:eax as one __int64 (find_i64)

    def masked(self, off):
        """Is the dword at off an address by the mask? A mask can be a guess, which takes any number that falls into the
        image for one (`push 0xfc4c71`: a property's hash). Where the image has the loader's list, that decides."""
        if off not in self.mask or not self.img.relocs or self.img.reloc_at(self.va + off):
            return off in self.mask
        o = self.img.off(self.va + off)
        return o is None or self.img.off(int.from_bytes(self.img.data[o:o + 4], "little")) is None

    # ---- registers read / written (full 32-bit names)
    def disp_reloc(self, i):
        """Is i's 4-byte memory displacement a relocated address?"""
        if getattr(i, "disp_size", 0) != 4 or not getattr(i, "disp_offset", 0):
            return False
        off = i.address + i.disp_offset - self.va
        return self.masked(off) if self.mask is not None else bool(self.img.reloc_at(i.address + i.disp_offset))

    def disp_relocs(self):
        """The relocated displacements of indexed / based memory operands in the function (cached)."""
        if getattr(self, "_disp_relocs", None) is None:
            self._disp_relocs = sorted({o.mem.disp & 0xFFFFFFFF for i in self.ins for o in i.operands
                                        if o.type == X.X86_OP_MEM and (o.mem.base or o.mem.index) and self.disp_reloc(i)})
        return self._disp_relocs

    def adc_follows(self, k):
        """Does an adc / sbb read the flags this instruction sets (before another flag write, in its block)?"""
        for j in range(k + 1, min(k + 12, len(self.ins))):
            m = self.ins[j].mnemonic
            if m in ("adc", "sbb"):
                return True
            if m.startswith(("j", "call", "ret")) or m in ARITH or m in ("cmp", "test", "inc", "dec", "neg", "imul"):
                return False
        return False

    def sets_flags(self, k):
        """Does instruction k write EFLAGS?"""
        i = self.ins[k]
        return X.X86_REG_EFLAGS in i.regs_access()[1] or i.mnemonic in ("add", "sub", "and", "or", "xor", "cmp", "test",
                                                                       "inc", "dec", "neg", "imul", "shl", "shr", "sar")

    FLAGCC = {"jz": "e", "je": "e", "jne": "ne", "jnz": "ne"}

    def flag_reads(self, k):
        """The conditions read of the flags instruction k sets, on every path to the next instruction that sets them:
        cc names as in jcc ("s", "l", "b" ..), "b" also for adc / sbb / rcl / rcr."""
        memo = self.__dict__.setdefault("_flag_reads", {})
        if k in memo:
            return memo[k]
        out, seen = set(), set()
        if "_blk_of" not in self.__dict__:
            self._blk_of = {q: n for n, b in enumerate(self.bl) for q in b}
        home = self._blk_of
        todo = [(home.get(k), k + 1, False)] if k in home else []
        while todo:
            n, q, conly = todo.pop()
            b, stop = self.bl[n], False
            while q in home and home[q] == n:
                i = self.ins[q]
                m = i.mnemonic
                c = m[1:] if m[0] == "j" and m not in ("jmp", "jecxz", "jcxz") else m[3:] if m.startswith("set") else \
                    m[4:] if m.startswith("cmov") else m[5:] if m.startswith("fcmov") else \
                    "b" if m in ("adc", "sbb", "rcl", "rcr") else None
                if c is not None:
                    c = {"z": "e", "nz": "ne", "c": "b", "nc": "ae", "nb": "ae", "nbe": "a", "nae": "b", "na": "be"}.get(c, c)
                    if not conly or c in ("b", "ae", "be", "a"):
                        out.add(c)
                if m in ("call", "ret"):
                    stop = True
                    break
                if m in ("inc", "dec"):
                    conly = True
                elif (m == "test" or X.X86_REG_EFLAGS in i.regs_access()[1]) and not (m in ("shl", "shr", "sar", "rol", "ror") and
                                                                     i.op_str.endswith(", cl")):
                    stop = True
                    break
                q += 1
            if not stop:
                for t in self.succ.get(n, ()):
                    if (t, conly) not in seen:
                        seen.add((t, conly))
                        todo.append((t, self.bl[t][0], conly))
        memo[k] = out
        return out

    def cond(self, k, flags, cc):
        """The condition cc (a jcc's suffix: "s", "l", "b" ..) of the flags, as an IL compare (a, b, cc)."""
        a, b = flags
        std = {"s": "l", "ns": "ge", "z": "e", "nz": "ne"}.get(cc, cc)
        kind = getattr(flags, "kind", None)
        sized = lambda t: t[:-5] + {":2001": ":1001", ":2002": ":1002"}[t[-5:]] if t[-5:] in (":2001", ":2002") else t
        if kind is None:
            return self.fcond(k, a, b, cc) if re.search(r":[45e]00[48]$", a) else (a, b, std)
        if kind == "cmp" and cc in ("s", "ns") and not b.startswith("0:"):
            t = "%s:%s" % (self.temp().rsplit(":", 1)[0], a.rsplit(":", 1)[-1])
            self.emit(k, "sub", [t], [a, b])                    # the sign of a - b, not a < b
            a, b = t, "0:1004"
        elif kind == "sub" and cc in ("l", "ge", "g", "le", "b", "ae", "be", "a") and flags.x is not None:
            a, b = flags.x, flags.y
        elif kind in ("add", "incdec", "neg", "carry", "shift") and cc in ("b", "ae", "be", "a"):
            if self.carry is None:
                raise Unsupported("the carry of an instruction it is not kept for")
            ca, cb, c3 = self.carry
            if cc in ("b", "ae"):
                return ca, cb, c3 if cc == "b" else CCINV[c3]
            c, z, t = (self.temp() for _ in range(3))            # below or equal: carry or zero
            self.emit(k, "OPSETCC", [c], [ca, cb], "cc=%s" % c3)
            self.emit(k, "OPSETCC", [z], [a, b], "cc=e")
            self.emit(k, "or", [t], [c, z])
            return t, "0:1004", "ne" if cc == "be" else "e"
        if std in ("l", "ge", "g", "le"):
            a, b = sized(a), sized(b)
        return a, b, std

    def fcond(self, k, a, b, cc):
        """The condition cc of comiss / fcomi flags as an IL compare. A NaN sets ZF, PF and CF: b is !(x >= y), be is
        !(x > y), e is "equal or unordered"."""
        cc = {"nb": "ae", "nbe": "a", "z": "e", "nz": "ne"}.get(cc, cc)
        if cc in ("a", "ae"):
            return a, b, {"a": "g", "ae": "ge"}[cc]
        t = self.temp()
        if cc in ("b", "be"):
            self.emit(k, "OPSETCC", [t], [a, b], "cc=%s" % ("ge" if cc == "b" else "g"))
            return t, "0:1004", "e"
        if cc not in ("e", "ne", "p", "np"):
            raise Unsupported("condition %s of a float compare" % cc)
        c1, c2 = self.temp(), self.temp()
        two = ((a, b, "l"), (a, b, "g")) if cc in ("e", "ne") else ((a, a, "ne"), (b, b, "ne"))
        for c, (x, y, o) in zip((c1, c2), two):
            self.emit(k, "OPSETCC", [c], [x, y], "cc=%s" % o)
        self.emit(k, "or", [t], [c1, c2])
        return t, "0:1004", "ne" if cc in ("ne", "p") else "e"

    SUBPART = {"l": (0, 0xFF), "h": (8, 0xFF00), "x": (0, 0xFFFF), "i": (0, 0xFFFF), "p": (0, 0xFFFF)}

    def part_writes(self, k):
        """{register: (low bit, mask)} of the registers instruction k writes only a part of"""
        i, out = self.ins[k], {}
        for o in i.operands:
            if o.type == X.X86_OP_REG and o.size < 4 and o.access & capstone.CS_AC_WRITE:
                n = self.md.reg_name(o.reg)
                if full(n) in GPR and n != full(n):
                    out[full(n)] = self.SUBPART[n[-1]]
        m = i.mnemonic
        if m in ("cbw", "lodsw") or m in ("mul", "imul", "div", "idiv") and len(i.operands) == 1 and i.operands[0].size < 4:
            out["eax"] = (0, 0xFFFF)
        elif m == "lodsb":
            out["eax"] = (0, 0xFF)
        if m == "lock cmpxchg" and i.operands[0].size == 2:
            out["eax"] = (0, 0xFFFF)
        if m == "cwd" or m in ("mul", "imul", "div", "idiv") and len(i.operands) == 1 and i.operands[0].size == 2:
            out["edx"] = (0, 0xFFFF)
        return out

    def argument_room(self, k):
        """Is the `push ecx` at k room for an argument that is written through a copy of esp right behind it (`push ecx;
        mov ecx, [esp+0x34]; mov eax, esp; mov [eax], ecx`: Spore 00fff4fc)? Then ecx was given nothing"""
        if self.od_ret or self.ins[k].mnemonic != "push" or self.ins[k].op_str != "ecx":
            return False
        for q in range(k + 1, min(k + 4, len(self.ins) - 1)):
            i = self.ins[q]
            if i.mnemonic != "mov":
                return False
            if i.op_str in ("eax, esp", "ecx, esp", "edx, esp"):
                return any(x.mnemonic == "mov" and x.op_str.startswith("dword ptr [%s], " % i.op_str[:3])
                           for x in self.ins[q + 1:q + 3])
        return False

    def only_part(self, k, r):
        """Does instruction k take register r only for the part it leaves as it is (`mov cl, [edi]`)? Then nothing was given in r"""
        i = self.ins[k]
        if r in self.part_writes(k) and i.mnemonic in ("sbb", "xor", "sub") and len(i.operands) == 2 and \
                i.op_str.split(", ")[0] == i.op_str.split(", ")[1]:
            return True                                      # (`sbb cl, cl`)
        if r not in self.part_writes(k) or i.mnemonic not in ("mov", "movzx", "movsx") and not i.mnemonic.startswith("set"):
            return False
        o = i.operands[1] if len(i.operands) > 1 else None
        return o is None or not (o.type == X.X86_OP_REG and full(self.md.reg_name(o.reg)) == r or o.type == X.X86_OP_MEM and r in {
            full(self.md.reg_name(q)) for q in (o.mem.base, o.mem.index) if q})

    def find_merges(self):
        """Writes of a part of a register (`mov al, 1`, `or ah, 4`) whose other bits are read afterwards and are not
        known to be 0: the lift writes the whole register then (merge_part). self.merge: {(k, reg): (low bit, mask)};
        self.merge_old: the definitions whose value such a write keeps a part of. A value pushed, returned or in a
        register at a call counts as read only as far as it was written: cl leaves the rest of a char argument's or a
        bool result's register as it is."""
        self.merge, self.merge_old, self.merge_lost = {}, set(), set()
        if self.od_ret and os.environ.get("L2C_MERGEOD", "1") != "1" or os.environ.get("L2C_MERGE", "1") != "1":
            return
        parts = {k: p for k in range(len(self.ins)) for p in [self.part_writes(k)] if p and
                 self.ins[k].mnemonic not in ("fnstsw", "lahf")}
        if not parts:
            return
        ALL = 0xFFFFFFFF
        uses = collections.defaultdict(list)
        for (k, r), ds in self.reach_defs.items():
            for d in ds:
                uses[(d[0], d[1])].append(k)
        fill = lambda v: (1 << v.bit_length()) - 1
        D = collections.defaultdict(int)

        def need(k, r):
            i = self.ins[k]
            m, o, v = i.mnemonic, i.operands, 0
            if m in ("push", "ret", "call") or self.is_tailjmp(i):
                return ALL if m == "ret" and r == "eax" and getattr(self, "wide_ret", False) or any(x.type == X.X86_OP_MEM and r in {full(self.md.reg_name(q)) for q in (
                    x.mem.base, x.mem.index) if q} for x in o) or m == "call" and any(x.type == X.X86_OP_REG for x in o) \
                    and r == full(self.md.reg_name(o[0].reg)) else 0
            if m in ("fnstsw", "lahf"):
                return 0
            pw = parts.get(k, {}).get(r)
            if pw:
                v |= D[(k, r)] & ~pw[1] & ALL                   # what it keeps
            imm = o[1].imm & ALL if len(o) == 2 and o[1].type == X.X86_OP_IMM else None
            if len(o) == 2 and o[0].type == X.X86_OP_REG and o[0].size == 4 and full(self.md.reg_name(o[0].reg)) == r and \
                    imm is not None and m in ("and", "test", "shl", "shr"):
                d = D[(k, r)]
                return v | (imm if m in ("and", "test") else (d >> (imm & 31)) if m == "shl" and not self.flag_reads(k)
                            else ALL)
            named = False
            for n, x in enumerate(o):
                if x.type == X.X86_OP_MEM and r in {full(self.md.reg_name(q)) for q in (x.mem.base, x.mem.index) if q}:
                    if m != "lea" or o[0].size != 4:
                        return ALL
                    named = True                                # (`setl cl; lea ecx, [ecx+ecx+0x2b]; mov byte [p], cl`)
                    v |= fill(D[(k, full(self.md.reg_name(o[0].reg)))])
                    continue
                if x.type != X.X86_OP_REG or full(self.md.reg_name(x.reg)) != r:
                    continue
                named = True
                if n == 0 and (m in ("mov", "movzx", "movsx", "lea") or m.startswith("set")) or \
                        m in ("xor", "sub") and len(o) == 2 and o[1].type == X.X86_OP_REG and o[1].reg == o[0].reg:
                    continue                                    # written, not read
                if x.size < 4:
                    v |= self.SUBPART[self.md.reg_name(x.reg)[-1]][1]
                elif m == "mov" and o[0].type == X.X86_OP_REG:
                    v |= D[(k, full(self.md.reg_name(o[0].reg)))]
                elif m in ("add", "sub", "or", "xor", "neg", "not", "inc", "dec") and o[0].type == X.X86_OP_REG and \
                        not self.flag_reads(k):
                    v |= fill(D[(k, full(self.md.reg_name(o[0].reg)))])
                else:
                    return ALL
            if not named:
                if m == "cbw":
                    v |= 0xFF
                elif m in ("cwde", "cwd", "sahf"):
                    v |= 0xFFFF
                elif m in ("mul", "imul", "div", "idiv") and o and o[0].size == 1:
                    v |= 0xFF if m in ("mul", "imul") else 0xFFFF
                elif m in ("mul", "imul", "div", "idiv") and o and o[0].size == 2:
                    v |= 0xFFFF
                elif m.startswith(("stosb", "rep stosb", "scasb", "repne scasb")) and r == "eax":
                    v |= 0xFF
                elif not pw:
                    return ALL
            return v
        change = True
        while change:
            change = False
            for d, ks in uses.items():
                v = D[d]
                for k in ks:
                    if v == ALL:
                        break
                    v |= need(k, d[1])
                if v != D[d]:
                    D[d], change = v, True
        Z = {}
        import callregs                                         # (eax and edx only where they bring an argument)
        given = callregs.entry_reads(self.img, self.va) if hasattr(self.img, "insns") else ()

        def zero(d):
            k, r = d[0], d[1]
            if not isinstance(k, int):
                return 0 if k == "entry" and (r in ("ecx", "esi", "edi", "ebx", "ebp") or r in given) else ALL
            i = self.ins[k]
            m, o = i.mnemonic, i.operands
            if m in ("fnstsw", "lahf"):
                return ALL
            if m == "call":
                return 0 if r == "eax" or r in self.kept.get(k, ()) or k in self.edx_ret else ALL
            if (k, r) in self.reach_defs:
                old = ALL
                for e in self.reach_defs[(k, r)]:
                    old &= Z.get((e[0], e[1]), ALL)
            else:
                old = 0
            pw = parts.get(k, {}).get(r)
            if pw:
                return old & ~pw[1] & ALL | (0xFE if m.startswith("set") and pw[0] == 0 else 0)
            if not o or o[0].type != X.X86_OP_REG or full(self.md.reg_name(o[0].reg)) != r or o[0].size != 4:
                return 0
            if m == "movzx":
                return ALL & ~((1 << 8 * o[1].size) - 1)
            if len(o) == 2 and m in ("xor", "sub") and o[1].type == X.X86_OP_REG and o[1].reg == o[0].reg:
                return ALL
            if len(o) == 2 and o[1].type == X.X86_OP_IMM:
                n = o[1].imm & ALL
                return {"mov": lambda: ~n & ALL, "and": lambda: old | ~n & ALL, "or": lambda: old & ~n,
                        "shr": lambda: ~(ALL >> (n & 31)) & ALL | old >> (n & 31),
                        "shl": lambda: old << (n & 31) & ALL | (1 << (n & 31)) - 1}.get(m, lambda: 0)()
            if m == "mov" and o[1].type == X.X86_OP_REG:
                old = ALL
                s = full(self.md.reg_name(o[1].reg))
                for e in self.reach_defs.get((k, s), {("undef", s)}):
                    old &= Z.get((e[0], e[1]), ALL)
                return old
            return 0
        change = True
        while change:
            change = False
            for d in uses:
                v = zero(d)
                if v != Z.get(d, ALL):
                    Z[d], change = v, True
        for k, ps in parts.items():
            for r, (lo, mask) in ps.items():
                old = ALL
                for e in self.reach_defs.get((k, r), ()):
                    old &= zero((e[0], e[1]))
                rest = D[(k, r)] & ~mask & ~old & ALL
                if (k, r) not in self.reach_defs and D[(k, r)] & ~mask & ALL:
                    self.merge_lost.add((k, r))             # (mul cx keeps edx's upper half: not followed)
                if rest or lo:
                    self.merge[(k, r)] = (lo, mask, bool(rest))
                    if rest:
                        self.merge_old |= {(e[0], e[1]) for e in self.reach_defs.get((k, r), ())}

    def part_dst(self, k, r, ty):
        """The IL name instruction k's result of type ty goes to when it is a part of register r: the register's, or a
        temporary merge_part puts into it."""
        if (k, r) not in self.merge:
            return "%s:%s" % (self.var_written(k, r), ty)
        for q in self.part_pend:
            if q[:2] == (k, r):
                return q[2]
        t = "%s:%s" % (self.temp().rsplit(":", 1)[0], ty)
        self.part_pend.append((k, r, t))
        return t

    def merge_part(self):
        """After an instruction that wrote a part of a register: the whole register, the rest of it as it was."""
        for k, r, t in self.part_pend:
            lo, mask, rest = self.merge[(k, r)]
            n = t.rsplit(":", 1)[0]
            v = "%s:%s" % (n, "2002" if mask == 0xFFFF else "2001")
            d = "%s:1004" % self.var_written(k, r)
            if lo:
                u = self.temp()
                self.emit(k, "shl", [u], [v, "8:1004"])
                v = u
            if rest:
                w = self.temp()
                self.emit(k, "and", [w], ["%s:1004" % self.var_read(k, r), "%d:1004" % ~mask])
                self.emit(k, "or", [d], [w, v])
            else:
                self.emit(k, "OPASSIGN", [d], [v])
        self.part_pend = []

    def part_logic(self, k, i):
        """`or al, 8` / `and ah, 0xfb` / `xor cl, 1` whose register is read whole afterwards: cl's short form of the
        same operation on the whole register. -> the IL emitted?"""
        o = i.operands
        if len(o) != 2 or o[0].type != X.X86_OP_REG or o[1].type != X.X86_OP_IMM:
            return False
        r = full(self.md.reg_name(o[0].reg))
        if (k, r) not in self.merge or not self.merge[(k, r)][2] or self.flag_reads(k):
            return False
        lo, mask, _ = self.merge[(k, r)]
        v = (o[1].imm << lo) & mask
        if i.mnemonic == "and":
            v |= ~mask & 0xFFFFFFFF
        self.emit(k, i.mnemonic, ["%s:1004" % self.var_written(k, r)],
                  ["%s:1004" % self.var_read(k, r), "%d:1004" % (v - (1 << 32) if v & 0x80000000 else v)])
        return True

    def find_flagjoins(self):
        """Blocks whose first use of the flags reads those of different compares, one per way in: `cmp a, b; jne L;
        cmp c, d; jne L; cmp e, f; L: setb dl` (an inlined `a != b ? a < b : c != d ? ..`, every map keyed on
        several fields: Spore 008d7220). -> {block start: ("setcc" / "jcc" / "any", index of the reader)}; what is
        too involved (more readers, float flags, a pred with several) goes to self.fjoin_bad."""
        preds = collections.defaultdict(list)
        for a, ss in self.succ.items():
            for b in set(ss):
                preds[b].append(a)

        def wr(k):
            return self.ins[k].mnemonic in ("call", "test") or X.X86_REG_EFLAGS in self.ins[k].regs_access()[1]
            #                                      (capstone says nothing of `test m, r`)

        def rd(k):
            m = self.ins[k].mnemonic
            return m in CCOF or m in ("jp", "jnp") or m.startswith(("set", "cmov")) or m in ("adc", "sbb")
        last = {n: next((k for k in reversed(b) if wr(k)), None) for n, b in enumerate(self.bl)}
        inn = {n: set() for n in range(len(self.bl))}
        out = {n: {last[n]} if last[n] is not None else set() for n in range(len(self.bl))}
        todo = list(range(len(self.bl)))
        while todo:
            n = todo.pop()
            inn[n] = set().union(*(out[q] for q in preds[n])) if preds[n] else set()
            o = {last[n]} if last[n] is not None else set(inn[n])
            if o != out[n]:
                out[n] = o
                todo += self.succ.get(n, [])

        def live(n, seen=()):
            """Are the flags block n is entered with read in it or after it?"""
            for k in self.bl[n]:
                if rd(k):
                    return True
                if wr(k):
                    return False
            return any(live(q, seen + (n,)) for q in self.succ.get(n, []) if q not in seen + (n,))
        res, bad = {}, []
        for n, b in enumerate(self.bl):
            if len(inn[n]) < 2:
                continue
            k = next((k for k in b if rd(k) or wr(k)), None)
            if k is None or not rd(k):
                continue
            rest = [q for q in b if q > k]
            q = k
            more = wr(k) is False
            if more:
                for q in rest:
                    if rd(q):
                        break
                    if wr(q):
                        more = False
                        break
                else:
                    more = any(live(x) for x in self.succ.get(n, []))
            m = self.ins[k].mnemonic
            ok = not more and m not in ("jp", "jnp")
            comi = k == b[0] and ("fcomi", m) in FCC and m not in ("je", "jne")    # (ja, jb ..: what a comiss sets)
            for p_ in preds[n]:
                e = self.ins[self.bl[p_][-1]]
                w = next(iter(out[p_])) if len(out[p_]) == 1 else None
                wm = self.ins[w].mnemonic if w is not None else "call"
                if comi and wm.startswith(("comis", "ucomis")) and e.address not in self.switches:
                    continue
                if wm in ("repe cmpsb", "repe cmpsw", "repe cmpsd") and m in ("je", "jne", "sete", "setne") and \
                        e.address not in self.switches:
                    continue                        # (memcmp's result against 0)
                if w is None or wm == "call" or wm.startswith(("comis", "ucomis", "f", "rep")) or \
                        (wm == "test" and self.ins[w].op_str.startswith("ah,")) or e.address in self.switches:
                    ok = False
            if not ok:
                bad.append(n)
                continue
            kind = "any" if self.x87f.d[b[0]] else "setcc" if k == b[0] and m.startswith("set") and ("j" + m[3:]) in CCOF and \
                self.ins[k].operands[0].type == X.X86_OP_REG else "jcc" if k == b[0] and m in CCOF else "any"
            res[self.ins[b[0]].address] = (kind, k)
        # the others: every reader that several writers reach takes the condition from a temporary of its own, which each
        # of them sets right after it set the flags (`jne L; ..; cmp edi, edx; L: jl A; jg B`: Spore 0066aa40)
        self.fsave, self.fread, self.fjoin_bad = collections.defaultdict(list), {}, []
        for n, b in enumerate(self.bl) if bad else ():
            if len(inn[n]) < 2 or self.ins[b[0]].address in res:
                continue
            for k in b:
                if rd(k):
                    ws = {w for w in inn[n] if self.ins[w].mnemonic != "call"}      # (a call leaves none: no path there)
                    if self.ins[k].mnemonic in ("jp", "jnp", "jpe", "jpo", "setp", "setnp") and any(
                            self.ins[w].mnemonic in ("cmp", "sub", "and", "or", "xor") for w in ws) or not ws:
                        self.fjoin_bad.append(self.ins[b[0]].address)
                        break
                    self.fread[k] = "%s:2001" % self.temp().rsplit(":", 1)[0]
                    for w in ws:
                        self.fsave[w].append(k)
                if wr(k):
                    break
        return res

    def cc_suffix(self, k):
        """The condition reader k takes the flags for, as a jcc's suffix"""
        m = self.ins[k].mnemonic
        c = "b" if m in ("adc", "sbb") else m[1:] if m[0] == "j" else m[3:] if m.startswith("set") else m[4:]
        return {"z": "e", "nz": "ne", "pe": "p", "po": "np", "nb": "ae", "nbe": "a", "na": "be", "nae": "b", "nl": "ge",
                "nle": "g", "ng": "le", "nge": "l", "c": "b", "nc": "ae"}.get(c, c)

    def save_conds(self, w, flags):
        """Behind the writer w: the condition of each reader that other writers reach too (fsave), in its temporary."""
        for r in self.fsave[w]:
            c, neg = self.cc_suffix(r), False
            if self.fmask is not None:                     # a float compare's status
                a, b = self.ftest
                cc = FCC.get((self.fmask, "j" + c)) or status_cc(self.fmask, "j" + c)
                if cc is None:
                    raise Unsupported("float compare mask %s with %s" % (self.fmask, c))
                if cc in ("ord", "unord", "lg", "eu") or self.fmask == "fcomi" and cc in ("e", "ne"):
                    a, b, cc = self.fcond(w, a, b, {"ord": "np", "unord": "p", "lg": "ne", "eu": "e"}.get(cc, cc))
                neg = cc[0] == "!"
                cc = cc.lstrip("!")
            elif self.ins[r].mnemonic in ("adc", "sbb") and self.carry:
                a, b, cc = self.carry
            elif flags is None:
                raise Unsupported("flags joined that nothing known set at %x" % self.ins[r].address)
            else:
                a, b, cc = self.cond(w, flags, c)
            t = self.fread[r]
            if neg:
                t = "%s:2001" % self.temp().rsplit(":", 1)[0]
            self.emit(w, "OPSETCC", [t], [a, b], "cc=%s" % cc)
            if neg:
                self.emit(w, "OPSETCC", [self.fread[r]], [t, "0:1004"], "cc=e")

    def sign_bit(self, k):
        """The operand size when the branch k (js / jns) reads a `test r, r`: the source tests the sign bit (`x < 0` is
        jl). A byte or word register too, unless L2C_SIGNBIT8=0 (`!(c & 0x80)` is `test dl, dl; jns`, where
        `(signed char)c >= 0` is jge: Spore 009dba90). 0 when it is not such a test."""
        sizes = (4, 2, 1) if os.environ.get("L2C_SIGNBIT8", "1") == "1" else (4,)
        for j in range(k - 1, -1, -1):
            i = self.ins[j]
            if i.mnemonic == "test":
                o = i.operands
                ok = o[0].type == X.X86_OP_REG and o[1].type == X.X86_OP_REG and o[0].reg == o[1].reg and o[0].size in sizes
                return o[0].size if ok else 0
            if X.X86_REG_EFLAGS in i.regs_access()[1] or i.mnemonic.startswith(("j", "call", "ret")):
                return False
        return False

    def status_mask(self, k):
        """The mask of `test ah, MASK`, also where cl has it in a register (`mov ebx, 1; ..; fnstsw ax; test bl, ah`)."""
        a, b = self.ins[k].operands
        n = [self.md.reg_name(o.reg) if o.type == X.X86_OP_REG else None for o in (a, b)]
        if n[0] == "ah" and b.type == X.X86_OP_IMM:
            return b.imm
        if "ah" not in n or n[0] == n[1] or None in n or a.size != 1:
            return None
        j = 1 - n.index("ah")
        v = self.const_of(k, (a, b)[j])
        return None if v is None else v >> 8 & 0xFF if n[j][1] == "h" else v & 0xFF

    def join_cc(self, k):
        """The condition (a CCOF value) reader k takes the flags for."""
        m = self.ins[k].mnemonic
        return "b" if m in ("adc", "sbb") else CCOF["j" + m[3:]] if m.startswith("set") else \
            CCOF["j" + m[4:]] if m.startswith("cmov") else CCOF[m]

    def join_edge(self, k, tgt, flags, carry):
        """What an edge to the flag join tgt does with its own compare (flags) before it goes there: True when that
        ends in a jump past the reader (setcc / jcc), False when it left the condition in the join's temporary."""
        kind, r = self.fjoin[tgt]
        cc = self.join_cc(r)
        use = carry[:2] if self.ins[r].mnemonic in ("adc", "sbb") and carry else flags
        cc_ = carry[2] if self.ins[r].mnemonic in ("adc", "sbb") and carry else cc
        if use is flags and getattr(flags, "kind", None):
            a, b, cc_ = self.cond(k, flags, self.cc_suffix(r))
            use = (a, b)
        if use is None:
            self.flow_bad.append("flags joined at %x" % tgt)
            use = ("0:1004", "0:1004")
        a, b = use
        nxt = self.ins[r].address + self.ins[r].size
        if kind == "setcc":
            rr = full(self.md.reg_name(self.ins[r].operands[0].reg))
            self.emit(k, "OPSETCC", ["%s:2001" % self.var_written(r, rr)], [a, b], "cc=%s" % cc_)
            self.emit(k, "OPGOTO", [], ["s0:0", "->"], "s0=L%x" % nxt)
            return True
        if kind == "jcc":
            t = self.temp("9000")
            self.emit(k, "OPCMP", [t], [a, b])
            fcc_ = FCC[("fcomi", self.ins[r].mnemonic)] if use is getattr(self, "last_comiss", None) else cc_
            self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x%s" % (
                fcc_.lstrip("!"), self.ins[r].operands[0].imm, " fneg=1" if fcc_[0] == "!" else ""))
            self.emit(k, "OPGOTO", [], ["s0:0", "->"], "s0=L%x" % nxt)
            return True
        self.emit(k, "OPSETCC", [self.join_tmp(tgt)], [a, b], "cc=%s" % cc_)
        return False

    def join_tmp(self, tgt):
        if tgt not in self.fjoin_t:
            self.fjoin_t[tgt] = "%s:2001" % self.temp().rsplit(":", 1)[0]
        return self.fjoin_t[tgt]

    @staticmethod
    def frame_bias(ins):
        """N when the function begins `push ebp; lea ebp, [esp - N]`: an ebp frame whose ebp stands N below the saved one
        (cl /O1, and /O2 of big frames, for shorter displacements); its end is `add ebp, N; mov esp, ebp; pop ebp` or
        `add ebp, N; leave`. Else None."""
        if len(ins) < 3 or (ins[0].mnemonic, ins[0].op_str) != ("push", "ebp") or ins[1].mnemonic != "lea":
            return None
        g = re.match(r"^ebp, \[esp - (0x[0-9a-f]+|\d+)\]$", ins[1].op_str)
        return int(g.group(1), 0) if g else None

    def find_chkstk(self):
        """A frame over a page: `mov eax, N; call __chkstk` (the stack probe moves esp down by N, keeps the other
        registers) at entry, with `add esp, N` before a ret (M&B Operation::execute 0x49fa10: 0x1ec0). -> (index of
        the call, N) or None."""
        if len(self.ins) < 3:
            return None
        j = 0
        if [(i.mnemonic, i.op_str) for i in self.ins[:2]] == [("push", "ebp"), ("mov", "ebp, esp")]:
            j = 2                                   # an ebp frame (/Od, or /Oy-): the probe follows its setup
            if self.ins[2].mnemonic == "and" and self.ins[2].op_str.startswith("esp, "):
                j = 3                               # (an aligned one: `and esp, -8` first)
        elif any("fs:[0]" in i.op_str for i in self.ins[:8]):
            j = next((q for q in range(3, min(12, len(self.ins) - 1)) if self.ins[q].mnemonic == "mov" and   # after the
                      self.ins[q].op_str.startswith("eax, 0x") and self.ins[q + 1].mnemonic == "call"), 0)  # EH frame's
            if not j:                               # (the store that registers it between the two)
                j = next((q for q in range(3, min(12, len(self.ins) - 2)) if self.ins[q].mnemonic == "mov" and
                          self.ins[q].op_str.startswith("eax, 0x") and self.ins[q + 1].op_str == "dword ptr fs:[0], esp" and
                          self.ins[q + 2].mnemonic == "call"), 0)
                if j:
                    n = self.ins[j].operands[1].imm
                    return (j + 2, n, j) if n >= 0x1000 and self.ins[j + 2].operands[0].type == X.X86_OP_IMM else None
        if j + 1 >= len(self.ins):
            return None
        if self.frame_bias(self.ins) or any("fs:[0]" in i.op_str for i in self.ins[:8]):     # cl puts the EH frame's `mov fs:[0], esp` between the two too
            c = next((q for q in range(1, min(14, len(self.ins))) if self.ins[q].mnemonic == "call" or
                      self.ins[q].mnemonic[0] == "j"), None)
            q = next((q for q in range(c or 0, 0, -1) if self.ins[q - 1].op_str.startswith(("eax, ", "al, ", "ax, ", "ah, "))), 0) - 1
            if c and q >= 0 and self.ins[q].mnemonic == "mov" and self.ins[q].op_str.startswith("eax, 0x") and \
                    self.ins[q].operands[1].type == X.X86_OP_IMM and self.ins[q].operands[1].imm >= 0x1000 and \
                    self.alloca_align(c) == 4:
                return (c, self.ins[q].operands[1].imm, q)
        a, b = self.ins[j], self.ins[j + 1]
        if not (a.mnemonic == "mov" and a.op_str.startswith("eax, ") and a.operands[1].type == X.X86_OP_IMM and
                b.mnemonic == "call" and b.operands[0].type == X.X86_OP_IMM):
            return None
        n = a.operands[1].imm
        if n < 0x1000 or not (j or any(i.mnemonic == "add" and i.op_str == "esp, %s" % hex(n) for i in self.ins)):
            return None
        return (j + 1, n, j)

    def alloca_align(self, k):
        """The alignment of the block the call at k takes off the stack when its callee is the stack probe called with a
        size in eax (`_alloca`): 4 for the plain probe, 8 or 16 for the ones that round the block first (`push ecx;
        lea ecx, [esp+8]; sub ecx, eax; and ecx, 15; ..; jmp __chkstk`); else None."""
        i = self.ins[k]
        if i.mnemonic != "call" or i.operands[0].type != X.X86_OP_IMM or self.chkstk and self.chkstk[0] == k:
            return None
        return self.probe_align(i.operands[0].imm & 0xFFFFFFFF)

    def probe_align(self, va):
        """alloca_align's answer for the function at va"""
        cache = self.__dict__.setdefault("_alloca_align", {})
        if va not in cache:
            c = [(x.mnemonic, x.op_str, x) for x in self.img.insns(va, 0x60)] if hasattr(self.img, "insns") else []
            al = 4
            if [x[:2] for x in c[:3]] == [("push", "ecx"), ("lea", "ecx, [esp + 8]"), ("sub", "ecx, eax")] and \
                    c[3][0] == "and" and c[3][1] in ("ecx, 0xf", "ecx, 7") and c[8][0] == "jmp" and \
                    c[8][2].operands[0].type == X.X86_OP_IMM:
                al = c[3][2].operands[1].imm + 1
                c = [(x.mnemonic, x.op_str, x) for x in self.img.insns(c[8][2].operands[0].imm & 0xFFFFFFFF, 0x60)]
            end = next((n for n, x in enumerate(c) if x[0] == "int3"), len(c))
            cache[va] = al if any(x[:2] in (("xchg", "esp, eax"), ("xchg", "eax, esp"), ("mov", "esp, ecx"))
                                  for x in c[:end]) and any("[eax], eax" in x[1] for x in c[:end]) else None
        return cache[va]

    def is_filler(self, i):
        """Alignment filler (`mov edi, edi`, `lea ecx, [ecx]`, `lea ebx, [ebx + 0]`): no read and no write. Counted as a
        write it would give the register a new web that run() emits no tuple for: an unset variable after the loop head
        (Spore 00743bb0, whose loop bound in edi read as uninitialised)."""
        if os.environ.get("L2I_FILLER", "1") != "1":
            return False
        o = i.operands
        if len(o) != 2 or o[0].type != X.X86_OP_REG or o[0].size != 4:
            return False
        if i.mnemonic == "mov":
            return o[1].type == X.X86_OP_REG and o[1].reg == o[0].reg
        return i.mnemonic == "lea" and o[1].mem.base == o[0].reg and not o[1].mem.index and not o[1].mem.disp

    def shift64(self, i):
        """Is i a call of one of the CRT's 64-bit shifts (edx:eax by cl)? /Od code calls them too"""
        if i.mnemonic != "call" or i.operands[0].type != X.X86_OP_IMM or not hasattr(self.img, "insns"):
            return False
        head = [(j.mnemonic, j.op_str) for j in self.img.insns(i.operands[0].imm & 0xFFFFFFFF, 24)][:5]
        return len(head) == 5 and head[0] == ("cmp", "cl, 0x40") and head[4][0] in ("shld", "shrd")

    def reg_args(self, va):
        """The registers no standard convention passes that the callee at va takes arguments in (regcallee.takes)."""
        import regcallee
        return regcallee.takes(self.img, va) if va != self.va and regcallee.on() else ()

    def regs(self, i):
        if getattr(self, "chkstk", None) and i.address == self.ins[self.chkstk[0]].address:
            return set(), set()                        # the stack probe: esp only
        if i.mnemonic == "lock cmpxchg":                  # (capstone leaves eax out)
            xs = [full(self.md.reg_name(x)) for x in i.regs_access()[0]]
            return {x for x in xs if x in GPR} | {"eax"}, {"eax"}
        if self.is_filler(i):
            return set(), set()
        r, w = i.regs_access()
        rn = {full(self.md.reg_name(x)) for x in r}
        wn = {full(self.md.reg_name(x)) for x in w}
        m = i.mnemonic
        if m == "xor" and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_REG and \
                i.operands[0].reg == i.operands[1].reg:
            rn.discard(full(self.md.reg_name(i.operands[0].reg)))        # xor r, r reads nothing
        if m in ("or", "and") and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_REG and \
                i.operands[0].size == 4 and i.operands[1].type == X.X86_OP_IMM and \
                (i.operands[1].imm & 0xFFFFFFFF) == (0xFFFFFFFF if m == "or" else 0) and \
                os.environ.get("L2C_ORCONST", "1") == "1":
            rn.discard(full(self.md.reg_name(i.operands[0].reg)))        # or r, -1 / and r, 0: a constant
        if m == "lahf" and self.lahf_al(next((q for q, x in enumerate(self.ins) if x.address == i.address), len(self.ins))):
            rn.add("eax")
        if m == "rdpmc":                               # (capstone: rax, rdx)
            wn |= {"eax", "edx"}
        if m == "cpuid" and not self.only_for(i, "ecx"):
            rn.discard("ecx")                          # the subleaf, only where the code sets it for the cpuid
        if m in ("sqrtss", "rsqrtss", "rcpss") and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_REG and \
                self.only_for(i, self.md.reg_name(i.operands[0].reg)):
            rn.add(self.md.reg_name(i.operands[0].reg))      # the three upper floats stay
        if m in ("bsf", "bsr") and self.only_for(i, full(self.md.reg_name(i.operands[0].reg))):
            rn.add(full(self.md.reg_name(i.operands[0].reg)))     # a source of 0 leaves the destination as it was
        if m == "cwd":
            wn.discard("eax")
            rn.add("edx")                              # (dx alone is written)
        if m == "cdq":
            wn.discard("eax")                          # capstone lists eax as written; cdq only sets edx
        if m in ("test", "cmp"):                       # capstone drops the register of `test [m], r` (M&B 00403ab0)
            rn |= {full(self.md.reg_name(op.reg)) for op in i.operands if op.type == X.X86_OP_REG}
            wn &= {"eflags"}                           # (and calls `test eax, imm32` a write of eax: Spore 009282e0)
        if m == "ret" and getattr(self, "vec_ret", None):
            rn.add(self.vec_ret)                       # (a vector returned: simd.vec_ret)
        elif m == "ret" and not getattr(self, "void_ret", False):
            rn.add("eax")                              # the return value: returned when defined in the function
            if getattr(self, "ret8", False):
                rn.add("edx")                          # (its high half)
        if m == "call" or self.is_tailjmp(i):
            if m == "call":
                wn |= {"eax", "ecx", "edx"}
                if i.operands[0].type == X.X86_OP_IMM and self.dvrm_kind(i.operands[0].imm & 0xFFFFFFFF):
                    wn.add("ebx")                      # (_alldvrm's remainder is ebx:ecx)
            rn.add("ecx")                              # maybe `this`: decided from the definitions (thiscall())
            if any(self.ins[q].address == i.address for q in getattr(self, "fast_ptr", ())):
                rn.add("edx")
            if getattr(self, "od_ret", False) and self.shift64(i):
                rn |= set(self.reg_args(i.operands[0].imm & 0xFFFFFFFF)) | {"edx"}
            if i.operands[0].type == X.X86_OP_IMM and not getattr(self, "od_ret", False):
                rn |= set(self.reg_args(i.operands[0].imm & 0xFFFFFFFF) or       # (its own register convention: regcallee,
                          self.custom_regs(i.operands[0].imm & 0xFFFFFFFF))      # else copyfix2's stand-ins)
            if i.operands[0].type == X.X86_OP_IMM and not getattr(self, "od_ret", False) and \
                    self.callee_edx(i.operands[0].imm & 0xFFFFFFFF):
                rn.add("edx")                          # (a __fastcall callee's second argument)
            if i.operands[0].type == X.X86_OP_IMM and not getattr(self, "od_ret", False) and self.xmm_on():
                import xmmregs                         # (floats in the xmm registers of a static function)
                t_ = i.operands[0].imm & 0xFFFFFFFF
                if not self.inside(t_):
                    rn |= set(xmmregs.takes(self.img, t_))
                    if m == "call":
                        wn |= set(xmmregs.changes(self.img, t_) or ()) | ({"xmm0"} if xmmregs.gives(self.img, t_) else set())
        if m.startswith("cmov") and i.operands[0].type == X.X86_OP_REG:
            rn.add(full(self.md.reg_name(i.operands[0].reg)))   # not taken, it keeps its value (capstone: write only)
        # a partial write (mov al, x) keeps the rest of the register: a read as well
        for op in i.operands:
            if op.type == X.X86_OP_REG and op.access & capstone.CS_AC_WRITE and op.size < 4:
                rn.add(full(self.md.reg_name(op.reg)))
        keep = (set(GPR) - {"esp"}) | set(XMM) | set(MMX)
        if m in simd.SAME0 or m in simd.SAME1:
            if simd.same_reg(i):
                rn.discard(self.md.reg_name(i.operands[0].reg))      # pxor x, x reads nothing
        elif i.address in getattr(self, "low_writes", ()):
            rn.add(self.md.reg_name(i.operands[0].reg))              # cvtsi2sd x, r into a vector keeps x's high half
        if i.address in getattr(self, "byte_fresh", ()):
            rn = rn - {full(self.md.reg_name(i.operands[0].reg))}      # (a byte of its own: byte_webs)
        return rn & keep, wn & keep

    def xmm_on(self):
        """Has the image SSE code at all (this function, or one it calls)? L2C_XMMREGS=0: floats in xmm registers are no
        arguments and no result"""
        return os.environ.get("L2C_XMMREGS", "1") == "1" and hasattr(self.img, "insns") and hasattr(self, "va")

    def xmm_args(self, k, args, regs, thiscall):
        """The arguments of the direct call at k with the floats its callee takes in xmm registers: behind the other
        registers, before the stack. -> (arguments, registers)"""
        import xmmregs
        va = self.ins[k].operands[0].imm & 0xFFFFFFFF
        got = xmmregs.takes(self.img, va) if self.xmm_on() and not self.od_ret and not self.inside(va) else {}
        if not got:
            return args, regs
        if 16 in got.values():
            raise Unsupported("a vector argument in %s" % next(r for r, z in got.items() if z == 16))
        for r in got:
            if self.var_read(k, r) in self.vecs or any(not isinstance(d[0], int) and d[0] != "entry" or isinstance(
                    d[0], int) and self.ins[d[0]].mnemonic == "call" and not self.xmm_result(d[0])
                    for d in self.reach_defs.get((k, r)) or (("undef", r),)):
                raise Unsupported("%x passes a float in %s that nothing here says" % (self.ins[k].address, r))
        toks = ["%s:%s" % (self.var_read(k, r), "e008" if z == 8 else "e004") for r, z in got.items()]
        self.xmm_conv = True
        at = len(regs) + thiscall if "" not in regs else len(args)
        regs = list(regs) + [""] * (at - thiscall - len(regs))
        return args[:at] + toks + args[at:], regs + list(got)

    def xmm_result(self, k):
        """The type of the float the direct call at k comes back with in xmm0, or None"""
        op = self.ins[k].operands[0]
        if op.type != X.X86_OP_IMM or self.od_ret or not self.xmm_on() or self.inside(op.imm & 0xFFFFFFFF):
            return None
        import xmmregs
        return {4: "e004", 8: "e008"}.get(xmmregs.gives(self.img, op.imm & 0xFFFFFFFF))

    def lahf_al(self, k):
        """Is al read behind the lahf at k, before anything writes eax? lahf fills ah alone: al is what was there before it
        (`call valid; ..; ucomiss xmm2, xmm3; lahf; mov cl, al; test ah, 0x44`: the call's bool, Spore 005ab7a0)."""
        for i in self.ins[k + 1:k + 40]:
            rd, wr = i.regs_access()
            if i.op_str == "al, al" and i.mnemonic in ("xor", "sub"):
                return False
            if any(self.md.reg_name(o.reg) == "al" for o in i.operands if o.type == X.X86_OP_REG) and \
                    any(self.md.reg_name(x) == "al" for x in rd):
                return True
            if i.mnemonic in ("call", "ret", "jmp") or any(full(self.md.reg_name(x)) == "eax" for x in wr) and i.mnemonic != "test":
                return False
        return False

    def only_for(self, i, r):
        """Does a value that some instruction puts in register r for instruction i alone reach i (`mov eax, -1; bsf eax,
        ecx`, `xor ecx, ecx; cpuid`; over jumps too: `mov ecx, 1; test eax, eax; jns L; mov eax, 4; L: cpuid`)? Then i
        takes it: a compiler does not compute a value nothing reads. What r is left with from other work is not i's."""
        memo = self.__dict__.setdefault("_only_for", {})
        if (i.address, r) not in memo:
            at = {x.address: q for q, x in enumerate(self.ins)}
            nx = [[] if x.mnemonic in ("ret", "jmp", "int3") else [q + 1] if q + 1 < len(self.ins) else []
                  for q, x in enumerate(self.ins)]
            for q, x in enumerate(self.ins):
                if x.mnemonic[0] == "j" and x.operands and x.operands[0].type == X.X86_OP_IMM and x.operands[0].imm in at:
                    nx[q].append(at[x.operands[0].imm])
            pre = collections.defaultdict(list)
            for q, ss in enumerate(nx):
                for t in ss:
                    pre[t].append(q)

            def acc(q):
                x = self.ins[q]
                rd, wr = ({full(self.md.reg_name(z)) for z in zz} for zz in x.regs_access())
                if x.mnemonic in ("test", "cmp"):
                    rd |= {full(self.md.reg_name(o.reg)) for o in x.operands if o.type == X.X86_OP_REG}
                    wr = set()
                if x.mnemonic in ("xor", "sub") and len(x.operands) == 2 and x.op_str == "%s, %s" % (r, r):
                    rd = rd - {r}
                return r in rd, r in wr or x.mnemonic == "call"
            goal = at.get(i.address)
            seen, todo, defs = set(), list(pre[goal]) if goal is not None else [], []
            while todo:                                          # the writes that reach i
                q = todo.pop()
                if q not in seen:
                    seen.add(q)
                    if acc(q)[1]:
                        defs.append(q)
                    else:
                        todo += pre[q]

            def alone(d):
                if self.ins[d].mnemonic not in (("movaps", "movups") if r[0] == "x" else (
                        "mov", "xor", "or", "movzx", "movsx", "lea", "sub", "and", "pop")):
                    return False
                seen, todo = set(), list(nx[d])
                while todo:
                    q = todo.pop()
                    if q not in seen and q != goal:
                        seen.add(q)
                        rd, wr = acc(q)
                        if rd:
                            return False
                        if not wr:
                            todo += nx[q]
                return True
            memo[(i.address, r)] = any(alone(d) for d in defs)
        return memo[(i.address, r)]

    def byte_webs(self):
        """The byte writes (`mov al, 1`, `xor al, al`, `sete bl`) whose every use reads that byte alone (`test bl, bl`,
        a ret that only byte writes reach: a bool function): a variable of their own. Read as keeping the rest of the
        register they joined everything the register held before, in a function that returns true and false every
        call's result (Spore 0061f530). A word load (`mov cx, [eax]; test cx, cx`) the same: read as keeping the rest
        of ecx it made a function with no `this` a __fastcall one, which pops its arguments (Spore 0092fee0)."""
        W, size = {}, {}
        for k, i in enumerate(self.ins):
            o = i.operands
            if o and o[0].type == X.X86_OP_REG and o[0].size == 2 and i.mnemonic == "mov" and \
                    o[1].type == X.X86_OP_MEM and full(self.md.reg_name(o[0].reg)) in ("ecx", "edx"):
                r = full(self.md.reg_name(o[0].reg))
                if r not in {full(self.md.reg_name(q)) for q in (o[1].mem.base, o[1].mem.index) if q}:
                    W[k], size[k] = r, 2
                continue
            if not o or o[0].type != X.X86_OP_REG or o[0].size != 1 or self.md.reg_name(o[0].reg)[-1] != "l":
                continue
            r = full(self.md.reg_name(o[0].reg))
            own = [x for x in o[1:] if x.type == X.X86_OP_REG and full(self.md.reg_name(x.reg)) == r or
                   x.type == X.X86_OP_MEM and r in {full(self.md.reg_name(q)) for q in (x.mem.base, x.mem.index) if q}]
            if i.mnemonic.startswith("set") or i.mnemonic == "mov" and not own or \
                    i.mnemonic in ("xor", "sub") and o[1].type == X.X86_OP_REG and o[1].reg == o[0].reg or \
                    i.mnemonic == "or" and o[1].type == X.X86_OP_IMM and o[1].imm & 0xFF == 0xFF:      # (`or cl, 0xff`: -1)
                W[k] = r
        uses = collections.defaultdict(list)
        for (k, r), ds in self.reach_defs.items():
            for d in ds:
                if d[0] in W and W[d[0]] == r:
                    uses[d[0]].append((k, r, ds))

        import callers, callregs                        # (`xor eax, eax; cmp ..; setg al; ret` whose caller reads eax: an int)
        rets = {k for k, i in enumerate(self.ins) if i.mnemonic == "ret"}

        def full_(d, n=0):                                # does d leave all of eax written by this function?
            if d[0] == "entry":                           # (or given to it: `or al, 7` of a static's argument in eax)
                return d[1] == "eax" and hasattr(self.img, "insns") and "eax" in callregs.entry_reads(self.img, self.va)
            if not isinstance(d[0], int) or self.ins[d[0]].mnemonic == "call":
                return False
            o = self.ins[d[0]].operands
            return not (o and o[0].type == X.X86_OP_REG and o[0].size < 4) or n < 4 and bool(
                self.reach_defs.get((d[0], "eax"))) and all(full_(e, n + 1) for e in self.reach_defs[(d[0], "eax")])
        self.wide_ret = wide_ret = bool(rets) and bool((callers.table(self.img).get(self.va) or {}).get("d")) and all(
            self.reach_defs.get((k, "eax")) and all(full_(d) for d in self.reach_defs[(k, "eax")]) for k in rets)

        def byte_use(k, r, ds, good):
            i = self.ins[k]
            if i.mnemonic == "ret":
                return all(isinstance(d[0], int) and d[0] in good for d in ds) and not wide_ret
            wide = min([size.get(d[0], 1) for d in ds if isinstance(d[0], int)] or [1])
            if i.mnemonic == "call" and r == "ecx" and i.operands[0].type == X.X86_OP_IMM and not \
                    self.va <= (i.operands[0].imm & 0xFFFFFFFF) < self.va + self.size and \
                    os.environ.get("L2C_BYTECALL", "1") == "1" and \
                    self.callee_this(i.operands[0].imm & 0xFFFFFFFF) is False:
                return True                             # (the callee does not read ecx: insert_unique, Spore 00684500)
            if i.mnemonic[0] == "j" or i.mnemonic == "call":
                return False
            if not all(isinstance(d[0], int) and d[0] in good for d in ds):
                return k in good and W[k] == r          # (another byte write: it keeps only what nothing reads)
            for o in i.operands:
                if o.type == X.X86_OP_REG and full(self.md.reg_name(o.reg)) == r and (
                        o.size > wide or self.md.reg_name(o.reg)[-1] not in "lx"):
                    return False
                if o.type == X.X86_OP_MEM and r in {full(self.md.reg_name(q)) for q in (o.mem.base, o.mem.index) if q}:
                    return False
            return i.mnemonic not in ("push", "cdq", "div", "idiv", "mul", "cwde", "cdqe", "cbw") and not \
                i.mnemonic.startswith("rep")
        good = set(W)
        while True:
            bad = {k for k in good if not all(byte_use(*u, good) for u in uses[k])}
            if not bad:
                break
            good -= bad
        return {self.ins[k].address for k in good}

    def dword(self, va):
        o = self.img.off(va)
        return int.from_bytes(self.img.data[o:o + 4], "little") if o is not None else None

    def find_switches(self):
        """`cmp r, N; ja D; [movzx r, byte [r + B];] jmp dword ptr [r*4 + T]`: a switch on r with N+1 cases. The
        tables sit after the code inside the function's bytes, so the instruction list stops at the first one."""
        cut = None
        for k, i in enumerate(self.ins):
            if i.mnemonic != "jmp" or not i.operands or i.operands[0].type != X.X86_OP_MEM:
                continue
            m = i.operands[0].mem
            if m.base or not m.index or m.scale != 4:
                continue
            T = m.disp & 0xFFFFFFFF
            j = k - 1
            btab = None
            mv_at = None
            if os.environ.get("L2C_SWSCHED", "1") == "1":     # `ja D; push esi; movss x, [m]; jmp [eax*4 + T]`
                ir = full(self.md.reg_name(m.index))
                q = j
                while q > 0 and k - q < 14 and not self.ins[q].mnemonic.startswith(("j", "call", "ret")):
                    x = self.ins[q]
                    if x.operands and x.operands[0].type == X.X86_OP_REG and full(self.md.reg_name(
                            x.operands[0].reg)) == ir and x.mnemonic not in ("cmp", "test", "push"):
                        break
                    q -= 1
                if 0 < q < j and (self.ins[q].mnemonic == "ja" or (
                        self.ins[q].mnemonic == "movzx" and self.ins[q].operands[1].type == X.X86_OP_MEM and
                        self.ins[q].operands[1].mem.disp)):
                    mv_at = q
                    j = q
            if j >= 0 and self.ins[j].mnemonic == "movzx" and self.ins[j].operands[1].type == X.X86_OP_MEM:
                bm = self.ins[j].operands[1].mem
                btab = bm.disp & 0xFFFFFFFF
                idxreg = self.md.reg_name(bm.base) if bm.base else None
                j -= 1
            else:
                idxreg = self.md.reg_name(m.index)
            if j >= 1 and self.ins[j].mnemonic == "mov" and self.ins[j].operands[0].type == X.X86_OP_REG and \
                    self.ins[j].operands[1].type == X.X86_OP_MEM and self.ins[j - 1].mnemonic == "ja":
                j -= 1                                 # /Od: the index reloaded from its slot after the ja
            off = 0                                    # `cmp r, N; ja D; dec r; jmp [r*4+T]`: cases from 1 (an
            dj = self.ins[j] if j >= 1 else None       # __int64 switch, M&B Operation::execute 0x4ac2af)
            if dj is not None and btab is None and dj.operands and dj.operands[0].type == X.X86_OP_REG and \
                    full(self.md.reg_name(dj.operands[0].reg)) == full(idxreg):
                if dj.mnemonic == "dec":
                    off, j = 1, j - 1
                elif dj.mnemonic == "sub" and dj.operands[1].type == X.X86_OP_IMM:
                    off, j = dj.operands[1].imm, j - 1
            if j < 1 or self.ins[j].mnemonic != "ja":
                n = None if off else self.guarded_index(k, full(idxreg)) if idxreg else None
                tgts = [] if n is None else [self.dword(T + 4 * v) for v in range(n)] if btab is None else [
                    self.dword(T + 4 * b) for b in self.img.data[self.img.off(btab):self.img.off(btab) + n]]
                if tgts and all(t is not None and self.va <= t < self.va + self.size for t in tgts):
                    self.switches[i.address] = dict(idx=full(idxreg), cases=list(enumerate(tgts)), default=None, off=0,
                                                    cmp=None, ja=None, movzx=self.ins[k - 1 if mv_at is None else mv_at].address
                                                    if btab is not None else None)
                    lo = T if btab is None else min(T, btab)
                    if self.va <= lo < self.va + self.size:
                        cut = lo if cut is None else min(cut, lo)
                continue
            c = j - 1                                  # the cmp, maybe with a flag-neutral mov / lea scheduled
            while c > 0 and j - c < 5 and (self.ins[c].mnemonic in ("mov", "lea", "push", "pop", "movzx") or
                                           self.ins[c].mnemonic in ("fstp", "fld", "fst", "movss")):
                c -= 1                                 # between it and the ja (M&B 00403770)
            if self.ins[c].mnemonic != "cmp":
                continue
            cop = self.ins[c].operands[1]
            if cop.type == X.X86_OP_IMM:
                n = cop.imm + 1 - off
            elif cop.type == X.X86_OP_REG and not off:             # `mov ebx, 4; ..; cmp eax, ebx`: the bound in a register
                rn = self.md.reg_name(cop.reg)
                mv = next((self.ins[q] for q in range(c - 1, max(-1, c - 60), -1)   # the last write to it (a call
                           if self.ins[q].operands and self.ins[q].operands[0].type == X.X86_OP_REG and   # keeps
                           self.md.reg_name(self.ins[q].operands[0].reg) == rn), None)   # ebx / esi / edi)
                if rn not in ("ebx", "esi", "edi", "ebp") and mv is not None and any(
                        self.ins[q].mnemonic == "call" for q in range(self.ins.index(mv), c)):
                    mv = None                          # a scratch register does not survive a call
                if mv is None or mv.mnemonic != "mov" or mv.operands[1].type != X.X86_OP_IMM:
                    # a bound this does not find: the table's own length, up to an entry that is no instruction here
                    at_ = {x.address for x in self.ins}
                    n = 0
                    while n < 64 and self.dword(T + 4 * n) in at_ and T + 4 * n + 4 <= self.va + self.size:
                        n += 1
                    if btab is not None or n < 3 or os.environ.get("L2C_SWTABLE", "1") != "1":
                        continue
                else:
                    n = mv.operands[1].imm + 1
            else:
                continue
            default = self.ins[j].operands[0].imm
            if btab is not None:
                o = self.img.off(btab)
                bvals = list(self.img.data[o:o + n])
                tgts = [self.dword(T + 4 * b) for b in bvals]
                lo = min(T, btab)
            else:
                tgts = [self.dword(T + 4 * v) for v in range(n)]
                lo = T
            if any(t is None or not self.va <= t < self.va + self.size for t in tgts):
                continue
            if n <= 0:
                continue
            self.switches[i.address] = dict(idx=full(idxreg), cases=list(enumerate(tgts)), default=default, off=off,
                                            cmp=self.ins[c].address, ja=self.ins[j].address,
                                            movzx=self.ins[k - 1 if mv_at is None else mv_at].address
                                            if btab is not None else None)
            if self.va <= lo < self.va + self.size:
                cut = lo if cut is None else min(cut, lo)
        cut = self.open_switches(cut)
        if cut is not None:
            self.ins = [i for i in self.ins if i.address < cut]

    def open_switches(self, cut):
        """The table jumps no range check was found for (the check is in another block, on a copy of the index, or cl knew
        the index: `mov esi, 3; jmp [esi*4 + T]`). An index outside the table would jump to no code, so the table itself
        says the cases: its dwords from T on that are instructions of the function, up to the next table; and for a byte
        table, the bytes behind the dwords that number one of them."""
        def table_of(i):
            m = i.operands[0].mem if i.mnemonic == "jmp" and i.operands and i.operands[0].type == X.X86_OP_MEM else None
            return m.disp & 0xFFFFFFFF if m is not None and m.index and not m.base and m.scale == 4 and not m.segment and \
                self.va < (m.disp & 0xFFFFFFFF) < self.va + self.size else None
        end = min([self.va + self.size] + ([cut] if cut is not None else []))
        jumps = [(k, table_of(i)) for k, i in enumerate(self.ins) if i.address < end and table_of(i)]
        if all(self.ins[k].address in self.switches for k, _T in jumps):
            return cut
        first = min(T for _k, T in jumps)
        code = {i.address for i in self.ins if i.address < first}
        to = {i.operands[0].imm & 0xFFFFFFFF for i in self.ins if i.mnemonic[0] == "j" and i.operands and
              i.operands[0].type == X.X86_OP_IMM}
        for k, T in jumps:
            i = self.ins[k]
            if i.address in self.switches or i.address >= first:
                continue
            r = full(self.md.reg_name(i.operands[0].mem.index))
            stop = min([t for _q, t in jumps if t > T] + [self.va + self.size])
            tgts = []
            while T + 4 * len(tgts) + 4 <= stop and self.dword(T + 4 * len(tgts)) in code:
                tgts.append(self.dword(T + 4 * len(tgts)))
            q, btab = k, None
            while q and self.ins[q].address not in to and self.ins[q - 1].mnemonic[0] != "j" and \
                    self.ins[q - 1].mnemonic not in ("call", "ret"):
                q -= 1
                d = self.ins[q]
                if r in {full(self.md.reg_name(x)) for x in d.regs_access()[1]}:
                    m = d.operands[1].mem if d.mnemonic == "movzx" and d.operands[1].type == X.X86_OP_MEM and \
                        d.operands[1].size == 1 else None
                    if m is not None and m.base and not m.index and self.va < (m.disp & 0xFFFFFFFF) < self.va + self.size:
                        btab = (q, full(self.md.reg_name(m.base)), m.disp & 0xFFFFFFFF)
                    break
            cases = list(enumerate(tgts))
            if btab is not None:
                a, data = max(T + 4 * len(tgts), btab[2]), []
                while a < stop and self.img.data[self.img.off(a)] < len(tgts):
                    data.append((a - btab[2], tgts[self.img.data[self.img.off(a)]]))
                    a += 1
                cases = data
            if len(set(tgts)) < 2 or len(cases) < 2:
                continue
            self.switches[i.address] = dict(idx=btab[1] if btab else r, cases=cases, default=None, off=0, cmp=None, ja=None,
                                            movzx=self.ins[btab[0]].address if btab else None)
            cut = first
        return cut

    def guarded_index(self, k, reg):
        """The number of cases of the table jump at index k when its block does no range check of its own but every way
        into it does, with one bound: `cmp r, N; ja X` before it, `cmp r, N; jbe block` elsewhere (a switch that is a
        loop's body, its test copied to the loop's end: Spore 009370d0). None otherwise."""
        def dest(i):
            return i.operands[0].imm if i.mnemonic[0] == "j" and i.operands and \
                i.operands[0].type == X.X86_OP_IMM else None

        def writes(i):
            return i.mnemonic == "call" or any(full(self.md.reg_name(q)) == reg for q in i.regs_access()[1])

        def bound(q, taken):
            """N when the branch at index q leaves r <= N on its taken / not taken way."""
            if q < 1 or self.ins[q].mnemonic != ("jbe" if taken else "ja"):
                return None
            for c in range(q - 1, max(-1, q - 6), -1):
                i = self.ins[c]
                if i.mnemonic == "cmp":
                    a, b = i.operands
                    return b.imm if a.type == X.X86_OP_REG and a.size == 4 and self.md.reg_name(a.reg) == reg and \
                        b.type == X.X86_OP_IMM and 0 <= b.imm < 1024 else None
                if i.mnemonic not in ("mov", "lea", "push", "pop", "movzx") or writes(i) or i.address in to:
                    return None
            return None
        to = collections.defaultdict(list)
        for q, i in enumerate(self.ins):
            if dest(i) is not None:
                to[dest(i)].append(q)
        s = k
        while s > 0 and self.ins[s].address not in to and self.ins[s - 1].mnemonic not in ("ret", "jmp") and \
                self.ins[s - 1].mnemonic[0] != "j":
            s -= 1
        if any(writes(self.ins[q]) for q in range(s, k) if self.ins[q].mnemonic != "movzx"):
            return None
        ways = [(q, True) for q in to.get(self.ins[s].address, ())]
        while s and (self.ins[s - 1].mnemonic == "nop" or self.ins[s - 1].op_str in (
                "esp, [esp]", "edi, edi", "ebx, [ebx]")) and self.ins[s - 1].address not in to:
            s -= 1                                   # (the alignment pad before a loop's head)
        if s and self.ins[s - 1].mnemonic not in ("ret", "jmp"):
            ways.append((s - 1, False))
        got = set()
        for q, taken in ways:
            if self.ins[q].mnemonic == "jmp":        # a jump alone in its block: the branch it falls out of
                if to.get(self.ins[q].address) or not q:
                    return None
                q, taken = q - 1, False
            got.add(bound(q, taken))
        return got.pop() + 1 if len(got) == 1 and None not in got else None

    def read_past_data(self):
        """Bytes that do not decode end the instruction list; when a jump goes to code behind them, they are data (as in
        cut_data) and the list goes on there."""
        end = self.va + self.size
        k = 0
        while k < len(self.ins):                             # (`jmp T` over a few bytes of data, which decode past T)
            i, k = self.ins[k], k + 1
            t = i.operands[0].imm & 0xFFFFFFFF if i.mnemonic == "jmp" and i.operands[0].type == X.X86_OP_IMM else 0
            if i.address + i.size < t < min(end, i.address + 0x40) and not any(j.address == t for j in self.ins[k:k + 0x40]) and \
                    self.ins[-1].address > t:
                more = self.img.insns(t, end - t)
                if more and more[-1].address + more[-1].size == self.ins[-1].address + self.ins[-1].size:
                    self.ins = self.ins[:k] + more
        while self.ins and not any(i.address in self.switches for i in self.ins):
            e = self.ins[-1]
            to = [t for i in self.ins if i.mnemonic[0] == "j" and i.operands and i.operands[0].type == X.X86_OP_IMM
                  for t in [i.operands[0].imm & 0xFFFFFFFF] if e.address + e.size < t < end]
            more = self.img.insns(min(to), end - min(to)) if to and e.mnemonic in ("jmp", "ret") else []
            if not more:
                return
            self.ins = self.ins + more

    def cut_tail(self):
        """The instruction list up to the last one the entry reaches: a row whose size runs on into the next function
        (`ret 4`, then another `sub esp, N; push ..`, with no padding between: Spore 005962e0). Not with an EH frame
        (a catch's code is reached by its handler only) or a jump this does not follow."""
        self.tail_cut = 0
        if os.environ.get("L2C_CUTTAIL", "1") != "1" or any("fs:" in i.op_str for i in self.ins):
            return
        idx = {i.address: k for k, i in enumerate(self.ins)}
        seen, todo = set(), [0]
        while todo:
            k = todo.pop()
            if k in seen or k >= len(self.ins):
                continue
            seen.add(k)
            i = self.ins[k]
            m = i.mnemonic
            if m == "ret":
                continue
            if i.address in self.switches:
                sw = self.switches[i.address]
                todo += [idx[t] for t in [t for _v, t in sw["cases"]] + [sw["default"]] if t in idx]  # (None: no default)
                continue
            if m.startswith("j"):
                o = i.operands[0] if i.operands else None
                if o is None or o.type != X.X86_OP_IMM:
                    if m == "jmp" and o is not None and o.type == X.X86_OP_MEM and o.mem.index:
                        return                           # a jump table this does not follow
                elif (o.imm & 0xFFFFFFFF) in idx:
                    todo.append(idx[o.imm & 0xFFFFFFFF])
                if m == "jmp":
                    continue
            todo.append(k + 1)
        last = max(seen)
        if last + 1 < len(self.ins):
            self.tail_cut = len(self.ins) - last - 1
            self.ins = self.ins[:last + 1]

    # ---- C++ EH frames (__CxxFrameHandler3, destructor states only)
    def find_eh(self):
        """`push -1; push H; mov r, fs:[0]; push r; ...; [mov r, [cookie]; xor r, esp; push r]; lea r, [esp+K];
        mov fs:[0], r` registers a frame; `mov r, [node]; mov fs:[0], r; pop ecx` unregisters it, and stores of a
        constant into node+8 are the state changes. H is `[cookie checks;] mov eax, FuncInfo; jmp handler`: its
        unwind map gives, per state, the state it unwinds to and the funclet that destroys the object
        (`mov ecx, G` / `mov ecx, [ebp+d]` (+ `add ecx, K`) / `lea ecx, [ebp+d]`; `jmp dtor`, or `push [ebp+d];
        call delete`). The funclet's ebp is node+12."""
        ins = self.ins
        if self.prolog:
            at = {i.address: k for k, i in enumerate(ins)}
            eh = {at[a] for a in self.prolog["skip"]}
            return self.eh_frame(self.prolog["stub"], -16, max(at[a] for a in self.prolog["made"]), eh)
        kfs = next((k for k, i in enumerate(ins[:14]) if i.mnemonic == "mov" and "fs:[0]" in i.op_str and
                    i.operands[0].type == X.X86_OP_REG), None)
        if kfs is None:
            return
        # `push -1; push H` before or after the load of fs:[0] (15.00 schedules the load first)
        near = [k for k in range(max(0, kfs - 3), min(len(ins), kfs + 6)) if ins[k].mnemonic == "push" and
                ins[k].operands and ins[k].operands[0].type == X.X86_OP_IMM]
        km1 = next((k for k in near if (ins[k].operands[0].imm & 0xFFFFFFFF) == 0xFFFFFFFF or self.given and
                    (ins[k].operands[0].imm & 0xFFFFFFFF) == 0xFFFFFFFE), None)      # (-2: _except_handler4's)
        kh = next((k for k in near if km1 is not None and k == km1 + 1), None)
        if kh is None and km1 is not None and km1 + 2 == kfs + 1 and kfs + 1 in near:
            kh = kfs + 1                              # `push -1; mov eax, fs:[0]; push H` (scheduled between)
        if kh is None and km1 is not None:            # (and a load of an argument too: Spore 00683d10)
            kh = next((k for k in near if km1 < k <= km1 + 3 and all(ins[q].mnemonic == "mov" for q in
                                                                     range(km1 + 1, k))), None)
        if km1 is None or kh is None:
            raise Unsupported("EH: registration shape")
        H = ins[kh].operands[0].imm & 0xFFFFFFFF
        r = ins[kfs].op_str.split(",")[0]
        eh = {km1, kh, kfs}
        kpush = next((k for k in range(max(kfs, kh) + 1, min(max(kfs, kh) + 4, len(ins))) if ins[k].mnemonic == "push"
                      and ins[k].op_str == r), None)
        if kpush is None:
            raise Unsupported("EH: node push")
        eh.add(kpush)
        kseh = next((k for k in near if k == kh + 1 and self.given and self.img.is_code(ins[k].operands[0].imm & 0xFFFFFFFF)
                     and not self.img.is_code(H)), None)
        if kseh is not None:                          # `push -1; push scope table; push _except_handler3`
            eh.add(kseh)
            H = None
        esp = 0
        for i in ins[:kpush + 1]:
            esp, _e = self.stack_effect(i, esp, None)
        node = esp if kseh is None else esp + 4       # (the state's slot is node + 8, ebp node + 12)
        kreg = None
        for k in range(kpush + 1, min(kpush + 16, len(ins))):
            i = ins[k]
            if i.mnemonic == "mov" and i.op_str.startswith("dword ptr fs:[0], "):
                kreg = k
                break
        if kreg is None:
            raise Unsupported("EH: fs:[0] store")
        if ins[kreg].op_str.endswith(", esp"):         # no cookie: `push eax; mov fs:[0], esp`
            eh.add(kreg)
        elif ins[kreg - 1].mnemonic == "lea":
            eh |= {kreg - 1, kreg}
        else:
            raise Unsupported("EH: fs:[0] store")
        for k in range(kpush + 1, kreg - 1):         # the cookie xor'd with esp, pushed or stored below the node
            i = ins[k]
            if i.mnemonic == "mov" and i.operands[1].type == X.X86_OP_MEM and not i.operands[1].mem.base and \
                    k + 1 < kreg and ins[k + 1].mnemonic == "xor" and (ins[k + 1].op_str.endswith(("esp", "ebp")) or
                                                               H is None and ins[k + 1].op_str == "dword ptr [ebp - 8], " + i.op_str.split(",")[0]):
                eh |= {k, k + 1}
                if ins[k + 1].op_str.startswith("dword ptr [ebp - 8], ") and ins[k + 2].mnemonic == "xor":
                    k += 1                            # (_except_handler4: the scope table's address xor'd too)
                    eh.add(k + 1)
                nx = ins[k + 2]
                if nx.mnemonic == "mov" and ins[k + 3].mnemonic == "push" and ins[k + 3].op_str == i.op_str.split(",")[0]:
                    eh.add(k + 3)                     # (/GS: stored in the frame, then pushed)
                if (nx.mnemonic == "push" or nx.mnemonic == "mov") and nx.op_str.endswith(i.op_str.split(",")[0]):
                    eh.add(k + 2)
        self.eh_frame(H, node, kreg, eh)

    def eh_frame(self, H, node, kreg, eh):
        """the rest of find_eh: the registration is node, made by the instructions up to kreg; H its handler's stub"""
        ins = self.ins
        for k, i in enumerate(ins):                   # unregistration: `mov r, [node]; mov fs:[0], r; pop ecx`
            if k > kreg and i.mnemonic == "mov" and i.op_str.startswith("dword ptr fs:[0], "):
                r2 = i.op_str.split(", ")[1]
                j = next((q for q in range(k - 1, max(k - 40, kreg), -1) if ins[q].mnemonic == "mov" and
                          ins[q].op_str.startswith(r2 + ", dword ptr [")), None)
                if j is None:
                    raise Unsupported("EH: unregistration shape")
                eh |= {j, k}
                if k + 1 < len(ins) and ins[k + 1].mnemonic == "pop" and ins[k + 1].op_str in ("ecx", "edx", "eax"):
                    eh.add(k + 1)
        for k, i in enumerate(ins):
            if k not in eh and any(o.type == X.X86_OP_MEM and o.mem.segment == X.X86_REG_FS and
                                   (o.mem.disp & 0xFFFFFFFF) == 0 for o in i.operands):
                raise Unsupported("fs: segment outside the EH frame (TLS?)")
        if H is None:                                 # SEH: no unwind map (ehlift.py has the scope table)
            esp = 0
            for k in range(kreg + 1 if self.prolog else 0):
                esp = self.stack_effect(ins[k], esp, None)[0]
            self.seh_esp = esp
            for k in range(kreg, min(kreg + 40, len(ins))):          # the esp a handler goes on with
                if ins[k].mnemonic == "mov" and ins[k].op_str == "dword ptr [ebp - 0x18], esp":
                    eh.add(k)
                    for q in range(k):
                        self.seh_esp = self.stack_effect(ins[q], self.seh_esp, None)[0]
                    break
            self.eh = dict(node=node, state=node + 8, states=[], ins=eh, tries=[], kind="seh")
            self.eh_ins = eh
            return
        hi = self.img.insns(H, 64)
        j = next((q for q in range(len(hi) - 1) if hi[q].mnemonic == "mov" and hi[q].op_str.startswith("eax, 0x")
                  and hi[q + 1].mnemonic == "jmp"), None)
        if j is None:
            raise Unsupported("EH: handler shape")
        fi = hi[j].operands[1].imm & 0xFFFFFFFF
        maxs, um, ntry, tm = self.dword(fi + 4), self.dword(fi + 8), self.dword(fi + 12), self.dword(fi + 16)
        tries = []
        for t in range(ntry):                         # TryBlockMapEntry: low, high, catchHigh, nCatches, pCatches
            b = tm + 20 * t
            cats = []
            for c in range(self.dword(b + 12)):
                e = self.dword(b + 16) + 16 * c       # HandlerType: adjectives, pType, dispCatchObj, handler
                try:
                    hb = self.catch_body(self.dword(e + 12), node + 12)
                except Unsupported:                   # (ehlift.py reads the handler's code; this is a summary)
                    hb = dict(kind="code", reads=[])
                cats.append(dict(adj=self.dword(e), type=self.dword(e + 4), disp=self.dword(e + 8), handler=hb))
            tries.append(dict(low=self.dword(b), high=self.dword(b + 4), catch_high=self.dword(b + 8), catches=cats))
        if tries and not self.prolog:                 # `mov [ebp-0x10], esp`: the esp a catch resumes with
            for k in range(kreg - 4, min(kreg + 40, len(ins))):
                i = ins[k]
                if i.mnemonic == "mov" and i.op_str in ("dword ptr [ebp - 0x10], esp", "dword ptr [ebp - 0x18], esp"):
                    eh.add(k)
                    break
            else:
                raise Unsupported("EH: try without a saved esp")
        states = []
        for st in range(maxs):
            to, a = self.dword(um + 8 * st), self.dword(um + 8 * st + 4)
            to = to - (1 << 32) if to & 0x80000000 else to
            try:
                f_ = self.funclet(a, node + 12)
            except Unsupported:
                f_ = dict(kind="code", off=None)
            states.append(dict(to=to, at=a or None, **f_))
        self.eh = dict(node=node, state=node + 8, states=states, ins=eh, tries=tries)
        self.eh_ins = eh

    def catch_body(self, a, fbp):
        """A catch handler funclet, read up to its end: `push 0; push 0; call _CxxThrowException` (`throw;`) or
        `mov eax, L; ret` (resume at L). Its code is not in the function's bytes; what is, is the frame: the
        slots it reads ([ebp+d], entry-relative fbp+d) must be the source variables' memory homes."""
        f = self.img.insns(a, 512)
        reads = []
        self.handler_spans = getattr(self, "handler_spans", [])
        for q, i in enumerate(f):
            if i.mnemonic == "ret" or (i.mnemonic == "call" and q >= 2 and f[q - 1].mnemonic == "push" and
                                       f[q - 1].op_str == f[q - 2].op_str):
                self.handler_spans.append((a, i.address + i.size))
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.base and self.md.reg_name(o.mem.base) == "ebp" and not o.mem.index:
                    off = fbp + o.mem.disp
                    if off not in reads:
                        reads.append(off)
            if i.mnemonic == "call" and q >= 2 and f[q - 1].mnemonic == f[q - 2].mnemonic == "push" and \
                    f[q - 1].op_str == f[q - 2].op_str and (f[q - 1].op_str == "0" or any(
                        x.mnemonic == "xor" and x.op_str == "%s, %s" % (f[q - 1].op_str, f[q - 1].op_str)
                        for x in f[max(0, q - 4):q - 2])):
                return dict(kind="rethrow", reads=reads)     # _CxxThrowException(0, 0), zeros or a zeroed reg
            if i.mnemonic == "ret":
                if q and f[q - 1].mnemonic == "mov" and f[q - 1].op_str.startswith("eax, 0x"):
                    return dict(kind="resume", reads=reads, to=f[q - 1].operands[1].imm & 0xFFFFFFFF)
                break
            if i.mnemonic == "jmp" and i.operands[0].type == X.X86_OP_IMM and i.operands[0].imm < a:
                pass
        raise Unsupported("EH: catch handler end")

    def funclet(self, a, fbp):
        """An unwind funclet's object and destructor; frame offsets are entry-relative (fbp = its ebp)."""
        if not a:
            return dict(kind="none")
        f = self.img.insns(a, 32)
        def fr(op):
            return fbp + op.mem.disp if op.type == X.X86_OP_MEM and self.md.reg_name(op.mem.base) == "ebp" and \
                not op.mem.index else None
        m0 = f[0]
        if m0.mnemonic == "mov" and m0.op_str.startswith("ecx, 0x") and f[1].mnemonic == "jmp":
            return dict(kind="glob", addr=m0.operands[1].imm & 0xFFFFFFFF, add=0, dtor=f[1].operands[0].imm)
        if m0.mnemonic in ("mov", "lea") and m0.op_str.startswith("ecx, ") and fr(m0.operands[1]) is not None:
            add, n = 0, 1
            if f[1].mnemonic == "add" and f[1].op_str.startswith("ecx, "):
                add, n = f[1].operands[1].imm, 2
            if f[n].mnemonic == "jmp" and f[n].operands[0].type == X.X86_OP_IMM:
                return dict(kind="slot" if m0.mnemonic == "mov" else "local", off=fr(m0.operands[1]), add=add,
                            dtor=f[n].operands[0].imm)
        if m0.mnemonic == "mov" and fr(m0.operands[1]) is not None and len(f) > 4 and f[1].mnemonic == "push" and \
                f[2].mnemonic == "mov" and fr(f[2].operands[1]) is not None and f[3].mnemonic == "push" and \
                f[4].mnemonic == "call":
            # `push [ebp+d1]; push [ebp+d2]; call D; add esp, 8`: a placement delete (p at d2, where at d1)
            return dict(kind="pdelete", off=fr(f[2].operands[1]), off2=fr(m0.operands[1]), dtor=f[4].operands[0].imm)
        # constant pushes, then `mov eax, [ebp+d]; push eax; call D`: an operator delete with extra arguments
        # (Spore's `operator delete(p, name, flags, ..)`), the pointer at d
        q = 0
        while q < len(f) and f[q].mnemonic == "push" and f[q].operands[0].type == X.X86_OP_IMM:
            q += 1
        if q and q + 2 < len(f) and f[q].mnemonic == "mov" and fr(f[q].operands[1]) is not None and \
                f[q + 1].mnemonic == "push" and f[q + 2].mnemonic == "call":
            return dict(kind="delete", off=fr(f[q].operands[1]), dtor=f[q + 2].operands[0].imm, extra=q)
        if m0.mnemonic == "mov" and m0.op_str.startswith("eax, ") and fr(m0.operands[1]) is not None and \
                f[1].mnemonic == "push" and f[1].op_str == "eax" and f[2].mnemonic == "call":
            return dict(kind="delete", off=fr(m0.operands[1]), dtor=f[2].operands[0].imm)
        # `push D; push n; push size; mov eax, [ebp+d]; add eax, K; push eax; call __ehvec_dtor`: an array member
        if q == 3 and len(f) > 6 and f[3].mnemonic == "mov" and fr(f[3].operands[1]) is not None:
            n, add = 4, 0
            if f[n].mnemonic == "add" and f[n].op_str.startswith("eax, "):
                add, n = f[n].operands[1].imm, n + 1
            if f[n].mnemonic == "push" and f[n + 1].mnemonic == "call":
                return dict(kind="slot", off=fr(f[3].operands[1]), add=add, dtor=f[n + 1].operands[0].imm, array=True)
        # `.. push where; mov r, [ebp+d]; push r; call D; add esp, 8; ret`: a placement delete whose place is loaded
        # through a pointer (a vector's end)
        for n in range(2, min(6, len(f) - 2)):
            if f[n].mnemonic == "push" and f[n - 1].mnemonic == "mov" and len(f[n - 1].operands) == 2 and \
                    fr(f[n - 1].operands[1]) is not None and f[n + 1].mnemonic == "call" and \
                    f[n + 2].op_str == "esp, 8" and all(x.mnemonic in ("mov", "push") for x in f[:n]):
                return dict(kind="pdelete", off=fr(f[n - 1].operands[1]), off2=None, dtor=f[n + 1].operands[0].imm)
        if q == 3 and f[3].mnemonic == "lea" and fr(f[3].operands[1]) is not None and f[4].mnemonic == "push" and \
                f[5].mnemonic == "call":              # `push D; push n; push size; lea eax, [ebp+d]; push eax; call
            #                                           __ehvec_dtor`: a local array
            return dict(kind="local", off=fr(f[3].operands[1]), add=0, dtor=f[5].operands[0].imm, array=True)
        if m0.mnemonic == "mov" and m0.op_str.startswith("eax, ") and f[1].mnemonic == "and" and \
                f[1].operands[1].type == X.X86_OP_IMM:
            # `mov eax, [flags]; and eax, 1; je; ..` (a temporary of one arm of a ?:) / `and eax, ~1; mov [guard], eax`
            # (a function's static): a guard object (eh_scopes)
            return dict(kind="cond", off=None)
        raise Unsupported("EH: funclet shape %s %s" % (m0.mnemonic, m0.op_str))

    def needs_frame(self, va, n=80):
        """Does the code at va run in a frame that code before it set up? It reads `[ebp - N]`, tears a frame down or
        restores a callee-saved register with ebp never set and nothing pushed: no function starts so, but a catch
        block does, the code after one, and any address inside a function."""
        cache = self.__dict__.setdefault("_needs_frame", {})
        if va in cache:
            return cache[va]
        got, depth, seen, at = False, 0, set(), va
        while at is not None and at not in seen and len(seen) < n:
            here, at = at, None
            for i in self.straight(here, 0x200):
                if i.address in seen or len(seen) >= n:
                    break
                seen.add(i.address)
                m, o = i.mnemonic, i.op_str
                if "[ebp - " in o or m == "leave" or m == "mov" and o == "esp, ebp" or \
                        m == "pop" and o in CALLEE_SAVED and depth == 0:
                    got = True
                    break
                if m in ("ret", "int3") or re.match(r"^ebp\b", o) and m not in ("cmp", "test"):
                    break                                # (`push ebp`, `mov ebp, ..`: ebp is this code's own)
                if m == "jmp":
                    at = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == X.X86_OP_IMM else None
                    break
                if m == "call" and i.operands[0].type == X.X86_OP_IMM and self.sets_ebp(i.operands[0].imm & 0xFFFFFFFF):
                    break
                if m == "push":
                    depth = depth + 4 if depth is not None else None
                elif m == "pop":
                    depth = depth - 4 if depth is not None else None
                elif m in ("add", "sub") and o.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM:
                    depth = depth + (i.operands[1].imm if m == "sub" else -i.operands[1].imm) if depth is not None else None
                elif m == "call":
                    p = self.callee_pop(i.operands[0].imm & 0xFFFFFFFF) if i.operands[0].type == X.X86_OP_IMM else None
                    depth = depth - p if depth is not None and p is not None else None
        cache[va] = got
        return got

    def sets_ebp(self, va):
        """Is the function at va one of the runtime's prologs (__SEH_prolog, __EH_prolog), which make the caller's frame?"""
        import ehtables
        return ehtables.runtime_prolog(self.img, va) is not None

    def cut_out(self):
        """Why the row is no whole function, or None: it starts in the frame of the code before it, or a jump out of it
        goes on in its frame."""
        i = next((i for i in self.ins if i.mnemonic[0] == "j" and i.operands[0].type == X.X86_OP_IMM and not
                  self.va <= (i.operands[0].imm & 0xFFFFFFFF) < self.va + self.size and
                  self.needs_frame(i.operands[0].imm & 0xFFFFFFFF)), None)
        if self.needs_frame(self.va):
            return "a piece of a function: it runs in the frame of the code before it" + (
                " and jumps on in it to %x" % (i.operands[0].imm & 0xFFFFFFFF) if i else "")
        if i:
            return "a piece of a function: the jump at %x goes on in its frame at %x, past the row's end" % (
                i.address, i.operands[0].imm & 0xFFFFFFFF)
        if not any(j.mnemonic == "test" or X.X86_REG_EFLAGS in j.regs_access()[1] for j in itertools.takewhile(
                lambda j: j.mnemonic not in CCOF, self.ins)) and self.ins[-1].mnemonic in ("ret", "jmp") and any(
                j.mnemonic in CCOF for j in self.ins):
            return "a piece of a function: its first branch reads flags set before it"
        return None

    def straight(self, va, limit):
        """The instructions from va on, one after the other (decoded a piece at a time)."""
        end = va + limit
        while va < end:
            part = self.img.insns(va, 0x80)
            if not part:
                return
            yield from part
            va = part[-1].address + part[-1].size

    def inside(self, va):
        """Is va inside this function, not its start? No callee is: a call there is one the linker has not filled in yet
        (an object file's `e8 00000000` calls the next instruction), so what lies there says nothing of the callee."""
        return hasattr(self, "va") and self.va < va < self.va + self.size

    def callee_pop(self, va, limit=0x8000):
        """The bytes a function at va pops on return (`ret N` -> N, `ret` -> 0), from the first `ret` its code reaches:
        straight on, through each `jmp X` (a function that is `jmp X` pops what X pops, whatever lies after it: M&B
        00535482, `operator new[]`), then from the branches left behind. None when there is none before padding,
        undecodable bytes or the limit."""
        if self.inside(va):
            return None
        cache = self.__dict__.setdefault("_callee_pop", {})
        if va in cache:
            return cache[va]
        cache[va] = None                     # a cycle of tail jumps ends here
        pop = None
        todo, seen, left = [va], set(), 9000
        while todo and pop is None and left > 0:
            at, stop = todo.pop(), left - 3000           # (a long body: its early ways out before its middle)
            for i in self.straight(at, limit) if hasattr(self.img, "insns") and at not in seen else ():
                if i.address in seen or left <= max(0, stop):
                    break
                seen.add(i.address)
                left -= 1
                m, t = i.mnemonic, i.operands[0] if i.operands else None
                if m == "ret":
                    pop = t.imm if t is not None else 0
                    break
                if m == "int3" or m == "call" and t.type == X.X86_OP_IMM and self.throws(t.imm & 0xFFFFFFFF):
                    break
                if m == "jmp" and t.type == X.X86_OP_MEM and not t.mem.index and not t.mem.base:
                    # an import thunk (`jmp [IAT]`): what follows is another function. The C runtime's are cdecl
                    import callees
                    pop = callees.import_pop(self.img, t.mem.disp & 0xFFFFFFFF)
                    try:
                        import crtfp
                        nm_ = crtfp.import_thunk(self.img, i.address) or ""
                    except Exception:
                        nm_ = ""
                    if pop is None and re.match(r"^(_[a-z]|[a-z][a-z0-9]+$|_CIa?[a-z])", nm_) and nm_ not in (
                            "send", "recv", "sendto", "recvfrom", "connect", "bind", "listen", "accept", "select", "socket",
                            "closesocket", "ioctlsocket", "htons", "htonl", "ntohs", "ntohl", "gethostbyname", "shutdown",
                            "inet_addr", "inet_ntoa", "setsockopt", "getsockopt", "gethostname", "getsockname"):
                        pop = 0
                    break
                if m[0] == "j" and t.type == X.X86_OP_IMM:
                    a = t.imm & 0xFFFFFFFF
                    if m == "jmp":
                        todo.append(a)
                    else:
                        todo.insert(0, a)
                elif m == "jmp" and t.type == X.X86_OP_MEM and t.mem.index and t.mem.scale == 4:
                    a = self.dword(t.mem.disp & 0xFFFFFFFF)          # a switch: its first case
                    if a is not None and abs(a - i.address) < 0x4000:
                        todo.append(a)
                if m == "jmp":
                    break
        cache[va] = pop
        return pop

    def throws(self, va):
        """Is the function at va _CxxThrowException (the static CRT's: it copies the record that begins with the code
        0xE06D7363; or a jump to the import)? Nothing after a call of it runs: cl 13.10 may end a function with it, the
        next one right behind (M&B 0043e2a0)."""
        cache = self.__dict__.setdefault("_throws", {})
        if va not in cache:
            ins = self.img.insns(va, 48) if hasattr(self.img, "insns") else []
            cache[va] = False
            if ins and ins[0].mnemonic == "jmp" and ins[0].operands[0].type == X.X86_OP_MEM:
                try:
                    import crtfp
                    cache[va] = (crtfp.import_thunk(self.img, va) or "").lstrip("_").startswith("CxxThrowException")
                except Exception:
                    pass
            else:
                cache[va] = any(i.mnemonic == "mov" and i.operands[1].type == X.X86_OP_IMM and
                                self.dword(i.operands[1].imm & 0xFFFFFFFF) == 0xE06D7363 for i in ins)
        return cache[va]

    def no_return(self, k):
        """Does the call at k, the last of its block, not come back: a throw, or longjmp, exit, abort of the C runtime's
        DLL (cl leaves out the `add esp` after them: Spore 0086aff0)?"""
        op = self.ins[k].operands[0]
        if op.type == X.X86_OP_IMM:
            return self.throws(op.imm & 0xFFFFFFFF)
        if op.type != X.X86_OP_MEM or op.mem.base or op.mem.index or op.mem.segment:
            return False
        import callees
        return callees.import_name(self.img, op.mem.disp & 0xFFFFFFFF) in ("longjmp", "exit", "_exit", "abort")

    def never_back(self, va):
        """Does the function at va throw on every way through it?"""
        import ehtables
        return hasattr(self.img, "is_code") and ehtables.no_return(self.img, va)

    def imported(self, k):
        """Does the call at k go through a fixed address, `call [m]` or a call of `jmp [m]`?"""
        op = self.ins[k].operands[0]
        if op.type != X.X86_OP_IMM or not hasattr(self.img, "insns"):
            return op.type != X.X86_OP_IMM and self.import_slot(k) is not None
        t = self.img.insns(op.imm & 0xFFFFFFFF, 8)[:1]
        return bool(t) and t[0].mnemonic == "jmp" and t[0].operands[0].type == X.X86_OP_MEM and \
            not t[0].operands[0].mem.base and not t[0].operands[0].mem.index

    def import_slot(self, k):
        """The address of the global pointer the call at k goes through (`call [g]`, `mov esi, [g]; ..; call esi`)"""
        op = self.ins[k].operands[0]
        if op.type == X.X86_OP_IMM:
            return None
        ms = [op.mem] if op.type == X.X86_OP_MEM else []
        if not ms:
            for d, _ in self.reach_defs.get((k, full(self.md.reg_name(op.reg))), ()):
                if not isinstance(d, int) or self.ins[d].mnemonic != "mov" or self.ins[d].operands[1].type != X.X86_OP_MEM:
                    return None
                ms.append(self.ins[d].operands[1].mem)
        if not ms or any(m.base or m.index or m.segment for m in ms) or len({m.disp for m in ms}) != 1:
            return None
        return ms[0].disp & 0xFFFFFFFF

    def pop_of(self, k):
        """The bytes the callee of the call at k pops, where its code or its import says; else None"""
        op = self.ins[k].operands[0]
        if op.type == X.X86_OP_IMM:
            n = self.callee_pop(op.imm & 0xFFFFFFFF)
            return self.balance.get(k) if n is None else n
        if os.environ.get("L2C_CALLERS", "1") != "1":
            return None
        a = self.import_slot(k)
        if a is None:
            return self.balance.get(k)
        import callees
        n = callees.import_pop(self.img, a)
        return self.balance.get(k) if n is None else n

    def method_call(self, k):
        """Is the call at k a virtual one (`mov edx, [eax]; mov ecx, eax; call [edx+K]`: the target out of a table the
        object in ecx points at)? Its callee is __thiscall, so it pops its own arguments."""
        if self.od_ret or os.environ.get("L2C_VCALL", "1") != "1":
            return False
        op, q = self.ins[k].operands[0], k
        if op.type == X.X86_OP_REG:
            q = self.one_def(k, full(self.md.reg_name(op.reg)))
            if q is None or self.ins[q].mnemonic != "mov" or self.ins[q].operands[1].type != X.X86_OP_MEM:
                return False
            op = self.ins[q].operands[1]
        if op.type != X.X86_OP_MEM or op.mem.index or not op.mem.base:
            return False
        d = self.one_def(q, full(self.md.reg_name(op.mem.base)))
        if d is None or self.ins[d].mnemonic != "mov" or self.ins[d].operands[1].type != X.X86_OP_MEM:
            return False
        m = self.ins[d].operands[1].mem
        if m.index or not m.base or m.disp:
            return False
        b = full(self.md.reg_name(m.base))
        if b in ("esp", "ebp") and m.base and b == "esp":
            return False
        ob = self.reach_defs.get((d, b), set())
        if b == "ecx":
            return bool(ob) and ob == self.reach_defs.get((k, "ecx"), set())
        c = self.one_def(k, "ecx")
        return c is not None and self.ins[c].mnemonic == "mov" and self.ins[c].operands[1].type == X.X86_OP_REG and \
            full(self.md.reg_name(self.ins[c].operands[1].reg)) == b and bool(ob) and \
            self.reach_defs.get((c, b), set()) == ob

    def callee_ecx(self, va, depth=3, r="ecx"):
        """Does the function at va read ecx before writing it (so ecx is its `this`, or a __fastcall argument)? True /
        False from a walk over its own code; None when the walk cannot tell (a call with ecx still the caller's whose
        callee cannot be told, code that does not decode). A `push ecx` ahead of any other use of ecx reserves a frame
        slot (a cdecl function's too) and says nothing. r="edx": the same of edx (a __fastcall's second argument, or a
        register of cl's own choice)."""
        if self.inside(va):
            return None
        cache = self.__dict__.setdefault("_callee_" + r, {})
        own, subs = {"%s, %s" % (x, x) for x in (r, r[1:], r[1] + "l")}, {r, r[1:], r[1] + "l", r[1] + "h"}
        if va in cache:
            return cache[va]
        cache[va] = None                                 # (recursion)
        ins = self.img.insns(va, 0x1000) if hasattr(self.img, "insns") else []
        at = {i.address: n for n, i in enumerate(ins)}
        todo, seen, unknown, res = [0] if ins else [], set(), not ins, False
        while todo and res is False:
            n = todo.pop()
            while n is not None and n < len(ins) and n not in seen:
                seen.add(n)
                i = ins[n]
                m = i.mnemonic
                if m in ("ret", "int3"):
                    break
                tgt = i.operands[0].imm & 0xFFFFFFFF if i.operands and i.operands[0].type == X.X86_OP_IMM else None
                if self.is_filler(i):
                    n += 1
                    continue
                if m == "push" and r == "edx" and i.op_str == r and not any(
                        x.mnemonic == "pop" and x.op_str == r for x in ins[n:]):
                    res = True
                    break
                if m == "push" and i.op_str == r == "ecx" and not self.room_push(ins, n) and os.environ.get("L2C_PUSHECX", "1") == "1" and n < 12 and any(
                        x.mnemonic == "sub" and x.op_str.startswith("esp, ") for x in ins[:n]) and not any(
                        x.mnemonic == "call" or x.mnemonic[0] == "j" for x in ins[:n]) and not self.given_back(ins, n):
                    res = True                           # the frame is made: an argument (Spore 00b18420)
                    break
                if m == "push" and i.op_str == r == "ecx" and (self.pushed_argument(ins, n) or
                                                               i.address in self.ecx_passed(va)):
                    res = True
                    break
                if not (m == "push" and i.op_str == r) and not (m in ("xor", "sub", "sbb") and i.op_str in own) and \
                        not (m in ("or", "and") and i.op_str in (r + ", -1", r + ", 0xffffffff", r + ", 0")) and \
                        not (m == "or" and i.op_str == r[1] + "l, 0xff"):
                    rd, wr = i.regs_access()
                    rd = {self.md.reg_name(r) for r in rd}
                    wr = {self.md.reg_name(r) for r in wr}
                    if m in ("test", "cmp"):            # (capstone drops the register of `test [m], r`)
                        rd |= {self.md.reg_name(o.reg) for o in i.operands if o.type == X.X86_OP_REG}
                        wr = set()
                    if m == "cpuid":                    # (its subleaf: never an argument)
                        rd -= {"ecx"}
                    if m not in ("call", "jmp") or tgt is None:
                        if rd & subs:
                            res = True
                            break
                    if m != "call" and wr & subs:
                        break
                elif m != "push":
                    break
                if m == "call":
                    c = self.callee_ecx(tgt, depth - 1, r) if tgt is not None and depth else None
                    if c:
                        res = True
                    elif tgt is not None and c is False and self.callee_writes(tgt, r) is False:
                        n += 1                           # (the stack probe: `mov eax, N; call __chkstk` leaves it alone)
                        continue
                    elif c is None:
                        unknown = True
                    break                                # (a call clobbers ecx)
                if m == "jmp":
                    if tgt is None:                      # a switch: its cases; a pointer tail call tells nothing
                        import callregs
                        cases = callregs.table(self.img, i, va) if i.operands[0].type == X.X86_OP_MEM else []
                        todo += [at[a] for a in cases if a in at]
                        unknown = unknown or not cases or not all(a in at for a in cases)
                        break
                    if tgt in at:
                        n = at[tgt]
                        continue
                    c = self.callee_ecx(tgt, depth - 1, r) if depth else None
                    if c:
                        res = True
                    elif c is None:
                        unknown = True
                    break
                if m.startswith("j") and tgt is not None:
                    if tgt in at:
                        todo.append(at[tgt])
                    else:
                        unknown = True
                n += 1
            else:
                if n is not None and n >= len(ins):
                    unknown = True
        cache[va] = True if res else None if unknown else False
        if cache[va] is None and depth == 3 and r == "ecx" and hasattr(self.img, "insns"):
            import callregs, calleefacts                 # (its callees and theirs, however deep, __SEH_prolog among them)
            f = calleefacts.facts(self.img, va) if calleefacts.starts(self.img, va) else {"lost": True}
            if not f.get("lost") and "ecx" not in callregs.entry_reads(self.img, va) | f["regs"] and \
                    not callregs.entry_to_pointer(self.img, va, "ecx"):
                cache[va], self._ecx_deep[va] = False, True
        return cache[va]

    @staticmethod
    def room_push(ins, n):
        """Is the push at n only room: is the dword it makes written over before anything reads it (`push ecx; fstp dword
        ptr [esp]`, `push ecx; add eax, 40h; fstp dword ptr [esp]`)? In the straight line after it.
        Or for an object built through a pointer to it (`push ecx; mov [ebp-8], esp`)."""
        at = 0                                           # where the dword is, from esp
        for x in ins[n + 1:n + 16]:
            m, o = x.mnemonic, x.op_str
            if not at and m == "mov" and o.endswith(", esp"):
                return True
            if m == "push" and "esp" not in o:
                at += 4
                continue
            if m in ("add", "sub") and re.match(r"esp, (0x)?[0-9a-f]+$", o):
                at += int(o[5:], 0) * (1 if m == "sub" else -1)
                if at < 0:
                    return False
                continue
            if m in ("pop", "call", "ret", "leave", "int3") or m[0] == "j":
                return False
            if "esp" not in o:
                continue
            q = re.match(r"\w+, (?:byte|word|dword|qword) ptr \[esp \+ (\w+)\]$", o)
            if q and m != "lea" and int(q[1], 0) >= at + 4:  # (another word read meanwhile: `mov ecx, [esp+0x82c]`, Spore 00e69000)
                continue
            q = re.match(r"(dword|qword) ptr \[esp(?: \+ (\w+))?\](?:, ([^\[]*))?$", o)
            if not q or "esp" in (q.group(3) or "") or x.operands[0].mem.index:
                return False
            d = int(q.group(2) or "0", 0)
            if d <= at < d + (4 if q.group(1) == "dword" else 8):
                return m in ("fstp", "fst", "movss", "movsd", "mov", "movlps", "movq", "movlpd")
        return False

    def pushed_argument(self, ins, n):
        """Is the dword the push at n makes an argument that the next call's callee is seen to read? In the straight line
        up to that call, nothing written over it (`push ecx; push edx; call f`, f reads two)."""
        at = 0                                           # where the dword is, from esp
        for x in ins[n + 1:n + 16]:
            m, o = x.mnemonic, x.op_str
            if m == "call":
                return x.operands[0].type == X.X86_OP_IMM and self.callee_reads(x.operands[0].imm & 0xFFFFFFFF)[0] > at
            if m == "push" and "esp" not in o:
                at += 4
                continue
            if m in ("pop", "ret", "leave", "int3") or m[0] == "j":
                return False
            if "esp" in o and not (m == "lea" and o.split(", ")[0] != "esp"):
                q = re.match(r"(byte|word|dword|qword) ptr \[esp(?: \+ (\w+))?\](?:, ([^\[]*))?$", o)
                if not q or "esp" in (q.group(3) or "") or x.operands[0].mem.index:
                    return False
                d = int(q.group(2) or "0", 0)
                if d < at + 4 and at < d + x.operands[0].size:
                    return False
        return False

    def ecx_passed(self, va):
        """the `push ecx` of the function at va that push a value, not room (callregs)"""
        import callregs
        code = callregs.body(self.img, va)[0]
        return callregs._ecx_passed(code, va)

    def callee_edx(self, va):
        """Does the function at va read edx before it writes it?"""
        import callregs                                  # (over every path, saves and the calls it makes taken into account)
        return hasattr(self, "va") and not self.inside(va) and "edx" in callregs.entry_reads(self.img, va)

    def reg_operands(self, k, args, regs, thiscall):
        """The arguments of the direct call at k with those in ecx and edx that the callee's own code reads and the call
        does not pass yet: ecx and edx of a __fastcall callee (it pops its stack arguments, or has none), or registers of
        a static function's own convention (ecx read by a callee that leaves its stack arguments to the caller).
        -> (arguments, their registers, thiscall, fastcall)"""
        va = self.ins[k].operands[0].imm & 0xFFFFFFFF

        def own(r):                                        # set by this function, or its own argument
            ds = self.reach_defs.get((k, r), ())           # (or the high half of a call's 64-bit result)
            return bool(ds) and all(d[0] == "entry" or isinstance(d[0], int) and (
                self.ins[d[0]].mnemonic != "call" or r == "edx" and d[0] in self.edx_ret) for d in ds)

        def tok(r):
            return "%s:1004" % self.var_read(k, r)
        edx = self.callee_edx(va) and own("edx")
        if thiscall and not regs:
            cr = self.custom_regs(va)
            if cr and all(self.reach_defs.get((k, x)) and all(       # (a pop: the caller's own value again)
                    isinstance(d[0], int) and not self.pops_saved(d[0]) for d in self.reach_defs[(k, x)]) for x in cr):                    # a member function with registers of its own as well
                return args[:1] + [tok(x) for x in cr] + [tok("edx")] * edx + args[1:], \
                    list(cr) + ["edx"] * edx, True, False
        ecx = not thiscall and "ecx" not in regs and self.callee_ecx(va) is True and own("ecx")
        nstack = len(args) - len([x for x in regs if x]) - bool(thiscall)
        if edx and (thiscall or ecx) and not regs and (not nstack or self.callee_pop(va)):
            return (args[:1] if thiscall else [tok("ecx")]) + [tok("edx")] + args[thiscall:], ["ecx", "edx"], False, True
        if not (ecx or edx):
            return args, regs, thiscall, False
        add = ["ecx"] * ecx + ["edx"] * edx
        at = 1 if thiscall else len(regs) if regs and regs[0] else 0
        return args[:at] + [tok(x) for x in add] + args[at:], \
            (add + regs if thiscall else regs[:at] + add + regs[at:]), thiscall, False

    def never_ecx(self, va):
        """Does the function at va, all of whose code could be followed, never read the ecx it is given?"""
        import calleefacts
        f = calleefacts.facts(self.img, va)
        return not f["lost"] and "ecx" not in f["regs"]

    def settle(self, va, args, regs, thiscall, fast):
        """The registers of a direct call in the one order, and with the one convention, that the callee's own code says: a
        plain call, a tail jump and the callee's call of itself all pass (ecx, edx, the stack) or (eax, edi, ecx, the
        stack) alike, whatever each has made of its ecx. -> as reg_operands"""
        import xmmregs
        if thiscall and self.callee_ecx(va) is False and (self.reg_args(va) or self.custom_regs(va) or
                                                          self.xmm_on() and xmmregs.takes(self.img, va)):
            args, thiscall = args[1:], False                  # (a static function's own registers, and ecx is none of them)
        regs = (["ecx"] if thiscall else []) + list(regs)
        at = regs.index("") if "" in regs else len(regs)     # (stack arguments in front of eax: eax_place)
        has = {x: a for x, a in zip(regs, args) if x}
        if not has or at < len(regs) or len(has) != len(regs):
            return args, regs[thiscall:], thiscall, fast
        rest = args[len(regs):]
        own = [x for x in self.reg_args(va) or self.custom_regs(va) if x in has]
        own += [x for x in ("eax", "ebx", "esi", "edi") if x in has and x not in own]
        # (one that pops arguments, or has none on the stack, can be a method or a __fastcall)
        pops = bool(self.callee_pop(va)) or not self.callee_reads(va)[0] and not rest
        ecx, edx = "ecx" in has, "edx" in has
        fast = ecx and edx and not own and pops
        this = ecx and not fast and pops and not self.reg_args(va) and not (edx and not own)
        if not own and not edx and thiscall:
            this = True                                      # (ecx alone: as the call's own rules read it)
        order = ["ecx"] * this + own + ["ecx"] * (ecx and not this) + ["edx"] * edx
        return [has[x] for x in order] + rest, order[this:], this, fast

    def eax_place(self, va, n):
        """How many of its n stack arguments stand before the eax a static function at va is given: cl evaluates arguments
        from the last to the first, so `f(x, y, g())` calls g before it pushes y and x (Spore 00f42580). Every call of the
        function has to say the same; else none does."""
        cache = self.__dict__.setdefault("_eax_place", {})
        if va not in cache:
            import callers
            import callregs
            got = set()
            for a in callregs.sites(self.img, va)[:24]:
                o = callers.owner(self.img, a)
                code = callregs.body(self.img, o)[0] if o is not None else {}
                at, pushes = a, 0
                order = sorted(x for x in code if x < a)
                for x in reversed(order):
                    i = code[x][0]
                    if i.address + i.size != at or i.mnemonic[0] == "j":
                        break
                    at = x
                    if i.mnemonic == "call":
                        got.add(pushes)
                        break
                    if i.mnemonic == "push":
                        pushes += 1
                    if any(r == "eax" for r, _h in callregs._effects(self.img, i, ())[1]):
                        break
            cache[va] = got.pop() if len(got) == 1 else 0
        return min(cache[va], n)

    def tail_regs(self, k, args, thiscall):
        """reg_operands for the tail jump at k, with the registers of the callee's own convention"""
        regs = []
        cr = self.reg_args(self.ins[k].operands[0].imm & 0xFFFFFFFF) or \
            self.custom_regs(self.ins[k].operands[0].imm & 0xFFFFFFFF)
        own = self.reg_args(self.ins[k].operands[0].imm & 0xFFFFFFFF)
        if cr and (not thiscall or own) and all(self.reach_defs.get((k, x)) and all(
                d[0] == "entry" or isinstance(d[0], int) and not self.pops_saved(d[0])      # (the caller's own again)
                for d in self.reach_defs[(k, x)]) for x in cr):
            args = args[:thiscall] + ["%s:1004" % self.var_read(k, x) for x in cr] + args[thiscall:]
            regs = list(cr)
            self.custom_calls[self.ins[k].operands[0].imm & 0xFFFFFFFF] = tuple(cr)
        return self.settle(self.ins[k].operands[0].imm & 0xFFFFFFFF, *self.reg_operands(k, args, regs, thiscall))

    def keeps_eax(self):
        """`push eax; push ebx; push edx; ..; pop edx; pop ebx; pop eax; [leave;] ret`, at every ret: the pops mirror the
        pushes the function begins with, eax among them, so eax comes back as it came in. Nothing is returned (assembly
        that saves every register it uses)."""
        ins, saved = self.ins, []
        for i in ins:
            if i.mnemonic == "push" and i.op_str in GPR:
                saved.append(i.op_str)
            elif (i.mnemonic, i.op_str) != ("mov", "ebp, esp"):
                break
        rets = [k for k, i in enumerate(ins) if i.mnemonic == "ret"]
        for k in rets:
            pops, q = [], k - 1
            while q >= 0 and ins[q].mnemonic in ("pop", "leave"):
                pops.append("ebp" if ins[q].mnemonic == "leave" else ins[q].op_str)
                q -= 1
            if "eax" not in pops or pops != saved:
                return False
        return bool(rets)

    def tail_value(self):
        """A function that ends in tail jumps alone: is what they come back with its result? Its callers read eax, or
        nobody can tell and the callers of what it jumps to do."""
        import callers
        ends = [i for i in self.ins if i.mnemonic == "ret" or self.is_tailjmp(i)]
        if self.od_ret or not ends or any(i.mnemonic == "ret" for i in ends):
            return False
        if all(i.operands[0].type == X.X86_OP_IMM and self.callee_writes(i.operands[0].imm & 0xFFFFFFFF, "eax") is False
               for i in ends):
            return False                                # (what it jumps to never sets eax)
        v = callers.returns(self.img, self.va)
        return v in ("value", "byte") or v is None and all(
            i.operands[0].type == X.X86_OP_IMM and callers.returns(self.img, i.operands[0].imm & 0xFFFFFFFF) in (
                "value", "byte") for i in ends)

    def unknown_pop(self, ins, idx, n, esp):
        """What the call at n takes off the stack, whose callee is not known (esp: before it, 0 at the return address):
        the way on to the function's end has to come back to 0. Other such calls on it, each pops what was pushed for it
        since the last call, when that adds up. None when the way does not tell."""
        since, sure, q = 0, 0, n - 1                                  # (what was pushed for this one)
        while q >= 0 and ins[q].mnemonic not in ("call", "ret", "leave") and ins[q].mnemonic[0] != "j":
            m, s = ins[q].mnemonic, ins[q].op_str
            if m == "push":                                  # (the prolog's own saves may be among them)
                since += 4
                if ins[q].op_str not in ("ebx", "esi", "edi", "ebp"):
                    sure = since
            elif m == "sub" and s.startswith("esp, ") or m in ("pop", "add") and (m == "pop" or s.startswith("esp, ")):
                break
            q -= 1
        need, more, kept, seen, pushed, q = 0, 0, 0, set(), 0, n + 1       # more: the room a cdecl call left there, which a later
        while q is not None and q < len(ins) and q not in seen:
            seen.add(q)
            i = ins[q]
            m = i.mnemonic
            if m == "push":
                esp -= 4
                pushed += 4
            elif m == "pop":
                esp += 4                                      # unknown call may take too (`sub esp, 8; .. call ceil; ..;
                pushed = kept = 0                             # fstp [esp]; call eax`: Spore 00806d10)
            elif m in ("add", "sub") and i.op_str.startswith("esp, "):
                if i.operands[1].type != X.X86_OP_IMM:
                    return None
                N = i.operands[1].imm if m == "add" else -i.operands[1].imm
                esp += N
                kept, pushed = max(0, kept + pushed - N), 0
            elif m in ("leave", "and", "mov", "xchg", "lea") and (m == "leave" or i.op_str.startswith("esp, ")):
                return None
            elif m == "call":
                t = i.operands[0]
                p = self.callee_pop(t.imm & 0xFFFFFFFF) if t.type == X.X86_OP_IMM else None
                if p is None:
                    need += pushed
                    more += kept
                    p = 0
                    kept = 0
                elif p:
                    kept = 0
                else:
                    kept += pushed
                esp += p
                pushed = 0
            elif m == "ret" or m == "jmp" and i.operands[0].type != X.X86_OP_IMM or \
                    m == "jmp" and idx.get(i.operands[0].imm & 0xFFFFFFFF) is None:
                off = -esp - need                            # what is left for this one
                if more and off - more >= 0:
                    return 0 if off == more and not sure else None
                return off if off % 4 == 0 and (off == 0 or sure <= off <= since) else None
            elif m == "jmp":
                q = idx[i.operands[0].imm & 0xFFFFFFFF]
                continue
            q += 1
        return None

    def crt_takes(self, va):
        """The bytes of arguments the C runtime's function behind the import thunk at va (`jmp [m]`) is declared with; None
        when it is no such thunk"""
        t = self.img.insns(va, 8)[:1] if hasattr(self.img, "insns") else ()
        if not t or t[0].mnemonic != "jmp" or t[0].operands[0].type != X.X86_OP_MEM or t[0].operands[0].mem.base or \
                t[0].operands[0].mem.index:
            return None
        import callees
        n = callees.crt_args(self.img, t[0].operands[0].mem.disp & 0xFFFFFFFF)
        return None if n is None else 4 * n

    def crt_call(self, k):
        """crt_takes for the call at k, through a thunk or through the import slot itself"""
        op = self.ins[k].operands[0]
        if op.type == X.X86_OP_IMM:
            return self.crt_takes(op.imm & 0xFFFFFFFF)
        a = self.import_slot(k)
        if a is None:
            return None
        import callees
        n = callees.crt_args(self.img, a)
        return None if n is None else 4 * n

    def reads_at(self, k):
        """callee_reads of the function the call k names. Where an inner call through a pointer left its depth a guess
        (`push 0; push 0; call [m1]; mov ecx, [esp+20h]; push eax; call [m2]`: 8 and 4 bytes, or 4 and 8, so the slot is
        the fifth or the fourth argument), no more than the caller takes off right after a callee that pops nothing, if it
        does not go on with the rest of that room (`add esp, 4; mov eax, esp; movss [eax], xmm1`: Spore 00828110)."""
        va = self.ins[k].operands[0].imm & 0xFFFFFFFF
        reads, whole = self.callee_reads(va)
        sure = self.__dict__.get("_reads_guess", {}).get(va, reads)
        if sure < reads and self.callee_pop(va) == 0:
            off = None
            for x in self.ins[k + 1:k + 20]:
                if off is not None and (x.op_str.endswith(", esp") or re.match(r"\w+ ptr \[esp\]", x.op_str)):
                    return reads, whole
                if x.mnemonic in ("push", "pop", "call", "ret") or x.mnemonic[0] == "j":
                    break
                if x.mnemonic == "add" and x.op_str.startswith("esp, ") and x.operands[1].type == X.X86_OP_IMM:
                    off = x.operands[1].imm
            if off is not None:
                return min(reads, max(sure, off)), whole
        return reads, whole

    def reads_sure(self, k):
        """reads_at's bytes without a slot whose address alone is taken (`lea eax, [ebp+16]`: where `...` starts, perhaps)"""
        rd = self.reads_at(k)[0]
        return min(rd, self.__dict__.get("_reads_named", {}).get(self.ins[k].operands[0].imm & 0xFFFFFFFF, rd))

    def callee_reads(self, va, limit=0x800, deep=3):
        """(bytes of stack arguments the function at va is seen to read, whether the whole body was followed)."""
        if self.inside(va):
            return (0, False)
        cache = self.__dict__.setdefault("_callee_reads", {})
        if va in cache:
            return cache[va]
        cache[va] = (0, False)
        n = self.crt_takes(va)
        if n is not None:
            cache[va] = (n, True)
            return cache[va]
        hi, whole, loose, sure, guess = 0, True, False, 0, set()      # guess: jumps behind a call whose pop is one
        named = 0                                                # .. with the slots read, not only pointed at (`...`)
        ins = self.img.insns(va, limit) if hasattr(self.img, "insns") else []
        ebx = -4 if [i.op_str for i in ins[:2]] == ["ebx", "ebx, esp"] else None      # (a frame aligned to 16: its arguments
        idx, seen, todo = {i.address: n for n, i in enumerate(ins)}, set(), [(va, 0, None)]              # are ebx's)
        while todo and (whole or todo[-1][2] is not None):       # every path, each with its own depth
            a, esp, ebp = todo.pop()
            n, shaky = idx.get(a), a in guess
            if n is None:
                whole = False
                continue
            for n in range(n, len(ins)):
                i = ins[n]
                m = i.mnemonic
                if n in seen or m == "int3":
                    break
                seen.add(n)
                if not shaky:
                    sure = hi
                for o in i.operands:
                    if o.type == X.X86_OP_MEM and o.mem.base:
                        b = self.md.reg_name(o.mem.base)
                        off = esp + o.mem.disp if b == "esp" else ebp + o.mem.disp if b == "ebp" and ebp is not None else \
                            ebx + o.mem.disp if b == "ebx" and ebx is not None and not o.mem.index else 0
                        if 4 < off < 0x100 and m == "lea" and not self.is_param(va, off):
                            hi, loose = max(hi, off - 4), True
                            named = max(named, off - 4)
                        elif 4 <= off < 0x100:
                            named = max(named, off if m != "lea" or off == 4 else off - 4)    # (`...` follows a named one)
                            hi = max(hi, off + max(0, (o.size + 3 & ~3) - 4 if o.size in (8, 10) and m != "lea" else 0))
                if m in ("push", "pushfd", "pushal"):
                    esp -= 32 if m == "pushal" else 4
                elif m in ("pop", "popfd", "popal"):
                    esp += 32 if m == "popal" else 4
                elif m in ("sub", "add") and i.op_str.startswith("esp, "):
                    if i.operands[1].type != X.X86_OP_IMM:
                        whole = False
                        break
                    esp += i.operands[1].imm if m == "add" else -i.operands[1].imm
                elif m == "lea" and i.op_str.startswith("esp, [esp"):      # (`lea esp, [esp+8]` keeps the flags: pow's)
                    esp += i.operands[1].mem.disp
                elif m == "mov" and i.op_str == "ebp, esp" or n == 1 and self.frame_bias(ins):
                    ebp = esp - (self.frame_bias(ins) or 0 if n == 1 else 0)
                elif m == "add" and n and self.frame_bias(ins) and re.match(r"ebp, (0x)?[0-9a-f]+$", i.op_str) and ebp is not None:
                    ebp += i.operands[1].imm
                elif ebp is not None and m in ("mov", "lea", "movzx", "xor") and i.op_str.startswith("ebp, "):
                    ebp = None                               # (ebp holds a value of its own from here)
                elif m == "and" and i.op_str.startswith("esp, "):
                    esp -= 1 << 20                           # (an aligned frame: from here on what esp names is its own)
                elif m == "mov" and i.op_str == "esp, ebx" and ebx is not None:
                    esp = ebx
                elif m == "leave" or (m == "mov" and i.op_str == "esp, ebp"):
                    esp = (ebp or 0) + (4 if m == "leave" else 0)
                elif m == "call" and n and n < 12 and i.operands[0].type == X.X86_OP_IMM and \
                        any(x.mnemonic == "mov" and re.match(r"eax, 0x\w+$", x.op_str) for x in ins[max(0, n - 2):n]) and \
                        self.probe_align(i.operands[0].imm & 0xFFFFFFFF) == 4:
                    # a frame over a page: the stack probe takes eax bytes off the stack
                    esp -= next(x for x in reversed(ins[max(0, n - 2):n]) if re.match(r"eax, 0x\w+$", x.op_str)).operands[1].imm
                elif m == "call" and n < 4 and i.operands[0].type == X.X86_OP_IMM and self.sets_ebp(i.operands[0].imm & 0xFFFFFFFF):
                    esp, ebp = -(1 << 20), -4                # (__SEH_prolog, __EH_prolog: they make this one's frame)
                elif m == "call":
                    t = i.operands[0]
                    if t.type == X.X86_OP_IMM and self.throws(t.imm & 0xFFFFFFFF):
                        break
                    p = self.callee_pop(t.imm & 0xFFFFFFFF) if t.type == X.X86_OP_IMM else None
                    if p is None and esp > -(1 << 19):
                        p = self.unknown_pop(ins, idx, n, esp)
                        shaky = shaky or p is not None
                    if p is None:
                        whole = False
                        if ebp is None:
                            break
                    esp += p or 0
                elif m == "ret":
                    break
                elif m.startswith("j"):
                    t = i.operands[0]
                    if t.type != X.X86_OP_IMM:
                        import calleefacts               # (a switch: every case of it)
                        cs = calleefacts.jump_table(self.img, i, va, va + limit) if t.type == X.X86_OP_MEM and \
                            t.mem.index else None
                        whole = whole and bool(cs)
                        todo += [(a, esp, ebp) for a in sorted(set(cs or ()))]
                        guess |= set(cs or ()) if shaky else set()
                        break
                    a = t.imm & 0xFFFFFFFF
                    if va <= a < va + limit:
                        todo.append((a, esp, ebp))
                        guess |= {a} if shaky else set()
                    elif m != "jmp" or esp or i.address - va > 0x100 and 0 < a - i.address < limit:
                        whole = False                        # (its own code, past what is read here: the frame still stands)
                    else:                                    # a tail call reads the arguments it forwards
                        p = self.callee_reads(a, limit, deep - 1) if deep else (0, False)
                        hi, whole = max(hi, p[0]), whole and p[1]
                        sure = sure if shaky else hi
                    if m == "jmp":
                        break
            else:
                whole = False
        cache[va] = (hi // 4 * 4, whole and not loose)
        self.__dict__.setdefault("_reads_guess", {})[va] = min(sure, named) // 4 * 4
        self.__dict__.setdefault("_reads_named", {})[va] = named // 4 * 4
        if loose and whole:                              # `lea eax, [esp+0xC]` of a slot nobody is seen to pass: `...`
            self._callee_named[va] = hi // 4 * 4         # starts there, and a call may pass nothing for it
        return cache[va]

    def is_param(self, va, off):
        """The function at va takes the address of the stack slot at off (4: its first argument): is that a parameter? In a
        function of variable arguments it is where those begin, and a caller that passes none has nothing there: then some
        caller cleans up less than that. (What nobody says is not counted as one.)"""
        import callees
        s = callees.table(self.img).get(va) if hasattr(self.img, "pe") else None
        return bool(s and s[3]) and min(s[3]) >= off

    def slot_reused(self, k, P):
        """`push y; push x; call f; mov [esp], eax; call g; add esp, 8`: g's first argument goes into f's slot, and g reads
        all P bytes pending at f's call: what f does not read was pushed for g."""
        stored = False
        for q in range(k + 1, min(k + 12, len(self.ins))):
            i = self.ins[q]
            if i.mnemonic == "call":
                t = i.operands[0]
                return stored and t.type == X.X86_OP_IMM and self.pop_of(q) == 0 and \
                    self.callee_reads(t.imm & 0xFFFFFFFF) == (P, True)
            if i.mnemonic in ("push", "pop", "ret") or i.mnemonic[0] == "j" or i.op_str.startswith("esp"):
                return False
            stored |= i.mnemonic in ("mov", "fstp", "movss", "movsd") and bool(re.match(r"\w+ ptr \[esp\](?:,|$)", i.op_str))
        return False

    def strict_args(self, k, esp, top):
        """How many bytes of the pending outgoing arguments (esp .. top) the call at k takes: what its `ret N` pops;
        for a callee that pops none, or an unknown one, what later calls on the straight line do not need (their own
        `ret N`, a cleanup) and the callee's own reads of its arguments."""
        P = top - esp
        for lo, _hi, al in sorted(self.regions):        # a by-value object still being built waits for a later call
            if lo >= esp and any(q > k and d in ds and any(
                    o.type == X.X86_OP_MEM and o.mem.base and full(self.md.reg_name(o.mem.base)) == r
                    for o in self.ins[q].operands) for (q, r), ds in self.reach_defs.items() for d in ds if d[0] == al):
                P = min(P, lo - esp)
                break
        op = self.ins[k].operands[0]
        N = self.pop_of(k)
        if N:
            return min(N, P)
        if P <= 0:
            return P
        if N == 0 and op.type != X.X86_OP_IMM and self.method_call(k) and not self.cleaned_next(k):
            return 0                                    # (it pops what it takes; `push ebx` in front of it saves ebx)
        crt = self.crt_call(k)
        if crt is not None:
            return min(crt, P)
        reads, whole = self.reads_at(k) if op.type == X.X86_OP_IMM else (0, False)
        pro, B, calls, unk = getattr(self, "pro", set()), 0, 0, False
        if N == 0 and whole and 0 < reads < P and self.slot_reused(k, P):
            return reads
        this = self.thiscall(k, esp, top)
        if N == 0 and not reads and this and self.callee_this(op.imm & 0xFFFFFFFF):
            return 0                                    # a method that pops nothing has no arguments on the stack
        self.caller_cleans(k)                           # (sets frame_alloc)
        for q in self.onward(k):
            i = self.ins[q]
            m = i.mnemonic
            if m == "push" and q not in pro:
                B += 4
            elif m == "sub" and i.op_str.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM:
                B += i.operands[1].imm
            elif (q not in pro and (m == "add" or (m == "pop" and i.op_str in ("ecx", "edx", "eax"))) or
                  q in pro and m == "add" and i.op_str.startswith("esp, ") and (calls or whole and not reads) and
                  i.operands[1].imm > self.frame_alloc) and (
                    m == "pop" or i.op_str.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM):
                M = i.operands[1].imm - (self.frame_alloc if q in pro else 0) if m == "add" else 4
                if unk:
                    # more than was pushed since k: the rest is k's pushes, left by it for the call cleaned here
                    # (`push 0; push K; call [a's vt]; push eax; call [b's vt]; push eax; call f; add esp, 0x10`:
                    # f(b->g(), a->g(), K, 0), Spore 005cb060)
                    if M > B and os.environ.get("L2C_UNKCLEAN", "1") == "1":
                        return max(0, P - (M - B))
                    return P
                if M <= B:
                    B -= M
                    continue
                over = M - B
                if not calls and self.method_call(k):         # (a method's: earlier cdecl calls')
                    return P
                if not calls:                           # its own cleanup
                    if over < P and self.slot_rewritten(q, over, P, k):
                        return P                        # the slots above it are another call's, written again
                    return min(over, P)
                if whole and not reads:
                    return 0
                if N is None and this and not (op.type == X.X86_OP_IMM and reads and
                                               self.callee_ecx(op.imm & 0xFFFFFFFF) is False):
                    # a method pops its own: the cleanup is a later cdecl call's
                    return max(0, P - over)
                return P
            elif m == "call":
                calls += 1
                t = i.operands[0]
                Y = self.pop_of(q)
                if Y:
                    if Y > B and N == 0 and self.all_written_again(k, q, Y - B):
                        return P                         # q's arguments are in k's slots, all stored anew
                    if Y > B:
                        # (`push b; push a; call Get; mov ecx, eax; call m`, m pops 8 of more pending: Get reads no
                        # argument and pops none, so none of them is its own)
                        return 0 if N == 0 and whole and not reads else max(0, P - (Y - B))
                    if unk:
                        return P
                    B -= Y
                elif Y is None:
                    if N == 0 and not (reads and reads >= P) and not self.caller_cleans(k):
                        return min(P, reads)             # nobody cleans: the pending ones are the next call's
                    if N is None and os.environ.get("L2C_UNKCALLS", "1") == "1":
                        # `push x; call [a's vt]; push eax; call [b's vt]; push eax; call f` (f pops 12): f takes more
                        # than was pushed since k, whatever the unknown calls between take: the rest is k's
                        unk = True
                        continue
                    return P
            elif m.startswith("j") or m == "ret":
                break
        if N == 0 and whole and not reads:
            return 0
        if N == 0 and calls and not self.caller_cleans(k):
            return min(P, reads)
        return P

    def strict_reads(self, k, n, P):
        """strict_args' answer n for the call k with P bytes pending, held to what the code shows. A cdecl callee takes at
        least the slots its own body reads. And a slot a following call reads that nothing wrote since k was set before k
        for that call: k does not take it (`std(mix(half(x), d), i)`: i pushed first; the calls inside leave their dead
        slots, and `fstp [esp]` sets the next one's argument in them)."""
        op = self.ins[k].operands[0]
        if self.pop_of(k) != 0 or self.crt_call(k) is not None:
            return n
        reads = min(self.reads_sure(k), P) if op.type == X.X86_OP_IMM else 0
        n, at, new, copy = max(n, reads), 0, set(), {}
        for q in range(k + 1, len(self.ins)):
            i = self.ins[q]
            m = i.mnemonic
            o = i.operands[0] if i.operands else None
            if m == "push":
                at -= 4
                new.add(at)
            elif m == "pop":
                at += 4
            elif m in ("add", "sub") and i.op_str.startswith("esp, "):
                if i.operands[1].type != X.X86_OP_IMM:
                    break
                at += i.operands[1].imm if m == "add" else -i.operands[1].imm
            elif m == "call":
                if o.type != X.X86_OP_IMM:
                    break
                Y = self.pop_of(q)
                if Y is None:
                    break
                for x in range(at, at + (Y or self.callee_reads(o.imm & 0xFFFFFFFF)[0]), 4):
                    if reads <= x < n and x not in new:
                        return x
                at += Y
            elif m.startswith("j") or m == "ret":
                break
            elif o is not None and o.type == X.X86_OP_MEM and o.mem.base and not o.mem.index and \
                    self.md.reg_name(o.mem.base) == "esp" and m not in ("cmp", "test", "fld", "fild"):
                new.update(range(at + o.mem.disp, at + o.mem.disp + o.size, 4))
            elif o is not None and o.type == X.X86_OP_MEM and o.mem.base in copy and not o.mem.index and m == "mov":
                new.update(range(copy[o.mem.base] + o.mem.disp, copy[o.mem.base] + o.mem.disp + o.size, 4))
            if o is not None and o.type == X.X86_OP_REG:
                copy.pop(o.reg, None)
                if m == "mov" and i.op_str.endswith(", esp"):
                    copy[o.reg] = at
            if at >= P > 0:                              # (all taken off: what is pushed from here on is new)
                break
        return n

    def find_regions(self):
        """{index of a `sub esp, N`: index of the `mov r, esp` after it}: room for an object passed by value, built
        through a copy of esp (its stores, its copy constructor)."""
        out, self.push_region = {}, {}
        for k, i in enumerate(self.ins):
            if i.mnemonic == "push" and k not in self.pro and self.pushes_room(k):      # (pushed_object: `push ecx`)
                c = next((q for q in range(k + 1, min(k + 8, len(self.ins))) if self.ins[q].mnemonic == "call"), None)
                a = next((q for q in range(k + 1, c or k) if self.ins[q].op_str == "ecx, esp"), None)
                n = self.pushed_object(c, k) if a is not None and self.ins[c].operands[0].type == X.X86_OP_IMM else None
                if n and not any(self.ins[q].mnemonic[0] == "j" or self.ins[q].mnemonic == "push" and q < a
                                 for q in range(k + 1, c)):
                    out[k], self.push_region[k] = a, n
                continue
            if k in self.pro or i.mnemonic != "sub" or not i.op_str.startswith("esp, ") or \
                    i.operands[1].type != X.X86_OP_IMM:
                continue
            for q in range(k + 1, min(k + 12, len(self.ins))):
                j = self.ins[q]
                if j.mnemonic in ("push", "pop", "call", "ret") or j.mnemonic.startswith("j") or (
                        j.mnemonic in ("sub", "add") and j.op_str.startswith("esp, ")):
                    break
                if j.mnemonic == "mov" and j.op_str.endswith(", esp") and j.operands[0].type == X.X86_OP_REG:
                    out[k] = q
                    break
        return out

    def lost_alias(self, il):
        """Does the IL read a copy of esp (`mov edi, esp; movsd; movsd`, a struct copied to the arguments) that it never
        sets, because no rule for objects passed by value took the instructions behind it?"""
        for k in self.esp_alias:
            i = self.ins[k]
            if i.mnemonic == "mov" and i.op_str.endswith(", esp") and i.operands[0].type == X.X86_OP_REG:
                n = self.var_written(k, full(self.md.reg_name(i.operands[0].reg)))
                if not any(" | %s:" % n in l for l in il) and any(re.search(r"\b%s:" % n, l) for l in il):
                    return True
        return False

    def all_written_again(self, k, q, n):
        """Is every one of the n bytes from esp on at the call k written again before the call q (on the straight line, as
        dwords and doubles through esp, or pushed)? (`sub esp, 8; fstp qword [esp]; call ceil; push ecx; fstp [esp+8]; ..;
        add esp, 4; fstp [esp]; call m`: Spore 008efe5f)"""
        at, got = 0, set()
        for j in range(k + 1, q):
            i = self.ins[j]
            m, o = i.mnemonic, i.operands[0] if i.operands else None
            if m == "push":
                at -= 4
                got.update(range(at, at + 4))
            elif m == "pop":
                at += 4
            elif m in ("add", "sub") and i.op_str.startswith("esp, "):
                if i.operands[1].type != X.X86_OP_IMM:
                    return False
                at += i.operands[1].imm if m == "add" else -i.operands[1].imm
            elif m == "call":
                at += self.pop_of(j) or 0
            elif m in ("mov", "fstp", "fst", "movss", "movsd") and o.type == X.X86_OP_MEM and o.mem.base and \
                    not o.mem.index and self.md.reg_name(o.mem.base) == "esp":
                got.update(range(at + o.mem.disp, at + o.mem.disp + o.size))
        return got.issuperset(range(n))

    def slot_rewritten(self, q, over, P, k):
        """After the cleanup at q (which pops `over` of P argument bytes), is the next argument slot stored to again
        through esp before a call (or through a copy of it, `mov eax, esp; mov byte [eax], 1`: Spore 005d6b80)?"""
        at, copy = 0, {}
        for i in self.ins[k + 1:q]:                          # (or before it: `fstp [esp+8]; add esp, 8`, Spore 00649340)
            o = i.operands[0] if i.operands else None
            if o is not None and o.type == X.X86_OP_MEM and o.mem.base and not o.mem.index and \
                    self.md.reg_name(o.mem.base) == "esp" and i.mnemonic in ("mov", "fstp", "fst", "movss", "movsd") and \
                    over <= o.mem.disp < P:
                return True
        for j in range(q + 1, min(q + 12, len(self.ins))):
            i = self.ins[j]
            m = i.mnemonic
            if m == "call" or m.startswith("j") or m == "ret":
                return False
            if m == "push":
                at += 4
            o = i.operands[0] if i.operands else None
            if o is not None and o.type == X.X86_OP_MEM and o.mem.base and self.md.reg_name(o.mem.base) == "esp" and \
                    m in ("mov", "fstp", "fst", "movss", "movsd") and 0 <= o.mem.disp - at < P - over:
                return True
            if m == "mov" and o.type == X.X86_OP_MEM and not o.mem.index and o.mem.base in copy and \
                    0 <= o.mem.disp - at + copy[o.mem.base] < P - over:
                return True
            if o is not None and o.type == X.X86_OP_REG:
                copy.pop(o.reg, None)
                if m == "mov" and i.op_str.endswith(", esp"):
                    copy[o.reg] = at
        return False

    def mem_push(self, k, i, esp, ebp):
        """With the outgoing arguments as memory (memargs), a push stores to its slot, a pop that is read loads it, and a
        copy of esp is that slot's address. -> is instruction k one of them (done)"""
        m, o = i.mnemonic, i.operands
        if m == "push":
            if i.op_str == "esp":
                self.emit(k, "OPASSIGN", [self.frame_name(esp - 4, "1004")], [self.frame_name(esp, "1004")], "s0=&")
                return True
            if self.pushes_room(k):
                return True
            if i.op_str in ("ecx", "edx") and any(isinstance(d[0], int) and self.ins[d[0]].mnemonic == "call" and
                                                  d[0] not in self.edx_ret for d in self.reach_defs.get((k, i.op_str), ())):
                return True                                    # what a call left there: room, a pointer fills it
            if i.op_str in ("ecx", "edx", "eax"):              # room for a value stored next?
                for j in self.ins[k + 1:k + 20]:
                    if j.mnemonic in ("push", "pop", "call", "ret") or j.mnemonic[0] == "j":
                        break
                    if re.match(r"\w+ ptr \[esp\]", j.op_str):
                        if j.mnemonic in ("cmp", "test", "and", "or", "xor", "add", "sub", "inc", "dec", "neg", "not", "shl", "shr", "sar") or \
                                j.mnemonic[0] == "f" and not j.mnemonic.startswith(("fst", "fist")):
                            break                              # (read first)
                        return True
                    if "esp" in j.op_str and j.mnemonic in ("sub", "add", "lea"):
                        break
            v = self.opnd(k, o[0], esp, ebp)
            self.emit(k, "OPASSIGN", [self.frame_name(esp - 4, "1004")], [v])
            return True
        if m == "pop":
            if o[0].type == X.X86_OP_MEM or self.readers((k, full(self.md.reg_name(o[0].reg)))):
                self.emit(k, "OPASSIGN", [self.dst(k, o[0], esp, ebp)], [self.frame_name(esp, "1004")])
            return True
        if m == "mov" and o[1].type == X.X86_OP_REG and self.md.reg_name(o[1].reg) == "esp" and not self.alloca_tok:
            t = self.temp() if o[0].type == X.X86_OP_MEM else self.dst(k, o[0], esp, ebp)
            self.emit(k, "OPASSIGN", [t], [self.frame_name(esp, "1004")], "s0=&")
            if o[0].type == X.X86_OP_MEM:
                self.emit(k, "OPASSIGN", [self.opnd(k, o[0], esp, ebp)], [t])
            return True
        return False

    def mem_args(self, k, esp):
        """The dwords the call at k takes, as reads of their slots (memargs): what its `ret N` pops, or what strict_args
        finds for a callee that pops none."""
        n = self.pop_of(k)
        if n == 0 and self.method_call(k):                # (a method pops what it takes)
            n = None
        elif not n and self.mem_base > esp:
            P = self.mem_base - esp
            n = self.strict_reads(k, self.strict_args(k, esp, self.mem_base), P)
        op = self.ins[k].operands[0]
        if op.type == X.X86_OP_IMM and self.pop_of(k) == 0:      # (room taken once and filled again for each call lies
            va = op.imm & 0xFFFFFFFF                             # in what looks like the frame: 00d1a080)
            rd, sure = self.callee_reads(va)
            n = max(n or 0, self._callee_named.get(va, rd if sure else 0))
        self.out_args = {o: (self.frame_name(o, "1004"), 4) for o in range(esp, esp + (n or 0), 4)}
        self.mem_slots.update(-o for o in self.out_args)
        self.out_top = esp + n if n else None

    def pushes_room(self, k):
        """`push ecx` (edx) where only a call wrote the register: it leaves nothing there, so the push makes room for an
        argument stored later (`push ecx; mov ecx, [m]; jmp L; .. L: fld x; fstp [esp]`: Spore 00f7caf0)."""
        r = self.ins[k].op_str
        if r == "ecx" and self.object_room(k):
            return True
        if r in ("ecx", "edx") and (k, r) not in self.reach:    # no value at all, and the slot's address taken
            for i in self.ins[k + 1:k + 5]:
                if i.mnemonic == "mov" and i.op_str.endswith(", esp"):
                    return True
                if i.mnemonic in ("push", "pop", "call", "ret") or i.mnemonic[0] == "j" or "esp, " in i.op_str[:5]:
                    break
        if self.od_ret or r not in ("ecx", "edx"):
            return False
        ds = self.reach_defs.get((k, r), ())
        return bool(ds) and all(isinstance(d[0], int) and self.ins[d[0]].mnemonic == "call" and (r == "ecx" or d[0] not in self.edx_ret) and
                                not self.dvrm.get(d[0]) for d in ds)

    def object_room(self, k):
        """Is the push at k the room of a 4-byte object that a copy constructor builds there (`push ecx; mov ecx, esp;
        [mov [slot], esp;] push src; call C`), whatever ecx holds?"""
        for q in range(k + 1, min(k + 5, len(self.ins))):
            i = self.ins[q]
            if i.op_str == "ecx, esp" and i.mnemonic == "mov":
                break
            if i.mnemonic in ("push", "pop", "call", "ret") or i.mnemonic[0] == "j" or "esp" in self.wr_esp(q):
                return False
        else:
            return False
        c = next((j for j in range(q + 1, min(q + 6, len(self.ins))) if self.ins[j].mnemonic == "call"), None)
        return c is not None and self.ins[c].operands[0].type == X.X86_OP_IMM and self.pop_of(c) == 4 and \
            sum(self.ins[j].mnemonic == "push" for j in range(q + 1, c)) == 1 and self.pushed_object(c, k) == 4

    def flush_args(self, k):
        """The pending outgoing arguments as frame variables (`_lN`, their own slots): pushed on one side of a branch,
        each side assigns the same variable."""
        for o, (tok, n) in sorted(self.out_args.items()):
            if tok in self.room_toks or tok.startswith("_l%d:" % -o) or n > 8 or any(o in x for x in (
                    self.bv_block, self.bn_block, self.sret_block, self.bvctor)):
                continue                                # (an object's address: one value, set before the branch)
            ty = tok.rsplit(":", 1)[-1]
            ty = ty if ty in (F4, F8, "e004", "e008", "1008") else "1004"
            ty = {"e004": F4, "e008": F8}.get(ty, ty)
            self.lines.append("I %x OPASSIGN 0 0 | _l%d:%s <- %s" % (self.ins[k].address, -o, ty, tok))
            self.arg_cells.add("_l%d" % -o)
            self.out_args[o] = ("_l%d:%s" % (-o, ty), n)

    def no_stack_args(self, va, limit=0x40):
        """Does the function at va read no stack argument? Only a short straight-line leaf is judged (a getter: `mov
        eax, [g]; ret`, `mov eax, [ecx+N]; ret`, with or without an ebp frame): no call or jump before its `ret`,
        and no memory operand above the return address ([esp+4..] with nothing pushed, [ebp+8..] in a frame). A
        cdecl function also pops nothing, so `ret` alone says nothing of its arguments (Spore 00e75c30)."""
        cache = self.__dict__.setdefault("_no_stack_args", {})
        if va in cache:
            return cache[va]
        ok, pushed, frame = False, 0, False
        for i in (self.img.insns(va, limit) if hasattr(self.img, "insns") else [])[:16]:
            m = i.mnemonic
            if m == "ret":
                ok = True
                break
            if m == "call" or m.startswith("j") or m == "int3":
                break
            if m == "push":
                pushed += 4
            elif m == "pop":
                pushed -= 4
            if m == "mov" and i.op_str == "ebp, esp":
                frame = True
            bad = False
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.base:
                    b_ = self.md.reg_name(o.mem.base)
                    if (b_ == "esp" and o.mem.disp >= 4 + pushed) or (b_ == "ebp" and frame and o.mem.disp >= 8):
                        bad = True
            if bad:
                break
        cache[va] = ok
        return ok

    def callee_this(self, va, limit=0x400):
        """Does the function at va read the ecx it is entered with? True / False, or None when the linear sweep meets
        a call or tail jump with ecx untouched (it may forward `this`). `push ecx` among the first pushes only
        reserves a slot."""
        cache = self.__dict__.setdefault("_callee_this", {})
        if va in cache:
            return cache[va]
        got = None
        for n, i in enumerate(self.img.insns(va, limit) if hasattr(self.img, "insns") else []):
            m = i.mnemonic
            if m == "push" and i.op_str == "ecx" and n < 8:
                continue
            rd, wr = self.regs(i)
            if m in ("call", "jmp", "int3", "ret"):
                if m == "jmp" and i.operands and i.operands[0].type == X.X86_OP_IMM and va <= i.operands[0].imm < va + limit:
                    continue
                got = False if m == "ret" else None
                break
            if "ecx" in rd:
                got = True
                break
            if "ecx" in wr:
                got = False
                break
        cache[va] = got
        return got

    def callee_reads_arg(self, va, limit=0x400, deep=3):
        """Does the function at va read a stack argument? A linear sweep to its first `ret`, esp tracked through its
        calls by what their callees pop. True / False; None when the sweep cannot tell (an indirect call with
        arguments, a jump past the ret)."""
        cache = self.__dict__.setdefault("_callee_reads_arg", {})
        if va in cache:
            return cache[va]
        cache[va] = None
        depth, frame, far, base, got = 0, None, 0, None, None
        at_ = {}                                       # a forward jump's target -> esp there
        for i in self.img.insns(va, limit) if hasattr(self.img, "insns") else []:
            m = i.mnemonic
            hit = False
            depth = at_.get(i.address, depth)
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.base and not o.mem.index:
                    b = self.md.reg_name(o.mem.base)
                    if b == "esp" and depth is None:
                        continue
                    at = o.mem.disp - depth if b == "esp" else 0 if b == "ebp" and frame is None else o.mem.disp - frame if b == "ebp" and frame is not None else 0
                    hit = hit or (at >= 4 and m != "lea")
            if hit:
                got = True
                break
            if m == "int3":
                break
            if m == "ret":
                if far > i.address:
                    depth = None                       # (the code after it: where a jump over it goes)
                    continue
                got = None if base is False else False
                break
            if m == "jmp" and i.operands[0].type == X.X86_OP_IMM and not va <= i.operands[0].imm < va + limit:
                r = self.callee_reads_arg(i.operands[0].imm & 0xFFFFFFFF, limit, deep - 1) if deep else None
                if far > i.address and r is False:
                    depth = None
                    continue
                got = r if far <= i.address and base is not False else (True if r else None)
                break
            if m[0] == "j" and i.operands and i.operands[0].type == X.X86_OP_IMM:
                far = max(far, i.operands[0].imm)
                at_.setdefault(i.operands[0].imm, depth)
                if m == "jmp":
                    depth = None
            elif m == "jmp":
                break
            if m == "call":
                p = self.callee_pop(i.operands[0].imm & 0xFFFFFFFF) if i.operands[0].type == X.X86_OP_IMM else None
                if p is None:
                    p = 0
                    base = False                       # (esp unsure from here: no `does not read` verdict)
                depth = depth - p if depth is not None else None
            elif m == "push":
                depth = depth + 4 if depth is not None else None
            elif m == "pop":
                depth = depth - 4 if depth is not None else None
            elif m in ("sub", "add") and i.op_str.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM:
                depth = depth + (i.operands[1].imm if m == "sub" else -i.operands[1].imm) if depth is not None else None
            elif m == "mov" and i.op_str == "ebp, esp":
                frame = depth
            elif m == "and" and i.op_str.startswith("esp"):
                depth = None                           # realigned: only ebp tells
            if m == "call" and base is False:
                depth = None                           # (frame-relative reads still count)
        cache[va] = got
        return got

    def callee_conv(self, k, n):
        """What the body of the callee of the direct call at k says of the n bytes pushed for it: ("cdecl", n) when it
        pops none and reads no ecx; ("pops", p) when it pops p <= n of them (stdcall / thiscall; the others wait for a
        later call); ("none", 0) when it pops none, reads ecx and no stack argument (a member without arguments
        called between the pushes of another call); None when undecided."""
        op = self.ins[k].operands[0]
        if op.type != X.X86_OP_IMM or self.od_ret or os.environ.get("L2C_CALLEECONV", "1") != "1":
            return None
        va = op.imm & 0xFFFFFFFF
        if va == self.va:
            return None
        pop = self.callee_pop(va)
        if pop is None:
            return None
        if pop:
            return ("pops", pop) if pop <= n else None
        if self.callee_this(va) is False or self.callee_reads_arg(va):
            return ("cdecl", n)                  # (a member function that takes stack arguments pops them)
        if self.callee_this(va) and self.no_stack_args(va):
            return ("none", 0)
        return None

    def is_tailjmp(self, i):
        if i.mnemonic != "jmp" or not i.operands:
            return False
        o = i.operands[0]
        if o.type == X.X86_OP_IMM:
            return not self.va <= o.imm < self.va + self.size
        # `jmp eax` / `jmp [edx+0x18]` (a virtual or pointer tail call), not a switch's `jmp [r*4+T]`
        return i.address not in self.switches and not (o.type == X.X86_OP_MEM and o.mem.index)

    def thiscall(self, k, esp=None, top=None):
        """Does the call / tail jmp at k pass `this` in ecx? Yes when every definition of ecx reaching it is an
        explicit write in this function (`mov / lea / add ecx, ..`), or the function's own incoming `this` while
        the function reads `this` elsewhere too (a member forwarding it: Fallout 3 ilcmp family 1, 39 functions).
        A call's clobber or an unread incoming ecx is no argument."""
        defs = self.reach_defs.get((k, "ecx"), set())
        if not defs:
            return False
        if self.od_ret and os.environ.get("L2C_ODECX", "1") == "1" and self.ins[k].operands and \
                self.ins[k].operands[0].type == X.X86_OP_IMM:
            # /Od sets ecx for the call, after the pushes: one set before a jump, or read since, is another
            # statement's value (Spore 00430320, 00518cf0)
            for q in range(k - 1, -1, -1):
                if any(d[0] == q for d in defs) and self.ins[q].mnemonic != "call":         # (any write: `sub ecx, 24` too, 007f9ee0)
                    break
                i = self.ins[q]
                if i.mnemonic.startswith("j") and all(isinstance(d[0], int) and d[0] < q for d in defs):
                    return False
                if i.mnemonic == "mov" and i.op_str.endswith(", ecx") and i.op_str.startswith("dword ptr [ebp"):
                    return False
        if all(d[0] == "entry" for d in defs) and not self.od_ret and os.environ.get("L2C_CALLEEECX", "1") == "1":
            # the caller's own `this`, untouched: an argument only if the callee reads it (its code is in the image)
            op = self.ins[k].operands[0] if self.ins[k].operands else None
            c = self.callee_ecx(op.imm & 0xFFFFFFFF) if op is not None and op.type == X.X86_OP_IMM and \
                (op.imm & 0xFFFFFFFF) != self.va else None
            if c is False and self.this_used:
                self.ecx_dropped = True          # a method may ignore its `this`: the other reading is a variant
            if c is not None:
                return c
        for d in defs:
            if d[0] == "entry":
                if not self.this_used or self.od_ret:
                    return False             # (/Od reloads `this` from its home for every call: an entry ecx is a leftover)
                op = self.ins[k].operands[0] if self.ins[k].operands else None
                if op is not None and op.type == X.X86_OP_MEM and not op.mem.base and not op.mem.index:
                    return False             # `call [import]` with the caller's this left in ecx (InterlockedDecrement)
            elif d[0] == "undef" or self.ins[d[0]].mnemonic == "call" or self.ins[d[0]].mnemonic.startswith("rep"):
                return False                 # (`rep movsd` leaves 0)
            elif self.ins[d[0]].mnemonic == "cpuid" or self.pop_cleans(d[0]):
                return False
            elif self.ins[d[0]].operands and self.ins[d[0]].operands[0].type == X.X86_OP_REG and \
                    self.ins[d[0]].operands[0].size < 4:
                return False                 # (a write of cl or cx alone makes no address)
            elif self.ecx_is_data(d[0], k, esp, top):
                return False
            elif self.od_ret and any(self.ins[q].mnemonic.startswith("j") for q in range(d[0] + 1, k)):
                return False                 # /Od loads `this` right before the call: an ecx from before a jump is a
                #                              leftover (`movzx ecx, [eax+0x44]; test ecx, ecx; je L; call f`: 00537ea0)
            elif self.od_ret and self.ins[d[0]].mnemonic in ("and", "or", "xor", "sub", "shr", "shl", "sar") and \
                    d[0] + 2 < k and self.ins[d[0] + 1].mnemonic.startswith("j"):
                return False                 # `and ecx, 1; je L` (a bit test at /Od): ecx is the test's value, no `this`
        op = self.ins[k].operands[0] if self.ins[k].operands else None
        if not self.od_ret and op is not None and op.type == X.X86_OP_IMM and hasattr(self.img, "insns") and \
                all(isinstance(d[0], int) and any(q != k for q in self.readers((d[0], "ecx"))) for d in defs):
            # `mov ecx, 400h; cmp eax, ecx; ..; call _errno`: read for something else, and nothing the callee calls reads it
            t = op.imm & 0xFFFFFFFF
            import callregs
            if (self.callee_ecx(t) is None or t in self._ecx_deep) and not callregs._entry_read(self.img, t, "ecx"):
                return False
        return True

    def pop_cleans(self, q):
        """Does the `pop ecx` at q only take an argument of the call before it off the stack (`call f; test eax, eax; pop
        ecx`)? No push stands between."""
        if self.ins[q].mnemonic != "pop":
            return False
        for i in reversed(self.ins[max(0, q - 8):q]):
            if i.mnemonic == "call":
                return True
            if i.mnemonic == "push" or i.mnemonic[0] == "j":
                break
        return False

    def room_ecx(self, k):
        """`push esi; mov esi, [esp+8]; push ecx; lea eax, [esp]; ..; ret`: a slot, though a load comes before it. Nothing else
        reads the ecx the function is entered with, and a function that reads arguments on the stack and leaves them to its
        caller gets none in ecx. A slot is given back in front of a ret (`add esp, 8`, `pop ecx`, `mov esp, ebp`); where
        nothing gives it back, a call took it: `push 2; push ecx; mov ecx, edi; call edx; ..; pop esi; ret` (Spore 00e4efb0:
        a static function with registers of its own)."""
        ds = self.reach_defs.get((k, "ecx"), ())
        if self.od_ret or self.max_ret_pop or not ds or any(d[0] != "entry" for d in ds) or self.pushed_this(k) or \
                not any(i.mnemonic == "ret" for i in self.ins) or not hasattr(self.img, "insns"):
            return False
        import callregs
        code = callregs.body(self.img, self.va)[0]
        if code and not callregs._room_back(code):
            return False
        for q in self.readers(("entry", "ecx")):
            i = self.ins[q]
            if q != k and not (i.mnemonic == "call" and (i.operands[0].type != X.X86_OP_IMM or
                                                         self.callee_ecx(i.operands[0].imm & 0xFFFFFFFF) is not True)):
                return False
        return self.callee_reads(self.va)[0] > 0

    def pushed_this(self, k):
        """`push ecx; xor bl, bl; call f; add esp, 4` at the entry: f's one argument, taken off right after the call, not a
        slot (Spore 00f25490)."""
        if self.od_ret or os.environ.get("L2C_ECXARG", "1") != "1" or os.environ.get("L2C_PUSHECX", "1") != "1":
            return False
        q = k + 1
        while q < len(self.ins) and q - k < 8 and self.ins[q].mnemonic != "call":
            i = self.ins[q]
            if i.mnemonic in ("push", "pop", "ret") or i.mnemonic[0] == "j" or "esp" in i.op_str:
                return False
            q += 1
        if q >= len(self.ins) or self.ins[q].mnemonic != "call":
            return False
        for i in self.ins[q + 1:q + 4]:
            if i.mnemonic == "add" and i.op_str == "esp, 4":
                return True
            t = self.ins[q].operands[0]
            if i.mnemonic == "pop" and i.op_str == "ecx" and t.type == X.X86_OP_IMM and self.callee_pop(
                    t.imm & 0xFFFFFFFF) == 0 and self.callee_reads(t.imm & 0xFFFFFFFF) == (4, True):
                return True                         # (`push ecx; call f; pop ecx; ret`, f reads one argument)
            if "esp" in i.op_str or i.mnemonic in ("push", "pop", "ret", "call") or i.mnemonic[0] == "j":
                return False
        return False

    def callers_say(self, k):
        """Does the call at k pass `this` in ecx, by what all the callers in the image do (callees.py)? True / False / None
        (they do not say). A call through a global pointer passes none; nor one whose ecx is the vtable the target was
        loaded through (`mov ecx, [eax]; mov edx, [ecx+K]; push eax; call edx`: a COM method's object is pushed)."""
        if self.od_ret or os.environ.get("L2C_CALLERS", "1") != "1" or os.environ.get("L2C_CALLEEECX", "1") != "1":
            return None
        import callees
        op = self.ins[k].operands[0]
        ds = self.reach_defs.get((k, "ecx"), set())
        if op.type == X.X86_OP_IMM:
            a = op.imm & 0xFFFFFFFF
            v = callees.this_vote(self.img, a) if a != self.va else None
            if v is False:
                # (methods of one class calling each other leave their own `this`: the callee's code decides)
                return None if os.environ.get("L2C_PUSHECX", "1") == "1" and self.callee_ecx(a) and \
                    self.callee_pop(a) else False
            if v and self.callee_ecx(a) is not False and ds and all(
                    d[0] == "entry" or isinstance(d[0], int) and self.ins[d[0]].mnemonic != "call" and not self.pop_cleans(d[0])
                    for d in ds):
                return True
            return None
        a = self.import_slot(k)
        if a is not None:
            n = callees.import_name(self.img, a) or ""
            return None if re.search(r"@@[A-Z][A-D]E", n) else False     # (an imported C++ member is a method)
        if op.type == X.X86_OP_REG:
            d = self.one_def(k, full(self.md.reg_name(op.reg)))
            if isinstance(d, int) and self.ins[d].mnemonic == "mov" and self.ins[d].operands[1].type == X.X86_OP_MEM:
                m = self.ins[d].operands[1].mem
                if m.base and self.md.reg_name(m.base) == "ecx" and not m.index and ds and \
                        self.reach_defs.get((d, "ecx"), set()) == ds:
                    return False
        return None

    def ecx_is_data(self, d, k, esp=None, top=None):
        """Between ecx's def d and the call k (straight-line code), is ecx's value stored or pushed as data
        (`mov ecx, [s+8]; mov [eax+8], ecx; call`: the third dword of a struct argument, not `this`)?
        With the call's esp and the top of its outgoing area known, a store through esp counts only when it lands in
        that area: `lea ecx, [esi+8]; push x; mov [esp+0xc], ecx; call` spills `this` to a local (Spore 0068f0b0)."""
        if not (isinstance(d, int) and d < k) or k - d > 40:
            return False
        below = {}                                       # q -> esp at q, relative to the call's esp (when known)
        if esp is not None and top is not None:
            at = 0
            for q in range(k - 1, d, -1):
                below[q] = at
                i = self.ins[q]
                if i.mnemonic == "push":
                    at += 4
                elif i.mnemonic == "pop":
                    at -= 4
                elif i.mnemonic in ("add", "sub") and i.operands and i.operands[0].type == X.X86_OP_REG and \
                        self.md.reg_name(i.operands[0].reg) == "esp" and i.operands[1].type == X.X86_OP_IMM:
                    at += i.operands[1].imm if i.mnemonic == "sub" else -i.operands[1].imm
                else:
                    continue
                below[q] = at
        for q in range(d + 1, k):
            i = self.ins[q]
            if i.mnemonic.startswith(("j", "ret", "call")):
                return False
            ops = i.operands
            if i.mnemonic == "push" and i.op_str == "ecx" and self.imported(k):
                return True                              # (a library's function: what it is given is on the stack)
            if i.mnemonic == "mov" and len(ops) == 2 and ops[1].type == X.X86_OP_REG and \
                    self.md.reg_name(ops[1].reg) == "ecx" and ops[0].type == X.X86_OP_MEM and ops[0].mem.base:
                b = self.md.reg_name(ops[0].mem.base)
                if b == "esp":
                    if q in below and esp + below[q] + ops[0].mem.disp >= top:
                        continue                         # above the outgoing area: a local, not an argument
                    return True                          # into the outgoing area
                bd = self.reach_defs.get((q, full(b)), set())
                if len(bd) == 1 and next(iter(bd))[0] in self.esp_alias:
                    return True                          # through `mov eax, esp`: a by-value struct's dword
        return False

    # ---- the CFG
    def blocks(self):
        addrs = [i.address for i in self.ins]
        lead = {addrs[0]} | self.resumes
        for k, i in enumerate(self.ins):
            if i.mnemonic.startswith("j") or i.mnemonic == "ret" or k in self.flow_end:
                if k + 1 < len(self.ins):
                    lead.add(addrs[k + 1])
                op = i.operands[0] if i.operands else None
                if op is not None and op.type == X.X86_OP_IMM and self.va <= op.imm < self.va + self.size:
                    lead.add(op.imm)
        for sw in self.switches.values():
            lead.update(t for _v, t in sw["cases"])
            if sw["default"] is not None:
                lead.add(sw["default"])
        idx = {a: k for k, a in enumerate(addrs)}
        starts = sorted(a for a in lead if a in idx)
        bl = []
        for n, s in enumerate(starts):
            e = idx[starts[n + 1]] if n + 1 < len(starts) else len(self.ins)
            bl.append(list(range(idx[s], e)))
        succ = collections.defaultdict(list)
        bstart = {self.ins[b[0]].address: n for n, b in enumerate(bl)}
        for n, b in enumerate(bl):
            last = self.ins[b[-1]]
            m = last.mnemonic
            tgt = last.operands[0].imm if last.operands and last.operands[0].type == X.X86_OP_IMM else None
            if m == "ret" or b[-1] in self.flow_end:
                continue
            if last.address in self.switches:
                sw = self.switches[last.address]
                for t in sorted({t for _v, t in sw["cases"]} | ({sw["default"]} - {None} if sw["ja"] is None else set())):
                    if t in bstart:                    # (the default is reached from the range check, not from here)
                        succ[n].append(bstart[t])
                continue
            if m.startswith("j"):
                if tgt in bstart:
                    succ[n].append(bstart[tgt])
                if m == "jmp":
                    continue
            if n + 1 < len(bl):
                succ[n].append(n + 1)
        self.bl, self.succ, self.bstart = bl, succ, bstart
        return bl

    # ---- reaching definitions -> webs (union-find over definition sites)
    def webs(self):
        """_webs, with what a direct call really does to ecx and edx where code after it reads them: a callee that
        writes neither (link-time code generation: the caller knows) leaves its caller's value there (self.kept); one
        that writes edx returns a pair in edx:eax (self.edx_ret: an __int64 or an 8-byte structure). Reading the
        register as a fresh value would be a variable nothing sets. L2C_CALLREGS=0: off."""
        self.kept, self.edx_ret, self.fast_ptr = {}, set(), set()
        self._webs()
        self.fast_ptr = self.fast_pointers()
        if self.fast_ptr:
            self._webs()
        if os.environ.get("L2C_CALLREGS", "1") != "1":
            return
        if self.od_ret:                                 # /Od: what the callee returns, of the calls whose edx is read
            import callregs
            for k, i in enumerate(self.ins):
                if i.mnemonic == "call" and any(
                        self.ins[x].mnemonic not in ("call", "ret") for x in self.readers((k, "edx"))) and (
                        # (through a pointer: /Od reads no register it did not set, so the callee did)
                        i.operands[0].type != X.X86_OP_IMM or
                        not self.inside(i.operands[0].imm & 0xFFFFFFFF) and
                        callregs.returns64(self.img, i.operands[0].imm & 0xFFFFFFFF)):
                    self.edx_ret.add(k)
            return
        for _pass in range(6):
            found = False
            for k, i in enumerate(self.ins):
                if i.mnemonic != "call":
                    continue
                for r in ("ecx", "edx", "eax"):
                    if r in self.kept.get(k, ()):
                        continue
                    at = self.readers((k, r))
                    takes = any(self.takes_reg(x, r) for x in self._uses.get((k, r), ()))    # (readers leaves a call's ecx out)
                    if not any(self.ins[x].mnemonic not in (("call", "ret", "push") if r == "ecx" else ("call", "ret"))
                               and not self.is_tailjmp(self.ins[x])      # (`push ecx`: room for an argument)
                               for x in at) and not (r == "edx" and self.ret_joins(k)):
                        if (takes or r == "ecx" and any(self.ins[x].mnemonic == "push" for x in at)) and \
                                i.operands[0].type == X.X86_OP_IMM and \
                                self.callee_writes(i.operands[0].imm & 0xFFFFFFFF, r) is False:
                            self.kept.setdefault(k, set()).add(r)      # (`call a; call b`: b's ecx, which a leaves alone)
                            found = True
                        continue
                    wr = True
                    if i.operands[0].type == X.X86_OP_IMM and hasattr(self.img, "insns") and \
                            not self.va <= i.operands[0].imm < self.va + self.size:
                        wr = self.callee_writes(i.operands[0].imm & 0xFFFFFFFF, r)
                    if wr is False:
                        self.kept.setdefault(k, set()).add(r)
                        found = True
                    elif r == "edx" and wr is None and not self.partial and not self.inside(i.operands[0].imm & 0xFFFFFFFF):
                        raise Unsupported("edx is read after a call of %x, whose code does not say whether it changes it" % (
                            i.operands[0].imm & 0xFFFFFFFF))
                    elif r == "edx":
                        self.edx_ret.add(k)
            if not found:
                break
            self._webs()
        self.kept_calls = [k for k in self.kept]          # (the caller goes on with a register the callee leaves alone)
        self.ecx_ret = next((self.ins[k].address for k, i in enumerate(self.ins) if i.mnemonic == "call" and
                             i.operands[0].type == X.X86_OP_IMM and "ecx" not in self.kept.get(k, ()) and
                             not self.dvrm_kind(i.operands[0].imm & 0xFFFFFFFF) and any(
                                 self.ins[x].mnemonic not in ("call", "ret", "push") and not self.is_tailjmp(self.ins[x])
                                 and not self.all_ones(x) and not self.low_ones(x) for x in self.readers((k, "ecx"))) and
                             self.callee_writes(i.operands[0].imm & 0xFFFFFFFF, "ecx") and
                             not self.never_back(i.operands[0].imm & 0xFFFFFFFF)), None)    # (nothing comes back from vector's _Xlen)

    def all_ones(self, k):
        """Is instruction k an `or a, b` of a register b that holds -1 (`or eax, -1; or ecx, eax`: ecx is -1 whatever it
        held before)?"""
        o = self.ins[k].operands
        if self.ins[k].mnemonic != "or" or len(o) != 2 or any(x.type != X.X86_OP_REG or x.size != 4 for x in o):
            return False
        ds = self.reach_defs.get((k, self.md.reg_name(o[1].reg)), ())
        return bool(ds) and all(isinstance(d[0], int) and self.ins[d[0]].mnemonic == "or" and
                                self.ins[d[0]].operands[1].type == X.X86_OP_IMM and
                                self.ins[d[0]].operands[0].size == 4 and
                                self.ins[d[0]].operands[1].imm & 0xFFFFFFFF == 0xFFFFFFFF for d in ds)

    def low_ones(self, k):
        """Is instruction k an `or cl, 0xff` after which nothing reads more of the register than that byte (`or cl, 0xff;
        test ebx, ebx; je L; ..; mov cl, [m]; or cl, [n]; L: movzx edx, cl`: Spore 007011d0)? What the register held
        before is gone then."""
        i, o = self.ins[k], self.ins[k].operands
        if i.mnemonic != "or" or len(o) != 2 or o[0].type != X.X86_OP_REG or o[0].size != 1 or \
                o[1].type != X.X86_OP_IMM or o[1].imm & 0xFF != 0xFF or self.md.reg_name(o[0].reg)[-1] != "l":
            return False
        low, r = o[0].reg, full(self.md.reg_name(o[0].reg))
        todo, seen = [k], {k}
        while todo:
            for x in self.readers((todo.pop(), r)):
                if x in seen:
                    continue
                seen.add(x)
                q = self.ins[x]
                if q.mnemonic in ("call", "ret") or self.is_tailjmp(q) or any(
                        full(self.md.reg_name(g)) == r and g != low for g in q.regs_access()[0]) or any(
                        y.type == X.X86_OP_MEM and r in {full(self.md.reg_name(g)) for g in (y.mem.base, y.mem.index) if g}
                        for y in q.operands):
                    return False
                if low in q.regs_access()[1]:
                    todo.append(x)
        return True

    def takes_reg(self, k, r):
        """Is instruction k a call of (or jump to) a function whose own code reads register r before it sets it?"""
        i = self.ins[k]
        if not (i.mnemonic == "call" or self.is_tailjmp(i)) or i.operands[0].type != X.X86_OP_IMM or \
                not hasattr(self.img, "insns") or self.inside(i.operands[0].imm & 0xFFFFFFFF):
            return False
        import callregs
        return r in callregs.entry_reads(self.img, i.operands[0].imm & 0xFFFFFFFF)

    def fast_pointers(self):
        """The calls and jumps through a pointer that pass edx, so __fastcall: the function sets edx, and nothing on any path
        reads it but the call it reaches (cl leaves no dead code). ecx is the first argument then. What the code reads as
        well (`mov edx, [p]; mov [q], edx; call [f]`) says nothing, unless another call through the same variable does."""
        if self.od_ret or os.environ.get("L2C_FASTPTR", "1") != "1":
            return set()

        def sets(k, r):
            ds = self.reach_defs.get((k, r)) or self.in_defs(k, r)
            return ds if ds and all(isinstance(d[0], int) and self.ins[d[0]].mnemonic not in (
                "call", "cdq", "mul", "imul", "div", "idiv", "pop", "rdtsc", "cpuid") and not self.ins[d[0]].mnemonic.startswith(
                "rep") for d in ds) else set()
        at = [k for k, i in enumerate(self.ins) if (i.mnemonic == "call" or self.is_tailjmp(i)) and
              i.operands[0].type != X.X86_OP_IMM]
        at = [k for k in at if self.pop_of(k) is None or not self.named_import(k)]
        out = {k for k in at if sets(k, "ecx") and sets(k, "edx") and not any(self.readers(d) for d in sets(k, "edx"))}
        slots = {self.import_slot(k) for k in out} - {None}
        return out | {k for k in at if slots and self.import_slot(k) in slots and sets(k, "ecx") and sets(k, "edx") and
                      (k, "edx") not in self.reach_defs}

    def named_import(self, k):
        """Does the call at k go through the import slot of a function with a name of the C or Windows API? None of those
        is a __fastcall."""
        import callees
        a = self.import_slot(k)
        n = callees.import_name(self.img, a) if a is not None else None
        return bool(n) and n[0] not in "?@"

    def in_defs(self, k, r):
        """The definitions of r that reach instruction k, which does not read it"""
        bn = next(n for n, b in enumerate(self.bl) if b[0] <= k <= b[-1])
        for q in range(k - 1, self.bl[bn][0] - 1, -1):
            if r in self.acc[q][1]:
                return {(q, r)}
        return set(self.block_in[bn].get(r, ()))

    def ret_joins(self, k):
        """Is the edx:eax of the call at k one of several values a ret of this function gives back as 8 bytes?"""
        return getattr(self, "ret8", False) and any(
            self.ins[x].mnemonic == "ret" and len(self.reach_defs.get((x, "edx"), ())) > 1 for x in self.readers((k, "edx")))

    def entry_ecx_arg(self, k):
        """Is the `push ecx` at k, before anything wrote ecx, the one argument of the next call? Its `add esp, 4` follows
        that call, and no other instruction of the function gives room back (as a frame's dword has to be)."""
        if os.environ.get("L2C_W2STRUCT", "1") != "1":
            return False
        ins = self.ins
        c = next((q for q in range(k + 1, min(k + 8, len(ins))) if ins[q].mnemonic in ("call", "push", "sub", "ret", "jmp")), None)
        if c is None or ins[c].mnemonic != "call" or c + 1 >= len(ins) or ins[c + 1].mnemonic != "add" or \
                ins[c + 1].op_str != "esp, 4" or any("esp" in i.op_str for i in ins[k + 1:c]):
            return False
        return not any(i.mnemonic == "add" and i.op_str.startswith("esp, ") or
                       i.mnemonic in ("pop", "leave") and i.op_str in ("", "ecx", "eax", "edx") or
                       i.mnemonic == "mov" and i.op_str.startswith("esp, ") for q, i in enumerate(ins) if q != c + 1)

    def empty_callee(self, va):
        """A function that does nothing (`ret`; `xor eax, eax; ret`): a stubbed out call. That it reads no argument does
        not say that it was given none (Spore 00a51cf0's log call)."""
        for n, i in enumerate(self.img.insns(va, 0x10)):
            if i.mnemonic == "ret":
                return True
            if n >= 2 or i.mnemonic not in ("xor", "mov", "or") or "[" in i.op_str or not i.op_str.startswith(("eax, ", "al, ")):
                break
        return False

    def custom_regs(self, va, limit=0x90):
        """Registers among eax, esi, edi, ebx a callee reads before it writes them: arguments of a static function with
        a register convention of its own (cl gives it one when it sees every caller: Spore 00805290, 008b3400)."""
        cache = self.__dict__.setdefault("_custom_regs", {})
        if va in cache:
            return cache[va]
        cache[va] = ()
        if os.environ.get("L2C_CUSTOMREGS", "1") != "1" or not hasattr(self.img, "insns") or \
                self.od_ret or self.inside(va):
            return ()
        got, wrote, saved, n = [], set(), [], 0
        for n, i in enumerate(self.img.insns(va, limit)):
            m, ops = i.mnemonic, i.operands
            if m in ("ret", "jmp", "int3", "xchg"):
                break
            if n == 0 and m == "mov" and i.op_str == "edi, edi":
                return ()                               # a library built to be patched: standard conventions
            if m == "mov" and i.op_str == "ebp, esp":
                continue
            if m in ("mov", "lea") and re.match(r"(e\w\w), (?:\1|(?:dword ptr )?\[\1(?: \+ (?:0x)?0+)?\])$", i.op_str) and (
                    m == "lea" or "[" not in i.op_str):
                continue                                # padding before a loop (`mov edi, edi`, `lea ebx, [ebx]`)
            if m == "push" and ops[0].type == X.X86_OP_REG and i.op_str in ("esi", "edi", "ebx", "ebp"):
                if i.op_str not in wrote and i.op_str not in saved:
                    saved.append(i.op_str)
                    continue
            if m == "pop" and i.op_str in saved:
                wrote.add(i.op_str)
                continue
            rd, wr = i.regs_access()
            rd = {full(self.md.reg_name(x)) for x in rd}
            wr = {full(self.md.reg_name(x)) for x in wr}
            if m in ("xor", "sub", "sbb") and len(ops) == 2 and ops[0].type == ops[1].type == X.X86_OP_REG and \
                    ops[0].reg == ops[1].reg:
                rd = set() if m != "sbb" else {"sbb"}
            if m in ("or", "and") and len(ops) == 2 and ops[1].type == X.X86_OP_IMM and \
                    (ops[1].imm & 0xFFFFFFFF) in (0, 0xFFFFFFFF):
                rd = set()
            for r in ("eax", "esi", "edi", "ebx"):
                if r in rd and r not in wrote and r not in got:
                    got.append(r)
            if m == "call":
                wr |= {"eax", "ecx", "edx"}
            wrote |= wr
        import callregs                                  # (every path, and the calls it makes: not only the first lines)
        true = callregs.entry_reads(self.img, va)
        cache[va] = tuple([r for r in got if r in true] + [r for r in ("eax", "esi", "edi", "ebx")
                                                           if r in true and r not in got])
        return cache[va]

    def callee_writes(self, va, r):
        """Does the function at va change register r (callregs.writes)? None when that is not seen."""
        import callregs
        return None if self.inside(va) else callregs.writes(self.img, va, r)

    def _webs(self):
        parent = {}

        def find(x):
            while parent.setdefault(x, x) != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        acc = [self.regs(i) for i in self.ins]
        if os.environ.get("L2C_ROOMPUSH", "1") == "1":
            # `push ecx; fstp dword ptr [esp]`: room for a float argument, ecx itself is not read (Spore 00a60650: the
            # loop's ecx became the function's `this`)
            for k in range(len(self.ins) - 1):
                if self.ins[k].mnemonic == "push" and self.ins[k].op_str == "ecx" and self.room_push(self.ins, k):
                    acc[k] = (set(acc[k][0]) - {"ecx"}, acc[k][1])
        for k, rs in self.kept.items():
            acc[k] = (acc[k][0], set(acc[k][1]) - rs)
        n = len(self.bl)
        gen = []
        for b in self.bl:
            g = {}
            for k in b:
                for r in acc[k][1]:
                    g[r] = {(k, r)}
            gen.append(g)
        IN = [dict() for _ in range(n)]
        IN[0] = {r: {("entry", r)} for r in GPR + XMM + MMX if r != "esp"}
        OUT = [None] * n
        preds = collections.defaultdict(list)
        for a, ss in self.succ.items():
            for s in ss:
                preds[s].append(a)
        # (a call that throws never comes back: what stands behind it is reached from elsewhere, with the registers of there)
        ends = {bn for bn, b in enumerate(self.bl) if self.ins[b[-1]].mnemonic == "call" and not self.od_ret and
                self.ins[b[-1]].operands[0].type == X.X86_OP_IMM and
                self.throws(self.ins[b[-1]].operands[0].imm & 0xFFFFFFFF)}
        # a jump back to the entry brings the registers it reads there changed (a saved one, only pushed there, is not read)
        first, done = {"eax", "ecx", "edx"}, set()
        for k in self.bl[0] if preds[0] else ():
            first |= set(acc[k][0]) - done if self.ins[k].mnemonic != "push" else set()
            done |= set(acc[k][1])
        todo, queued = list(range(n)), set(range(n))       # blocks whose way in changed, in address order
        while todo:
            bn = heapq.heappop(todo)
            queued.discard(bn)
            inn = {r: {("entry", r)} for r in IN[0]} if bn == 0 else {}
            if bn and self.given and self.ins[self.bl[bn][0]].address in self.resumes:
                inn = {r: {("undef", r)} for r in IN[0]}          # (no register has a value where a handler goes on)
            mine = set(inn)
            for p in preds[bn]:                            # (a set taken over from one way in is shared, not copied)
                for r, ds in (OUT[p] or {}).items():
                    if bn or r in first:
                        if r not in inn:
                            inn[r] = ds
                        elif inn[r] is not ds and not ds <= inn[r]:
                            if r not in mine:
                                inn[r] = set(inn[r])
                                mine.add(r)
                            inn[r] |= ds
            out = {} if bn in ends else {**inn, **gen[bn]}
            IN[bn], old, OUT[bn] = inn, OUT[bn], out
            if out != old:
                for t in self.succ.get(bn, ()):
                    if t not in queued:
                        queued.add(t)
                        heapq.heappush(todo, t)
        self.block_in = IN
        # walk each block: a use joins every definition reaching it
        self.reach = {}                                    # (insn index, reg) -> web root of the value read
        self.reach_defs = {}                               # (insn index, reg) -> every definition reaching it
        for bn, b in enumerate(self.bl):
            cur = {r: set(ds) for r, ds in IN[bn].items()}
            for k in b:
                rd, wr = acc[k]
                for r in sorted(rd):
                    ds = cur.get(r) or {("undef", r)}
                    self.reach_defs[(k, r)] = set(ds)
                    # in address order: the web names (and so the declarations) must not depend on set order
                    ds = sorted(ds, key=lambda d: (d[0] if isinstance(d[0], int) else -1, str(d)))
                    find(ds[0])
                    # a call's (or tail jmp's) ecx read only asks "is this a __thiscall"; when several defs reach it
                    # (entry this, a scratch value, an earlier call's clobber) it must not join their webs
                    # (unless every one is an explicit write that is no call's clobber: `je L; lea ecx, [eax-4];
                    # jmp M; L: xor ecx, ecx; M: call`, a member `this` or 0, Spore 00804f80)
                    explicit = all(isinstance(d[0], int) and self.ins[d[0]].mnemonic in ("lea", "xor", "mov", "add",
                                                                                         "sub") for d in ds)
                    explicit = explicit or r == "ecx" and len(ds) > 1 and all(     # .. or the callee is seen to read it
                        isinstance(d[0], int) and self.ins[d[0]].mnemonic != "call" for d in ds) and \
                        self.ins[k].operands and self.ins[k].operands[0].type == X.X86_OP_IMM and \
                        self.callee_ecx(self.ins[k].operands[0].imm & 0xFFFFFFFF) is True
                    if not (r == "ecx" and len(ds) > 1 and not explicit and (self.ins[k].mnemonic == "call" or
                                                                             self.is_tailjmp(self.ins[k]))):
                        for d in ds[1:]:
                            union(ds[0], d)
                    self.reach[(k, r)] = ds[0]
                for r in sorted(wr):
                    cur[r] = {(k, r)}
                    find((k, r))
        self.find = find
        self.acc = acc
        names, self.webname = {}, {}
        self.entry_webs = set()
        self.entry_web_regs = {}
        entries = collections.defaultdict(list)            # web root -> its values from the entry
        for x in list(parent):
            if x[0] == "entry":
                entries[find(x)].append(x)
        seen_ = {d for ds in self.reach_defs.values() for d in ds}
        for key in list(parent):
            root = find(key)
            if root[1] in XMM and isinstance(root[0], int) and root not in seen_ and self.ins[root[0]].mnemonic == "call":
                continue                                # (a register a call only leaves changed: no variable)
            if root not in names:
                ent = entries.get(root, [])
                if ent and ent[0][1] == "ecx" and any(
                        ent[0] in ds_ and k_[1] == "ecx" and not self.only_part(k_[0], "ecx") and not self.argument_room(k_[0])
                        for k_, ds_ in self.reach_defs.items()):
                    names[root] = "_this"
                elif ent and ent[0][1] == "edx" and any(
                        ent[0] in ds_ and k_[1] == "edx" and not self.only_part(k_[0], "edx") for k_, ds_ in self.reach_defs.items()):
                    names[root] = "_aedx"
                else:
                    names[root] = "t%d" % (1000 + len(names))
                    if len(ent) == 1 and ent[0][1] in XMM and any(
                            k_[1] == ent[0][1] and ent[0] in ds_ and not (
                                self.ins[k_[0]].mnemonic in ("xorps", "xorpd", *simd.SAME0, *simd.SAME1) and simd.same_reg(self.ins[k_[0]]))
                            for k_, ds_ in self.reach_defs.items()):
                        names[root] = "_a" + ent[0][1]
                        self.entry_web_regs[names[root]] = [ent[0][1]]
                    if any(e[1] in ("eax", "ebx", "esi", "edi", "ebp") for e in ent):   # (ebp: an EH funclet
                        #                                    reading its parent's frame, Spore 01211470)
                        self.entry_webs.add(names[root])   # a value in a register no standard convention passes
                        self.entry_web_regs[names[root]] = sorted(e[1] for e in ent)
        self.names = names

    def xmm_of(self, i, n):
        o = i.operands[n] if len(i.operands) > n else None
        if o is None or o.type != X.X86_OP_REG:
            return None
        r = self.md.reg_name(o.reg)
        return r if r.startswith("xmm") else None

    def find_vecs(self):
        """Which xmm webs hold a 4-float vector (`__m128`): what a packed instruction reads or writes, through copies
        and bitwise masks. A splat's and an unpack's inputs alone do not make a web a vector (`movss; shufps x, x, 0`
        is `_mm_set_ps1(f)`, the unpcklps tree `_mm_set_ps`). self.vecs: web names; self.set4: the final unpcklps of a
        `_mm_set_ps` -> its (x, y, z, w) as (instruction, register); self.skip gains the two inner ones."""
        self.vecs, self.set4, self.set4_in = set(), {}, set()
        if os.environ.get("L2C_VEC", "1") != "1" or not any(
                i.mnemonic in PONLY or i.mnemonic in PBIT or i.mnemonic in simd.STRONG or i.mnemonic == "movapd" and
                i.operands[0].type == X.X86_OP_MEM or i.mnemonic in ("movlps", "movhps") or (i.mnemonic in ("movaps", "movups") and any(
                    o.type == X.X86_OP_MEM for o in i.operands)) for i in self.ins):
            return
        rd = lambda k, n: self.var_read(k, self.xmm_of(self.ins[k], n)) if self.xmm_of(self.ins[k], n) else None
        wr = lambda k, n: self.var_written(k, self.xmm_of(self.ins[k], n)) if self.xmm_of(self.ins[k], n) else None
        V, weak, links = self.vecs, [], []
        for k, i in enumerate(self.ins):
            m = i.mnemonic
            x0, x1 = self.xmm_of(i, 0), self.xmm_of(i, 1)
            if m == "shufps" or m in PS2 and m not in PBIT or m in PCMP:
                V.add(wr(k, 0))
                vs = [rd(k, 0)] + ([rd(k, 1)] if x1 else [])
                if m == "unpcklps" or (m == "shufps" and x0 == x1 and i.operands[2].imm == 0):
                    weak.append((k, vs))
                else:
                    V.update(vs)
            elif m in PS1:
                if m in ("sqrtss",):
                    links.append((wr(k, 0), rd(k, 1) if x1 else None))
                else:
                    V.add(wr(k, 0))
                    if x1:
                        V.add(rd(k, 1))
            elif m == "movmskps":
                V.add(rd(k, 1))
            elif m == "movntps":
                V.add(rd(k, 1))
            elif m in ("movlps", "movhps"):
                V.update((wr(k, 0), rd(k, 0)) if x0 else (rd(k, 1),))
            elif m in ("movaps", "movups"):
                if x0 and x1:
                    links.append((wr(k, 0), rd(k, 1)))
                else:
                    V.add(wr(k, 0) if x0 else rd(k, 1))
            elif m in PBIT and not (m == "xorps" and x0 == x1):
                if x1:
                    links += [(wr(k, 0), rd(k, 0)), (wr(k, 0), rd(k, 1))]
                else:
                    links.append((wr(k, 0), rd(k, 0)))
            elif (m in PSS or m in SCMP and m.endswith("ss")) and x0:
                links.append((wr(k, 0), rd(k, 0)))
            elif m in simd.ALL:
                simd.mark(k, i, V, weak, links, rd, wr)
        V.discard(None)

        def close():
            ch = True
            while ch:
                ch = False
                for a, b in links:
                    if a and b and (a in V) != (b in V):
                        V.update((a, b))
                        ch = True
        close()
        # an unpcklps of unpcklps of four scalars: _mm_set_ps
        for k, vs in weak:
            if self.ins[k].mnemonic != "unpcklps" or not self.xmm_of(self.ins[k], 1):
                continue
            ds = [self.reach_defs.get((k, self.xmm_of(self.ins[k], n)), set()) for n in (0, 1)]
            if any(len(d) != 1 for d in ds):
                continue
            q = [next(iter(d))[0] for d in ds]
            if all(isinstance(x, int) and self.ins[x].mnemonic == "unpcklps" for x in q) and q[0] != q[1]:
                ok = all(len(self.readers((x, self.xmm_of(self.ins[x], 0)))) == 1 for x in q)
                blk = next((b for b in self.bl if k in b), [])
                if not ok or any(x not in blk for x in q):
                    continue
                src = [(q[0], 0), (q[1], 0), (q[0], 1), (q[1], 1)]
                names = [rd(x, n) for x, n in src if self.xmm_of(self.ins[x], n)]
                mine = {wr(x, 0) for x in q} | {wr(k, 0)}
                if any(n in V and n not in mine for n in names):
                    continue
                self.set4[k] = src
                self.set4_in.update(q)
        for k, vs in weak:
            if k in self.set4 or k in self.set4_in:
                continue
            i = self.ins[k]
            if i.mnemonic == "shufps":                        # a splat: of a scalar unless the web is a vector anyway
                continue
            # a lone unpack's scalar inputs stay scalars (vread: _mm_set_ss)
        close()
        V.discard(None)
        # a scalar conversion into a vector's register keeps the rest of it: a read of the register (regs), so once more
        low = {i.address for k, i in enumerate(self.ins) if i.mnemonic in simd.LOWWRITE and wr(k, 0) in V}
        if low - getattr(self, "low_writes", set()):
            self.low_writes = low | getattr(self, "low_writes", set())
            self.webs()
            self.find_vecs()

    def vcall(self, k, fn, dst, srcs):
        f = "?__lift_mm_%s@@YAXXZ" % fn
        self.emit(k, "OPCALL", [dst] if dst else [], [f + ":1004"] + srcs, "s0=" + f)

    def vread(self, k, i, n, esp, ebp):
        """Operand n of a packed instruction as a vector."""
        x = self.xmm_of(i, n)
        if x is None:
            return self.opnd(k, i.operands[n], esp, ebp).rsplit(":", 1)[0] + ":e016"
        v = self.var_read(k, x)
        if v in self.vecs:
            if any(d[0] == "entry" for d in self.reach_defs.get((k, x), ())):
                if not simd.unread(self, k, x):
                    raise Unsupported("a vector argument in %s" % x)
                t = self.temp("e016")
                self.vcall(k, "setzero_ps", t, [])
                return t
            return v + ":e016"
        t = self.temp("e016")                                 # a scalar read as a vector
        self.vcall(k, "set_ss", t, [v + ":e004"])
        return t

    def vec(self, k, i, esp, ebp, flags):
        """A packed (or vector-register scalar) SSE instruction as its intrinsic; None when it is plain scalar code."""
        m, ops = i.mnemonic, i.operands
        x0, x1 = self.xmm_of(i, 0), self.xmm_of(i, 1)
        w = self.var_written(k, x0) if x0 else None
        wv = w in self.vecs
        dv = "%s:e016" % w if w else None
        if k in self.set4_in:
            self.set4_src = getattr(self, "set4_src", {})
            for n in (0, 1):                                  # the scalars, as they are here
                o = ops[n]
                self.set4_src[(k, n)] = self.opnd(k, o, esp, ebp).rsplit(":", 1)[0] + ":e004"
            return True
        if k in self.set4:
            a = [self.set4_src[p] for p in self.set4[k]]      # x, z | y, w unpacked twice
            x, y, z, w4 = a[0], a[1], a[2], a[3]
            q0, q1 = [p[0] for p in self.set4[k][:2]]
            # r = unpck(unpck(A0, A1), unpck(B0, B1)) = (A0, B0, A1, B1)
            self.vcall(k, "set_ps", dv, [w4, z, y, x])
            return True
        if m in PCMP or (m in PS2 and m not in PBIT):
            fn = PCMP.get(m) or PS2[m]
            self.vcall(k, fn, dv, [self.vread(k, i, 0, esp, ebp), self.vread(k, i, 1, esp, ebp)])
            return True
        if m in PBIT:
            if not wv:
                return None
            if m == "xorps" and x0 == x1:
                self.vcall(k, "setzero_ps", dv, [])
            else:
                self.vcall(k, PS2[m], dv, [self.vread(k, i, 0, esp, ebp), self.vread(k, i, 1, esp, ebp)])
            return True
        if m == "shufps":
            imm = ops[2].imm & 0xFF
            if x0 == x1 and imm == 0 and self.var_read(k, x0) not in self.vecs:
                self.vcall(k, "set_ps1", dv, ["%s:e004" % self.var_read(k, x0)])
            else:
                self.vcall(k, "shuffle_ps", dv, [self.vread(k, i, 0, esp, ebp), self.vread(k, i, 1, esp, ebp),
                                                 "%d:1004" % imm])
            return True
        if m in PS1 and wv:
            if x1 or m.endswith("ps"):
                src = self.vread(k, i, 1, esp, ebp)
            else:
                src = self.temp("e016")
                self.vcall(k, "set_ss", src, [self.opnd(k, ops[1], esp, ebp)])
            if m.endswith("ss") and x0 != x1 and self.reach_defs.get((k, x0)) and self.var_read(k, x0) in self.vecs:
                low = self.temp("e016")                       # (only the low float is written)
                self.vcall(k, PS1[m], low, [src])
                self.vcall(k, "move_ss", dv, [self.vread(k, i, 0, esp, ebp), low])
                return True
            self.vcall(k, PS1[m], dv, [src])
            return True
        if m == "movntps":
            self.vcall(k, "stream_ps", None, [self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":e004", self.vread(k, i, 1, esp, ebp)])
            return True
        if m == "movmskps":
            self.vcall(k, "movemask_ps", self.dst(k, ops[0], esp, ebp), [self.vread(k, i, 1, esp, ebp)])
            return True
        if m in ("movaps", "movups"):
            if x0 and x1:
                if not wv:
                    return None
                self.emit(k, "OPASSIGN", [dv], [self.vread(k, i, 1, esp, ebp)])
                return True
            mem = self.opnd(k, ops[1 if x0 else 0], esp, ebp).rsplit(":", 1)[0]
            ml = re.match(r"^_l(\d+)$", mem)
            if ml:
                self.aggregates.add((-int(ml.group(1)), 16))
            if m == "movaps":
                self.emit(k, "OPASSIGN", [dv if x0 else mem + ":e016"], [mem + ":e016" if x0 else
                                                                         self.vread(k, i, 1, esp, ebp)])
            elif x0:
                self.vcall(k, "loadu_ps", dv, [mem + ":e004"])
            else:
                self.vcall(k, "storeu_ps", None, [mem + ":e004", self.vread(k, i, 1, esp, ebp)])
            return True
        if not wv:
            return None
        if m in PSS or m in SCMP and m.endswith("ss"):
            if x1:
                src = self.vread(k, i, 1, esp, ebp)
            else:
                src = self.temp("e016")
                self.vcall(k, "load_ss", src, [self.opnd(k, ops[1], esp, ebp)])
            self.vcall(k, PSS.get(m) or "cmp%s_ss" % SCMP[m][0], dv, [self.vread(k, i, 0, esp, ebp), src])
            return True
        if m == "movss":
            zero = k and self.ins[k - 1].mnemonic == "xorps" and self.xmm_of(self.ins[k - 1], 0) == x0 == \
                self.xmm_of(self.ins[k - 1], 1)
            if x1 and not zero and self.reach_defs.get((k, x0)) and self.var_read(k, x0) in self.vecs:
                self.vcall(k, "move_ss", dv, [self.vread(k, i, 0, esp, ebp), self.vread(k, i, 1, esp, ebp)])
            elif x1 and self.var_read(k, x1) in self.vecs and (zero or self.reach_defs.get((k, x0)) and not any(
                    d[0] == "entry" for d in self.reach_defs[(k, x0)])):      # over a scalar or 0: the low float alone
                self.vcall(k, "set_ss", dv, [self.opnd(k, ops[1], esp, ebp)])
            elif x1 and self.var_read(k, x1) in self.vecs:
                self.emit(k, "OPASSIGN", [dv], [self.vread(k, i, 1, esp, ebp)])
            else:
                self.vcall(k, "load_ss" if not x1 else "set_ss", dv, [self.opnd(k, ops[1], esp, ebp)])
            return True
        if m in ("cvtsi2ss",):
            t = self.temp("e004")
            self.emit(k, "OPASSIGN", [t], [self.opnd(k, ops[1], esp, ebp)])
            self.vcall(k, "set_ss", dv, [t])
            return True
        raise Unsupported("sse %s into a vector" % m)

    def var_read(self, k, r):
        root = self.find(self.reach.get((k, r), ("undef", r)))
        return self.names.get(root, "_u_" + r)

    def var_written(self, k, r):
        return self.names.get(self.find((k, r)), "_w_%s" % r)

    # ---- stack and operands
    def ecx_first(self, k):
        """A virtual call whose `this` is loaded before the vtable pointer from the same memory (`mov ecx, [M];
        mov eax, [M]; mov edx, [eax]; call [edx+D]`): cl /Od's order for a call made inside an inline method of an
        object whose first member is the pointer (a smart pointer's AddRef / Release: Spore 004e5960), where a
        plain `p->f()` loads the vtable first."""
        i = self.ins[k]
        if not i.op_str or i.operands[0].type == X.X86_OP_IMM:
            return False
        t = ["%s %s" % (q.mnemonic, q.op_str) for q in self.ins[max(0, k - 8):k]]
        ie = iv = None
        for n, x in enumerate(t):
            me = re.match(r"mov ecx, (dword ptr \[[^\]]+\])$", x)
            if me:
                ie, mem = n, me.group(1)                 # the last load of ecx before the vtable's
            elif ie is not None:
                mv = re.match(r"mov (e[abds][xi]), (dword ptr \[[^\]]+\])$", x)
                if mv and mv.group(2) == mem and mv.group(1) != "ecx":
                    iv = n
                    break
        return ie is not None and iv is not None

    def nested_inplace(self, k, ebp):
        """/Od `sub esp, N; mov [ebp-A], esp` followed by an inline copy constructor whose member at +K has its own
        inline copy constructor (Spore 005240e0 / 00524150): the outer members' dword copies from [ebp+S+i], then
        `lea r, [ebp+S+K]; mov [ebp-B], r` (the member's source, a reference temporary), `mov r, [ebp-A];
        add r, K; mov [ebp-C], r` (the member's this), then its members copied [ebp-B]+o -> [ebp-C]+o (fld / fstp
        a float, mov a dword). -> (end index, frame offset of the source S, signature `ii_ff`, (A, B, C)) or None."""
        ins = self.ins
        if k < 1 or ins[k - 1].mnemonic != "sub":
            return None
        try:
            n = int(ins[k - 1].op_str.split(",")[1], 0)
        except ValueError:
            return None
        t = ["%s %s" % (i.mnemonic, i.op_str) for i in ins]
        ma = re.match(r"mov dword ptr \[ebp - (0x\w+|\d+)\], esp$", t[k])
        if not ma:
            return None
        A = ma.group(1)
        D = lambda x: -int(x, 0)
        frm = lambda sgn, v: (1 if sgn == "+" else -1) * int(v, 0)
        q = k + 1
        outer = []                           # (offset in the object, frame offset of its source)
        S = None
        while q + 2 < len(t):
            m0 = re.match(r"mov (\w+), dword ptr \[ebp - %s\]$" % A, t[q])
            m1 = re.match(r"mov (\w+), dword ptr \[ebp ([+-]) (0x\w+|\d+)\]$", t[q + 1])
            if not (m0 and m1):
                break
            m2 = re.match(r"mov dword ptr \[%s(?: \+ (0x\w+|\d+))?\], %s$" % (m0.group(1), m1.group(1)), t[q + 2])
            if not m2:
                break
            o = int(m2.group(1), 0) if m2.group(1) else 0
            src = frm(m1.group(2), m1.group(3))
            if S is None:
                S = src - o
            if src - o != S or o != 4 * len(outer):
                return None
            outer.append(o)
            q += 3
        if not outer or q + 4 >= len(t):
            return None
        K = 4 * len(outer)
        ml = re.match(r"lea (\w+), \[ebp ([+-]) (0x\w+|\d+)\]$", t[q])
        mb = ml and re.match(r"mov dword ptr \[ebp - (0x\w+|\d+)\], %s$" % ml.group(1), t[q + 1])
        if not (ml and mb) or frm(ml.group(2), ml.group(3)) != S + K:
            return None
        B = mb.group(1)
        mr = re.match(r"mov (\w+), dword ptr \[ebp - %s\]$" % A, t[q + 2])
        mk = mr and re.match(r"add %s, (0x\w+|\d+)$" % mr.group(1), t[q + 3])
        mc = mk and re.match(r"mov dword ptr \[ebp - (0x\w+|\d+)\], %s$" % mr.group(1), t[q + 4])
        if not (mc and int(mk.group(1), 0) == K):
            return None
        C = mc.group(1)
        q += 5
        inner = ""
        while q + 3 < len(t):
            md = re.match(r"mov (\w+), dword ptr \[ebp - %s\]$" % C, t[q])
            ms = re.match(r"mov (\w+), dword ptr \[ebp - %s\]$" % B, t[q + 1])
            if not (md and ms):
                break
            o = 4 * len(inner)
            sm = r"\[%s%s\]" % (ms.group(1), (r" \+ %s" % (hex(o) if o >= 10 else str(o))) if o else "")
            dm = r"\[%s%s\]" % (md.group(1), (r" \+ %s" % (hex(o) if o >= 10 else str(o))) if o else "")
            if re.match(r"fld dword ptr %s$" % sm, t[q + 2]) and re.match(r"fstp dword ptr %s$" % dm, t[q + 3]):
                inner += "f"
            else:
                mv = re.match(r"mov (\w+), dword ptr %s$" % sm, t[q + 2])
                if not (mv and re.match(r"mov dword ptr %s, %s$" % (dm, mv.group(1)), t[q + 3])):
                    return None
                inner += "i"
            q += 4
        if not inner or K + 4 * len(inner) != n:
            return None
        return q, ebp + S, "i" * len(outer) + "_" + inner, (D(A), D(B), D(C))

    def frame_name(self, off, ty):
        if off >= 4:
            self.args_read.add(off)
            if off in getattr(self, "fpu_par", ()):         # its home is still the caller's value (fpu_enter)
                self.fpu_back.setdefault(None, {})[off] = 1
            # the first use's type, except that a float read wins over an integer copy of the same size (pushed
            # on to a callee first, `fadd [esp+x]` after: the argument is a float, M&B 0048e5d0)
            if self.arg_types.get(off) == "1004" and ty == F4:
                self.arg_types[off] = ty
            self.arg_types.setdefault(off, ty)
            return "_a%d:%s" % (off, ty)
        if ty in ("1008", "2008"):
            self.aggregates.add((off, 8))                # an __int64 slot: its two dwords are one object
        return "_l%d:%s" % (-off, ty)

    def switch_const(self, k):
        """`cmp r, K; jg / jl` (a switch's split, a signed range test) and `sub r, K; je` (a switch's chain): K is a
        number, also where a guessed mask (an image without .reloc) takes it for an address; with it every K of the
        same run of compares of r."""
        def run(q):
            i = self.ins[q]
            return i.mnemonic in ("cmp", "sub") and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_REG and \
                i.operands[1].type == X.X86_OP_IMM
        if not run(k) or os.environ.get("L2C_SWCONST", "1") != "1":
            return False
        jn = next((self.ins[p] for p in range(k + 1, min(k + 3, len(self.ins))) if self.ins[p].mnemonic[0] == "j"), None)
        if jn is not None and jn.operands and jn.operands[0].type == X.X86_OP_IMM and \
                jn.operands[0].imm <= self.ins[k].address and os.environ.get("L2C_SWCONSTBACK", "1") == "1":
            return False                              # a loop's test (`cmp esi, &a[n]; jl top`): a switch splits forward
        r = self.ins[k].operands[0].reg
        for step in (1, -1):
            q = k
            for _ in range(24):
                if 0 <= q < len(self.ins) and run(q) and self.ins[q].operands[0].reg == r:
                    j = next((self.ins[p].mnemonic for p in range(q + 1, min(q + 3, len(self.ins)))
                              if self.ins[p].mnemonic[0] == "j"), "")
                    if self.ins[q].mnemonic == "sub" and j in ("je", "jne") or \
                            self.ins[q].mnemonic == "cmp" and j in ("jg", "jl", "jge", "jle"):
                        return True
                elif not (0 <= q < len(self.ins)) or self.ins[q].mnemonic not in (
                        "je", "jne", "jg", "ja", "jmp", "mov", "push"):
                    break
                q += step
        return False

    def opnd(self, k, op, esp, ebp):
        """An operand token of instruction k (esp: the delta from the entry before k; ebp: its delta when set)."""
        i = self.ins[k]
        if op.type == X.X86_OP_REG:
            n = self.md.reg_name(op.reg)
            if n.startswith("xmm"):
                v_ = self.var_read(k, n)
                if v_ in getattr(self, "vecs", ()):           # a vector's low float
                    sd = simd.scalar_ty(i) == "e008"
                    t = self.temp("e008" if sd else "e004")
                    self.vcall(k, "cvtsd_f64" if sd else "cvtss_f32", t, [v_ + (":e010" if sd else ":e016")])
                    return t
                return "%s:%s" % (v_, self.sse_ty(i))
            if n in ("ah", "bh", "ch", "dh") and os.environ.get("L2C_HIBYTE", "1") == "1":
                t = self.temp("1004")                        # bits 8 to 15 of the register, not its low byte
                self.emit(k, "shr", [t], ["%s:2004" % self.var_read(k, full(n)), "8:1004"])
                return "%s:2001" % t.rsplit(":", 1)[0]
            return "%s:%s" % (self.var_read(k, full(n)), "1004" if op.size == 4 else MTY.get(op.size, "1004"))
        if op.type == X.X86_OP_IMM:
            v = op.imm & 0xFFFFFFFF
            off = i.address + i.size - 4 - self.va
            if op.size == 4 and getattr(i, "imm_size", 4) == 4 and i.mnemonic != "imul" and \
                    not (self.mask is not None and number_imm(i.mnemonic, v, code_end(self.img))) and \
                    (self.masked(off) if self.mask is not None else self.img.reloc_at(i.address + i.size - 4)) and \
                    not (self.mask is not None and self.switch_const(k)):
                # (imul's immediate is a multiplier: 0x1010101 splats a byte; a mask guessed for an image without
                # .reloc can cover it, Spore 011ea8d0)
                return "?ga_%08x@@3HA:1004" % v                        # an address constant: &global
            v = v - (1 << 32) if v & 0x80000000 else v
            return "%d:1004" % v
        m = op.mem
        ty = MTY.get(op.size, "1004")
        if i.mnemonic.startswith("f") and not i.mnemonic.startswith(("fi", "fnst", "fst" + "sw")):
            ty = F8 if op.size == 8 else F4
        elif self.is_sse(i) and i.mnemonic not in ("cvtsi2ss", "cvtsi2sd"):
            ty = "e008" if op.size == 8 or i.mnemonic in ("comisd", "ucomisd") else "e004"
        base = self.md.reg_name(m.base) if m.base else None
        idx = self.md.reg_name(m.index) if m.index else None
        if m.segment == X.X86_REG_FS:
            raise Unsupported("fs: segment (EH frame / TLS)")
        if base and not idx and self.tls_base:
            ds = self.reach_defs.get((k, full(base)), set())
            if ds and all(d[0] in self.tls_base for d in ds):
                return "?gt_%x@@3HA:%s" % (m.disp & 0xFFFFFFFF, ty)    # a __declspec(thread) variable
        if base and base not in ("esp", "ebp") and not idx:
            ds = self.reach_defs.get((k, full(base)), set())
            if len(ds) == 1:
                d = next(iter(ds))[0]
                if isinstance(d, int) and d in self.esp_alias:
                    self.alias_written.add(self.esp_alias[d] + m.disp)
                    at_ = self.esp_alias[d] + m.disp
                    if not self.od_ret and not self.strict and self.out_top is not None and at_ == self.out_top and \
                            self.esp_alias[d] < at_ and i.mnemonic == "mov" and op is i.operands[0] and \
                            os.environ.get("L2C_BVSTALE", os.environ.get("L2C_PUSHECX", "1")) == "1" and (self.pending_below(k, at_) or 0) >= 4:
                        self.out_top = at_ + 4    # an object over the words an earlier call's uncleaned arguments
                        #                           left (`push ecx; mov eax, esp; mov [eax+4], x`: Spore 00e6f5b0)
                    if d in self.inplace_alias and k > d:
                        self.inplace_written.setdefault(self.esp_alias[d] + m.disp, (len(self.inplace_written), ty))
                    return self.frame_name(self.esp_alias[d] + m.disp, ty)   # `mov eax, esp; mov [eax+4], x`
        if base == "esp" and not idx:
            return self.frame_name(esp + m.disp, ty)
        if base == "ebp" and not idx and ebp is not None:
            return self.frame_name(ebp + m.disp, ty)
        if not base and not idx:
            return "?g_%08x@@3HA:%s" % (m.disp & 0xFFFFFFFF, ty)          # a named global, read as an operand
        if idx and (base == "esp" or (base == "ebp" and ebp is not None)):
            # a local array indexed by a register (`mov eax, [esp + esi*4 + 0xc]`, M&B 00403ab0): the slot's
            # address, then the index; the slots from there to the frame's top are one object (cl keeps their
            # layout only for an array)
            o = (esp if base == "esp" else ebp) + m.disp
            if o >= 0 and os.environ.get("L2C_ARGINDEX", "1") != "1":
                raise Unsupported("an indexed argument")
            t = self.temp()
            # an argument indexed by a register (`mov edx, [ebp + ecx*4 + 8]`): `(&a8)[i]` [M: probe, 15.00 /Od:
            # cl folds the address of the slot and the index into one operand]; a local array is sized later
            self.emit(k, "OPASSIGN", [t], [self.frame_name(o, "1004")], "s0=&")
            if o < 0:
                self.indexed.setdefault(o, m.scale)    # sized after the walk (size_indexed)
            return "[%s+%s:1004%s]:%s" % (t, self.var_read(k, full(idx)), "*%d" % m.scale if m.scale > 1 else "", ty)
        terms = []
        if base:
            terms.append("%s:1004" % self.var_read(k, full(base)))
        if idx:
            terms.append("%s:1004%s" % (self.var_read(k, full(idx)), "*%d" % m.scale if m.scale > 1 else ""))
        if m.disp:
            v = m.disp & 0xFFFFFFFF
            off = i.address + getattr(i, "disp_offset", 0) - self.va
            if self.disp_reloc(i):
                b = min((x for x in self.disp_relocs() if v - 12 <= x <= v), default=v)
                terms.append("?ga_%08x@@3HA:1004" % b)              # a global array's address: `[eax*4 + table]`
                if v != b:                                          # the same table's next field (`[edx*8 + T]`,
                    terms.append("%d" % (v - b))                    # `[edx*8 + T+4]`): one base, as in the source
            else:
                terms.append("%d" % m.disp)
        return "[%s]:%s" % ("+".join(terms) or "0", ty)

    def is_sse(self, i):
        m = i.mnemonic
        if m in ("movsd", "cmpsd") and all(o.type == X.X86_OP_MEM for o in i.operands[:2]):
            return False                               # the string instructions of the same names
        return m in SSE_OPS or m in SSE_MOVES or m in ("comiss", "ucomiss", "comisd", "ucomisd", "xorps", "xorpd",
                                                       "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2sd",
                                                       "cvtsd2ss", "cvtss2si", "maxss", "minss") or \
            m in PONLY or m in PBIT or m in PS1 or m in XSSE or m in SCMP or m in simd.ALL or (m in ("movmskps",))

    def sse_ty(self, i):
        m = i.mnemonic
        return "e008" if m.endswith(("sd", "pd")) or m in ("cvtsi2sd", "cvtss2sd") else "e004"

    def dst(self, k, op, esp, ebp):
        if op.type == X.X86_OP_REG:
            n = self.md.reg_name(op.reg)
            if n.startswith("xmm"):
                return "%s:%s" % (self.var_written(k, n), self.sse_ty(self.ins[k]))
            if op.size < 4:
                return self.part_dst(k, full(n), MTY.get(op.size, "1004"))
            return "%s:1004" % self.var_written(k, full(n))
        return self.opnd(k, op, esp, ebp)

    def temp(self, ty="1004"):
        self.ntemp += 1
        if self.ntemp == 1000:                                  # (t1000 and up are the webs' names)
            self.ntemp += 1 + max([int(n[1:]) - 1000 for n in self.names.values() if re.fullmatch(r"t\d{4,}", n)] or [0])
        return "t%d:%s" % (self.ntemp, ty)

    def x87_pin(self, k, op, dsts, srcs):
        """An x87 load is read where its value is used; what the instruction about to be emitted changes of it (its
        pointer stepped, its memory stored to, a call made) pins it in a temporary first (Spore 00cd6760)."""
        how = os.environ.get("L2C_X87PIN", "3")
        live = [x for bit, w in ((1, self.fcmp), (2, self.fax), (4, self.ftest if self.ftest and self.tested(k) else None)) if w and self.xlive[k] & bit for x in w]
        if how == "0" or not (self.fpu or live) or getattr(self, "pinning", False):
            return
        top = self.fpu[-1] if self.fpu and op == "OPASSIGN" and self.fpu[-1] in srcs else None
        for x in dict.fromkeys(self.fpu + live):
            if x is top and x not in live or not re.match(r"^(\[|_[al]\d|\?g_)", x):
                continue
            base, ty = x.rsplit(":", 1)
            used = set(re.findall(r"\b(t\d+|_\w+):", base)) | ({base} if base[0] in "_?" else set())
            hit = False
            for d in dsts:
                n = d.rsplit(":", 1)[0]
                if n in used:
                    hit = True
                elif n.startswith("[") and base.startswith("[") and how in ("2", "3"):
                    ma, mb = (re.match(r"^\[(\w+):1004(?:\+(-?\d+))?\]$", q) for q in (n, base))
                    if ma and mb and ma.group(1) == mb.group(1):
                        o, q = int(ma.group(2) or 0), int(mb.group(2) or 0)
                        hit |= o < q + int(ty[-1]) and q < o + int(d[-1])
                    else:
                        hit |= how == "3" or d.rsplit(":", 1)[1][:1] in "45"      # (3: any two pointers may meet)
                elif how == "3" and (n[0] == "[" and base[0] in "_?" or n[0] == "?" and base[0] == "["):
                    hit |= self.writable(base) if base[0] == "?" else base[0] != "_" or bool(self.frame_addr)    # a pointer and a global, or a local it may name
            if op == "OPCALL" and not srcs[0].startswith("?__lift"):
                # a callee may write what a pointer, a global or a frame slot whose address was taken holds
                hit |= base[0] == "[" or base[0] == "_" and bool(self.frame_addr) or base[0] == "?" and self.writable(base)
            if hit:
                t = self.temp(ty)
                self.pinning = True
                try:
                    self.emit(k, "OPASSIGN", [t], [x])
                finally:
                    self.pinning = False
                self.fpu = [t if y == x and q != len(self.fpu) - 1 or y == x and top is None else y
                            for q, y in enumerate(self.fpu)]
                self.fcmp, self.fax, self.ftest = (w and tuple(t if y == x else y for y in w)
                                                   for w in (self.fcmp, self.fax, self.ftest))

    def writable(self, name):
        """Is the global ?g_ADDRESS@.. in a section code may write?"""
        m = re.match(r"^\?g_([0-9a-f]{8})", name)
        pe = getattr(self.img, "pe", None)
        if not m or pe is None:
            return True
        rva = int(m[1], 16) - pe.OPTIONAL_HEADER.ImageBase
        return any(x.VirtualAddress <= rva < x.VirtualAddress + max(x.Misc_VirtualSize, x.SizeOfRawData) and
                   x.Characteristics & 0x80000000 for x in pe.sections)

    def emit(self, k, op, dsts, srcs, notes=""):
        self.x87_pin(k, op, dsts, srcs)
        a = self.ins[k].address
        self.hold_args(a, dsts)
        if op == "OPASSIGN" and "s0=&" in notes and len(dsts) == 1 and srcs:
            mf = re.match(r"^_l(\d+):", srcs[0])            # `lea esi, [esp+8]`: esi holds a frame address
            if mf:
                self.frame_addr[dsts[0].rsplit(":", 1)[0]] = -int(mf.group(1))
        if op == "OPASSIGN" and len(dsts) == 1 and len(srcs) == 1:
            ml = re.match(r"^\[([\w]+):1004(?:\+(-?\d+))?\]:1004$", srcs[0])
            dn = dsts[0].rsplit(":", 1)[0]
            if ml and re.match(r"^t\d+$", dn):
                self.load_src[dn] = (ml.group(1), int(ml.group(2) or 0))
            elif re.match(r"^_[al]\d+:1004$", srcs[0]) and re.match(r"^t\d+$", dn) and not notes and \
                    os.environ.get("L2C_BVFRAME", "1") == "1":       # a dword of a parameter / a local
                f_ = srcs[0].rsplit(":", 1)[0]
                self.load_src[dn] = ("&" + f_[1], int(f_[2:]) * (1 if f_[1] == "a" else -1))
            elif re.match(r"^t\d+$", dn):
                self.load_src.pop(dn, None)
        if srcs and any(t.startswith("[") for t in list(dsts) + list(srcs)):
            # real IL lists the address registers of every memory operand (both sides, once per occurrence) after
            # the sources, and il2c strips exactly those from the end. lift2il lists none, so a last source that
            # is itself one of them (`mov [eax], eax`, `and byte [eax], al`: al is eax's web) would be stripped:
            # then list them all, as real IL does
            inner = []
            for t in list(dsts) + list(srcs):
                if t.startswith("["):
                    inner += re.findall(r"([A-Za-z_?$@][\w?$@]*):[0-9a-f]+", t.split("]")[0])
            if srcs[-1].rsplit(":", 1)[0] in inner:
                srcs = list(srcs) + ["%s:1004" % n for n in inner]
        if self.out_args:                       # a pending argument slot read back: it was a local after all
            for t in list(srcs) + [x for x in dsts if x.startswith("[")]:
                for mm in re.finditer(r"_l(\d+):", t):
                    o = -int(mm.group(1))
                    if o in self.out_args and (self.out_args[o][0].startswith("_l%d:" % -o) or
                                               any(lo_ <= o < hi_ for lo_, hi_, _a in self.regions)):
                        pass                            # (held there already: flush_args)
                    elif o in self.out_args:
                        tok, _n = self.out_args.pop(o)
                        self.lines.append("I %x OPASSIGN 0 0 | %s <- %s" % (a, "_l%d:%s" % (-o, tok.rsplit(":", 1)[1]),
                                                                          tok))
        if op == "OPASSIGN" and dsts and srcs:         # constants by name (a state stored through a register)
            dn = dsts[0].rsplit(":", 1)[0]
            mc = re.match(r"^(-?\d+):", srcs[0])
            prev = self.consts.get(dn, "unset")
            val = int(mc.group(1)) if mc else self.consts.get(srcs[0].rsplit(":", 1)[0]) if \
                re.match(r"^t\d+:", srcs[0]) else None
            self.consts[dn] = val if prev in ("unset", val) else None
        elif dsts:
            for d_ in dsts:
                self.consts[d_.rsplit(":", 1)[0]] = None
        if self.eh and op == "OPASSIGN" and dsts and srcs and re.match(r"^_l%d:" % -self.eh["state"], dsts[0]):
            mc = re.match(r"^(-?\d+):", srcs[0])
            v = int(mc.group(1)) if mc else self.consts.get(srcs[0].rsplit(":", 1)[0])
            if v is None and self.ins[k].mnemonic == "mov":
                v = self.const_of(k, self.ins[k].operands[1])   # one definition, whatever else the web holds
                v = v - (1 << 32) if v is not None and v & 0x80000000 else v
            if v is None:                              # one of several (`try` in both arms of an if, one store)
                self.lines.append("I %x OPEHSTATE 0 0 | <- %s" % (a, srcs[0]))
                return
            v = {0xff: -1, 0xffff: -1}.get(v, v) if dsts[0].endswith((":2001", ":2002")) else v
            self.lines.append("I %x OPEHSTATE 0 0 | <- %d:1004" % (a, v))
            return
        if self.eh and op == "OPASSIGN" and dsts and srcs:
            m = re.match(r"^_l(\d+):", dsts[0])
            here = [st["kind"] for st in self.eh["states"] if m and st.get("off") == -int(m.group(1))]
            if here and "local" not in here and any(x in ("slot", "delete", "pdelete") for x in here):
                self.eh_slot_vals.setdefault(-int(m.group(1)), []).append(srcs[0])
                self.lines.append("I %x OPASSIGN 0 0 | %s <- %s ; %seh=home" % (a, dsts[0], srcs[0], notes and notes + " "))
                return
            ma = re.match(r"^_a(\d+):", dsts[0])
            if ma and any(st.get("off2") == int(ma.group(1)) or (st["kind"] == "pdelete" and st["off"] == int(
                    ma.group(1)) and srcs[0].startswith("t")) for st in self.eh["states"]):
                self.lines.append("I %x OPASSIGN 0 0 | %s <- %s ; %seh=home" % (a, dsts[0], srcs[0], notes and notes + " "))
                return                                # the placement address saved for the funclet
        if self.strict and op == "OPASSIGN" and self.dead_top is not None and dsts and srcs:
            m = re.match(r"^_l(\d+):([0-9a-f]+)$", dsts[0])
            if m and -int(m.group(1)) < self.dead_top and "s0=&" not in notes:
                # the slots an uncleaned cdecl call's arguments were in, written again: the next call's
                # (`sub esp, 8; fstp [esp]; call f; fld x; fstp [esp]; call f; add esp, 8`)
                self.out_top = max(self.out_top, self.dead_top) if self.out_top is not None else self.dead_top
        elif op == "OPASSIGN" and self.dead0 is not None and dsts and "s0=&" not in notes:
            m = re.match(r"^_l(\d+):", dsts[0])
            if m and self.at.get(k, (0,))[0] <= -int(m.group(1)) < min(self.dead0, max(self.took_known.values(), default=-1 << 31)):
                self.out_top = max(self.out_top, self.dead0) if self.out_top is not None else self.dead0      # (found the walk before)
            elif m and self.at.get(k, (0,))[0] <= -int(m.group(1)) < self.dead0:
                self.flow_bad.append("an uncleaned call's argument slot written again at %x" % self.ins[k].address)
                self.dead0 = None                         # (the plain walk makes it a local: the strict ones know)
        if op == "OPASSIGN" and self.out_top is not None and dsts and srcs:
            m = re.match(r"^_l(\d+):([0-9a-f]+)$", dsts[0])
            if m and any(lo_ <= -int(m.group(1)) < hi_ for lo_, hi_, _a in self.regions):
                pass                                   # a by-value object's bytes (strict 3)
            elif m and -int(m.group(1)) < self.out_top:   # a store below where argument setup began: an argument
                ty = m.group(2)
                v = srcs[0]
                if ty in (F4, F8) and v.rsplit(":", 1)[-1] in (F4, F8) and v.rsplit(":", 1)[-1] != ty:
                    t = "%s:%s" % (self.temp(ty).rsplit(":", 1)[0], ty)   # `fstp dword [esp]` of an x87 value:
                    self.lines.append("I %x OPASSIGN 0 0 | %s <- %s" % (a, t, v))   # the argument is a float
                    v = t
                if -int(m.group(1)) in self.kept_out and not self.strict:
                    if -int(m.group(1)) in self.out_args and self.kept_by is not None:
                        # no call has had it: the call that seemed to leave it was given it (checked walks again)
                        self.took[self.kept_by] = max(4 - int(m.group(1)), self.took.get(self.kept_by, -1 << 31))
                    self.flow_bad.append("an uncleaned call's argument slot written again at %x" % self.ins[k].address)
                self.out_args[-int(m.group(1))] = (v, 8 if ty in ("1008", F8, "e008") else 4)
                self.narrow_out[-int(m.group(1))] = ty if ty in ("2001", "2002") else None
                return
        self.lines.append("I %x %s 0 0 | %s <- %s%s" % (a, op, " ".join(dsts), " ".join(srcs),
                                                        (" ; " + notes) if notes else ""))

    def hold_args(self, a, dsts):
        """`push eax; mov eax, ecx; ..; call f`, `push [p]; mov [p], 9; ..; call f`: an argument pushed from a register or
        from memory that is written again before the call goes along with the value it had at the push."""
        for d in dsts if self.out_args and not self.od_ret else ():
            for o, (tok, n) in list(self.out_args.items()):
                if o not in self.bv_block and tok not in self.room_toks and (overwrites(d, tok) or frame_overlap(d, tok, o)):
                    t = self.temp(tok.rsplit(":", 1)[1])
                    self.lines.append("I %x OPASSIGN 0 0 | %s <- %s" % (a, t, tok))
                    self.out_args[o] = (t, n)

    # ---- the driver
    def push_run(self, k):
        """The pushes of the block up to the one at k, last first, with nothing else that moves esp between."""
        out = []
        b0 = next(b[0] for b in self.bl if b[0] <= k <= b[-1])
        while k >= b0 and k not in self.pro:
            i = self.ins[k]
            if i.mnemonic == "push":
                out.append(k)
            elif i.mnemonic in ("call", "pop") or i.op_str.startswith("esp"):
                break
            k -= 1
        return out

    def phi_pushes(self):
        """Pushes of two arms for one argument: a push right before `jmp L` and one right before L (`push a; jmp L;
        K: push b; L: push c; call f` is f(c, x ? a : b)). -> {index: [the temporary both write]}"""
        out = {}
        if os.environ.get("L2C_ARGEDGES", "1") != "1" or self.od_ret or self.partial:
            return out
        at = {i.address: k for k, i in enumerate(self.ins)}
        ways = {}                                        # where a jump goes -> the last instruction of each way there
        for k, i in enumerate(self.ins):
            if i.mnemonic == "jmp" and i.operands and i.operands[0].type == X.X86_OP_IMM and k and at.get(i.operands[0].imm, k) != k:
                ways.setdefault(at[i.operands[0].imm], []).append(k - 1)
        for q, ks in ways.items():
            falls = [q - 1] if q and self.ins[q - 1].mnemonic not in ("jmp", "ret", "int3") else []
            if len(ks) + len(falls) < 2:
                continue
            first = (falls or ks)[0]
            for k in ks if falls else ks[1:]:
                # (a jump back too: the later cases of a switch push their own argument and join the first one's call,
                # Spore 00cfa990, where every case got the first one's)
                if k > q and os.environ.get("L2C_ARGBACK", "1") != "1":
                    continue
                # the pushes in front of the join, last first (what stands between them moves no esp): the two of a pair
                # make one slot. They differ (`push 0; push edi; jmp L` / `push 1; push edi; L:`, Spore 00e84c80), or the
                # register pushed does by the time of the call (`push eax; mov eax, ecx; jmp L` / `push ecx; L:`)
                for n, (x, y) in enumerate(zip(self.push_run(k), self.push_run(first))):
                    if any(self.ins[z].op_str == "ecx" and self.room_push(self.ins, z) for z in (x, y)):
                        continue                         # (room: what is stored in it is the argument)
                    if n == 0 or self.ins[x].op_str != self.ins[y].op_str or any(
                            self.reach_defs.get((x, r)) != self.reach_defs.get((y, r)) for r in self.regs(self.ins[x])[0]) \
                            or "[" in self.ins[x].op_str:
                        cell = out.get(y) or out.get(x) or [None]
                        out[x] = out[y] = cell
        return out

    def leftover_eax(self):
        """Is the eax every ret finds a leftover: each write of it that reaches a ret (a call's clobber aside) is
        read by another instruction too (`mov eax, [esi+4]; push eax; ..; ret`, `xor eax, eax` stored to members)?
        Such a function is void. A returned value is computed for the ret alone (`mov eax, 1; ret`). Of Spore's
        matched functions the lifter read as returning int, 1,403 of the 1,429 that fit this are void in their
        source, 33 of the 527 that do not. VOID_RET: "0" never, "1" whatever the writes are."""
        if self.od_ret or VOID_RET == "0" or self.returns_value or self.ret8 or self.callers_read():
            return False
        rets = [k for k, i in enumerate(self.ins) if i.mnemonic == "ret"]
        defs = {d for k in rets for d in self.reach_defs.get((k, "eax"), ())
                if isinstance(d[0], int) and self.ins[d[0]].mnemonic != "call"}
        if not defs:
            return False
        import x87flow
        for d in {d for k in rets for d in self.reach_defs.get((k, "eax"), ()) if isinstance(d[0], int)} - defs:
            op = self.ins[d[0]].operands[0]                # (on some path only what a function that returns a float left)
            if op.type == X.X86_OP_IMM and not self.inside(op.imm & 0xFFFFFFFF) and \
                    x87flow.signature(self.img, op.imm & 0xFFFFFFFF)[1]:
                return True
        if VOID_RET == "1" or any(self.ins[d[0]].mnemonic in ("fnstsw", "fstsw") and any(
                i.op_str.startswith("ah, ") or i.mnemonic == "sahf" for i in self.ins[d[0] + 1:d[0] + 4]) for d in defs):
            return True                                # (a float compare's status word on some path: M&B 004b71e0)
        # (`or eax, edx` in a loop reads only what it accumulates: a result built up, Spore 00957dd0)
        read = {d for (k, r), ds in self.reach_defs.items() if r == "eax" and self.ins[k].mnemonic != "ret" and not (
            self.ins[k].mnemonic in ACC and (k, "eax") in defs) for d in ds}
        return defs <= read and not (os.environ.get("L2C_KEPTEAX", "1") == "1" and all(self._kept_eax(d[0]) for d in defs))

    def _kept_eax(self, n):
        """Is the value instruction n puts in eax one cl had no need of in a register but for the return: a parameter
        loaded for one `op r, eax` (`op r, [esp+N]` does it), a constant put in al for byte stores (`mov byte [m], 1`)?"""
        i = self.ins[n]
        if i.mnemonic != "mov":
            return False
        rd = [k for (k, r), ds in self.reach_defs.items() if r == "eax" and any(d[0] == n for d in ds) and
              self.ins[k].mnemonic != "ret"]
        if i.op_str.startswith("eax, dword ptr [esp + ") and len(rd) == 1:
            q = self.ins[rd[0]]
            return q.mnemonic in ("add", "sub", "and", "or", "xor", "cmp") and q.op_str.endswith(", eax") and "[" not in q.op_str
        if re.match(r"^al, (0x)?[0-9a-f]+$", i.op_str) and rd:
            return all(re.match(r"^byte ptr \[[^\]]*\], al$", self.ins[k].op_str) and self.ins[k].mnemonic == "mov" for k in rd)
        return False

    def returns_object(self):
        """A first walk took the eax at the rets for a leftover. Is it an object the function was handed, kept in eax for
        its return: `this` copied there at once (`mov eax, ecx`: a constructor, `return *this`), or the first stack
        argument, loaded and only stored through (a structure returned by value, `return out`)? Of Spore's hand-written
        functions (unmatched by the lifter, 2026-12) all 12 of the first kind return a value by their names, 24 of 32 of
        the second."""
        if not getattr(self, "void_ret", False) or os.environ.get("L2C_RETOBJ", "1") != "1":
            return False
        import copy
        self = copy.copy(self)                         # (the walk keeps its own webs)
        self.void_ret = False
        self.webs()                                    # the rets read eax again
        defs = set()
        for k, i in enumerate(self.ins):
            if i.mnemonic == "ret":
                ds = self.reach_defs.get((k, "eax"))
                if not ds or not all(isinstance(d[0], int) for d in ds):
                    return False
                defs |= ds
        kinds = set()
        for d in defs:
            i = self.ins[d[0]]
            if i.mnemonic != "mov" or len(i.operands) != 2 or i.operands[0].type != X.X86_OP_REG or \
                    i.operands[0].size != 4:
                return False
            if i.operands[1].type == X.X86_OP_REG:
                if i.reg_name(i.operands[1].reg) != "ecx" or ("entry", "ecx") not in (
                        self.reach_defs.get((d[0], "ecx")) or ()):
                    return False
                kinds.add("this")
            elif not any(re.match(r"^I %x OPASSIGN \S+ \S+ \| \S+:1004 <- _a4:1004\s*$" % i.address, l) for l in self.lines):
                return False
            else:
                kinds.add("a4")
        if kinds != {"a4"}:
            return kinds == {"this"}
        for (k, r), ds in self.reach_defs.items():     # the argument's readers: addresses stored to
            if r != "eax" or not ds & defs or self.ins[k].mnemonic == "ret":
                continue
            i = self.ins[k]
            o = i.operands[0] if i.operands else None
            if not (i.mnemonic in ("mov", "movss", "movsd", "movaps", "movups", "fstp", "fst") and o.type == X.X86_OP_MEM and
                    "eax" in i.op_str.split(", ")[0] and not re.search(r"\b[ea]?a[xlh]\b", i.op_str.split("], ", 1)[-1]
                                                                       if "], " in i.op_str else "")):
                return False
        return True

    def callers_read(self):
        """Does a caller in the image read the eax this function leaves (callers.py)? Then it returns a value. Of
        Spore's hand-written matched functions with such a caller, 422 of 433 return one by their names."""
        if getattr(self, "od_ret", False) or os.environ.get("L2C_CALLERRET", "1") != "1":
            return False
        import callers
        return callers.returns(self.img, self.va) in ("value", "byte")

    def cut_data(self):
        """Bytes between a jump and the code after it that nothing jumps to, read as instructions that run on into that
        code, are data (cl removes code nothing reaches): their `push edi; dec esp` moved the stack depth the next block
        was read with (M&B 00500ad0, 16 bytes of text in front of an aligned loop)."""
        if self.eh or self.od_ret or os.environ.get("L2C_CUTDATA", "1") != "1":
            return
        seen, todo = set(), [0] + [n for n, b in enumerate(self.bl) if self.ins[b[0]].address in self.resumes]
        while todo:
            n = todo.pop()
            if n not in seen:
                seen.add(n)
                todo += self.succ.get(n, [])
        dead = [n for n in range(1, len(self.bl)) if n not in seen and set(self.succ.get(n, [])) & seen and
                n + 1 in seen and self.ins[self.bl[n][-1]].mnemonic not in ("jmp", "ret") and
                self.ins[self.bl[n - 1][-1]].mnemonic in ("jmp", "ret")]
        if self.balanced and not self.switches:          # (and a jump nothing reaches behind the epilogue: 00631e50)
            dead = [n for n in range(1, len(self.bl)) if n not in seen]
        if dead:
            gone = {k for n in dead for k in self.bl[n]}
            self.ins = [i for k, i in enumerate(self.ins) if k not in gone]
            self.blocks()

    def cut_cookie(self):
        """/GS: `mov r, [G]; xor r, esp; mov [esp+N], r` at the entry and `mov ecx, [esp+N]; ..; xor ecx, esp; call F` before
        each ret, F being `cmp ecx, [G]; jne ..; ret` (13.10's library stores G as it is: no xor on either side). The code generator puts them in around a function with buffers; they
        are no part of what it does."""
        ins, gone = self.ins, set()
        at = next((k for k, i in enumerate(ins[:14]) if k and i.mnemonic == "xor" and i.op_str[3:] in (", esp", ", ebp") and
                   ins[k - 1].mnemonic == "mov" and ins[k - 1].operands[1].type == X.X86_OP_MEM and
                   not ins[k - 1].operands[1].mem.base and ins[k - 1].op_str.startswith(i.op_str[:3] + ",")), None)
        plain = at is None
        if plain:                                             # (at: a `mov r, [G]` whose next use is its store)
            at = next((k for k, i in enumerate(ins[:14]) if i.mnemonic == "mov" and i.operands[1].type == X.X86_OP_MEM and
                       not i.operands[1].mem.base and not i.operands[1].mem.index and not i.operands[1].mem.segment and
                       i.op_str[:3] in ("eax", "ecx", "edx")), None)
        if at is None:
            return
        r, frame, g = ins[at].op_str[:3], ins[at].op_str[5:], ins[at - (not plain)].operands[1].mem.disp & 0xFFFFFFFF
        put = next((k for k in range(at + 1, min(at + (16 if plain else 8), len(ins))) if r in ins[k].op_str), None)
        if put is None or ins[put].mnemonic != "mov" or not re.fullmatch(r"dword ptr \[e[sb]p.*\], " + r, ins[put].op_str):
            return
        for k, i in enumerate(ins):
            if i.mnemonic != "call" or i.operands[0].type != X.X86_OP_IMM:
                continue
            f = self.img.insns(i.operands[0].imm & 0xFFFFFFFF, 16)
            if len(f) < 3 or f[0].mnemonic != "cmp" or not f[0].op_str.startswith("ecx, dword ptr [0x") or \
                    f[0].operands[1].mem.disp & 0xFFFFFFFF != g or f[1].mnemonic != "jne" or not f[2].mnemonic.endswith("ret"):
                continue
            x = k if plain else next((q for q in range(k - 1, max(k - 8, 0), -1) if ins[q].op_str == "ecx, " + frame), None)
            m = next((q for q in range((x or 0) - 1, max((x or 0) - 12, 0), -1) if ins[q].op_str.startswith("ecx, ")), None)
            if x is None or m is None or ins[x].mnemonic != "xor" and not plain or ins[m].mnemonic != "mov" or \
                    not re.fullmatch(r"ecx, dword ptr \[e[sb]p.*\]", ins[m].op_str):
                return
            gone |= {k, x, m}
        if gone:
            self.cookie = {ins[k].address: ins[k] for k in gone}
            gone |= {at - (not plain), at, put}
            self.ins = [next(self.md.disasm(b"\x90", i.address)) if k in gone else i for k, i in enumerate(ins)]
            self.blocks()                                     # (a jump to the check still has its place)

    def run(self):
        self.blocks()
        self.cut_data()
        self.cut_cookie()
        self.chkstk = self.find_chkstk()
        import callregs
        self.ret8 = not self.od_ret and not getattr(self, "kind", None) and callregs.returns64(self.img, self.va)          # edx:eax returned
        if not self.od_ret and self.xmm_on():
            import xmmregs                             # (a static function's float result in xmm0)
            z = xmmregs.gives(self.img, self.va)
            if z:
                self.vec_ret, self.vec_ret_ty = "xmm0", "e008" if z == 8 else "e004"
                self.xmm_ret = self.xmm_conv = True
        self.webs()
        if not self.od_ret and os.environ.get("L2C_BYTEWEBS", "1") == "1":
            self.byte_fresh = self.byte_webs()
            if self.byte_fresh:
                self.webs()
        if getattr(self, "ecx_ret", None) and not self.partial:
            raise Unsupported("a second result in ecx (the call at %x)" % self.ecx_ret)
        if self.leftover_eax():                        # a void function: the ret reads nothing, so it joins no webs
            self.void_ret = True
            self.webs()
        self.find_vecs()
        if not getattr(self, "xmm_ret", False):
            simd.vec_ret(self)
        simd.mmx_x87(self)
        self.part_pend = []
        self.find_merges()
        pro = self.prologue()
        self.pro = pro
        if self.balanced:
            import callpops
            self.balance, _why, at_ = callpops.solve(self)
            self.depth_known = {**self.depth_known, **at_}
        self.find_tls()
        self.divs = self.find_divs()
        self.strlens = self.find_strlens()
        self.unsigned_fild = self.find_unsigned_filds()
        self.wcscmps = self.find_wcscmps()
        self.strcmps = self.find_strcmps()
        self.newsz = self.find_newsizes()
        self.asm_blocks = self.find_asm_blocks()
        self.pair_end = set()
        self.pair_pieces = set(self.div_dead)          # instructions folded into an __int64 add / sub
        self.call64 = set()                            # calls whose edx:eax an __int64 add / sub reads
        self.at = {}                                   # insn index -> (esp, ebp) before it
        self.pairs = self.find_pairs()
        self.chains64 = self.find_i64()
        if self.ret8:
            for k, i in enumerate(self.ins):
                if i.mnemonic == "ret":
                    self.ret64.setdefault(k, None)
                    a = self.one_def(k, "eax")
                    if a is not None and a == self.one_def(k, "edx") and self.ins[a].mnemonic == "call":
                        self.call64.add(a)             # `call f; add esp, 8; ret`: f's 8 bytes are this function's
        self.find_cdq()
        self.find_system()
        # (a prologue `push ecx` only reserves a slot: no read of this)
        self.this_used = any(r == "ecx" and ("entry", "ecx") in ds and self.ins[k].mnemonic != "call" and
                             k not in self.len_skip and
                             not self.is_tailjmp(self.ins[k]) and k not in pro
                             for (k, r), ds in self.reach_defs.items())
        if not self.this_used and not self.od_ret and os.environ.get("L2C_CALLEEECX", "1") == "1":
            # ecx still the caller's at a call whose callee reads it: this function's `this`, passed through
            self.this_used = any(r == "ecx" and ds and all(d == ("entry", "ecx") for d in ds) and
                                 self.ins[k].operands and self.ins[k].operands[0].type == X.X86_OP_IMM and
                                 (self.ins[k].mnemonic == "call" or self.is_tailjmp(self.ins[k])) and
                                 self.callee_ecx(self.ins[k].operands[0].imm & 0xFFFFFFFF)
                                 for (k, r), ds in self.reach_defs.items())
        self.x87_flow()
        self.fpu_pend = {}                 # branch target -> [[IL position, x87 state]]: the forward edges (fpu_enter)
        self.fpu_entry = {}                # block address -> the x87 state its IL reads at entry
        self.fpu_joins = {}                # block address -> {slot held in a variable there: its type, None when a guess}
        self.fpu_back = {}                 # what this walk got wrong of them, for run_checked's next one (fpu_wrong)
        self.fpu_far = []                  # copies on the taken edge of a branch, at the end of the IL (fpu_copies)
        self.fpu_par = {}                  # argument offset -> its variable took a joined value
        self.fn_value = any(self.used_after(None, k=k, reg="eax") for k, i in enumerate(self.ins) if i.mnemonic == "ret")
        # a value is returned on every path: a ret that eax can reach unwritten (the caller's eax) means the
        # function is void, and the eax of a call before another ret is that call's leftover
        if self.fn_value and any(i.mnemonic == "ret" and any(d[0] in ("entry", "undef") for d in
                                                              self.reach_defs.get((k, "eax"), ()))
                                 for k, i in enumerate(self.ins)):
            self.fn_value = False
        # a ret that eax can reach holding a piece of an __int64 stored to memory (`sbb eax, edx; mov [esi+0xc], eax; ret`):
        # the leftover of a void function's store, and the other paths' eax is no value either (M&B 00432da0)
        if self.fn_value and any(i.mnemonic == "ret" and k not in self.ret64 and self.reach_defs.get((k, "eax")) and
                                 any(d[0] in self.pair_pieces for d in self.reach_defs[(k, "eax")])
                                 for k, i in enumerate(self.ins)):
            self.fn_value = False
        # .. or a float compare's status word, or the size the stack probe took: no source returns those
        probe = {self.chkstk[2]} if self.chkstk else ()
        if self.fn_value and any(i.mnemonic == "ret" and k not in self.ret64 and any(
                isinstance(d[0], int) and (d[0] in probe or self.ins[d[0]].mnemonic in ("fnstsw", "lahf"))
                for d in self.reach_defs.get((k, "eax"), ())) for k, i in enumerate(self.ins)):
            self.fn_value = False
        if self.fn_value and self.cpuid_to and any(i.mnemonic == "ret" and any(
                d[0] in self.cpuid_to for d in self.reach_defs.get((k, "eax"), ())) for k, i in enumerate(self.ins)):
            self.fn_value = False                       # __cpuid(p, n) stored its results: eax is what it left
        self.fn_value = self.fn_value or getattr(self, "kind", None) == "filter"
        if self.fn_value and self.keeps_eax():
            self.fn_value = False
        # every ret's eax is only a 16-bit `mov ax, ..`: a short's leftover from storing it (`mov ax, [esp+4];
        # mov [ecx+0x44], ax; ret 4`, Scarface xb 0018f800 `m_Field44 = (unsigned short)a1;`). As an int return
        # cl widens it (movzx); a void function leaves ax as it is
        def _ax_only(ds):
            return bool(ds) and all(isinstance(d[0], int) and self.ins[d[0]].mnemonic == "mov" and
                                    self.ins[d[0]].operands and self.ins[d[0]].operands[0].type == X.X86_OP_REG and
                                    self.ins[d[0]].reg_name(self.ins[d[0]].operands[0].reg) == "ax" for d in ds)
        if self.fn_value and not self.ret64:
            rets = [self.reach_defs.get((k, "eax")) for k, i in enumerate(self.ins) if i.mnemonic == "ret"]
            if rets and all(_ax_only(ds) for ds in rets):
                self.fn_value = False
        if self.fn_value and not self.ret64 and os.environ.get("L2C_SUBREG", "1") == "1":
            # every value eax can have at a ret is what `sub eax, K; je` left (a switch's chain, with its `sub eax, 0`):
            # nothing was returned (Spore 00854d40)
            ds_ = {d[0] for k, i in enumerate(self.ins) if i.mnemonic == "ret" for d in self.reach_defs.get((k, "eax"), ())}
            if ds_ and all(isinstance(d, int) and self.ins[d].mnemonic == "sub" and self.ins[d].op_str.startswith("eax, ") and
                           any(x.mnemonic in ("je", "jne") for x in self.ins[d + 1:d + 3]) for d in ds_) and \
                    any(i.mnemonic == "sub" and i.op_str == "eax, 0" for i in self.ins):
                self.fn_value = False
        if not self.fn_value and self.callers_read():
            # (`call f; ret` at every ret: eax is f's, and a caller of this function reads it)
            rets = [self.reach_defs.get((k, "eax")) for k, i in enumerate(self.ins) if i.mnemonic == "ret"]
            self.fn_value = bool(rets) and all(ds and all(isinstance(d[0], int) for d in ds) for ds in rets)
        self.fn_value = self.fn_value or self.tail_value()
        self.ret_guess = None
        if self.fn_value and not self.ret64 and not self.od_ret and os.environ.get("L2C_RETREAD", "1") == "1":
            self.ret_guess = None if self.returns_value or self.callers_read() else self.ret_leftover()
            if self.ret_guess == "void":
                self.fn_value = False
        if self.ret64:
            self.fn_value = True                       # edx:eax returned as one __int64 (find_i64)
        esp, ebp = self.start
        fbp = ebp                                      # the frame's ebp (its delta from the entry esp)
        pushes = []
        flags = None                                   # (operand a, operand b) of the last flag-setting instruction
        self.carry = None                              # what CF means now: (a, b, cc), `cmp a, b` -> a <u b
        self.bform = {}                                # name -> ("mask", c) for 0 / -1, ("bool", c) for 0 / 1
        ecx_set = False
        labels = {self.ins[self.bl[n][0]].address for s in self.succ.values() for n in s} | (self.resumes if self.given else set())
        out_at_ = {}                                   # block start -> the arguments pushed before the branch to it
        depth = dict(self.depth_known)                 # block start -> esp delta on entry (propagated along edges)
        guessed, sound = set(), {0}                    # blocks only a later jump reaches; those whose esp is no guess
        depth[self.ins[0].address] = esp
        phi = self.phi_pushes()
        self.phi = phi
        self.flow_bad = []                             # what contradicts the stack depths / argument counts (lift2il.md)
        pend_at = {}                                   # branch target -> the outgoing arguments on that edge
        self.fjoin, self.fjoin_t, self.fjoin_bad, self.fsave, self.fread = {}, {}, [], {}, {}
        if os.environ.get("L2C_FLAGJOIN", "1") == "1":
            self.fjoin = self.find_flagjoins()
            self.flow_bad += ["flags joined at %x" % x for x in self.fjoin_bad]
        mem_at = {}                                    # block -> mem_base there
        args_in = {}                                   # block start -> the pending arguments its code was lifted with
        flags_at = {}                                  # branch target -> the flags (and float compare) on that edge
        self.regions = []                              # strict 3: (bottom, top, alias) of each by-value object's room
        region_at = self.find_regions() if self.strict > 2 else {}
        region_tok = {}
        self.alloca_tok = None                         # (esp, variable) of the last _alloca's block
        self.od_region = getattr(self, "od_region", False)   # /Od: by-value objects as locals (run_checked)
        self.dead0 = None                              # the same for the plain walk, inside one block
        self.dead_top = None                           # strict: the top of an uncleaned cdecl call's argument slots

        # blocks nothing reaches (an EH frame's handlers have no edge either: there only a loop's alignment filler counts,
        # one `lea esp, [esp]` behind a jump): they say nothing of the depth where they run on
        idle, todo_ = set(), [0] + [n for n, b in enumerate(self.bl) if self.ins[b[0]].address in self.resumes]
        if self.eh:
            idle = {n for n, b in enumerate(self.bl) if n and self.ins[self.bl[n - 1][-1]].mnemonic in ("ret", "jmp") and
                     not any(n in self.succ.get(q, ()) for q in range(len(self.bl))) and all(
                         self.ins[k].mnemonic == "jmp" or
                         self.ins[k].mnemonic in ("nop", "lea", "mov") and
                         re.match(r"^((\w+), (\2|(dword ptr )?\[\2( \+ \w+\*1)?( \+ 0)?\])|)$", self.ins[k].op_str) for k in b)}
        else:
            seen_ = set()
            while todo_:
                n = todo_.pop()
                if n not in seen_:
                    seen_.add(n)
                    todo_ += self.succ.get(n, [])
            idle = set(range(len(self.bl))) - seen_

        def edge(tgt, e, k_):
            """The stack on the edge to tgt against what another edge (or the fall-through) left there."""
            if depth.get(tgt, e) != e:
                self.flow_bad.append("depth at %x: %d / %d" % (tgt, depth[tgt], e))
            out = {o: v[0] for o, v in self.out_args.items()}
            if tgt not in pend_at:
                pend_at[tgt] = (out, dict(self.out_args), self.out_top, self.dead_top)
            elif pend_at[tgt][0] != out:
                self.flow_bad.append("arguments at %x" % tgt)
        for bn, b in enumerate(self.bl):
            a0 = self.ins[b[0]].address
            if bn:
                pv = self.ins[self.bl[bn - 1][-1]]
                ended = self.bl[bn - 1][-1] in self.flow_end
                thrown = not ended and pv.mnemonic == "call" and a0 in depth and self.no_return(self.bl[bn - 1][-1])
                if thrown:
                    self.out_args, self.out_top = {}, None
                    if a0 in pend_at:
                        _o, oa_, self.out_top, self.dead_top = pend_at[a0]
                        self.out_args = dict(oa_)
                elif bn - 1 in idle and bn not in idle:
                    self.out_args, self.out_top = {}, None
                elif pv.mnemonic not in ("ret", "jmp") and not ended:
                    edge(a0, esp, b[0])
                elif self.strict:                      # nothing falls in here: the arguments of the edge that jumps
                    _o, oa_, self.out_top, self.dead_top = pend_at.get(a0, (None, {}, None, None))
                    self.out_args = dict(oa_)
                elif a0 in pend_at and pend_at[a0][0] != {o: v[0] for o, v in self.out_args.items()}:
                    self.flow_bad.append("arguments after a jump at %x" % a0)
            if a0 in self.resumes and self.eh and self.eh.get("kind") == "seh":
                self.lines.append("I %x OPEHRESUME 0 0 | <-" % a0)      # an __except block: at the prolog's esp
                if not any(bn in s_ for s_ in self.succ.values()):
                    depth.setdefault(a0, self.seh_esp)
                    self.out_args, self.out_top, self.dead_top = {}, None, None
            elif a0 in self.resumes and (not any(bn in s_ for s_ in self.succ.values()) if self.given else a0 not in depth):
                esp = self.try_esp if self.try_esp is not None and not self.given else esp
                self.lines.append("I %x OPEHRESUME 0 0 | <-" % a0)
            # an argument pushed before a branch whose two sides each make the call (007106d0): the side the branch
            # jumps to has it too
            last_ = self.ins[self.bl[bn - 1][-1]] if bn else None
            if last_ is not None and self.out_args and last_.mnemonic.startswith("j") and last_.mnemonic != "jmp" and \
                    last_.operands and last_.operands[0].type == X.X86_OP_IMM:
                out_at_.setdefault(last_.operands[0].imm, (dict(self.out_args), self.out_top))
            if a0 in out_at_ and not self.out_args and last_ is not None and last_.mnemonic in ("ret", "jmp"):
                self.out_args, self.out_top = out_at_[a0]
            if a0 in depth:
                esp = depth[a0]
            elif bn and self.ins[self.bl[bn - 1][-1]].mnemonic in ("ret", "jmp"):
                guessed.add(a0)
            fx_ = self.fpu_enter(bn, a0)
            if a0 in labels:
                self.lines.append("L %x" % a0)
            if bn and self.ins[self.bl[bn - 1][-1]].mnemonic in ("ret", "jmp") and \
                    os.environ.get("L2C_EDGEFLAGS", "1") == "1":
                # nothing falls in here: the flags are the ones the jump to it carries
                flags, self.carry, self.fmask, self.ftest, self.last_comiss = flags_at.get(a0, (None,) * 5)
            self.fcmp, self.fax = fx_
            if a0 in self.fjoin and self.fjoin[a0][0] == "any":
                if bn and self.ins[self.bl[bn - 1][-1]].mnemonic not in ("ret", "jmp"):      # what falls in, before
                    lab_ = self.lines.pop() if self.lines and self.lines[-1] == "L %x" % a0 else None   # the label
                    self.join_edge(self.bl[bn - 1][-1], a0, flags, self.carry)
                    if lab_:
                        self.lines.append(lab_)
                t_, cc_ = self.join_tmp(a0), self.join_cc(self.fjoin[a0][1])
                one, zero = "1:1004", "0:1004"
                flags = {"e": (t_, one), "ne": (t_, zero), "b": (zero, t_), "l": (zero, t_), "a": (t_, zero),
                         "g": (t_, zero), "ae": (t_, one), "ge": (t_, one), "be": (one, t_), "le": (one, t_)}[cc_]
                self.carry = (zero, t_, "b")
                self.fcmp = self.fmask = None
            args_in[a0] = {o: v[0] for o, v in self.out_args.items()}
            self.mem_base = mem_at.get(bn, self.mem_base)
            for k in b:
                if self.part_pend:
                    self.merge_part()
                try:
                    i = self.ins[k]
                    m, ops = i.mnemonic, i.operands
                    if self.fmask is not None and (m == "call" or m[0] != "j" and self.sets_flags(k)):
                        self.fmask = None
                    if k - 1 in b and any(v_ == ("setcc", k - 1) for v_ in self.fjoin.values()) and \
                            i.address not in self.bstart:
                        self.lines.append("L %x" % i.address)      # past the reader: where the other edges go
                    if k not in pro:                       # what ebp is here: the frame's, or a value of its own
                        ebp = fbp if fbp is None or self.frame_ebp(k) else None
                    self.at[k] = (esp, ebp)
                    if k in self.eh_goto:              # a handler's end: the function goes on there, with its own esp
                        self.lines.append("I %x OPGOTO 0 0 | <- s0:0 -> ; s0=L%x eh=%s" % (
                            i.address, self.eh_goto[k], "into" if k in self.eh_into else "resume"))
                        self.out_args, self.out_top = {}, None
                        continue
                    if self.given and k in self.eh_ins and i.op_str.endswith(", esp") and m == "mov" and "fs:" not in i.op_str:
                        for r_ in self.resumes:        # `mov [ebp-0x10], esp`: the esp a handler goes on with
                            depth.setdefault(r_, esp)
                    if self.eh and m == "mov" and i.op_str == "dword ptr [ebp - 0x10], esp" and self.try_esp is None:
                        self.try_esp = esp                 # (the esp a catch goes back to)
                    if k - 1 in self.fsave and k != b[0]:
                        self.save_conds(k - 1, flags)
                    if k in self.fread:                    # (true: the condition holds)
                        one, zero, t_ = "1:1004", "0:1004", self.fread[k]
                        flags = {"e": (t_, one), "ne": (t_, zero), "b": (zero, t_), "l": (zero, t_), "a": (t_, zero),
                                 "g": (t_, zero), "ae": (t_, one), "ge": (t_, one), "be": (one, t_), "le": (one, t_),
                                 "s": (zero, t_), "ns": (t_, one)}.get(self.cc_suffix(k), (t_, zero))
                        self.carry = (zero, t_, "b")
                        self.fcmp = self.fmask = None
                        if m in ("jp", "jpe", "jnp", "jpo"):
                            m = "jne"
                    if k == b[0] or self.dead0 is not None and esp >= self.dead0:
                        self.dead0 = None
                    if self.regions:
                        self.regions = [r_ for r_ in self.regions if r_[0] >= esp]
                    if self.strict > 1 and k == b[-1] and self.out_args and m.startswith("j") and \
                            not self.is_tailjmp(i):
                        self.flush_args(k)
                    if self.memargs:
                        self.out_args, self.out_top, self.dead_top = {}, None, None
                    if k in pro:
                        e_ = esp
                        esp, fbp = self.stack_effect(i, esp, fbp)
                        self.mem_base += esp - e_              # (where the outgoing arguments start: the frame's bottom)
                        continue
                    if self.memargs and self.mem_push(k, i, esp, ebp):
                        esp += {"push": -4, "pop": 4}.get(m, 0)
                        continue
                    if k in self.cdq_at:
                        kind, D, r = self.cdq_at[k]
                        d = "%s:1004" % self.var_written(k, r)
                        if kind == "div":
                            self.emit(k, "OPDIV", [d], ["%s:1004" % self.var_read(k, "eax"), "%d:1004" % D])
                        else:
                            f = "?__lift_iabs@@YAXXZ"
                            self.emit(k, "OPCALL", [d], [f + ":1004", "%s:1004" % self.var_read(D, "eax")], "s0=" + f)
                        flags = (d, "0:1004")
                        continue
                    if k in self.cdq_sar:
                        r = full(self.md.reg_name(ops[0].reg))
                        d, x = "%s:1004" % self.var_written(k, r), "%s:1004" % self.var_read(k, r)
                        if d != x:
                            self.emit(k, "OPASSIGN", [d], [x])
                        flags = (d, "0:1004")
                        continue
                    if k in self.cdq_sign and k not in self.skip:
                        self.emit(k, "sar", ["%s:1004" % self.var_written(k, "edx")],
                                  ["%s:1004" % self.var_read(k, "eax"), "31:1004"])
                        continue
                    if k in self.pairs:
                        op, dv, av, bv = self.pairs[k]
                        self.emit(k, op, [self.pair_tok(dv)], [self.pair_tok(av), self.pair_tok(bv)])
                        w_ = next((q for q in range(k, b[0] - 1, -1) if self.sets_flags(q)), None)
                        if w_ is None or w_ == k or w_ in self.pair_pieces or w_ in self.skip:
                            flags = self.carry = None      # (`sub; sbb; cmp eax, 20; mov [m], ecx; ..; jne`: the cmp's)
                        s_ = next((q for q in range(b[-1], b[0], -1) if self.sets_flags(q)), None)
                        if flags is None and self.ins[b[-1]].mnemonic in ("js", "jns") and s_ is not None and s_ <= k and \
                                self.ins[s_].mnemonic in ("sbb", "adc") and s_ in self.pair_pieces:
                            half, src = self.temp(), self.temp("1008")   # `if (a - b < 0)`: the difference's sign
                            self.emit(k, "sar", [src], [self.pair_tok(dv), "32:1004"])
                            self.emit(k, "OPASSIGN", [half], [src])
                            flags = Flags(half, "0:1004", "logic")
                        if k in self.split64:          # the halves other code reads (find_i64)
                            tok, kl_, rl_, kh_, rh_, wl, wh = self.split64[k]
                            if wl:
                                self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(kl_, rl_)], [tok])
                            if wh:
                                t2 = self.temp("1008")
                                self.emit(k, "sar", [t2], [tok, "32:1004"])
                                self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(kh_, rh_)], [t2])
                            if m in ("and", "or", "xor") and self.flag_reads(k) and k in (kh_, kl_):
                                # the half done last sets the flags (`and eax, lo; and ecx, 7; ja L`: the high half of
                                # an unsigned __int64 compare without its `cmp ecx, 0`, M&B 0044470a)
                                if wh if k == kh_ else wl:
                                    half = "%s:1004" % self.var_written(k, rh_ if k == kh_ else rl_)
                                else:                  # (nothing else reads that half)
                                    half, src = self.temp(), tok
                                    if k == kh_:
                                        src = self.temp("1008")
                                        self.emit(k, "sar", [src], [tok, "32:1004"])
                                    self.emit(k, "OPASSIGN", [half], [src])
                                flags = Flags(half, "0:1004", "logic")
                                self.carry = ("0:1004", "0:1004", "ne")
                        if k in self.skip or i.mnemonic in ("adc", "sbb", "mov"):
                            continue
                    if k in self.st64:                # a register pair stored as one __int64 (find_i64)
                        dv, vv = self.st64[k]
                        self.emit(k, "OPASSIGN", [self.pair_tok(dv)], [self.pair_tok(vv)])
                        continue
                    if k in self.chains64:            # a 64-bit compare chain: one branch (find_i64)
                        ch = self.chains64[k]
                        for q in list(ch["pieces"]) + ch.get("aux", []):   # cmp / jcc leave esp alone: the lo
                            self.at.setdefault(q, (esp, ebp))             # cmp's operands (and a load between)
                        t = self.temp("9000")
                        self.emit(k, "OPCMP", [t], self.wide_pair(k, *ch["vals"]))
                        self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x" % (ch["cc"], ch["T"]))
                        depth.setdefault(ch["T"], esp)
                        self.fpu_branch(ch["T"], len(self.lines) - 2)
                        flags = self.carry = None
                        continue
                    if k in getattr(self, "dvrm", {}):     # _alldvrm: q = a / b; r = a % b (find_dvrm)
                        d_ = self.dvrm[k]
                        if d_.get("shl"):                  # _allshl: edx:eax << cl
                            self.emit(k, "shl", [d_["q"]], [self.pair_tok(d_["A"]), "%s:1004" % self.var_read(k, "ecx")])
                        else:
                            a_, b_ = self.dvrm_args(k, esp)
                            self.emit(k, "OPDIV", [d_["q"]], [a_, b_])
                            self.emit(k, "OPMOD", [d_["r"]], [a_, b_])
                        for reg_, tk_, hi_ in (("eax", "q", 0), ("edx", "q", 1), ("ecx", "r", 0), ("ebx", "r", 1)):
                            if tk_ not in d_:
                                continue
                            if any(x not in self.skip and x not in self.push64 for x in self.readers((k, reg_))):
                                v_ = d_[tk_]
                                if hi_:                    # a half read as an int: split back out
                                    v_ = self.temp("2008" if d_.get("uns") else "1008")
                                    self.emit(k, "shr" if d_.get("uns") else "sar", [v_], [d_[tk_], "32:1004"])
                                self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, reg_)], [v_])
                        if not d_.get("shl"):              # (it pops its arguments)
                            for o_ in range(esp, esp + 16, 4):
                                self.out_args.pop(o_, None)
                            if not self.out_args:
                                self.out_top = None
                            esp += 16
                        flags = None
                        continue
                    if k in getattr(self, "push64", {}):   # an __int64 argument pushed as two dwords
                        if self.out_top is None:
                            self.out_top = esp
                        self.out_args[esp - 8] = (self.pair_tok(self.push64[k]), 8)
                        esp -= 8
                        continue
                    if k in getattr(self, "cpuid_do", {}):     # __cpuid(p, n): p as it is at the first store
                        kc_, fn_, v_ = self.cpuid_do[k]
                        p_ = self.ea_tok(k, ops[0], esp, ebp)
                        self.lib(kc_, fn_, None, [p_] + v_)
                    if k in self.skip:
                        if k in getattr(self, "div_end", {}):
                            flags = (self.div_end[k], "0:1004")   # the quotient's last step sets the flags a jcc reads
                        continue
                    if m == "mov" and i.op_str == "esp, ebp" and ebp is not None and any(
                            d["name"] == "writeeflags" for d in self.sys_at.values()):
                        esp = ebp                      # (a popfd below the frame reads what was pushed there)
                        continue
                    if k in self.sys_at and m != "rdtsc":        # cpuid, in, rdmsr, pushfd ..: its intrinsic
                        esp, flags = self.system(k, i, esp, ebp, flags)
                        continue
                    if k in getattr(self, "asm_blocks", {}):  # an inline-asm block (find_asm_blocks)
                        ks_, text_, toks_, wrote_ = self.asm_blocks[k]
                        srcs_ = ["%s:1004" % t for t in toks_]
                        dsts_ = ["%s:1004" % t for t in toks_ if t in wrote_]
                        self.emit(k, "OPASMBLK", dsts_, srcs_, "asm=%s" % text_.encode().hex())
                        for t in toks_:
                            if t.startswith("_a"):
                                self.args_read.add(int(t[2:]))
                        flags = None
                        continue
                    if k in getattr(self, "wcscmps", {}):     # the wcscmp intrinsic's loop (find_wcscmps)
                        k1_, k2_, kE_, y_ = self.wcscmps[k]
                        ta_, tb_ = self.temp(), self.temp()
                        for t_, k_ in ((ta_, k1_), (tb_, k2_)):
                            o_ = self.ins[k_].operands[1]
                            v_ = "%s:1004" % self.var_read(k_, full(self.md.reg_name(o_.reg))) \
                                if o_.type == X.X86_OP_REG else self.opnd(k_, o_, esp, ebp)
                            self.emit(k, "OPARG", [t_], [v_])
                        self.emit(k, "OPCALL", ["%s:1004" % self.var_written(kE_, y_)],
                                  ["?__lift_wcscmp@@YAXXZ:1004", ta_, tb_], "s0=?__lift_wcscmp@@YAXXZ")
                        flags = None
                        continue
                    if k in self.strcmps:                     # the strcmp / wcscmp intrinsic's loop (find_strcmps)
                        fn_, rp_, rq_, outs_ = self.strcmps[k]
                        ta_, tb_ = self.temp(), self.temp()
                        self.emit(k, "OPARG", [ta_], ["%s:1004" % self.var_read(k, rp_)])
                        self.emit(k, "OPARG", [tb_], ["%s:1004" % self.var_read(outs_[2], rq_)])
                        f_ = "?__lift_%s@@YAXXZ" % fn_
                        v_ = "%s:1004" % self.var_written(outs_[0], outs_[3])
                        self.emit(k, "OPCALL", [v_], [f_ + ":1004", ta_, tb_], "s0=" + f_)
                        v2_ = "%s:1004" % self.var_written(outs_[1], outs_[3])
                        if v2_ != v_:
                            self.emit(k, "OPASSIGN", [v2_], [v_])
                        if outs_[4] is not None:             # cl copied the code after it for the two results
                            t = self.temp("9000")
                            self.emit(k, "OPCMP", [t], [v_, "0:1004"])
                            self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=ne s0=L%x" % outs_[4])
                            depth.setdefault(outs_[4], esp)
                            self.fpu_branch(outs_[4], len(self.lines) - 2)
                        flags = None
                        continue
                    if k in self.newsz:
                        kind_, x_ = self.newsz[k]
                        if kind_ == "mul":                     # the element count, kept for the size
                            self.newsz_n = self.temp()
                            self.emit(k, "OPASSIGN", [self.newsz_n], ["%s:1004" % self.var_read(k, "eax")])
                        else:                                  # `new T[n]`'s size, all ones on overflow
                            f_ = "?__lift_newsz%d@@YAXXZ" % x_
                            self.emit(k, "OPCALL", [self.dst(k, ops[0], esp, ebp)], [f_ + ":1004", self.newsz_n],
                                      "s0=" + f_)
                        flags = self.carry = None
                        continue
                    if k in self.strlens:
                        kl, p, f_ = self.strlens[k]
                        t = self.temp()
                        self.emit(k, "OPARG", [t], ["%s:1004" % self.var_read(kl, p)])
                        self.emit(k, "OPCALL", ["%s:1004" % self.var_written(k, p)],
                                  ["?__lift_%s@@YAXXZ:1004" % f_, t], "s0=?__lift_%s@@YAXXZ" % f_)
                        flags = ("%s:1004" % self.var_written(k, p), "0:1004")   # the sub's ZF: length == 0
                        continue
                    if k in self.divs:
                        xop, dvs, sg, kend, dreg = self.divs[k]
                        ty = "1004" if sg else "2004"
                        x = self.opnd(k, xop, esp, ebp).rsplit(":", 1)[0] + ":" + ty
                        self.emit(k, "OPDIV", ["%s:%s" % (self.var_written(kend, dreg), ty)], [x, "%d:%s" % (dvs, ty)])
                        flags = None
                        if kend > k and self.ins[kend].mnemonic in ("add", "sub", "sar", "shr"):
                            self.div_end = getattr(self, "div_end", {})
                            self.div_end[kend] = "%s:%s" % (self.var_written(kend, dreg), ty)
                        continue
                    if self.eh and ops and len(ops) == 2 and ops[0].type == X.X86_OP_MEM and (
                            m == "mov" and ops[1].type == X.X86_OP_IMM or m == "and" and self.const_of(k, ops[1]) == 0 or
                            m == "or" and (self.const_of(k, ops[1]) or 0) & 0xFF == 0xFF):
                        mm = ops[0].mem
                        br = self.md.reg_name(mm.base) if mm.base else None
                        fo = esp + mm.disp if br == "esp" else ebp + mm.disp if br == "ebp" and ebp is not None else None
                        if fo == self.eh["state"] and not mm.index:
                            if self.try_esp is None:
                                self.try_esp = esp
                            v = self.const_of(k, ops[1])
                            v = v - (1 << 32) if v & 0x80000000 else v
                            if ops[0].size == 1 and v == 0xff:
                                v = -1
                            self.lines.append("I %x OPEHSTATE 0 0 | <- %d:1004" % (i.address, v))
                            continue
                    sw = next((x for x in self.switches.values() if i.address in (x["cmp"], x["ja"], x["movzx"])), None)
                    if sw is not None:                   # the switch's own range check / byte-table load
                        if i.address == sw["ja"]:
                            if sw["default"] > i.address:     # (registers may be saved between here and the jump)
                                edge(sw["default"], esp, k)
                            sw["fpu"] = list(self.fpu)
                            depth.setdefault(sw["default"], esp)
                        if i.address in (sw["cmp"], sw["movzx"]) and "idxtok" not in sw and (k, sw["idx"]) in self.reach:
                            # (/Od compares the variable in memory and loads the register after the jump)
                            sw["idxtok"] = "%s:1004" % self.var_read(k, sw["idx"])
                            if sw["idxtok"].startswith("_u_"):     # (/Od: loaded after the check)
                                del sw["idxtok"]
                        continue
                    if i.address in self.switches:
                        sw = self.switches[i.address]
                        cases = ",".join("%d:L%x" % (v, t) for v, t in sw["cases"])
                        idx = sw.get("idxtok") if not sw.get("off") else None   # an adjusted index: its value here
                        self.emit(k, "OPSWITCH", [], [idx or "%s:1004" % self.var_read(k, sw["idx"])],
                                  "sw=%s" % cases + (" def=L%x" % sw["default"] if sw["default"] is not None else ""))
                        for _v, t in sw["cases"]:
                            depth.setdefault(t, esp)
                        for t in sorted({t for _v, t in sw["cases"]} | {sw["default"]} - {None}):
                            here = self.fpu
                            if t == sw["default"] and "fpu" in sw and all(t != x for _v, x in sw["cases"]):
                                self.fpu = sw["fpu"]
                            self.fpu_branch(t, len(self.lines) - 1)
                            self.fpu = here
                        continue
                    if m == "push" and k in region_at:         # room for an object, as `sub esp, N` below
                        esp -= 4
                        n_ = self.push_region[k]
                        self.regions.append((esp, esp + n_, region_at[k]))
                        self.aggregates.add((esp, n_))
                        t = region_tok.setdefault(esp, self.temp())
                        self.emit(k, "OPASSIGN", [t], [self.frame_name(esp, "1004")], "s0=&")
                        self.out_args = {o: v for o, v in self.out_args.items() if o >= esp + n_}
                        self.out_args[esp] = (t, n_)
                        self.bv_block[esp] = n_
                        self.out_top = max(self.out_top or 0, esp + n_) if self.out_args.keys() - {esp} else esp + n_
                        if self.dead_top is not None and esp + n_ >= self.dead_top:
                            self.dead_top = None
                    elif m == "push":
                        if self.out_top is None:
                            self.out_top = esp
                        self.alias_written.discard(esp - 4)    # (what another path stored there is not this push)
                        self.bv_block.pop(esp - 4, None)
                        self.out_args[esp - 4] = (self.opnd(k, ops[0], esp, ebp), 4)
                        if self.pushes_room(k):
                            if self.out_args[esp - 4][0].startswith("_u_"):      # (behind a call: nothing in it)
                                self.out_args[esp - 4] = (self.temp(), 4)
                            self.room_toks.add(self.out_args[esp - 4][0])
                        if k in phi:                   # pushed in two arms for one call (`push a; jmp L; push b; L:`)
                            if phi[k][0] is None:
                                phi[k][0] = self.temp()
                            self.emit(k, "OPASSIGN", [phi[k][0]], [self.out_args[esp - 4][0]])
                            self.out_args[esp - 4] = (phi[k][0], 4)
                        esp -= 4
                    elif m == "pop":
                        a_ = self.out_args.get(esp) if k not in pro and not self.od_ret else None
                        if a_ is not None and (ops[0].type == X.X86_OP_MEM or self.readers((k, full(self.md.reg_name(ops[0].reg)))) or
                                               self.ins[k - 1].mnemonic == "push" and i.address not in self.bstart):
                            self.out_args.pop(esp)            # `push 8; pop ecx`: a move
                            if not self.out_args:
                                self.out_top = None
                            esp += 4
                            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [a_[0]])
                            continue
                        esp += 4
                    elif m in ("add", "sub") and ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) == "esp":
                        if m == "sub" and self.memargs:
                            self.aggregates.add((esp - ops[1].imm, ops[1].imm))
                        elif m == "sub" and self.out_top is None:
                            self.out_top = esp                 # `sub esp, 8; fstp [esp+4]; movss [esp], x`: arguments
                        esp += (ops[1].imm if m == "add" else -ops[1].imm)
                        if k in region_at:             # room for an object passed by value: its bytes are a local's
                            n_ = ops[1].imm
                            self.regions.append((esp, esp + n_, region_at[k]))
                            self.aggregates.add((esp, n_))
                            t = region_tok.setdefault(esp, self.temp())   # (one name, whichever path built it)
                            self.emit(k, "OPASSIGN", [t], [self.frame_name(esp, "1004")], "s0=&")
                            self.out_args[esp] = (t, n_)
                            self.bv_block[esp] = n_
                        if m == "add" and self.dead_top is not None and esp >= self.dead_top:
                            self.dead_top = None
                    elif m == "lahf" and self.fcmp is not None:
                        self.fax = self.fcmp
                        if self.lahf_al(k):
                            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "eax")], ["%s:1004" % self.var_read(k, "eax")])
                        pass                                   # after fcomi: ZF / PF / CF land where fnstsw puts
                        #                                        C3 / C2 / C0, so `test ah, MASK` reads the same
                    elif (m == "call" or m == "jmp" and self.is_tailjmp(i) and esp == self.start[0] and not self.od_ret) and \
                            self.fpu and ops[0].type == X.X86_OP_IMM and self.crt_math(ops[0].imm & 0xFFFFFFFF):
                        # a statically linked CRT math helper (crtfp.py): st0 (st1, st0) in, st0 out: `sqrt(x)`
                        name, n = self.crt_math(ops[0].imm & 0xFFFFFFFF)
                        if len(self.fpu) < n:
                            raise Unsupported("x87 stack underflow (a value from the caller or a call)")
                        argv = self.fpu[-n:]
                        del self.fpu[-n:]
                        f = "?__lift_%s@@YAXXZ" % name
                        t = self.temp(F8)
                        self.emit(k, "OPCALL", [t], [f + ":1004"] + argv, "s0=" + f)
                        if m == "jmp":                    # `return pow(x, y);`
                            self.float_ret = self.value_ret = True
                            self.emit(k, "OPRET", [], [t])
                            flags = None
                            continue
                        self.fpu.append(t)
                        flags = None
                    elif m == "call" and self.fpu and not self.out_args and ops[0].type == X.X86_OP_IMM and \
                            (self.od_ret or k not in self.call64 and k not in self.edx_ret and
                             self.is_ftol(ops[0].imm & 0xFFFFFFFF)):
                        # a call with x87 values live: the CRT's _ftol. Any other callee keeps them (cl leaves a value on
                        # the x87 stack over a call to a function that pushes none: M&B 004385e0, 0046a270).
                        # It converts st0 to an int in eax and pops it: `(int)x`
                        t = "%s:1004" % self.var_written(k, "eax")
                        self.emit(k, "OPASSIGN", [t], [self.fpu.pop()])
                        flags = None
                    elif m == "call" and self.fpu and ops[0].type == X.X86_OP_IMM and not self.od_ret and \
                            os.environ.get("L2C_FTOLARG", "1") == "1" and self.is_ftol(ops[0].imm & 0xFFFFFFFF):
                        # the same among another call's arguments (`fld x; push 32; push buf; call _ftol2; push edx;
                        # push eax; call f`: f((__int64)x, buf, 32), Spore 00eddf90)
                        if k in self.call64:
                            self.emit(k, "OPASSIGN", ["%s:1008" % self.var_written(k, "eax")], [self.fpu.pop()])
                            self.edx_half(k)
                        elif k in self.edx_ret:
                            t64, t2 = self.temp("1008"), self.temp("1008")
                            self.emit(k, "OPASSIGN", [t64], [self.fpu.pop()])
                            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "eax")], [t64])
                            self.emit(k, "sar", [t2], [t64, "32:1004"])
                            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "edx")], [t2])
                        else:
                            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "eax")], [self.fpu.pop()])
                        flags = None
                    elif m == "call" and self.alloca_align(k):
                        # `mov eax, n; call __alloca_probe_16; mov esi, esp`: esi = _alloca(n)
                        if fbp is None or self.out_args:
                            raise Unsupported("the stack probe inside a function")
                        t, self.alloca_tok = self.temp(), None
                        f = "?__lift_alloca@@YAXXZ"
                        self.emit(k, "OPARG", [t], ["%s:1004" % self.var_read(k, "eax")])
                        self.alloca_tok = (esp, self.temp())
                        self.emit(k, "OPCALL", [self.alloca_tok[1]], [f + ":1004", t], "s0=%s at=%d align=%d" % (
                            f, esp, self.alloca_align(k)))
                        flags = None
                    elif m == "mov" and self.alloca_tok and esp == self.alloca_tok[0] and not self.out_args and \
                            ops[1].type == X.X86_OP_REG and self.md.reg_name(ops[1].reg) == "esp":
                        self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [self.alloca_tok[1]])
                    elif m == "call" and k in self.x87_takes:
                        raise Unsupported("a call that takes x87 values")
                    elif m == "call" and self.strict < 3 and not self.memargs and self.bv_ctor(k, esp):
                        if self.od_ret and any(d == k for q_ in range(k + 1, min(k + 3, len(self.ins))) for d, *_x in
                                               self.reach_defs.get((q_, "eax"), ())):      # (/Od keeps what it returned)
                            self.lines.append("I %x OPASSIGN 0 0 | %s:1004 <- _l%d:1004 ; s0=&" % (
                                i.address, self.var_written(k, "eax"), -esp - 4))
                        esp += 4                               # the copy constructor popped its source argument
                        continue
                    elif m == "call":
                        if self.memargs:
                            self.mem_args(k, esp)
                        top = self.out_top
                        nx_ = None                             # its cleanup: the first `add esp` before the next
                        for q_ in range(k + 1, min(k + 6, len(self.ins))):   # call / push / branch (cl may
                            j_ = self.ins[q_]                  # schedule a load of the outer callee first)
                            if j_.mnemonic == "add" and j_.op_str.startswith("esp, "):
                                nx_ = j_
                                break
                            if j_.mnemonic in ("call", "push", "pop", "ret", "sub") or j_.mnemonic.startswith("j") \
                                    or "esp" in j_.op_str:
                                break
                        keep_ = None
                        sret_ = None
                        if top is not None and nx_ is not None and not self.memargs and nx_.mnemonic == "add" and \
                                nx_.op_str.startswith("esp, ") and nx_.operands[1].type == X.X86_OP_IMM and \
                                0 < nx_.operands[1].imm < top - esp and nx_.operands[1].imm % 4 == 0 and \
                                esp + nx_.operands[1].imm not in self.out_args and \
                                os.environ.get("L2C_SRET", "1") == "1":
                            # a struct returned into the outgoing area (`sub esp, 0x24; mov edx, esp; push 0; push x;
                            # push edx; call f; add esp, 0xc; .. call g`: g(f(x, 0)), f returning 36 bytes by value,
                            # its hidden pointer the slot of g's argument: Spore 0043ffa0)
                            a_ = esp + nx_.operands[1].imm
                            q_ = k - 1
                            while q_ >= 0 and self.ins[q_].mnemonic != "push":
                                q_ -= 1
                            pi_ = self.ins[q_] if q_ >= 0 else None
                            if pi_ is not None and pi_.operands and pi_.operands[0].type == X.X86_OP_REG:
                                ds_s = self.reach_defs.get((q_, full(self.md.reg_name(pi_.operands[0].reg))), set())
                                d_s = next(iter(ds_s))[0] if len(ds_s) == 1 else None
                                if isinstance(d_s, int) and self.esp_alias.get(d_s) == a_:
                                    nxt_w = min([o for o in self.out_args if o > a_] + [top])
                                    sret_ = (a_, nxt_w - a_)
                                    keep_ = ({o: v for o, v in self.out_args.items() if o >= a_}, top)
                                    self.out_args = {o: v for o, v in self.out_args.items() if o < a_}
                                    self.out_top = top = a_
                        if sret_ is None and top is not None and not self.memargs and os.environ.get("L2C_SRETPUSH", "1") == "1":
                            # `sub esp, 0xc; push esp; mov ecx, p; call F` (no cleanup: F pops the pointer): F returns
                            # 12 bytes by value into the slot above, the argument of the call that follows
                            # (g(*q, p->F()): Spore 0048bdd0)
                            q_ = k - 1
                            while q_ >= 0 and self.ins[q_].mnemonic != "push" and \
                                    "esp" not in self.ins[q_].op_str and not self.ins[q_].mnemonic.startswith(("j", "call")):
                                q_ -= 1
                            a_ = esp + 4
                            if q_ >= 0 and self.ins[q_].mnemonic == "push" and self.ins[q_].op_str == "esp" and \
                                    a_ < top and a_ not in self.out_args:
                                nxt_w = min([o for o in self.out_args if o > a_] + [top])
                                sret_ = (a_, nxt_w - a_)
                                keep_ = ({o: v for o, v in self.out_args.items() if o >= a_}, top)
                                self.out_args = {o: v for o, v in self.out_args.items() if o < a_}
                                self.out_top = top = a_
                        if self.strict and sret_ is None and top is not None and not self.memargs:
                            n_ = self.strict_reads(k, self.strict_args(k, esp, top), top - esp)
                            if n_ < top - esp:                 # the rest waits for a later call
                                keep_ = ({o: v for o, v in self.out_args.items() if o >= esp + n_}, top)
                                self.out_args = {o: v for o, v in self.out_args.items() if o < esp + n_}
                                self.out_top = top = esp + n_
                                if not n_ and ops[0].type == X.X86_OP_IMM and keep_[0]:
                                    self.pop0_calls.add(ops[0].imm & 0xFFFFFFFF)
                            if not keep_ or not keep_[0]:
                                keep_ = None
                        elif sret_ is None and top is not None and nx_ is not None and not self.memargs and nx_.mnemonic == "add" and \
                                nx_.op_str.startswith("esp, ") and nx_.operands[1].type == X.X86_OP_IMM and \
                                0 < nx_.operands[1].imm < top - esp and nx_.operands[1].imm % 4 == 0 and \
                                esp + nx_.operands[1].imm in self.out_args:
                            # a call nested in another's arguments (`push eax; push 1; push K; push g; call f;
                            # add esp, 0xc; push eax; call h`: h(f(g, K, 1), x)): its cleanup pops only its own,
                            # the pushes above them wait for the outer call (Spore 010527f0)
                            cut_ = esp + nx_.operands[1].imm
                            keep_ = ({o: v for o, v in self.out_args.items() if o >= cut_}, top)
                            self.out_args = {o: v for o, v in self.out_args.items() if o < cut_}
                            self.out_top = top = cut_
                        cut_, crt_ = self.took_known.get(i.address), self.crt_call(k)
                        if crt_ is not None:              # (a declared function of the C runtime: what it is declared with)
                            cut_ = esp + crt_
                        if cut_ is not None and not self.strict and sret_ is None and keep_ is None and top is not None and \
                                (esp < cut_ or crt_ is not None) and cut_ <= top:
                            # an argument of this call, though the callee does not read it: the caller writes the next
                            # call's into its slot (`push 1; call g; fld1; fstp [esp]; call g; add esp, 4`, g empty)
                            if any(o >= cut_ for o in self.out_args):
                                keep_ = ({o: v for o, v in self.out_args.items() if o >= cut_}, top)
                                self.out_args = {o: v for o, v in self.out_args.items() if o < cut_}
                                self.out_top = top = cut_
                        else:
                            cut_ = None
                        taken_ = cut_ is not None
                        if not taken_ and sret_ is None and keep_ is None and top is not None and top > esp and not self.strict and \
                                not self.od_ret and os.environ.get("L2C_LATERARGS", "1") == "1":
                            n_ = self.later_cdecl(k, ops[0], top - esp)
                            if n_ and esp + (top - esp - n_) in self.out_args:
                                cut_ = top - n_
                                keep_ = ({o: v for o, v in self.out_args.items() if o >= cut_}, top)
                                self.out_args = {o: v for o, v in self.out_args.items() if o < cut_}
                                self.out_top = top = cut_
                                if cut_ == esp and ops[0].type == X.X86_OP_IMM:
                                    self.pop0_calls.add(ops[0].imm & 0xFFFFFFFF)
                        if not taken_ and sret_ is None and keep_ is None and top is not None and top > esp and not self.strict and \
                                ops[0].type == X.X86_OP_IMM and os.environ.get("L2C_POP0", "1") == "1" and \
                                self.callee_pop(ops[0].imm & 0xFFFFFFFF) == 0 and (
                                    self.no_stack_args(ops[0].imm & 0xFFFFFFFF) or (
                                        not self.od_ret and os.environ.get("L2C_CALLEECONV", "1") == "1" and
                                        self.callee_reads_arg(ops[0].imm & 0xFFFFFFFF) is False)):
                            # the callee pops nothing (`ret`) and nobody pops the pending pushes after it: they are a
                            # later call's arguments, evaluated first (`push x; call Get; mov ecx, eax; call m`:
                            # Get()->m(x), Spore 005f6500). Get takes none of them
                            nx0 = self.ins[k + 1] if k + 1 < len(self.ins) else None
                            cleaned = (nx0 is not None and ((nx0.mnemonic == "add" and nx0.op_str.startswith("esp, "))
                                                            or (nx0.mnemonic == "pop" and nx0.op_str in ("ecx", "edx"))))\
                                or (not self.od_ret and (self.cleans_before_next_call(k) or
                                                         self.all_caller_popped(k, top - esp)) and
                                    # (a getter that reads ecx and no stack argument is a method: the cleanup is the
                                    # outer call's, `push eax; call [g]; push eax; call f; add esp, 8`: Spore 00ffc490)
                                    not (os.environ.get("L2C_GETTERARG", "1") == "1" and
                                         self.callee_this(ops[0].imm & 0xFFFFFFFF) and
                                         self.no_stack_args(ops[0].imm & 0xFFFFFFFF)))
                            if cleaned and not self.od_ret and not (nx0.mnemonic == "add" or nx0.mnemonic == "pop") and \
                                    os.environ.get("L2C_GETPEND", "1") == "1" and \
                                    self.callee_reads_arg(ops[0].imm & 0xFFFFFFFF) is False and \
                                    not self.empty_callee(ops[0].imm & 0xFFFFFFFF):
                                cleaned = False            # (a merged cleanup says nothing of which call had them, the
                                #                            callee's own code does: Spore 00f42580)
                            # (/Od: no merged cleanups, only the `add esp` right after a call pops its arguments:
                            # `push f; call Get; push eax; push x; call F; add esp, 0xc` is F(x, Get(), f), Spore 004a1070)
                            if not cleaned:
                                self.pop0_calls.add(ops[0].imm & 0xFFFFFFFF)   # il2c_lift nests its call (nest_getters)
                                keep_ = (dict(self.out_args), top)
                                self.out_args = {}
                                self.out_top = top = esp
                        conv_ = self.callee_conv(k, top - esp) if top is not None and top > esp and sret_ is None and \
                            not self.strict else None
                        if self.od_ret and sret_ is None and keep_ is None and top is not None and \
                                0 < (self.pop_of(k) or 0) < top - esp:
                            conv_ = ("pops", self.pop_of(k))   # (/Od too: `push ecx; fstp [esp]; push 1; push a; call F;
                            #                                  push eax; call G`, F pops 8: G(F(a, 1), f), Spore 00483f10)
                        if conv_ is not None and keep_ is None and conv_[0] == "pops" and conv_[1] < top - esp and \
                                esp + conv_[1] in self.out_args:
                            # the callee pops some of what is pushed: the rest are a later call's arguments
                            cut_ = esp + conv_[1]
                            keep_ = ({o: v for o, v in self.out_args.items() if o >= cut_}, top)
                            self.out_args = {o: v for o, v in self.out_args.items() if o < cut_}
                            self.out_top = top = cut_
                        self.stale_ok = not (ops[0].type == X.X86_OP_IMM and self.callee_pop(ops[0].imm & 0xFFFFFFFF))
                        args = self.take_args(esp)
                        if keep_ is not None:
                            self.out_args, self.out_top = keep_
                            self.kept_by = i.address
                            self.kept_out = {o_ for o_, (tok_, _n) in self.out_args.items() if tok_ not in self.room_toks}
                            # a float loaded from memory for a later call (`fld [g]; fstp [esp]; call Get; call m`)
                            # was read before this call, which may change it
                            for o_, (tok_, n_) in sorted(self.out_args.items(), reverse=True):
                                if tok_.startswith(("[", "?g_")) and os.environ.get("L2C_ARGLOAD", "1") == "1":
                                    t_ = self.temp(tok_.rsplit(":", 1)[-1])
                                    self.emit(k, "OPASSIGN", [t_], [tok_])
                                    self.out_args[o_] = (t_, n_)
                        if sret_ is not None:
                            args = args[1:]                    # the hidden result pointer: the call's own business
                        nxt = self.ins[k + 1] if k + 1 < len(self.ins) else None
                        if self.od_ret and nxt is not None and (nxt.mnemonic, nxt.op_str) in (
                                ("fstp", "st(0)"), ("fstp", "st")) and k + 2 < len(self.ins):
                            nxt = self.ins[k + 2]              # (/Od drops the float it returns first)
                        caller_pops = nxt is not None and ((nxt.mnemonic == "add" and nxt.op_str.startswith("esp, ")) or
                                                           (nxt.mnemonic == "pop" and nxt.op_str in ("ecx", "edx")))
                        if caller_pops and nxt.mnemonic == "add" and k + 1 in pro and not self.od_ret and \
                                self.ins[k + 1] is nxt and not self.cleans_before_next_call(k):
                            caller_pops = False                # the frame's own size: the epilogue
                        if not caller_pops and top is not None and not self.od_ret and self.cleans_before_next_call(k):
                            caller_pops = True                 # the cleanup scheduled a few instructions later
                        if not caller_pops and args and not self.od_ret and self.all_caller_popped(k, 4 * len(args), self.pending_below(k, top) if top is not None else 0):
                            caller_pops = True                 # merged with the next calls' (`push; call edx; push;
                            #                                    call ecx; add esp, 0x18`)
                        vcall_ = ops[0].type != X.X86_OP_IMM and self.method_call(k)
                        if caller_pops and ops[0].type != X.X86_OP_IMM and (vcall_ or self.pop_of(k)):
                            caller_pops = False                # an import that pops its own
                        if conv_ is not None and args and conv_[0] in ("cdecl", "pops"):
                            caller_pops = conv_[0] == "cdecl"  # the callee's own body decides it
                        if top is not None and not caller_pops:
                            esp_after = top                    # __stdcall / __thiscall: the callee popped them
                        else:
                            esp_after = esp
                        pops = self.pop_of(k) if self.strict else None
                        if pops is not None:
                            esp_after = esp + pops             # what its own `ret` says
                        if not self.strict:
                            if top is not None and esp_after == esp and top > esp and not self.od_ret:
                                self.dead0 = max(top, self.dead0 or top)       # (an earlier call's slots above them too)
                        if self.strict:
                            dead_ = top if top is not None and esp_after == esp and top > esp else None
                            if self.dead_top is not None and self.dead_top > esp_after and \
                                    os.environ.get("L2C_DEADALL", "1") == "1":
                                dead_ = max(dead_ or self.dead_top, self.dead_top)   # (earlier calls' are dead too)
                            self.dead_top = dead_
                        thiscall = self.thiscall(k, esp, top)
                        ds_ = self.reach_defs.get((k, "ecx"), ())
                        pushed = any(isinstance(d[0], int) and any(
                            self.ins[q].mnemonic == "push" and self.ins[q].op_str == "ecx" for q in range(d[0] + 1, k))
                            for d in ds_)
                        if thiscall and args and (all(d[0] == "entry" for d in ds_) or pushed or all(
                                isinstance(d[0], int) and self.ins[d[0]].mnemonic == "mov" and
                                self.ins[d[0]].operands[1].type == X.X86_OP_IMM for d in ds_)) and \
                                self.cleans_before_next_call(k):
                            thiscall = False                   # ecx is only the caller's this left over (or a
                            #                                    constant: data), and the caller pops the
                            #                                    arguments: a cdecl call
                        if thiscall and args and not self.od_ret and self.all_caller_popped(k, 4 * len(args), self.pending_below(k, top) if top is not None else 0):
                            thiscall = False                   # the cleanup after it pops its arguments with the next
                            #                                    calls': a thiscall callee pops its own (cdecl)
                        if thiscall and ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) == "ecx":
                            thiscall = False                   # `mov ecx, [ebx]; call ecx`: ecx is the callee
                        if thiscall and ops[0].type == X.X86_OP_MEM and ops[0].mem.base and \
                                self.com_call(k, ops[0], args):
                            thiscall = False                   # `mov edx, [eax]; push eax; call [edx+K]`: the object
                            #                                    is the first stack argument (a COM-style interface,
                            #                                    __stdcall), ecx a leftover (Spore 011fd6f0)
                        if thiscall and args and not self.od_ret and top is not None and \
                                self.own_cleanup(k, 4 * len(args) + (self.pending_below(k, top) or 0)):
                            thiscall = False                   # the caller pops exactly its arguments and no earlier
                            #                                    call's are pending (a merged cleanup): cdecl, and ecx
                            #                                    is a leftover (`sub ecx, eax; and ecx, -2; cmp ecx, 2`:
                            #                                    Spore 0065d9f0)
                        if thiscall and keep_ is not None and ops[0].type != X.X86_OP_IMM and args and nxt is not None and \
                                nxt.mnemonic == "add" and nxt.op_str == "esp, %s" % ("%d" if 4 * len(args) < 10 else "%#x") % (
                                    4 * len(args)):
                            thiscall = vcall_ = False          # nested in another call's arguments, and exactly its own
                            #                                    are popped after it: cdecl, ecx a leftover (Spore 007c6d0b)
                        if thiscall and self.od_ret and args and caller_pops:
                            thiscall = False                   # /Od: no merged cleanups, so a callee whose arguments the
                            #                                    caller pops right away is cdecl (a thiscall callee pops them)
                        if conv_ is not None and conv_[0] == "cdecl" and args:
                            thiscall = False
                        if pops is not None and args:          # strict: a callee that pops its arguments and gets ecx is
                            thiscall = pops != 0 and self.thiscall(k, esp, top)   # a method; one that pops none is not
                        v_ = True if vcall_ else self.callers_say(k)
                        if vcall_ and args and top is not None and self.pending_below(k, top) == 0 and \
                                args[0] == "%s:1004" % self.var_read(k, "ecx") and self.own_cleanup(k, 4 * len(args)):
                            v_ = vcall_ = False                # `mov edx, [ecx]; mov eax, [edx]; push ecx; call eax;
                            #                                    add esp, 4`: ecx is the argument, the caller pops it: a
                            #                                    function pointer in a struct (libjpeg's error_exit, 00853160)
                        if v_ is not None and v_ != thiscall and not (conv_ is not None and conv_[0] == "cdecl" and args):
                            thiscall = v_
                        if thiscall and args and ops[0].type == X.X86_OP_IMM and not self.od_ret and \
                                self.callee_pop(ops[0].imm & 0xFFFFFFFF) == 0 and self.callee_reads(ops[0].imm & 0xFFFFFFFF)[0] and \
                                self.never_ecx(ops[0].imm & 0xFFFFFFFF):
                            thiscall = False                   # it reads stack arguments, pops none and never looks at ecx
                            #                                    (`push ecx` just before: Spore 008b3c30)
                        if thiscall and ds_ and all(d[0] in self.pair_pieces for d in ds_) and ops[0].type == X.X86_OP_IMM \
                                and self.callee_ecx(ops[0].imm & 0xFFFFFFFF) is False:
                            thiscall = False                   # half of a 64-bit sum, and the callee does not read it
                        if thiscall:                           # `mov ecx, X; call`: X is the callee's `this`, first
                            args = ["%s:1004" % self.var_read(k, "ecx")] + args
                        creg_ = ()
                        ra_ = self.reg_args(ops[0].imm & 0xFFFFFFFF) if ops[0].type == X.X86_OP_IMM and (
                            not self.od_ret or self.shift64(i)) else ()
                        ecx_ra_ = 0
                        if ra_:                                # its register arguments first, then ecx's
                            self.reg_callees[ops[0].imm & 0xFFFFFFFF] = tuple(ra_)
                            if thiscall:
                                import regcallee
                                ecx_ra_ = int(regcallee.takes_this(self.img, ops[0].imm & 0xFFFFFFFF))
                                args = args if ecx_ra_ else args[1:]
                                thiscall = False
                            args = ["%s:1004" % self.var_read(k, r_) for r_ in ra_] + args
                        if not ra_ and ops[0].type == X.X86_OP_IMM and not self.od_ret and not thiscall:
                            # registers the callee reads: its arguments, when every definition reaching here is this
                            # function's own (what the caller's caller left in esi or edi is none)
                            cr_ = self.custom_regs(ops[0].imm & 0xFFFFFFFF)
                            if cr_ and all(self.reach_defs.get((k, r_)) and all(
                                    isinstance(d_[0], int) and not self.pops_saved(d_[0]) for d_ in self.reach_defs[(k, r_)]) for r_ in cr_):
                                creg_ = cr_
                                at_ = self.eax_place(ops[0].imm & 0xFFFFFFFF, len(args)) if cr_ == ("eax",) else 0
                                args = args[:at_] + ["%s:1004" % self.var_read(k, r_) for r_ in cr_] + args[at_:]
                                creg_ = ("",) * at_ + tuple(cr_)
                        regs_, fast_ = [], False           # the register each argument is in ("": the stack)
                        if ra_:
                            regs_ = list(ra_) + ["ecx"] * ecx_ra_
                        elif creg_:
                            regs_ = list(creg_)
                        if ops[0].type == X.X86_OP_IMM and (not self.od_ret or self.shift64(i)):
                            args, regs_, thiscall, fast_ = self.settle(
                                ops[0].imm & 0xFFFFFFFF, *self.reg_operands(k, args, regs_, thiscall))
                        elif k in self.fast_ptr:       # a __fastcall function through a pointer
                            args = ["%s:1004" % self.var_read(k, r_) for r_ in ("ecx", "edx")] + args[thiscall:]
                            regs_, thiscall, fast_ = ["ecx", "edx"], False, True
                        if ops[0].type == X.X86_OP_IMM:
                            args, regs_ = self.xmm_args(k, args, regs_, thiscall)
                        if thiscall:
                            regs_ = ["ecx"] + regs_
                        self.call_regs[i.address] = regs_ + [""] * (len(args) - len(regs_))
                        pushes, ecx_set = [], False
                        pop_ = self.pop_of(k)
                        if pop_ is not None:
                            if pop_ is not None and esp_after - esp != pop_:
                                self.flow_bad.append("%x pops %d, not %d" % (i.address, pop_, esp_after - esp))
                            elif (self.strict or self.od_ret) and self.taken < pop_:  # (an object built in place, M&B 004e7e30)
                                self.flow_bad.append("%x pops %d, %d written" % (i.address, pop_, self.taken))
                            elif 0 < pop_ < self.taken and not self.od_ret:
                                self.flow_bad.append("%x pops %d of the %d bytes it is given" % (i.address, pop_, self.taken))
                        if ops[0].type == X.X86_OP_IMM and self.callee_pop(ops[0].imm & 0xFFFFFFFF) == 0:
                            # (`push y; push x; call f; mov [esp], eax; call g`: the slots of f's arguments are g's)
                            rd_ = self.reads_sure(k)
                            if rd_ > (self.taken if self.strict else top - esp if top is not None else 0):
                                self.flow_bad.append("%x reads %d bytes of arguments" % (i.address, rd_))
                        toks = []
                        for x in args:
                            t = self.temp("1008" if x.endswith(("1008", "2008")) else "1004")
                            self.emit(k, "OPARG", [t], [x])
                            toks.append(t)
                        tgt = ops[0]
                        if tgt.type == X.X86_OP_IMM:
                            fn = "?FUN_%08x@@YAXXZ" % (tgt.imm & 0xFFFFFFFF)
                            callee, note = fn + ":1004", "s0=" + fn
                        else:
                            callee, note = self.opnd(k, tgt, esp, ebp), ""
                        if k == len(self.ins) - 1 or all(self.ins[q].mnemonic in ("int3", "nop") or
                                                          self.ins[q].mnemonic.startswith("npad")
                                                          for q in range(k + 1, len(self.ins))):
                            note = (note + " noreturn=1").strip()   # nothing after it: the callee never returns
                        if self.byval:
                            sh = len([x for x in self.call_regs[i.address] if x])
                            note = (note + " " + " ".join(("bi%d=%s" % (i + sh, _d)) if n == "bi" else
                                                          ("bs%d=%s" % (i + sh, _d)) if n == "bs" else
                                                          ("bw%d=%d.%x" % (i + sh, n[1], _d)) if isinstance(n, tuple) else
                                                          ("bn%d=%s" % (i + sh, _d)) if n == "bn" else
                                                          ("bv%d=%d" % (i + sh, n)) if n > 0 else
                                                          ("bc%d=%d.%x" % (i + sh, -n, _d))
                                                          for i, _b, _d, n in self.byval)).strip()
                        if creg_:
                            self.custom_calls[tgt.imm & 0xFFFFFFFF] = creg_
                        if keep_ is not None:
                            note = (note + " nested=1").strip()   # its result is the outer call's argument
                        if fast_:
                            note = (note + " fastcall=1").strip()
                        elif thiscall:
                            note = (note + " thiscall=1").strip()
                            if os.environ.get("L2C_ECXFIRST", "1") == "1" and self.ecx_first(k):
                                note = (note + " ecxfirst=1").strip()
                        elif args and ((ops[0].type != X.X86_OP_IMM and self.pop_of(k)) or (
                                pops is None and conv_ is None and ops[0].type != X.X86_OP_IMM and top is not None and esp_after == top > esp) or (
                                conv_[0] == "pops" if conv_ is not None else ((not self.caller_cleans(k) and not (
                                tgt.type == X.X86_OP_IMM and self.callee_pop(tgt.imm & 0xFFFFFFFF) == 0) and not (   # (its own `ret` pops nothing)
                                esp_after == esp and not self.od_ret and self.all_caller_popped(k, 4 * len(args))))
                                # (`push a; call [f]; push b; call [g]; add esp, 8`: the one cleanup takes both calls')
                                if pops is None else pops) or (
                                tgt.type == X.X86_OP_IMM and not self.byval and not self.od_ret and
                                os.environ.get("L2C_CALLEEECX", "1") == "1" and
                                any(x == "" for x in self.call_regs[i.address]) and
                                self.callee_pop(tgt.imm & 0xFFFFFFFF) == 4 * self.call_regs[i.address].count("")))):
                            note = (note + " stdcall=1").strip()   # no `add esp` / `pop` for its arguments before the
                            #                                     next call or branch: the callee popped them
                        if (tgt.type != X.X86_OP_IMM or self.imported(k)) and top is not None and top > esp and args and not thiscall and not fast_ and \
                                (esp_after > esp) != ("stdcall=1" in note) and not self.byval and sret_ is None:
                            # through a pointer: one answer, the one the depth of the stack was carried on with
                            note = " ".join(x for x in note.split() if x != "stdcall=1") + " stdcall=1" * (esp_after > esp)
                            note = note.strip()
                        if self.x87f.result.get(k):               # x87 code after it reads st0: a float result,
                            # at x87 precision (cl's code for a `double` return; a float one adds a rounding store),
                            # or the function's own float result when st0 goes straight to its ret
                            t = self.temp(F4 if self.x87_tail(k + 1) and self.float_fn() else self.call_ftype(k))
                            self.emit(k, "OPCALL", [t], [callee] + toks, note)
                            self.fpu.append(t)
                            flags = None
                            esp = esp_after
                            continue
                        if self.xmm_result(k) and any(d_ == (k, "xmm0") for ds_ in self.reach_defs.values() for d_ in ds_):
                            self.xmm_conv = True
                            self.emit(k, "OPCALL", ["%s:%s" % (self.var_written(k, "xmm0"), self.xmm_result(k))],
                                      [callee] + toks, (note + " xret=1").strip())
                            flags = None
                            esp = esp_after
                            continue
                        if sret_ is not None:
                            t_s = self.temp()
                            self.emit(k, "OPCALL", [t_s], [callee] + toks, (note + " sret=%d" % sret_[1]).strip())
                            self.out_args[sret_[0]] = (t_s, sret_[1])
                            self.sret_block[sret_[0]] = sret_[1]
                            esp = esp_after
                            flags = None
                            continue
                        used = self.used_after((k, "eax"))
                        # the web joins eax across a partial write: `call; ..; mov al, 1; ret` (a bool function)
                        # reaches the ret through al's write, which reads nothing of the call's result
                        if used and os.environ.get("L2C_EAXREAD", "1") == "1" and not self.readers((k, "eax")) and \
                                (k, "eax") not in self.merge_old:
                            used = False
                        d = ["%s:1004" % self.var_written(k, "eax")] if used else []
                        if k in self.call64:                # its edx:eax is one __int64 an add / sub reads
                            d = ["%s:1008" % self.var_written(k, "eax")]
                        if k in self.edx_ret and k not in self.call64 and (self.ret_joins(k) or any(
                                x not in self.skip and x not in self.pair_pieces and x not in self.pairs and
                                x not in self.st64 and self.ins[x].mnemonic not in ("call", "ret")
                                for x in self.readers((k, "edx")))):
                            # edx:eax read apart: one __int64, its halves split (cl: a mov each)
                            t64, t2 = self.temp("1008"), self.temp("1008")
                            self.emit(k, "OPCALL", [t64], [callee] + toks, note)
                            if used:
                                self.emit(k, "OPASSIGN", d, [t64])
                            self.emit(k, "sar", [t2], [t64, "32:1004"])
                            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "edx")], [t2])
                            esp = esp_after
                            flags = None
                            continue
                        self.emit(k, "OPCALL", d, [callee] + toks, note)
                        if k in self.call64:
                            self.edx_half(k)
                        esp = esp_after
                        flags = None
                    elif m == "ret":
                        if ops and not getattr(self, "ret_seen", False):
                            self.ret_pop = ops[0].imm
                        self.ret_seen = True                # the first ret's: a row whose size runs into the next
                        #                                     function (Spore 0094d360: `ret 4`, then its `ret 8`)
                        if k in self.sys_ret and not self.ret64.get(k):       # edx:eax as rdtsc, rdmsr .. left it
                            self.value_ret = self.i64_ret = True
                            self.value_rets += 1
                            self.emit(k, "OPRET", [], [self.sys_val[self.sys_ret[k]]])
                        elif k in self.ret64 and not self.fpu:   # edx:eax: an __int64 (find_i64); not beside a float in st0
                            self.value_ret = self.i64_ret = True
                            self.value_rets += 1
                            self.emit(k, "OPRET", [], [self.ret64[k] or self.ret_pair(k)])
                        elif getattr(self, "vec_ret", None):   # xmm0 / mm0: a vector
                            v_ = self.var_read(k, self.vec_ret)
                            self.vec_ret_ty = getattr(self, "vec_ret_ty", None) or simd.last_type(self, v_)
                            self.emit(k, "OPRET", [], ["%s:%s" % (v_, self.vec_ret_ty)])
                        elif self.fpu:                      # st0 at ret: a float return
                            self.float_ret = True
                            self.value_ret = True
                            self.emit(k, "OPRET", [], [self.fpu[-1]])
                        elif self.fn_value and (self.used_after(None, k=k, reg="eax") or (
                                (not self.od_ret or getattr(self, "kind", None) == "filter") and self.reach_defs.get((k, "eax")) and
                                all(isinstance(d[0], int) and self.ins[d[0]].mnemonic == "call"
                                    for d in self.reach_defs[(k, "eax")]))):
                            # (`call f; ret` in a function other paths return a value from: `return f(..);`)
                            self.value_ret = True
                            w = self.ret_width(k)
                            rd = self.reach_defs.get((k, "eax")) or set()
                            if w == 1 or (rd and all(d[0] in self.bool01 for d in rd)):
                                self.byte_rets += 1         # (a 0 / 1 of `neg; sbb; inc` returned with al ones)
                            elif rd and all(isinstance(d[0], int) and self.ins[d[0]].mnemonic == "and" and
                                            re.match(r"^e?ax, 1$", self.ins[d[0]].op_str) for d in rd):
                                self.and1_rets += 1         # `and eax, 1`: a 0 / 1, a bool if the other rets write al
                            elif rd and all(isinstance(d[0], int) and self.ins[d[0]].mnemonic == "call" for d in rd):
                                # `return f();`: a call's eax passed through says nothing of the width (a bool
                                # callee's al is returned as is); run() decides it from the other rets
                                self.call_rets.append((len(self.lines), {self.ins[d[0]].address for d in rd}))
                            self.value_rets += 1
                            if w == 4 and getattr(self, "wide_ret", False) and rd and not any(
                                    not self.ins[d[0]].operands or self.ins[d[0]].operands[0].size == 4 or (d[0], "eax") in self.merge for d in rd):
                                t = self.temp()             # (a byte written into a zeroed eax)
                                self.emit(k, "OPASSIGN", [t], ["%s:%s" % (self.var_read(k, "eax"), "2001" if all(
                                    self.ins[d[0]].operands[0].size == 1 for d in rd) else "2002")])
                                self.emit(k, "OPRET", [], [t])
                                continue
                            self.emit(k, "OPRET", [], ["%s:%s" % (self.var_read(k, "eax"), {1: "2001", 2: "2002"}.get(w, "1004"))])
                        else:
                            self.emit(k, "OPRET", [], [])
                    elif m == "jmp":
                        tgt = ops[0]
                        if tgt.type == X.X86_OP_IMM and self.va <= tgt.imm < self.va + self.size and self.fpu and \
                                self.od_ret and self.x87_tail(k):
                            self.float_ret = True               # /Od `return f();` of a float: st0 into the shared
                            self.value_ret = True               # epilogue
                            self.emit(k, "OPRET", [], [self.fpu.pop()])
                        elif tgt.type == X.X86_OP_IMM and self.va <= tgt.imm < self.va + self.size:
                            if not (tgt.imm in self.fjoin and self.join_edge(k, tgt.imm, flags, self.carry)):
                                self.emit(k, "OPGOTO", [], ["s0:0", "->"], "s0=L%x" % tgt.imm)
                            depth.setdefault(tgt.imm, esp)
                            self.fpu_branch(tgt.imm, len(self.lines) - 1)
                        elif tgt.type == X.X86_OP_IMM and self.needs_frame(tgt.imm & 0xFFFFFFFF):
                            raise Unsupported(self.cut_out())  # no call: the same function goes on there
                        elif self.is_tailjmp(i) and self.fpu and tgt.type == X.X86_OP_IMM and not self.od_ret and \
                                self.is_ftol(tgt.imm & 0xFFFFFFFF):     # `return (int)x;`
                            self.value_ret = True
                            self.value_rets += 1
                            t = self.temp()
                            self.emit(k, "OPASSIGN", [t], [self.fpu.pop()])
                            self.emit(k, "OPRET", [], [t])
                        elif self.is_tailjmp(i) and esp != self.start[0] and not self.partial:
                            # the frame still stands: cl leaves so only for a function declared never to return, and
                            # one without arguments (a `jmp` in place of `call; int3`)
                            if tgt.type != X.X86_OP_IMM or self.callee_pop(tgt.imm & 0xFFFFFFFF) or \
                                    self.callee_reads(tgt.imm & 0xFFFFFFFF)[0]:
                                self.flow_bad.append("the jump out at %x with %d bytes of frame standing" % (
                                    i.address, self.start[0] - esp))
                            fn = "?FUN_%08x@@YAXXZ" % (tgt.imm & 0xFFFFFFFF)
                            self.call_regs[i.address] = []
                            self.emit(k, "OPCALL", [], [fn + ":1004"], "s0=" + fn + " noreturn=1")
                        elif tgt.type == X.X86_OP_IMM or self.is_tailjmp(i):
                            # a tail call: real IL has a plain OPCALL here (the jmp is chosen in codegen). Its stack
                            # arguments are the caller's own argument slots, as this function left them (f3 0056b620:
                            # `mov [esp+8], 1; jmp` passes key and 1): the current value of each `_aN` variable.
                            arity = max([(o - 4) // 4 + 1 for o in self.args_read] + [self.max_ret_pop // 4])
                            args = ["_a%d:1004" % (4 + 4 * j) for j in range(arity)]
                            for j in range(arity):
                                self.args_read.add(4 + 4 * j)
                            thiscall = self.thiscall(k)
                            q_ = k - 1                         # the slot write must be for this call: after the
                            while q_ >= 0 and self.ins[q_].mnemonic != "call":   # last call before the jmp
                                q_ -= 1
                            slot_w = any(self.ins[q].operands and self.ins[q].operands[0].type == X.X86_OP_MEM and
                                         self.ins[q].operands[0].mem.base and
                                         self.md.reg_name(self.ins[q].operands[0].mem.base) == "esp" and
                                         self.ins[q].operands[0].mem.disp > 0 and
                                         self.ins[q].mnemonic.startswith("mov")
                                         for q in range(q_ + 1, k))
                            if thiscall and tgt.type != X.X86_OP_IMM and not self.od_ret and \
                                    (any(q.mnemonic == "ret" for q in self.ins) or not self.this_used) and \
                                    self.max_ret_pop // 4 < arity and \
                                    os.environ.get("L2C_CALLEEECX", "1") == "1":
                                # a __thiscall callee pops its arguments, and cl makes the call a jmp only when that
                                # is what this function's own ret pops (a cdecl function's virtual tail call: none;
                                # no ret at all and no `this` of its own: cdecl as well, Spore 00de4c80)
                                arity = self.max_ret_pop // 4
                                args = args[:arity]
                            if thiscall and tgt.type == X.X86_OP_IMM and arity and slot_w and \
                                    self.callee_pop(tgt.imm & 0xFFFFFFFF) == 0 and \
                                    os.environ.get("L2C_TAILCDECL", "1") == "1":
                                # the callee pops nothing (`ret`) and this function rewrote its own argument slots
                                # for it: a cdecl callee reading them; ecx only a leftover (`mov ecx, [esp+4]; mov
                                # edx, [ecx+0xf0]; mov [esp+4], edx; jmp f`: f(o->m240), Spore 0117bb30)
                                thiscall = False
                            if thiscall and tgt.type == X.X86_OP_IMM:
                                # a __thiscall callee pops its own stack arguments, so it takes exactly what its
                                # `ret N` pops: the slots this function read (ecx's own source among them, as in
                                # `mov ecx, [esp+4]; jmp m`, i.e. `o->m();`) are not its arguments
                                pop = self.callee_pop(tgt.imm & 0xFFFFFFFF)
                                if pop is not None and pop // 4 < arity:   # it only ever drops slots: a callee
                                    arity = pop // 4                       # popping more than this function read
                                    # passes slots nobody wrote here (xb 000c72f0: `add ecx, 0x88; jmp m`)
                                    args = ["_a%d:1004" % (4 + 4 * j) for j in range(arity)]
                            if tgt.type == X.X86_OP_IMM and (not self.od_ret or not any(q.mnemonic == "ret" for q in self.ins)):
                                # (/Od: `sub ecx, 4; jmp m`, the thunk of a second base's virtual)
                                # what the callee takes of this function's own arguments: what its `ret N` pops; what a
                                # cdecl one is seen to read, if that is more than this function touched itself
                                t_ = tgt.imm & 0xFFFFFFFF
                                n_ = (self.callee_pop(t_) or self.callee_reads(t_)[0]) // 4
                                if n_ > arity or self.callee_pop(t_):
                                    args = ["_a%d:1004" % (4 + 4 * j) for j in range(n_)]
                                    self.args_read.update(4 + 4 * j for j in range(n_))
                                    if not any(q.mnemonic == "ret" for q in self.ins):
                                        self.ret_pop = max(self.ret_pop, self.callee_pop(t_) or 0)
                            elif not self.od_ret and not self.max_ret_pop:
                                # through a pointer: the target is not known, but the callers of this function are, and
                                # what they pass on the stack goes along
                                import callers
                                n_, pops_ = callers.given(self.img, self.va) or (0, None)
                                rets_ = any(q.mnemonic == "ret" for q in self.ins)
                                # (a method pops its own: one that a cdecl function jumps to has none on the stack)
                                if n_ > arity and pops_ is not None and not (pops_ and rets_) and (pops_ or not thiscall):
                                    args = ["_a%d:1004" % (4 + 4 * j) for j in range(n_)]
                                    self.args_read.update(4 + 4 * j for j in range(n_))
                                if pops_ and not rets_:
                                    self.ret_pop = max(self.ret_pop, 4 * len(args))
                                own_ = self.pop_of(k)          # (an import that pops its arguments: LeaveCriticalSection)
                                if own_ and not pops_ and not rets_ and not thiscall:
                                    args = ["_a%d:1004" % (4 + 4 * j) for j in range(own_ // 4)]
                                    self.args_read.update(4 + 4 * j for j in range(own_ // 4))
                                    self.ret_pop = max(self.ret_pop, own_)
                            if tgt.type == X.X86_OP_IMM and not self.od_ret and type(esp) is int and esp < 0 and \
                                    not self.callee_reads(tgt.imm & 0xFFFFFFFF)[0]:
                                args = []                      # (`jmp terminate`, the frame standing: it gets nothing)
                            note = "s0=?FUN_%08x@@YAXXZ" % (tgt.imm & 0xFFFFFFFF) if tgt.type == X.X86_OP_IMM else ""
                            regs_, fast_ = [], False
                            if thiscall:
                                args = ["%s:1004" % self.var_read(k, "ecx")] + args
                            if tgt.type == X.X86_OP_IMM and not self.od_ret:
                                args, regs_, thiscall, fast_ = self.tail_regs(k, args, thiscall)
                            elif k in self.fast_ptr:
                                args = ["%s:1004" % self.var_read(k, r_) for r_ in ("ecx", "edx")] + args[thiscall:]
                                regs_, thiscall, fast_ = ["ecx", "edx"], False, True
                            if tgt.type == X.X86_OP_IMM:
                                args, regs_ = self.xmm_args(k, args, regs_, thiscall)
                            self.call_regs[i.address] = ["ecx"] * thiscall + regs_
                            if fast_:
                                note = (note + " fastcall=1").strip()
                            elif thiscall:
                                note = (note + " thiscall=1").strip()
                            elif args and not self.od_ret and (self.callee_pop(tgt.imm & 0xFFFFFFFF) == 4 * len(args)
                                                               if tgt.type == X.X86_OP_IMM else bool(self.ret_pop) or
                                                               self.pop_of(k) == 4 * len(args)):      # (.. or as the import is known to)
                                note = (note + " stdcall=1").strip()   # (it pops them, as this function's own ret does)
                            toks = []
                            for x in args:
                                t = self.temp()
                                self.emit(k, "OPARG", [t], [x])
                                toks.append(t)
                            fn = "?FUN_%08x@@YAXXZ:1004" % (tgt.imm & 0xFFFFFFFF) if tgt.type == X.X86_OP_IMM else \
                                self.opnd(k, tgt, esp, ebp)   # `jmp [edx+0x18]`: the callee is the vtable slot
                            if getattr(self, "xmm_ret", False):
                                if tgt.type != X.X86_OP_IMM or not self.xmm_result(k):
                                    raise Unsupported("a float result in xmm0 from a jump")
                                r = self.temp(self.xmm_result(k))
                                self.emit(k, "OPCALL", [r], [fn] + toks, (note + " xret=1").strip())
                                self.emit(k, "OPRET", [], [r])
                            elif tgt.type == X.X86_OP_IMM and not self.od_ret and not self.fpu and \
                                    x87flow.signature(self.img, tgt.imm & 0xFFFFFFFF)[1] and \
                                    x87flow.signature(self.img, self.va)[1]:
                                # the callee comes back with a value in st0, and so does this function on every path
                                self.float_ret = self.value_ret = True
                                r = self.temp(F8)
                                self.emit(k, "OPCALL", [r], [fn] + toks, note)
                                self.emit(k, "OPRET", [], [r])
                            elif self.fn_value or self.ret8:   # a value function: the tail call's result is the return
                                r = self.temp("1008" if self.ret8 else "1004")
                                if self.ret8:
                                    self.value_ret = self.i64_ret = True
                                self.emit(k, "OPCALL", [r], [fn] + toks, note)
                                self.emit(k, "OPRET", [], [r])
                            else:
                                self.emit(k, "OPCALL", [], [fn] + toks, note)
                                self.emit(k, "OPRET", [], [])
                            pushes, ecx_set = [], False
                        else:
                            raise Unsupported("indirect jmp (a switch table?)")
                    elif m.startswith("fcmov") and len(ops) == 2 and m[5:] in ("b", "nb", "e", "ne", "be", "nbe"):
                        if flags is None or not self.fpu:
                            raise Unsupported("%s without a compare" % m)
                        a, b2, cc = self.cond(k, flags, {"nb": "ae", "nbe": "a"}.get(m[5:], m[5:]))
                        t = self.temp(F8)
                        self.emit(k, "OPSELECT", [t], [a, b2, self.fpu[self.st(ops[1])], self.fpu[-1]], "cc=%s" % cc)
                        self.fpu[-1] = t
                    elif m.startswith("f") or m == "wait":
                        self.xflags = None
                        self.x87(k, i, esp, ebp)
                        if self.xflags is not None:           # fcomi: the flags themselves
                            flags = self.last_comiss = self.xflags
                    elif self.is_sse(i):
                        flags = self.sse(k, i, esp, ebp, flags)
                    elif m == "test" and self.status_test(k):
                        if self.fax is None:
                            raise Unsupported("a float compare's status from nowhere known")
                        self.fmask, self.ftest, flags = self.status_mask(k), self.fax, None
                    elif m in CCOF or m in ("jp", "jnp", "jpe", "jpo"):
                        if self.fmask is None and flags is not None and flags is getattr(self, "last_comiss", None) \
                                and ("fcomi", m) in FCC and os.environ.get("L2C_COMISS", "1") == "1":
                            # comiss / ucomiss set ZF, PF, CF as fcomi does (unordered sets all three): `jbe` jumps
                            # on !(a > b), NaN included, so the code it skips runs when a > b
                            self.fmask, self.ftest = "fcomi", flags
                        if self.fmask is not None:          # a float compare: fcom* / fnstsw / test ah, MASK / jcc
                            jm = {"jpe": "jp", "jpo": "jnp", "jz": "je", "jnz": "jne"}.get(m, m)
                            cc = FCC.get((self.fmask, jm)) or status_cc(self.fmask, jm)
                            if cc is None:
                                raise Unsupported("float compare %s with %s" % (
                                    self.fmask if isinstance(self.fmask, str) else "mask 0x%x" % self.fmask, m))
                            t = self.temp("9000")
                            fa, fb = self.ftest
                            near = {self.ins[q].mnemonic for q in (k - 1, k + 1) if 0 <= q < len(self.ins)}
                            if cc in ("ord", "unord", "lg", "eu") or self.fmask == "fcomi" and cc in ("e", "ne") and \
                                    not near & {"jp", "jnp"}:     # (`jp; je`: the NaN has gone by the jp)
                                fa, fb, cc = self.fcond(k, fa, fb, {"ord": "np", "unord": "p", "lg": "ne", "eu": "e"}.get(cc, cc))
                            if fa.endswith(":" + F8) or fb.endswith(":" + F8):   # fldz / fld1 against a double:
                                fa, fb = (re.sub(r"^(-?\d+):%s$" % F4, r"\1:%s" % F8, x) for x in (fa, fb))
                            self.emit(k, "OPCMP", [t], [fa, fb])
                            fneg = cc.startswith("!")
                            self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x%s" % (
                                cc.lstrip("!"), ops[0].imm, " fneg=1" if fneg else ""))
                            depth.setdefault(ops[0].imm, esp)
                            self.fpu_branch(ops[0].imm, len(self.lines) - 2)
                            if self.fmask == "fcomi":
                                self.fmask = None
                            continue
                        if m not in CCOF:
                            raise Unsupported("parity branch")
                        tgt = ops[0].imm
                        t = self.temp("9000")
                        a, b2 = flags or ("0:1004", "0:1004")
                        if flags is None:
                            if os.environ.get("L2C_NOFLAGS", "1") == "1" and not self.od_ret:
                                raise Unsupported("a branch on flags nothing known set")
                            self.flow_bad.append("flags at %x" % i.address)
                        fj_ = tgt in self.fjoin and k + 1 < len(self.ins)
                        if tgt in self.fjoin and not fj_:
                            self.flow_bad.append("flags joined at %x" % tgt)
                        if fj_ and self.fjoin[tgt][0] == "any":
                            self.join_edge(k, tgt, flags, self.carry)
                            fj_ = False
                        sb_ = m in ("js", "jns") and not fj_ and b2 == "0:1004" and self.sign_bit(k)
                        if sb_:
                            ty_ = a.rsplit(":", 1)[-1]         # `x & 0x80000000` (x < 0 is jl)
                            t2 = "%s:%s" % (self.temp().rsplit(":", 1)[0], ty_)
                            self.emit(k, "and", [t2], [a, "%d:%s" % (-(1 << (8 * sb_ - 1)), "1004" if sb_ == 4 else ty_)])
                            self.emit(k, "OPCMP", [t], [t2, b2])
                            self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x" % (
                                "ne" if m == "js" else "e", tgt))
                            depth.setdefault(tgt, esp)
                            self.fpu_branch(tgt, len(self.lines) - 2)
                            continue
                        a, b2, cj = self.cond(k, (a, b2) if flags is None else flags, m[1:])
                        self.emit(k, "OPCMP", [t], [a, b2])
                        if fj_:                             # this edge's own copy of the reader
                            self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x" % (
                                CCINV[cj], self.ins[k + 1].address))
                            self.lines.append("L %x" % (i.address + 1))
                            self.join_edge(k, tgt, flags, self.carry)
                            depth.setdefault(tgt, esp)
                            continue
                        self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x" % (cj, tgt))
                        depth.setdefault(tgt, esp)
                        self.fpu_branch(tgt, len(self.lines) - 2)
                    elif m == "sbb" and len(ops) == 2 and ops[0].type == ops[1].type == X.X86_OP_REG and \
                            ops[0].reg == ops[1].reg:
                        # `sbb r, r` = -CF: 0 or -1 from the last compare (`cmp a, b`: a <u b; `neg x`: x != 0)
                        if self.carry is None:
                            raise Unsupported("sbb after an unknown carry")
                        a, b2, cc = self.carry
                        d = self.dst(k, ops[0], esp, ebp)
                        self.emit(k, "OPSETCC", [d], [a, b2], "cc=%s neg=1" % cc)
                        if ops[0].size == 4:
                            self.bform[d.rsplit(":", 1)[0]] = ("mask", (a, b2, cc))
                        flags = Flags(d, "0:1004", "carry")
                        self.carry = (d, "0:1004", "ne")
                    elif m in ("adc", "sbb") and len(ops) == 2 and self.carry is not None:
                        # adc / sbb outside an __int64 pair the pre-pass folded (a pair kept in registers, pushed as
                        # an argument: M&B Operation::execute): d = x +/- y +/- CF, CF as the 0 / 1 of its compare
                        ca, cb, cc = self.carry
                        x, y = self.opnd(k, ops[0], esp, ebp), self.opnd(k, ops[1], esp, ebp)
                        d = self.dst(k, ops[0], esp, ebp)
                        c, t = "%s:1004" % self.temp().rsplit(":", 1)[0], self.temp(d.rsplit(":", 1)[1])
                        self.emit(k, "OPSETCC", [c], [ca, cb], "cc=%s" % cc)
                        more = self.flag_reads(k) & {"b", "ae", "be", "a"}
                        op_ = "add" if m == "adc" else "sub"
                        if more and m == "sbb":          # the carry out: of either step
                            c1 = self.temp()
                            self.emit(k, "OPSETCC", [c1], [x, y], "cc=b")
                        elif more:
                            c1, y0 = self.temp(), self.temp(y.rsplit(":", 1)[1])
                            self.emit(k, "OPASSIGN", [y0], [y])
                            y = y0
                        self.emit(k, op_, [t], [x, y])
                        if more:
                            c2, co = self.temp(), self.temp()
                            if m == "adc":
                                self.emit(k, "OPSETCC", [c1], [t, y], "cc=b")
                            else:
                                self.emit(k, "OPSETCC", [c2], [t, c], "cc=b")
                        self.emit(k, op_, [d], [t, c])
                        if more:
                            if m == "adc":
                                self.emit(k, "OPSETCC", [c2], [d, c], "cc=b")
                            self.emit(k, "or", [co], [c1, c2])
                        flags = Flags(d, "0:1004", "carry")
                        self.carry = (co, "0:1004", "ne") if more else None
                    elif m.startswith("set") and (("j" + m[3:]) in CCOF or m in ("setp", "setnp") and flags is not None and
                                                  re.search(r":[45e]00[48]$", flags[0])) and ops and ops[0].type == X.X86_OP_REG:
                        # setcc r8 after cmp / test: the comparison's value (0 / 1) in a byte register
                        a, b2 = flags or ("0:1004", "0:1004")
                        if flags is None:
                            raise Unsupported("set%s without a compare" % m[3:])
                        rr = full(self.md.reg_name(ops[0].reg))
                        pre0 = self.od_ret and k >= 2 and self.ins[k - 1].mnemonic in ("cmp", "test") and \
                            self.ins[k - 2].mnemonic == "xor" and \
                            self.ins[k - 2].op_str == "%s, %s" % (rr, rr)
                        a, b2, cc = self.cond(k, flags, m[3:])
                        self.emit(k, "OPSETCC", [self.dst(k, ops[0], esp, ebp)],
                                  [a, b2], "cc=%s%s" % (cc, " pre0=1" if pre0 else ""))
                    elif m.startswith("set") and (("j" + m[3:]) in CCOF or m in ("setp", "setnp") and flags is not None and
                                                  re.search(r":[45e]00[48]$", flags[0])) and ops and ops[0].type == X.X86_OP_MEM:
                        # setcc byte [m]: the comparison's value stored (a bool local: M&B Operation::execute)
                        if flags is None:
                            raise Unsupported("set%s without a compare" % m[3:])
                        a, b2, cc = self.cond(k, flags, m[3:])
                        t = "%s:2001" % self.temp().rsplit(":", 1)[0]
                        self.emit(k, "OPSETCC", [t], [a, b2], "cc=%s" % cc)
                        self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [t])
                    elif m.startswith("cmov") and ("j" + m[4:]) in CCOF and len(ops) == 2 and \
                            ops[0].type == X.X86_OP_REG:
                        # cmovcc d, s after cmp / test: d = cc ? s : d (cl's branch-free select; flags unchanged)
                        if flags is None:
                            raise Unsupported("%s without a compare" % m)
                        a, b2, cc = self.cond(k, flags, m[4:])
                        x, y = self.opnd(k, ops[1], esp, ebp), self.opnd(k, ops[0], esp, ebp)
                        self.emit(k, "OPSELECT", [self.dst(k, ops[0], esp, ebp)], [a, b2, x, y], "cc=%s" % cc)
                    elif m in ("cmp", "test"):
                        a, b2 = self.opnd(k, ops[0], esp, ebp), self.opnd(k, ops[1], esp, ebp)
                        if m == "test" and a == b2:
                            b2 = "0:1004"
                        elif m == "test":                      # test a, b: the flags of a & b (not of a - b)
                            t = "%s:%s" % (self.temp().rsplit(":", 1)[0], a.rsplit(":", 1)[-1])
                            self.emit(k, "and", [t], [a, b2])
                            a, b2 = t, "0:%s" % a.rsplit(":", 1)[-1]
                        if os.environ.get("L2C_CMPKEPT", "1") == "1":
                            a, b2 = self.kept_operands(k, a, b2)
                        flags = Flags(a, b2, "cmp" if m == "cmp" else "logic")
                        self.carry = (a, b2, "b") if m == "cmp" else ("0:1004", "0:1004", "ne") \
                            if "b" in self.flag_reads(k) else None
                    elif m == "mov" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                            ops[0].reg == ops[1].reg and ops[0].size == 4:
                        pass                                   # `mov edi, edi`: alignment filler (after a jmp)
                    elif m == "mov" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                            self.md.reg_name(ops[1].reg) == "esp" and self.md.reg_name(ops[0].reg) != "ebp":
                        self.esp_alias[k] = esp                # `mov eax, esp`: eax points at the outgoing area
                        if self.strict > 2 and any(r_[0] == esp for r_ in self.regions):
                            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [self.frame_name(esp, "1004")],
                                      "s0=&")
                    elif self.od_ret and m == "mov" and ops[0].type == X.X86_OP_MEM and ops[1].type == X.X86_OP_REG \
                            and self.md.reg_name(ops[1].reg) == "esp" and ebp is not None and \
                            ops[0].mem.base and self.md.reg_name(ops[0].mem.base) == "ebp" and not ops[0].mem.index \
                            and self.out_top is not None and k not in self.eh_ins and k >= 1 and \
                            self.ins[k - 1].mnemonic == "sub" and self.ins[k - 1].op_str.startswith("esp, "):
                        # /Od `sub esp, N; mov [ebp-x], esp`: an inline constructor's `this` (a compiler temporary)
                        # building a by-value argument in place; its reloads point at the outgoing area
                        if self.od_region:
                            # an object no rule below names: its room is a local's, built by the code as it stands
                            # (stores, calls on its members through the saved address), then passed by value
                            n_ = int(self.ins[k - 1].op_str.split(",")[1], 0)
                            self.aggregates.add((esp, n_))
                            t = self.temp()
                            self.emit(k, "OPASSIGN", [t], [self.frame_name(esp, "1004")], "s0=&")
                            self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], esp, ebp)], [t])
                            self.out_args[esp] = (t, n_)
                            self.bv_block[esp] = n_
                            continue
                        nest = self.nested_inplace(k, ebp) if os.environ.get("L2C_NESTED", "1") == "1" else None
                        if nest:
                            # a copy constructor with a member's own copy constructor: the object is the copy of
                            # one frame object (`*(S*)&p`); the window's instructions are that copy
                            end, base, sig, slots = nest
                            t = self.temp()
                            self.emit(k, "OPASSIGN", [t], [self.frame_name(base, "1004")], "s0=&")
                            self.out_args[esp] = (t, int(self.ins[k - 1].op_str.split(",")[1], 0))
                            self.bn_block[esp] = sig
                            self.inplace_slots.update(ebp + d_ for d_ in slots)
                            self.skip.update(range(k + 1, end))
                            continue
                        self.slot_esp[ebp + ops[0].mem.disp] = esp
                        self.inplace_slots.add(ebp + ops[0].mem.disp)
                        self.inplace_at = esp
                        self.inplace_ats.append(esp)
                    elif self.od_ret and m == "mov" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_MEM \
                            and ops[1].mem.base and self.md.reg_name(ops[1].mem.base) == "ebp" and \
                            not ops[1].mem.index and ebp is not None and ebp + ops[1].mem.disp in self.slot_esp:
                        self.esp_alias[k] = self.slot_esp[ebp + ops[1].mem.disp]
                        self.inplace_alias.add(k)
                    elif m in ("mov", "movzx", "movsx"):
                        if ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) == "ecx":
                            ecx_set = True
                        src_ = self.opnd(k, ops[1], esp, ebp)
                        if m == "movsx" and src_.endswith((":2001", ":2002")):
                            src_ = src_[:-5] + (":1001" if src_.endswith(":2001") else ":1002")   # sign-extended
                        self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [src_])
                        flags = flags
                    elif m == "lea" and ops[1].mem.base == ops[0].reg and not ops[1].mem.index and not ops[1].mem.disp:
                        pass                                   # `lea esp, [esp]` / `lea ecx, [ecx]`: alignment filler
                    elif m == "lea" and self.md.reg_name(ops[0].reg) == "esp" and ebp is not None and \
                            self.md.reg_name(ops[1].mem.base or 0) == "ebp" and not ops[1].mem.index:
                        esp = ebp + ops[1].mem.disp            # (`lea esp, [ebp-0x10]`: the epilogue after an _alloca)
                    elif m == "lea":
                        self.lea(k, ops, esp, ebp)
                    elif m == "add" and any(q_ == k for q_, _r in self.zero_reads):
                        # `add r, t` with t the sign bit of a folded division (div_linear): t is 0
                        d = self.dst(k, ops[0], esp, ebp)
                        z1 = (k, full(self.md.reg_name(ops[1].reg))) in self.zero_reads
                        x = self.opnd(k, ops[0] if z1 else ops[1], esp, ebp)
                        if x != d:
                            self.emit(k, "OPASSIGN", [d], [x])
                        flags, self.carry = (d, "0:1004"), None
                    elif m == "or" and i.address not in getattr(self, "byte_fresh", ()) and not self.flag_reads(k) and \
                            self.low_ones(k) and self.reach_defs.get((k, full(self.md.reg_name(ops[0].reg)))):
                        self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, full(self.md.reg_name(ops[0].reg)))], ["-1:1004"])
                        flags = self.carry = None
                    elif m in ("or", "and", "xor") and self.merge and self.part_logic(k, i):
                        flags = self.carry = None
                    elif m in ARITH:
                        d = self.dst(k, ops[0], esp, ebp)
                        if m == "xor" and ops[0].type == X.X86_OP_REG and len(ops) == 2 and ops[1].type == X.X86_OP_REG \
                                and ops[0].reg == ops[1].reg:
                            self.emit(k, "OPASSIGN", [d], ["0:1004"])
                            flags = (d, "0:1004")
                            if self.flag_reads(k) & {"b", "ae", "be", "a"}:
                                self.carry = ("0:1004", "0:1004", "ne")
                            continue
                        if m == "or" and ops[0].size == 1 and i.address in getattr(self, "byte_fresh", ()):
                            self.emit(k, "OPASSIGN", [d], ["-1:" + d.rsplit(":", 1)[1]])
                            flags = (d, "0:1004")
                            continue
                        if m in ("or", "and") and ops[0].type == X.X86_OP_REG and ops[0].size == 4 and len(ops) == 2 \
                                and (ops[1].type == X.X86_OP_IMM and (ops[1].imm & 0xFFFFFFFF) ==
                                     (0xFFFFFFFF if m == "or" else 0) or self.all_ones(k)) and \
                                all(x[0] in ("entry", "undef") or self.ins[x[0]].mnemonic == "call"
                                    for x in self.reach_defs.get((k, full(self.md.reg_name(ops[0].reg))),
                                                                 {("undef",)})):
                            # `or r, -1` / `and r, 0` of a register nothing set (or a call's clobber): cl's short
                            # form of a constant
                            v = "-1:1004" if m == "or" else "0:1004"
                            self.emit(k, "OPASSIGN", [d], [v])
                            flags = (d, "0:1004")
                            continue
                        if ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) == "ecx":
                            ecx_set = True
                        a = self.opnd(k, ops[0], esp, ebp)
                        b2 = self.opnd(k, ops[1], esp, ebp) if len(ops) > 1 else "1:1004"
                        bf = self.bform.get(a.rsplit(":", 1)[0])
                        if bf and bf[0] == "mask" and m == "add" and b2 == "1:1004":
                            c = bf[1]                          # -(c) + 1 = !c as 0 / 1
                            nc = (c[0], c[1], INVCC[c[2]])
                            self.emit(k, "OPSETCC", [d], [nc[0], nc[1]], "cc=%s" % nc[2])
                            self.bform[d.rsplit(":", 1)[0]] = ("bool", nc)
                            flags, self.carry = (d, "0:1004"), None
                            continue
                        if bf and bf[0] == "mask" and m == "and":
                            c = bf[1]                          # mask(c) & X = c ? X : 0 (cl's branch-free select)
                            self.emit(k, "OPSELECT", [d], [c[0], c[1], b2, "0:1004"], "cc=%s" % c[2])
                            flags, self.carry = (d, "0:1004"), None
                            continue
                        if m == "add" and d.rsplit(":", 1)[0] == a.rsplit(":", 1)[0] and self.adc_follows(k):
                            t0 = self.temp()                   # the old value, for the carry an adc reads
                            self.emit(k, "OPASSIGN", [t0], [a])
                            a_old = t0
                        else:
                            a_old = a
                        rd_ = self.flag_reads(k) if m not in ("and", "or", "xor") else ()
                        x_ = y_ = bit_ = None
                        if m == "sub" and rd_ & {"l", "ge", "g", "le", "b", "ae", "be", "a"}:
                            x_, y_ = self.kept_operands(k, a, b2)    # what l / b .. compare: the operands
                            if x_ == a and (a == d or a.startswith("[")):
                                x_ = self.temp(a.rsplit(":", 1)[1])
                                self.emit(k, "OPASSIGN", [x_], [a])
                            if y_ == b2 and b2.rsplit(":", 1)[0] == d.rsplit(":", 1)[0]:
                                y_ = self.temp(b2.rsplit(":", 1)[1])
                                self.emit(k, "OPASSIGN", [y_], [b2])
                        elif m == "add" and rd_ & {"b", "ae", "be", "a"} and a_old is a and not b2.startswith(("[", "?")) and \
                                b2.rsplit(":", 1)[0] == d.rsplit(":", 1)[0]:
                            a_old = self.temp(a.rsplit(":", 1)[1])
                            self.emit(k, "OPASSIGN", [a_old], [a])
                        elif m in ("shl", "sal", "shr", "sar") and rd_ & {"b", "ae", "be", "a"} and re.match(r"\d+:", b2):
                            n_ = int(b2.split(":")[0]) & 31        # CF: the last bit shifted out
                            if n_:
                                w_ = {1: 8, 2: 16}.get(ops[0].size, 32)
                                bit_, s_ = self.temp(), self.temp()
                                self.emit(k, "shr", [s_], [a.rsplit(":", 1)[0] + ":" + {8: "2001", 16: "2002", 32: "2004"}[w_],
                                                           "%d:1004" % (w_ - n_ if m in ("shl", "sal") else n_ - 1)])
                                self.emit(k, "and", [bit_], [s_, "1:1004"])
                        if m == "sar" and a[-5:] in (":2001", ":2002"):
                            a = a[:-5] + (":1001" if a.endswith("1") else ":1002")      # the sign comes in from the left
                        self.emit(k, ARITH[m], [d], [a, b2])
                        flags = Flags(d, "0:1004", {"sub": "sub", "add": "add"}.get(m, "logic" if m in (
                            "and", "or", "xor") else "shift"), x_, y_)
                        # CF: sub a, b -> a <u b; add a, b -> the sum <u a (unsigned overflow), for an adc / sbb
                        self.carry = (x_ or a, y_ or b2, "b") if m == "sub" else (d, a_old, "b") if m == "add" and \
                            not d.startswith("[") else (d, b2, "b") if m == "add" and not b2.startswith("[") and \
                            rd_ & {"b", "ae", "be", "a"} else (bit_, "0:1004", "ne") if bit_ else \
                            ("0:1004", "0:1004", "ne") if m in ("and", "or", "xor") and "b" in self.flag_reads(k) \
                            else None                          # (add [m], x: [m] now <u x)
                    elif m in ("imul", "mul", "div", "idiv") and len(ops) == 1 and (ops[0].size == 2 or ops[0].size == 1 and (
                            m in ("div", "idiv") or (k, "eax") in self.merge)):
                        self.narrow_muldiv(k, i, esp, ebp)
                        flags = self.carry = None
                    elif m in ("imul", "mul") and len(ops) == 1 and ops[0].size == 4 and \
                            os.environ.get("L2C_MULHI", "1") == "1":
                        # edx:eax = eax * x, not a division by a constant: an __int64 product, its halves split out
                        # (`(int)(((__int64)a * b) >> 32)`)
                        ty, t8 = ("1004", "1008") if m == "imul" else ("2004", "2008")
                        x = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" + ty
                        t = self.temp(t8)
                        self.emit(k, "OPMUL", [t], ["%s:%s" % (self.var_read(k, "eax"), ty), x])
                        self.mul64[k] = t
                        if self.readers((k, "edx")):
                            h = self.temp(t8)
                            self.emit(k, "sar" if m == "imul" else "shr", [h], [t, "32:1004"])
                        if self.used_after((k, "eax")):
                            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "eax")], [t])
                        if self.readers((k, "edx")):
                            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "edx")], [h])
                        flags = self.carry = None
                    elif m in ("imul", "mul") and len(ops) == 1 and ops[0].size == 1 and \
                            os.environ.get("L2C_MULHI", "1") == "1":
                        # ax = al * x (`imul bl`): an int product of two chars
                        ty = "1001" if m == "imul" else "2001"
                        x = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" + ty
                        self.emit(k, "OPMUL", ["%s:1004" % self.var_written(k, "eax")],
                                  ["%s:%s" % (self.var_read(k, "eax"), ty), x])
                        flags = self.carry = None
                    elif m == "imul":
                        d = self.dst(k, ops[0], esp, ebp)
                        srcs = [self.opnd(k, o, esp, ebp) for o in (ops[1:] if len(ops) > 1 else ops)]
                        if len(ops) == 2:
                            srcs = [self.opnd(k, ops[0], esp, ebp)] + srcs
                        self.emit(k, "OPMUL", [d], srcs[:2])
                    elif m == "inc" and self.bform.get(self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0], ("",))[0] \
                            == "mask" and os.environ.get("L2C_INCMASK", "1") == "1":
                        # `neg x; sbb r, r; inc r`: -(x != 0) + 1 = (x == 0), as `add r, 1` reads it
                        d = self.dst(k, ops[0], esp, ebp)
                        c = self.bform[self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0]][1]
                        nc = (c[0], c[1], INVCC[c[2]])
                        self.emit(k, "OPSETCC", [d], [nc[0], nc[1]], "cc=%s" % nc[2])
                        self.bform[d.rsplit(":", 1)[0]] = ("bool", nc)
                        self.bool01.add(k)
                        flags, self.carry = (d, "0:1004"), None
                    elif m in ("inc", "dec"):
                        d = self.dst(k, ops[0], esp, ebp)
                        self.emit(k, "add" if m == "inc" else "sub", [d], [self.opnd(k, ops[0], esp, ebp), "1:1004"])
                        flags = Flags(d, "0:1004", "incdec")
                    elif m in ("neg", "not"):
                        d = self.dst(k, ops[0], esp, ebp)
                        x = self.opnd(k, ops[0], esp, ebp)
                        bf = self.bform.get(x.rsplit(":", 1)[0]) if m == "neg" else None
                        if bf:                                 # neg of bool(c) = mask(c); of mask(c) = bool(c);
                            c = bf[1]                          # either way CF = (value != 0) = c
                            nsn = bf[0] == "mask" and c[1] == "0:1004" and c[2] == "ne" and self.od_ret
                            self.emit(k, "OPSETCC", [d], [c[0], c[1]], "cc=%s%s" % (c[2], " neg=1" if bf[0] == "bool"
                                                                                     else " nsn=1" if nsn else ""))
                            self.bform[d.rsplit(":", 1)[0]] = ("mask" if bf[0] == "bool" else "bool", c)
                            flags, self.carry = (d, "0:1004"), c
                            continue
                        self.emit(k, m, [d], [x])
                        if m == "neg":                         # (not leaves the flags alone)
                            flags = Flags(d, "0:1004", "neg")
                            self.carry = (d if x.startswith("[") else x, "0:1004", "ne")
                    elif m == "cdq":
                        pass                                   # edx = sign of eax: implied by the idiv that follows
                    elif m in ("idiv", "div"):
                        ty = "1004" if m == "idiv" else "2004"
                        num = "%s:%s" % (self.var_read(k, "eax"), ty)
                        den = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" + ty
                        q_, r_ = ("%s:%s" % (self.var_written(k, x_), ty) for x_ in ("eax", "edx"))
                        if self.wide_dividend(k):              # edx:eax / x, edx a value of its own (__alldiv's code)
                            t8 = ty[0] + "008"
                            h, h2, l_, n_, d_, q8, r8 = (self.temp("2008" if j < 3 else t8) for j in range(7))
                            self.emit(k, "OPASSIGN", [h], ["%s:2004" % self.var_read(k, "edx")])
                            self.emit(k, "shl", [h2], [h, "32:1004"])
                            self.emit(k, "OPASSIGN", [l_], [num.rsplit(":", 1)[0] + ":2004"])
                            self.emit(k, "or", [n_], [h2, l_])
                            self.emit(k, "OPASSIGN", [d_], [den])
                            self.emit(k, "OPDIV", [q8], [n_, d_])
                            self.emit(k, "OPMOD", [r8], [n_, d_])
                            self.emit(k, "OPASSIGN", [q_], [q8])
                            self.emit(k, "OPASSIGN", [r_], [r8])
                            flags = None
                            continue
                        if q_ in (num, den) and self.readers((k, "edx")):     # (`idiv ecx` on eax's own variable: the
                            t = self.temp(ty)                  # remainder is of what it was, Spore 00ed0030)
                            self.emit(k, "OPDIV", [t], [num, den])
                            self.emit(k, "OPMOD", [r_], [num, den])
                            self.emit(k, "OPASSIGN", [q_], [t])
                            flags = None
                            continue
                        self.emit(k, "OPDIV", [q_], [num, den])
                        self.emit(k, "OPMOD", [r_], [num, den])
                    elif m in ("rep movsd", "rep movsb") or (m == "rep" and i.op_str.startswith("movs")) or \
                            i.op_str.startswith(("movsd", "movsb")) and m == "rep":
                        self.block_copy(k, i)
                    elif m in ("rep stosd", "rep stosb"):
                        self.block_fill(k, i)
                    elif m in ("lock xadd", "xadd", "xchg", "lock xchg") and len(ops) == 2 and \
                            X.X86_OP_MEM in (ops[0].type, ops[1].type) and ops[0].size == 4:
                        flags = self.interlocked(k, i, esp, ebp)
                    elif m in ("pushal", "popal", "pushaw", "popaw"):
                        raise Unsupported("hand-written assembly (%s: no compiler writes it)" % m)
                    elif m == "rdtsc":
                        if k in self.sys_ret.values():      # `rdtsc; ret`: the 64 bits returned
                            self.sys_val[k] = self.temp("2008")
                            self.lib(k, "rdtsc", self.sys_val[k], [])
                            continue
                        if not self.readers((k, "edx")):  # the low half only: (unsigned)__rdtsc()
                            self.emit(k, "OPCALL", ["%s:2004" % self.var_written(k, "eax")],
                                      ["?__lift_rdtsc@@YAXXZ:1004"], "s0=?__lift_rdtsc@@YAXXZ")
                            continue
                        t = self.temp("2008")
                        self.emit(k, "OPCALL", [t], ["?__lift_rdtsc@@YAXXZ:1004"], "s0=?__lift_rdtsc@@YAXXZ")
                        n = t.rsplit(":", 1)[0]
                        self.emit(k, "OPASSIGN", ["%s:2004" % self.var_written(k, "eax")], ["%s:2004" % n])
                        if True:
                            h = self.temp("2008")
                            self.emit(k, "shr", [h], [t, "32:1004"])
                            self.emit(k, "OPASSIGN", ["%s:2004" % self.var_written(k, "edx")],
                                      ["%s:2004" % h.rsplit(":", 1)[0]])
                    elif m in ("nop", "int3") or m.startswith("npad"):
                        pass
                    elif m in ("rol", "ror") and len(ops) == 2 and ops[0].type == X.X86_OP_REG and \
                            ops[0].size == 4 and ops[1].type == X.X86_OP_IMM:
                        # a rotate by a constant: _rotl / _rotr (intrinsics cl expands to rol / ror)
                        x = self.opnd(k, ops[0], esp, ebp)
                        f = "?__lift_rot%s@@YAXXZ" % m[2]
                        self.emit(k, "OPCALL", [self.dst(k, ops[0], esp, ebp)], [f + ":1004", x,
                                                                                  "%d:1004" % ops[1].imm], "s0=" + f)
                        flags = None
                    elif m == "cbw":                           # ax = (short)(char)al
                        self.emit(k, "OPASSIGN", [self.part_dst(k, "eax", "1002")],
                                  ["%s:1001" % self.var_read(k, "eax")])
                    elif m == "bswap" and ops[0].size == 4:
                        f = "?__lift_bswap@@YAXXZ"
                        self.emit(k, "OPCALL", [self.dst(k, ops[0], esp, ebp)], [f + ":1004", self.opnd(k, ops[0], esp, ebp)],
                                  "s0=" + f)
                        flags = None
                    elif m in ("rol", "ror") and len(ops) == 2 and ops[0].type == X.X86_OP_REG and \
                            ops[0].size == 4 and ops[1].type == X.X86_OP_REG:
                        f = "?__lift_rot%s@@YAXXZ" % m[2]
                        self.emit(k, "OPCALL", [self.dst(k, ops[0], esp, ebp)],
                                  [f + ":1004", self.opnd(k, ops[0], esp, ebp),
                                   "%s:2001" % self.var_read(k, "ecx")], "s0=" + f)
                        flags = None
                    elif m == "lock cmpxchg" and ops[0].type == X.X86_OP_MEM and ops[0].size == 4 and \
                            ops[0].mem.base and not ops[0].mem.index and self.md.reg_name(ops[0].mem.base) != "esp":
                        # eax = _InterlockedCompareExchange(m, r, eax)
                        a_ = "%s:1004" % self.var_read(k, full(self.md.reg_name(ops[0].mem.base)))
                        if ops[0].mem.disp:
                            t = self.temp()
                            self.emit(k, "add", [t], [a_, "%d:1004" % ops[0].mem.disp])
                            a_ = t
                        f = "?__lift_cas@@YAXXZ"
                        old = self.temp()
                        self.emit(k, "OPASSIGN", [old], ["%s:1004" % self.var_read(k, "eax")])
                        d = "%s:1004" % self.var_written(k, "eax")
                        self.emit(k, "OPCALL", [d], [f + ":1004", a_, self.opnd(k, ops[1], esp, ebp), old], "s0=" + f)
                        flags = (d, old)
                    elif m == "lock cmpxchg8b" and ops[0].type == X.X86_OP_MEM and not self.readers((k, "edx")) and \
                            k not in self.sys_ret.values() and self.flag_reads(k) and not ops[0].mem.disp and \
                            not ops[0].mem.index and ops[0].mem.base and not self.readers((k, "eax")):
                        # a 64-bit compare and swap, its result the zero flag: _InterlockedCompareExchange64
                        t, p = self.temp(), self.temp()
                        mm = ops[0].mem
                        self.emit(k, "OPASSIGN", [p], ["%s:1004" % self.var_read(k, full(self.md.reg_name(mm.base)))])
                        if mm.disp or mm.index:
                            raise Unsupported("interlocked address")
                        f = "?__lift_cas64@@YAXXZ"
                        # (the def-use chains see a call-like use of eax / edx / ecx; ebx by name)
                        self.emit(k, "OPCALL", [t], [f + ":1004", p] + ["%s:1004" % self.var_read(k, r_) for r_ in (
                            "eax", "edx", "ebx", "ecx")], "s0=" + f)
                        flags = (t, "1:1004")
                    elif m == "cwde":
                        # eax = (int)(short)ax
                        self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "eax")],
                                  ["%s:1002" % self.var_read(k, "eax")])
                    elif m.startswith("lock ") and m.split()[1] in ("cmpxchg8b", "cmpxchg", "bts", "btr", "btc", "and", "or",
                                                                    "xor") or m == "cmpxchg8b" or \
                            m in ("bt", "bts", "btr", "btc") and ops[0].type == X.X86_OP_MEM and ops[1].type != X.X86_OP_IMM:
                        flags = self.locked(k, i, esp, ebp)
                    elif m in EXTRA or m == "movsd":
                        flags = self.extra(k, i, esp, ebp, flags)
                        if m in ("jecxz", "jcxz"):
                            depth.setdefault(ops[0].imm, esp)
                            self.fpu_branch(ops[0].imm, len(self.lines) - 2)
                    else:
                        raise Unsupported("instruction %s" % m)
                except Exception as ex:             # partial: any failure here (an x87 stack left short by an
                    if not self.partial or not isinstance(ex, (Unsupported, IndexError, KeyError, ValueError,
                                                                AttributeError, TypeError)):   # earlier stub, ..)
                        raise
                    # partial mode: keep going; the construct becomes a marker the emitter writes as a comment
                    self.lines.append("I %x OPUNSUP 0 0 | <- ; why=%s" % (self.ins[k].address,
                                      re.sub(r"\s+", "_", str(ex))[:80]))
            if self.part_pend:
                self.merge_part()
            if self.memargs:
                self.out_args, self.out_top, self.dead_top = {}, None, None
            if b[-1] in self.fsave:
                self.save_conds(b[-1], flags)
            last = self.ins[b[-1]]
            if self.strict > 1 and self.out_args and not last.mnemonic.startswith("j") and last.mnemonic != "ret" and \
                    bn + 1 < len(self.bl):
                self.flush_args(b[-1])
            if a0 in self.depth_known:
                sound.add(bn)
            if bn in sound:
                sound.update(t_ for t_ in self.succ.get(bn, ()) if t_ > bn)
            for t_ in self.succ.get(bn, ()) if bn not in idle else ():
                mem_at.setdefault(t_, self.mem_base)
                flags_at.setdefault(self.ins[self.bl[t_][0]].address, (flags, self.carry, self.fmask, self.ftest,
                                                                       getattr(self, "last_comiss", None)))
                a_ = self.ins[self.bl[t_][0]].address
                if not (t_ == bn + 1 and last.mnemonic not in ("jmp", "ret") and not (
                        last.operands and last.operands[0].type == X.X86_OP_IMM and last.operands[0].imm == a_)):
                    if a_ in guessed and bn in sound:
                        self.depth_late.setdefault(a_, esp)
                    sw = self.switches.get(last.address)
                    if sw and sw["ja"] and a_ == sw["default"] and all(t != a_ for _v, t in sw["cases"]):
                        continue                           # (the range check's edge)
                    if a_ > last.address:
                        edge(a_, esp, b[-1])
                    elif depth.get(a_, esp) != esp:
                        self.flow_bad.append("depth at the loop head %x" % a_)
                    elif {o: v[0] for o, v in self.out_args.items()} != args_in.get(a_, {}):
                        self.flow_bad.append("arguments of a jump back to %x" % a_)
            if last.mnemonic == "ret" and esp != 0 and fbp is None and not self.eh:
                self.flow_bad.append("esp %d at the ret %x" % (esp, last.address))
            if last.mnemonic == "ret" and self.out_args:
                self.flow_bad.append("arguments left at the ret %x" % last.address)
            if last.mnemonic not in ("jmp", "ret") and bn + 1 < len(self.bl) and bn not in idle and b[-1] not in self.flow_end:
                depth.setdefault(self.ins[self.bl[bn + 1][0]].address, esp)
        self.lines += self.fpu_far
        # a bool function (Spore 00936380): every value ret writes al except `return f();` ones, which pass a bool
        # callee's al through: those read al too, and the callee's result is a bool (L2C_CALLRETS=0: off)
        if self.call_rets and self.byte_rets and self.byte_rets + len(self.call_rets) == self.value_rets and \
                os.environ.get("L2C_CALLRETS", "1") == "1":
            calls = set()
            for j, cs in self.call_rets:
                self.lines[j] = re.sub(r":1004$", ":2001", self.lines[j])
                calls |= cs
            for j, ln in enumerate(self.lines):       # the callee's result is a bool (b001): no conversion of it
                mc = re.match(r"^I ([0-9a-f]+) OPCALL (.*?\| )(\S+):1004( <-.*)$", ln)
                if mc and int(mc.group(1), 16) in calls:
                    self.lines[j] = "I %s OPCALL %s%s:b001%s" % mc.groups()
            self.byte_rets = self.value_rets
        # a bool function whose other rets return `x & 1` in eax (Spore 00edcf30: `return (f >> 2) & 1;` and
        # `xor al, al` for false): the 0 / 1 needs no conversion, so cl writes the and and nothing else
        if self.and1_rets and self.byte_rets and self.byte_rets + self.and1_rets == self.value_rets and \
                os.environ.get("L2C_AND1RET", "1") == "1":
            self.byte_rets = self.value_rets
        self.arg_cells |= {c[0].rsplit(":", 1)[0] for c in phi.values() if c[0]}
        if self.arg_cells and not self.eh and os.environ.get("L2C_MERGEDCALL", "1") == "1":
            self.merged_calls()
        self.size_indexed()
        self.eh_unread()
        self.name_entry_regs()
        if not self.partial:
            # `jae X`, X past the last instruction: a piece of a function (a catch block's), not a whole one. (A `jmp`
            # out is a tail call; a conditional jump out has no C++)
            end_ = self.ins[-1].address + self.ins[-1].size
            for i in self.ins:
                if i.mnemonic[0] == "j" and i.mnemonic != "jmp" and i.operands[0].type == X.X86_OP_IMM and \
                        not self.ins[0].address <= i.operands[0].imm < end_:
                    raise Unsupported("a conditional jump out of the function")
        if getattr(self, "xmm_ret", False) and self.vecs and any(" OPRET " in x and x.endswith(":e016") for x in self.lines):
            raise Unsupported("a float result in xmm0 that is held as a vector")
        return self.lines

    def eh_unread(self):
        """What the function stores for an unwind funclet alone (the pointer a `new` gave, the address of a placement)
        is no statement of its source: `eh=home` marks those stores (ehlift.plain leaves them out). A slot the function
        reads as well is a local's (cl gives two that never live together one slot, Spore 0071ac50): not marked."""
        kept = {l for l in self.lines if l.endswith("eh=home")}
        read = set()
        for l in self.lines if kept else ():
            if l not in kept:
                for part in l.split(" | ", 1)[-1].split(" <- ")[1:]:
                    read.update(re.findall(r"(?<!\w)_[la]\d+\b", part))
        self.lines = [re.sub(r" ;(.*?) ?eh=home$", lambda m: m[1] and " ;" + m[1], l) if l in kept and re.search(
            r"\| (\w+):", l)[1] in read else l for l in self.lines]

    def name_entry_regs(self):
        """A value the function reads in eax, ebx, esi, edi or ebp before anything wrote the register is an argument of
        its own register convention (or the parent's frame pointer of an EH funclet): the IL names it `_aeax` .., as it
        names an entry edx `_aedx` and an entry ecx `_this`. entry_temps: temporary -> that name (temp_names)."""
        self.entry_temps = {}
        if os.environ.get("L2C_ENTRYREGS", "1") != "1" or not self.entry_web_regs:
            return
        self.entry_temps = {t: "_a" + rs[0] for t, rs in self.entry_web_regs.items()}
        self.lines = [re.sub(r"\bt\d+\b", lambda m: self.entry_temps.get(m.group(0), m.group(0)), l) for l in self.lines]

    def merged_calls(self):
        """A call two paths push different arguments for (`push 1; jmp L; K: push 0; L: push esi; call f`) was one on
        each path, which c2's tail merging made one: an argument cannot be pushed on two paths otherwise (a value of
        `c ? 1 : 0` is in a register, pushed once). What stands between L and the call, and the return after it, goes
        back to each path that jumps there."""
        L = self.lines
        sets = lambda: collections.Counter(m.group(1) for l in L for m in [re.search(r"\| (\w+):\w+ <-", l)] if m)
        q, n_set = 0, sets()
        while q < len(L):
            if not L[q].startswith("L "):
                q += 1
                continue
            lab = "L" + L[q].split()[1]
            body, r = [], q + 1
            while r < len(L) and L[r].startswith("I ") and not re.search(
                    r" (OPBRANCH|OPGOTO|OPRET|OPSWITCH|OPASM|OPEH\w*|OPUNSUP) ", L[r]):
                body.append(L[r])
                r += 1
                if " OPCALL " in body[-1]:
                    break
            used = {m.group(1) for l in body if " OPARG " in l for m in [re.search(r"<- (\w+):", l)] if m}
            if not body or " OPCALL " not in body[-1] or not used & self.arg_cells:
                q += 1
                continue
            at = [k for k, l in enumerate(L) if lab in l and (re.search(r"\bs0=%s\b" % lab, l) or (
                " OPSWITCH " in l and re.search(r"\b%s\b" % lab, l)))]
            cells = {c for c in used & self.arg_cells if n_set[c] > 1}
            ok = body and " OPCALL " in body[-1] and cells and 0 < len(at) <= 4 and len(body) <= 40 and \
                all(" OPGOTO " in L[k] for k in at) and not any(q < k < r for k in at) and \
                all(self._cell_set(L, k, cells) for k in at)
            if not ok:
                q += 1
                continue
            rest = L[r:]
            own = {t for l in body for t in re.findall(r"\| (t\d+):", l)}
            text = "\n".join(L[:q + 1] + L[r:]) if own else ""
            out = {t for t in own if t + ":" in text and re.search(r"\b%s:" % t, text)}
            if rest and " OPRET " in rest[0]:
                tail, after = [rest[0]], []
            elif rest and rest[0].startswith("L "):
                tail, after = ["I %s OPGOTO 0 0 |  <- s0:0 -> ; s0=L%s" % (body[-1].split()[1], rest[0].split()[1])], []
            else:
                new = "%x" % (int(body[-1].split()[1], 16) + 1)
                tail, after = ["I %s OPGOTO 0 0 |  <- s0:0 -> ; s0=L%s" % (body[-1].split()[1], new)], ["L " + new]
            for k in sorted(at, reverse=True):
                ren = {t: self.temp().rsplit(":", 1)[0] for t in sorted(own - out)}
                L[k:k + 1] = [re.sub(r"\bt\d+(?=:)", lambda m: ren.get(m.group(0), m.group(0)), l) for l in body] + tail
                if k < r:
                    r += len(body) + len(tail) - 1
                    q += len(body) + len(tail) - 1
            L[r:r] = after
            del L[q]                                    # (the label: nothing comes to it but the path above)
            q += len(body)
            n_set = sets()

    def _cell_set(self, L, k, cells):
        """Does the straight line before the jump at L[k] set every one of cells (or the run above it, through
        labels)? One of them at least in the jump's own block."""
        j, seen = k - 1, set()
        while j >= 0 and L[j].startswith("I ") and not re.search(r" (OPBRANCH|OPGOTO|OPRET|OPSWITCH|OPCALL) ", L[j]):
            m = re.search(r"\| (\w+):\w+ <-", L[j])
            if m:
                seen.add(m.group(1))
            j -= 1
        return bool(seen & cells)

    def size_indexed(self):
        """Each register-indexed local array (`[esp + esi*8 + 0x2c]`) as one object of its own extent: from its base
        to the next address-taken slot past its run of directly accessed elements (or the next indexed base), rounded
        down to a power of two of elements (M&B Operation::execute: __int64 params[16], int types[16]). Bases one
        stride apart are one array (an __int64's two halves). With no boundary, the slots up to the frame's top: the
        layout is then kept, at the cost of every local above living in memory."""
        if not self.indexed:
            return
        acc, lea = set(), set()
        for k, i in enumerate(self.ins):
            if k not in self.at:
                continue
            esp, ebp = self.at[k]
            for o in i.operands:
                if o.type != X.X86_OP_MEM or not o.mem.base or o.mem.index:
                    continue
                b = self.md.reg_name(o.mem.base)
                if b == "esp" or (b == "ebp" and ebp is not None):
                    off = (esp if b == "esp" else ebp) + o.mem.disp
                    (lea if i.mnemonic == "lea" else acc).add(off)
        bases = sorted(self.indexed)
        groups = []
        for o in bases:
            if groups and o - groups[-1][0] < groups[-1][1]:
                continue                                     # the other half of the same elements
            groups.append((o, self.indexed[o]))
        for n, (o, sc) in enumerate(groups):
            end = o
            while end + sc in acc or end + sc in lea:         # the run of elements accessed one by one
                end += sc
            nxt = [x for x in lea if x > end] + ([groups[n + 1][0]] if n + 1 < len(groups) else [])
            if not nxt or min(nxt) >= 0:
                self.aggregates.add((o, -o))
                continue
            cnt = (min(nxt) - o) // sc
            p2 = 1
            while p2 * 2 <= cnt:
                p2 *= 2
            size = max(p2 * sc, end + sc - o)
            self.aggregates.add((o, min(size, -o)))

    def kept_operands(self, k, a, b):
        """A compare's operands as its reader must see them: the IL's compare stands at the jump, so an operand that the
        code between the two changes (`cmp [eax+8], edx; mov eax, [eax]; je`: the list's step in both arms, Spore
        00b5db40; a store to the place compared) is read into a temporary at the cmp."""
        new = set()
        for q in range(k + 1, min(len(self.ins), k + 12)):
            i = self.ins[q]
            m = i.mnemonic
            if m.startswith(("j", "set", "cmov", "ret")) or m in ("call", "cmp", "test", "adc", "sbb"):
                break
            wr = [full(self.md.reg_name(r)) for r in i.regs_access()[1]]
            if "eflags" in {self.md.reg_name(r) for r in i.regs_access()[1]}:
                break
            for r in wr:
                if r in ("esp", "ebp", "eflags") or r is None:
                    continue
                try:
                    new.add(self.var_written(q, r))
                except Exception:
                    pass
            if m in ("mov", "movss") and i.operands[0].type == X.X86_OP_MEM:
                o, c = i.operands[0], self.ins[k]
                for p in c.operands:
                    if p.type == X.X86_OP_MEM and (p.mem.base, p.mem.index, p.mem.disp) == (o.mem.base, o.mem.index, o.mem.disp):
                        new.add("[]")
        else:
            return a, b
        if not m.startswith(("j", "set", "cmov")):
            return a, b

        def keep(x):
            if not any(re.search(r"(?<!\w)%s(?!\w)" % re.escape(v), x) if v != "[]" else re.match(r"\[|_[al]\d|\?g_", x) for v in new if v):
                return x
            t = "%s:%s" % (self.temp().rsplit(":", 1)[0], x.rsplit(":", 1)[-1])
            self.emit(k, "OPASSIGN", [t], [x])
            return t
        return keep(a), keep(b)

    def sse(self, k, i, esp, ebp, flags):
        """SSE scalars as typed IL (e004 / e008 at Lower's entry on /arch:SSE): moves, the *ss / *sd arithmetic,
        xorps (0.0 when both operands are one register, a negation by a sign-mask constant otherwise), comiss
        compares (their jcc reads CF/ZF: jbe is <=, ja is >), and the int <-> float conversions."""
        m, ops = i.mnemonic, i.operands
        if m in simd.ALL and simd.Simd(self, k, i, esp, ebp).lift():
            return flags
        if m in ("movlps", "movhps") or (m in XSSE or m in SCMP) and not (self.vecs and self.xmm_of(i, 0) and
                                                             self.var_written(k, self.xmm_of(i, 0)) in self.vecs):
            f_ = self.sse_extra(k, i, esp, ebp, flags or 0)
            if f_ is not None:
                return f_ or None
        if (self.vecs or m in PONLY or m in PBIT) and self.vec(k, i, esp, ebp, flags):
            return flags
        if m in SSE_MOVES:
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [self.opnd(k, ops[1], esp, ebp)])
            return flags
        if m in SSE_OPS:
            op, ty = SSE_OPS[m]
            self.emit(k, op, [self.dst(k, ops[0], esp, ebp)], [self.opnd(k, ops[0], esp, ebp),
                                                              self.opnd(k, ops[1], esp, ebp)])
            return flags
        if m in ("xorps", "xorpd"):
            if ops[1].type == X.X86_OP_REG and ops[1].reg == ops[0].reg:
                self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], ["0:%s" % self.sse_ty(i)])
            else:
                self.emit(k, "neg", [self.dst(k, ops[0], esp, ebp)], [self.opnd(k, ops[0], esp, ebp)])
            return flags
        if m in ("comiss", "ucomiss", "comisd", "ucomisd"):
            ab = (self.opnd(k, ops[0], esp, ebp), self.opnd(k, ops[1], esp, ebp))
            nx = k + 1                       # cl may schedule other code between (`ucomiss; movss xmm1, [m]; lahf`),
            while nx < len(self.ins) and nx < k + 40 and self.ins[nx].mnemonic != "lahf" and \
                    not self.ins[nx].mnemonic.startswith(("j", "call", "ret")) and not self.sets_flags(nx):
                nx += 1                      # nothing that writes the flags (Spore 006577a0)
            if nx < len(self.ins) and self.ins[nx].mnemonic == "lahf":
                # `ucomiss; lahf; test ah, MASK; jcc`: ZF / PF / CF land where fnstsw puts C3 / C2 / C0, with the
                # same meaning (unordered sets all three), so the x87 table (FCC) reads it
                kept = []
                wr_ = {self.var_written(q, x) for q in range(k + 1, nx) for x in self.regs(self.ins[q])[1]
                       if x.startswith("xmm")}
                for t_ in ab:                # an operand written again before the jump: the value compared
                    if t_.rsplit(":", 1)[0] in wr_:
                        v_ = self.temp(t_.rsplit(":", 1)[1])
                        self.emit(k, "OPASSIGN", [v_], [t_])
                        t_ = v_
                    kept.append(t_)
                ab = tuple(kept)
                self.fcmp = ab
            self.last_comiss = ab
            return ab
        if m in ("cvtsi2ss", "cvtsi2sd"):
            src = self.opnd(k, ops[1], esp, ebp)
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [src])
            return flags
        if m == "cvtss2si" or (m in ("maxss", "minss") and ops[0].type == X.X86_OP_REG):
            return self.sse_helper(k, i, esp, ebp, flags)
        if m in ("cvttss2si", "cvttsd2si", "cvtss2sd", "cvtsd2ss"):
            d = self.dst(k, ops[0], esp, ebp)
            if m.startswith("cvtt"):
                d = d.rsplit(":", 1)[0] + ":1004"
            elif m == "cvtsd2ss":
                d = d.rsplit(":", 1)[0] + ":e004"
            src = self.opnd(k, ops[1], esp, ebp)
            if m == "cvtsd2ss" and src.endswith(":e004") and ops[1].type == X.X86_OP_REG:
                src = src.rsplit(":", 1)[0] + ":e008"
            self.emit(k, "OPASSIGN", [d], [src])
            return flags
        raise Unsupported("sse %s" % m)

    def sse_helper(self, k, i, esp, ebp, flags):
        """Spore's vetted inline-asm float helpers (spore-decomp match/include/sse_helpers.h): VC++ 2008 emits none of
        these shapes from C++, so the lift calls the helper the original's source used.
          cvtss2si r, x                               -> r = SseRoundToInt(x)
          xorps d, d; maxss d, x [; minss d, hi]      -> d = SseMaxZero(x) / SseSaturate(x, hi)
          maxss d, lo [; minss d, hi]                 -> d = SseMax(d, lo) / SseClamp(d, lo, hi)
        A lone minss has no helper (refused)."""
        m, ops = i.mnemonic, i.operands
        blk = next((b for b in self.bl if k in b), [k])

        def framed(j):
            """The assembly helper's operand is a parameter of it, so a place in the frame; the intrinsic (_mm_min_ss,
            _mm_max_ss, _mm_cvtss_si32) gets it in a register (cl loads it first) or from other memory"""
            o = self.ins[j].operands[1]
            return o.type == X.X86_OP_MEM and re.match(r"^_[la]\d+:", self.opnd(j, o, esp, ebp)) is not None

        def fwd(j, op):
            """A frame operand of the helper is the helper's own parameter slot: the value stored there earlier in
            the block (`movss [esp], xmm0` after `movss xmm0, [one]`) is the argument (Spore 005a6e00)."""
            tok = self.opnd(j, op, esp, ebp)
            if op.type != X.X86_OP_MEM or not re.match(r"^_[la]\d+:", tok):
                return tok
            for q in range(j - 1, blk[0] - 1, -1):
                x = self.ins[q]
                if x.mnemonic[0] == "f" and x.operands and x.operands[-1].type == X.X86_OP_MEM and \
                        x.mnemonic.startswith(("fst", "fist")):
                    break                                       # (capstone gives `fstp m` one operand: any x87 store ends it)
                if x.mnemonic == "movss" and x.operands[0].type == X.X86_OP_MEM and x.operands[1].type == X.X86_OP_REG \
                        and q in self.at and self.opnd(q, x.operands[0], *self.at[q]) == tok:
                    return self.opnd(q, x.operands[1], *self.at[q])
                if x.mnemonic in ("call",) or (x.operands and x.operands[0].type == X.X86_OP_MEM and
                                               q in self.at and self.opnd(q, x.operands[0], *self.at[q]) == tok):
                    break
            return tok

        def one(tok):
            mg = re.match(r"^\?g_([0-9a-f]{8})@@3HA:", tok)
            return bool(mg) and self.dword(int(mg.group(1), 16)) == 0x3f800000

        def call(fn, d, args, ty):
            if fn == "SseSaturate" and one(args[1]):
                fn, args = "SseClamp01", args[:1]               # min(max(x, 0), 1): the helper's own `one`
            a = [self.temp(ty) for _ in args]
            for t, x in zip(a, args):
                self.emit(k, "OPARG", [t], [x.rsplit(":", 1)[0] + ":e004" if x.endswith((":e004", ":5004", ":4004"))
                                            else x])
            f = "?__lift_%s@@YAXXZ" % fn
            self.emit(k, "OPCALL", [d], [f + ":1004"] + a, "s0=" + f)
        if m == "cvtss2si":
            # SseFloorToInt / SseCeilToInt: `cvtss2si eax, xmm0; cvtsi2ss xmm1, eax; mov ecx, eax; sub / add ecx, 1;
            # ucomiss xmm0, xmm1 (xmm1, xmm0); cmovb eax, ecx`
            q = self.ins[k + 1:k + 6]
            sh = [x.mnemonic for x in q]
            if len(q) == 5 and sh[:2] == ["cvtsi2ss", "mov"] and sh[2] in ("sub", "add") and sh[3] == "ucomiss" and \
                    sh[4] == "cmovb" and ops[0].type == X.X86_OP_REG:
                r = self.md.reg_name(ops[0].reg)
                fl = q[2].mnemonic == "sub"
                d = "%s:1004" % self.var_written(k + 5, full(r))
                self.skip.update(range(k + 1, k + 6))
                call("SseFloorToInt" if fl else "SseCeilToInt", d, [self.opnd(k, ops[1], esp, ebp)], "e004")
                return None
            d = self.dst(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":1004"
            if not framed(k):
                self.lib(k, "cvtss2si", d, [self.opnd(k, ops[1], esp, ebp)])
                return flags
            call("SseRoundToInt", d, [self.opnd(k, ops[1], esp, ebp)], "e004")
            return flags
        reg = ops[0].reg
        nx = self.ins[k + 1] if k + 1 < len(self.ins) else None
        hi = None
        two = m == "maxss" and nx is not None and nx.mnemonic == "minss" and nx.operands[0].type == X.X86_OP_REG and \
            nx.operands[0].reg == reg
        if not framed(k) and not (two and framed(k + 1)):
            self.lib(k, m[:3] + "4", self.dst(k, ops[0], esp, ebp), [self.opnd(k, ops[0], esp, ebp), self.opnd(k, ops[1], esp, ebp)])
            return flags
        if m == "maxss" and nx is not None and nx.mnemonic == "minss" and nx.operands[0].type == X.X86_OP_REG and \
                nx.operands[0].reg == reg:
            hi = fwd(k + 1, nx.operands[1])
            self.skip.add(k + 1)
        pv = self.ins[k - 1] if k else None
        if m == "minss":                                 # `movss d, x; minss d, hi`
            call("SseMin", self.dst(k, ops[0], esp, ebp), [self.opnd(k, ops[0], esp, ebp), fwd(k, ops[1])], "e004")
            return flags
        zero = pv is not None and pv.mnemonic == "xorps" and pv.operands[0].reg == reg == pv.operands[1].reg
        q3 = self.ins[k + 1:k + 4]
        if zero and m == "maxss" and [x.mnemonic for x in q3] == ["mulss", "minss", "cvtss2si"] and \
                q3[0].op_str == q3[1].op_str and q3[0].operands[0].reg == reg and q3[2].operands[1].type == \
                X.X86_OP_REG and q3[2].operands[1].reg == reg:
            # `xorps d, d; maxss d, x; mulss d, [255]; minss d, [255]; cvtss2si r, d`: a colour channel's byte
            self.skip.update((k + 1, k + 2, k + 3))
            call("SseSaturate255ToByte", "%s:1004" % self.var_written(k + 3, full(self.md.reg_name(
                q3[2].operands[0].reg))), [fwd(k, ops[1])], "e004")
            return flags
        d = self.dst(k + (1 if hi else 0), ops[0], esp, ebp) if not hi else \
            "%s:e004" % self.var_written(k + 1, self.md.reg_name(reg))
        x = fwd(k, ops[1])
        if zero:
            call("SseSaturate" if hi else "SseMaxZero", d, [x] + ([hi] if hi else []), "e004")
        else:
            cur = self.opnd(k, ops[0], esp, ebp)
            call("SseClamp" if hi else "SseMax", d, [cur, x] + ([hi] if hi else []), "e004")
        return flags

    def find_system(self):
        """The system instructions (sysins.py) and what surrounds them. self.sys_at: index -> decode's description;
        self.sys_ret: a ret -> the rdtsc / rdmsr / cmpxchg8b whose edx:eax it returns; self.cpuid_to: a cpuid whose four
        results go to four dwords in a row, __cpuid(p, n)'s own code -> the four stores"""
        self.sys_at, self.sys_val, self.sys_ret, self.cpuid_to = {}, {}, {}, {}
        ins, rn = self.ins, self.md.reg_name
        reached = {k for b in self.bl for k in b}
        for k, i in enumerate(ins):
            d = sysins.decode(i, rn)
            if d is None:
                continue
            if d["name"].startswith(("readfs", "writefs")) and (k in self.skip or k in self.eh_ins):
                continue                                         # the EH frame's and the thread variables' own
            if "fs" in d["name"][:7] and d["name"][:4] in ("read", "writ") and d["args"][0] == ["ea", None, None, 1, 0]:
                # the list of exception frames, outside a frame find_eh knows: a piece of a function (what runs after a
                # catch, with the parent's ebp), or a frame made by hand. No read or write of its own
                raise Unsupported("fs: segment outside the EH frame (the exception list)")
            if d["name"] == "debugbreak":
                # an int3 after a call that does not come back (or after a jump) is filler; one that code runs into and
                # goes on from is __debugbreak()
                nx = ins[k + 1] if k + 1 < len(ins) else None
                if k not in reached or nx is None or nx.mnemonic == "int3" or k == 0 and nx is None or k and (
                        ins[k - 1].mnemonic in ("call", "ret", "jmp", "int3")):
                    continue
            if d["name"] == "cpuid":
                d["leaf"] = not self.only_for(i, "ecx")
            if d["name"] == "readeflags" and k == 0 and [(x.mnemonic, x.op_str) for x in ins[1:3]] == [
                    ("push", "ebp"), ("mov", "ebp, esp")]:
                d["name"] = "callerflags"                        # __getcallerseflags()
            self.sys_at[k] = d
        for k, i in enumerate(ins):
            if i.mnemonic != "ret":
                continue
            q = k - 1
            while q >= 0 and ins[q].mnemonic in ("pop", "leave", "mov", "add") and "[" not in ins[q].op_str and not (
                    {"eax", "edx"} & {full(rn(x)) for x in ins[q].regs_access()[1]}):
                q -= 1
            if q >= 0 and ins[q].mnemonic in ("rdtsc", "rdmsr", "rdpmc", "lock cmpxchg8b"):
                self.sys_ret[k] = q
        for k, d in self.sys_at.items():
            if d["name"] == "cpuid":
                at = self.cpuid_stores(k)
                if at:
                    self.cpuid_to[k] = at
                    self.skip.update(at)

    def cpuid_stores(self, k):
        """`cpuid; [mov esi, p;] mov [esi], eax; mov [esi+4], ebx; mov [esi+8], ecx; mov [esi+12], edx`, the results read
        nowhere else -> the four indices"""
        got, base = [], None
        for q in range(k + 1, min(k + 9, len(self.ins))):
            i = self.ins[q]
            if i.mnemonic == "push":
                continue
            if i.mnemonic not in ("mov", "lea"):
                return None
            a, b = i.operands
            if a.type == X.X86_OP_REG:
                if got or full(self.md.reg_name(a.reg)) in ("eax", "ebx", "ecx", "edx"):
                    return None
                continue
            r = ("eax", "ebx", "ecx", "edx")[len(got)]
            m = (a.mem.base, a.mem.index, a.mem.segment)
            if i.op_str.split(", ")[-1] != r or a.size != 4 or m[1] or not m[0] or m[2] or \
                    got and (m != base[0] or a.mem.disp != base[1] + 4 * len(got)) or \
                    any(x != q and self.ins[x].mnemonic not in ("ret", "call") for x in self.readers((k, r))):
                return None
            if not got:
                base = (m, a.mem.disp)
            got.append(q)
            if len(got) == 4:
                return got
        return None

    def system(self, k, i, esp, ebp, flags):
        """A system instruction as the call of its intrinsic. -> (esp, flags) after it"""
        d = self.sys_at[k]
        name, ops = d["name"], i.operands
        if name == "writeeflags":
            a = self.out_args.pop(esp, None)
            if a is None or not re.match(r"^(t|-?)\d+:", a[0]) and self.ins[k - 1].mnemonic != "push":     # (memory as
                #                                                                       it was at the push, not here)
                raise Unsupported("inline assembly (popfd of a value not pushed in sight)")
            if not self.out_args:
                self.out_top = None
            self.lib(k, name, None, [a[0]])
            self.carry = None
            return esp + 4, None
        if name in ("readeflags", "callerflags"):
            t = self.temp()
            self.lib(k, name, t, [])
            if self.out_top is None:
                self.out_top = esp
            self.out_args[esp - 4] = (t, 4)
            return esp - 4, flags
        n_op, a = 0, []
        mem = [o for o in ops if o.type == X.X86_OP_MEM]
        if name == "cpuid":
            srcs = ["%s:1004" % self.var_read(k, "eax")]
            if not d["leaf"]:
                q = self.one_def(k, "ecx")
                zero = q is not None and self.ins[q].mnemonic == "xor" and self.ins[q].operands[0].reg == self.ins[q].operands[1].reg
                srcs.append("0:1004" if zero else "%s:1004" % self.var_read(k, "ecx"))
            fn = "cpuidex" if len(srcs) == 2 else "cpuid"
            if k in self.cpuid_to:                              # the four stores are the call's own
                at = self.cpuid_to[k]
                v = []
                for s in srcs:
                    v.append(self.temp())
                    self.emit(k, "OPASSIGN", [v[-1]], [s])
                self.cpuid_do = getattr(self, "cpuid_do", {})
                self.cpuid_do[at[0]] = (k, fn, v)
                return esp, flags
            self.sys_slot = getattr(self, "sys_slot", 0x4000) + 16       # a local int[4] below the function's own frame
            o = self.sys_slot
            self.aggregates.add((-o, 16))
            p = self.temp()
            self.emit(k, "OPASSIGN", [p], ["_l%d:1004" % o], "s0=&")
            self.lib(k, fn, None, [p] + srcs)
            for n, r in enumerate(("eax", "ebx", "ecx", "edx")):
                if any(self.ins[q].mnemonic != "ret" or r == "eax" for q in self.readers((k, r))):
                    self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, r)], ["_l%d:1004" % (o - 4 * n)])
            return esp, flags
        for s in d["args"]:
            if s[0] == "r":
                a.append("%s:%s" % (self.var_read(k, s[1]), {1: "2001", 2: "2002", 4: "1004"}[s[2]]))
            elif s[0] == "i":
                v = s[1]
                a.append("%d:1004" % (v - (1 << 32) if v & 0x80000000 else v))
            elif s[0] == "ea":
                a.append(self.ea_tok(k, mem[0], esp, ebp))
            elif s[0] == "pair":
                t, h = self.temp("2008"), self.temp("2008")
                self.emit(k, "OPASSIGN", [h], ["%s:2004" % self.var_read(k, s[2])])
                self.emit(k, "shl", [h], [h, "32:1004"])
                self.emit(k, "or", [t], [h, "%s:2004" % self.var_read(k, s[1])])
                a.append(t)
            else:
                t = self.temp()
                self.emit(k, "OPASSIGN", [t], [self.opnd(k, mem[0], esp, ebp).rsplit(":", 1)[0] + ":" + {2: "2002", 4: "1004"}[s[5]]])
                a.append(t)
        if name in ("sidt", "vmptrst", "fxsave", "fxrstor", "lidt"):      # what a frame address points at
            m = mem[0].mem
            b = self.md.reg_name(m.base) if m.base else None
            o = esp + m.disp if b == "esp" else ebp + m.disp if b == "ebp" and ebp is not None else 0
            if o < 0:
                self.aggregates.add((o, {"sidt": 8, "lidt": 8, "vmptrst": 8}.get(name, 512)))
        if len(d["outs"]) == 2:                                  # edx:eax
            t = self.temp("2008")
            self.lib(k, name, t, a)
            if k in self.sys_ret.values():
                self.sys_val[k] = t
            else:
                self.halves(k, t)
        elif d["outs"]:
            if ops[0].type == X.X86_OP_MEM:                      # stmxcsr [m]
                t = self.temp()
                self.lib(k, name, t, a)
                self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":1004"], [t])
            else:
                dst = self.dst(k, ops[0], esp, ebp)
                if d.get("widen"):                               # movzx / movsx of an fs: byte or word
                    t = self.temp("%d00%d" % (1 if d["widen"][1] else 2, d["widen"][0]))
                    self.lib(k, name, t, a)
                    self.emit(k, "OPASSIGN", [dst], [t])
                    return esp, flags
                self.lib(k, name, dst, a)
        else:
            self.lib(k, name, None, a)
        if d.get("step"):                                        # rep ins / outs: the pointer and the count after it
            p, n, rep = d["step"]
            if any(self.ins[q].mnemonic not in ("ret", "call", "pop") for q in self.readers((k, p))):
                nb = "%d:1004" % n
                if rep:
                    nb = self.temp()
                    self.emit(k, "OPMUL", [nb], [a[2], "%d:1004" % n])
                self.step(k, p, nb)
            if rep and any(self.ins[q].mnemonic not in ("ret", "call", "pop") for q in self.readers((k, "ecx"))):
                self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "ecx")], ["0:1004"])
        return esp, None if name == "seglim" else flags

    def halves(self, k, t):
        """eax and edx of a 64-bit result t, where something reads them"""
        if self.readers((k, "eax")):
            self.emit(k, "OPASSIGN", ["%s:2004" % self.var_written(k, "eax")], [t])
        if [q for q in self.readers((k, "edx")) if self.ins[q].mnemonic != "ret"]:
            h = self.temp("2008")
            self.emit(k, "shr", [h], [t, "32:1004"])
            self.emit(k, "OPASSIGN", ["%s:2004" % self.var_written(k, "edx")], [h])

    def locked(self, k, i, esp, ebp):
        """bt / bts / btr / btc of a string of bits in memory (_bittest and its like), and the locked instructions
        beside interlocked's: bts, btr, and, or, xor, cmpxchg of 16 bits or at any address, cmpxchg8b. -> flags"""
        m, ops = i.mnemonic.split()[-1], i.operands
        lock, n = i.mnemonic.startswith("lock "), ops[0].size
        p = self.ea_tok(k, ops[0], esp, ebp)
        self.carry = None
        if m in ("bt", "bts", "btr", "btc"):
            if n != 4 or lock and m == "btc":
                raise Unsupported("%s of %d bytes" % (i.mnemonic, n))
            c = self.temp()
            self.lib(k, ("i" if lock else "") + {"bt": "bittest", "bts": "bittestandset", "btr": "bittestandreset",
                                                 "btc": "bittestandcomplement"}[m], c[:-4] + "2001", [p, self.opnd(k, ops[1], esp, ebp)])
            self.carry = (c[:-4] + "2001", "0:2001", "ne")
            return Flags(c[:-4] + "2001", "0:2001", "carry")
        if m in ("and", "or", "xor"):
            if n != 4:
                raise Unsupported("%s of %d bytes" % (i.mnemonic, n))
            v = self.opnd(k, ops[1], esp, ebp)
            if not self.flag_reads(k):
                self.lib(k, "i" + m, None, [p, v])
                return None
            t, r = self.temp(), self.temp()
            self.lib(k, "i" + m, t, [p, v])
            self.emit(k, m, [r], [t, v])
            return Flags(r, "0:1004", "logic")
        if m == "cmpxchg8b":
            v = []
            for lo, hi in (("ebx", "ecx"), ("eax", "edx")):
                t, h = self.temp("1008"), self.temp("1008")
                self.emit(k, "OPASSIGN", [h], ["%s:2004" % self.var_read(k, hi)])
                self.emit(k, "shl", [h], [h, "32:1004"])
                self.emit(k, "or", [t], [h, "%s:2004" % self.var_read(k, lo)])
                v.append(t)
            t = self.temp("1008")
            self.lib(k, "casq", t, [p] + v)
            if k in self.sys_ret.values():
                self.sys_val[k] = t
            else:
                self.halves(k, t[:-4] + "2008")
            return (t, v[1])
        if n not in (2, 4) or ops[1].type != X.X86_OP_REG:
            raise Unsupported("%s of %d bytes" % (i.mnemonic, n))
        ty = "1004" if n == 4 else "1002"
        old = self.temp()[:-4] + ty
        self.emit(k, "OPASSIGN", [old], ["%s:%s" % (self.var_read(k, "eax"), ty)])
        v = self.temp()[:-4] + ty
        self.lib(k, "cas" if n == 4 else "cas16", v, [p, self.opnd(k, ops[1], esp, ebp), old])
        if n == 4:
            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "eax")], [v])
        else:
            self.low16(k, "eax", v)
        return (v, old)

    def lib(self, k, fn, d, srcs):
        """d = the helper fn (il2c_lift.py HELPERS) of srcs"""
        f = "?__lift_%s@@YAXXZ" % fn
        self.emit(k, "OPCALL", [d] if d else [], [f + ":1004"] + srcs, "s0=" + f)
        return d

    def low16(self, k, r, v):
        """ax or dx (r: the whole register) written with v, the rest of the register kept where something reads it"""
        if (k, r) in self.merge_lost:
            raise Unsupported("the upper half of %s kept by a 16-bit multiply" % r)
        self.emit(k, "OPASSIGN", [self.part_dst(k, r, "2002")], [v])

    def narrow_muldiv(self, k, i, esp, ebp):
        """mul / imul / div / idiv by an r8 or r16: ax, or dx:ax"""
        m, w = i.mnemonic, i.operands[0].size
        sg = m[0] == "i"
        x = self.opnd(k, i.operands[0], esp, ebp).rsplit(":", 1)[0] + ":" + (("1001", "1002") if sg else ("2001", "2002"))[w - 1]
        ty, sh = ("1004", "sar") if sg else ("2004", "shr")
        eax, edx = "%s:" % self.var_read(k, "eax"), "%s:" % self.var_read(k, "edx")
        if m in ("mul", "imul"):
            t = self.temp(ty)
            self.emit(k, "OPMUL", [t], [eax + x[-4:], x])
            hi = w == 2 and self.readers((k, "edx"))
            if hi:
                h = self.temp(ty)
                self.emit(k, sh, [h], [t, "16:1004"])
            self.low16(k, "eax", t)
            if hi:
                self.low16(k, "edx", h)
            return
        if w == 1:
            num = eax + ("1002" if sg else "2002")
        else:
            h, lo, num = self.temp(), self.temp(), self.temp(ty)
            self.emit(k, "shl", [h], [edx + "2002", "16:1004"])
            self.emit(k, "OPASSIGN", [lo], [eax + "2002"])
            self.emit(k, "or", [num], [h, lo])
        a, b, q, r = (self.temp(ty) for _ in range(4))
        self.emit(k, "OPASSIGN", [a], [num])
        self.emit(k, "OPASSIGN", [b], [x])
        self.emit(k, "OPDIV", [q], [a, b])
        self.emit(k, "OPMOD", [r], [a, b])
        if w == 2:
            self.low16(k, "eax", q)
            self.low16(k, "edx", r)
            return
        u, v, z = self.temp(), self.temp(), self.temp()        # al = q, ah = r
        self.emit(k, "and", [u], [q, "255:1004"])
        self.emit(k, "shl", [v], [r, "8:1004"])
        self.emit(k, "or", [z], [u, v])
        self.low16(k, "eax", z)

    def step(self, k, r, n):
        """a string instruction's pointer (or count) after it: r + n, where something reads it"""
        if self.used_after((k, r)):
            self.emit(k, "add", ["%s:1004" % self.var_written(k, r)], ["%s:1004" % self.var_read(k, r), n])

    def extra(self, k, i, esp, ebp, flags):
        """Instructions c2 has in its table and seldom writes, as plain IL or a helper. -> the flags after it"""
        m, ops = i.mnemonic, i.operands
        eax = "%s:1004" % self.var_read(k, "eax")
        szof = lambda x: {"b": 1, "w": 2, "d": 4}[x[-1]]
        dead = lambda *rs: [r for r in rs if any(self.ins[q].mnemonic != "ret" for q in self.readers((k, r)))]
        if m == "sahf":                                      # fnstsw ax; sahf: the flags as fcomi sets them
            if self.fax is None:
                raise Unsupported("sahf without a float compare")
            self.last_comiss = self.fax
            self.fcmp = self.fmask = None
            return self.last_comiss
        if m == "lahf":                                      # `fcomi; lahf; test ah, MASK`: as after fnstsw
            if flags is not None and flags is self.last_comiss:
                self.fcmp = self.fax = flags
            if self.lahf_al(k):
                self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "eax")], ["%s:1004" % self.var_read(k, "eax")])
            return flags
        if m in ("jecxz", "jcxz"):
            t = self.temp("9000")
            self.emit(k, "OPCMP", [t], ["%s:%s" % (self.var_read(k, "ecx"), "1004" if m == "jecxz" else "2002"), "0:1004"])
            self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=e s0=L%x" % ops[0].imm)
            return flags
        if m == "cwd":
            t = self.temp()
            self.emit(k, "sar", [t], ["%s:1002" % self.var_read(k, "eax"), "15:1004"])
            self.low16(k, "edx", t)
            return flags
        if m in ("rol", "ror", "rcl", "rcr"):
            w = 8 * ops[0].size
            x, d = self.opnd(k, ops[0], esp, ebp), None
            x = x.rsplit(":", 1)[0] + ":" + {8: "2001", 16: "2002", 32: "2004"}[w]
            n = self.opnd(k, ops[1], esp, ebp) if len(ops) > 1 else "1:1004"
            if m[1] == "o" and w == 32:
                d = self.dst(k, ops[0], esp, ebp)
                self.lib(k, "rot" + m[2], d, [x, n])
                self.carry = None
                return flags
            if m[1] == "c":
                if n != "1:1004" or self.carry is None:
                    raise Unsupported("%s of an unknown carry" % m)
                c, out, a, b = (self.temp() for _ in range(4))
                self.emit(k, "OPSETCC", [c], list(self.carry[:2]), "cc=%s" % self.carry[2])
                self.emit(k, "shr", [out], [x, "%d:1004" % (w - 1 if m == "rcl" else 0)])
                self.emit(k, "and", [out], [out, "1:1004"])
                self.emit(k, "shl" if m == "rcl" else "shr", [a], [x, "1:1004"])
                if m == "rcr":
                    self.emit(k, "shl", [c], [c, "%d:1004" % (w - 1)])
                self.emit(k, "or", [self.dst(k, ops[0], esp, ebp)], [a, c])
                self.carry = (out, "0:1004", "ne")
                return flags
            c, r, v, a, b = (self.temp() for _ in range(5))   # 8 and 16 bits: two shifts
            self.emit(k, "OPASSIGN", [v], [x])
            self.emit(k, "and", [c], [n, "%d:1004" % (w - 1)])
            self.emit(k, "sub", [r], ["%d:1004" % w, c])
            self.emit(k, "shl", [a], [v, c if m == "rol" else r])
            self.emit(k, "shr", [b], [v, r if m == "rol" else c])
            self.emit(k, "or", [self.dst(k, ops[0], esp, ebp)], [a, b])
            self.carry = None
            return flags
        if m in ("shld", "shrd"):                            # a shift of the two registers as one __int64
            if ops[0].size != 4:
                raise Unsupported("%s of 16 bits" % m)
            x, y = (self.opnd(k, o, esp, ebp).rsplit(":", 1)[0] + ":2004" for o in ops[:2])
            n = self.opnd(k, ops[2], esp, ebp) if ops[2].type == X.X86_OP_IMM else "%s:2001" % self.var_read(k, "ecx")
            hi, lo, h, t, c = (self.temp(z) for z in ("2008", "2008", "2008", "2008", "1004"))
            if m == "shrd":
                x, y = y, x
            self.emit(k, "OPASSIGN", [hi], [x])
            self.emit(k, "OPASSIGN", [lo], [y])
            self.emit(k, "shl", [h], [hi, "32:1004"])
            self.emit(k, "or", [t], [h, lo])
            self.emit(k, "and", [c], [n, "31:1004"])
            if m == "shld":
                self.emit(k, "shl", [t], [t, c])
                self.emit(k, "shr", [t], [t, "32:1004"])
            else:
                self.emit(k, "shr", [t], [t, c])
            d = self.dst(k, ops[0], esp, ebp)
            self.emit(k, "OPASSIGN", [d], [t])
            self.carry = None
            return Flags(d, "0:1004", "shift")
        if m in ("bt", "bts", "btr", "btc"):
            if ops[0].size != 4 or ops[0].type == X.X86_OP_MEM and ops[1].type != X.X86_OP_IMM:
                raise Unsupported("%s of a bit string" % m)
            x, n = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":2004", self.opnd(k, ops[1], esp, ebp)
            if ops[1].type == X.X86_OP_IMM:
                n = "%d:1004" % (ops[1].imm & 31)
            else:
                c = self.temp()
                self.emit(k, "and", [c], [n, "31:1004"])
                n = c
            t, b, v = self.temp(), self.temp(), self.temp()
            self.emit(k, "shr", [t], [x, n])
            self.emit(k, "and", [b], [t, "1:1004"])
            if m != "bt":
                self.emit(k, "shl", [v], ["1:1004", n])
                if m == "btr":
                    self.emit(k, "not", [v], [v])
                self.emit(k, {"bts": "or", "btr": "and", "btc": "xor"}[m], [self.dst(k, ops[0], esp, ebp)],
                          [x[:-4] + "1004", v])
            self.carry = (b, "0:1004", "ne")
            return Flags(b, "0:1004", "carry")
        if m in ("bsf", "bsr"):
            x = self.temp()
            self.emit(k, "OPASSIGN", [x], [self.opnd(k, ops[1], esp, ebp)])
            r = full(self.md.reg_name(ops[0].reg))
            if ops[0].size != 4:                             # (cl's own never; of 0 the register keeps what it has)
                t = self.temp()
                self.lib(k, m, t, [x, "%s:1004" % self.var_read(k, r)])
                self.low16(k, r, t)
                return Flags(x, "0:1004", "logic")
            old = ["%s:1004" % self.var_read(k, r)] if self.only_for(i, r) else []
            self.lib(k, m, self.dst(k, ops[0], esp, ebp), [x] + old)
            return Flags(x, "0:1004", "logic")
        if m == "xchg":
            a, b = (self.opnd(k, o, esp, ebp) for o in ops)
            t, u = self.temp(a.rsplit(":", 1)[1]), self.temp(b.rsplit(":", 1)[1])
            self.emit(k, "OPASSIGN", [t], [a])
            self.emit(k, "OPASSIGN", [u], [b])
            r0, r1 = (full(self.md.reg_name(o.reg)) if o.type == X.X86_OP_REG else None for o in ops)
            if r0 is not None and r0 == r1:                  # `xchg al, ah`
                sh, d = self.temp(), "%s:1004" % self.var_written(k, r0)
                lo, hi = (u, t) if self.md.reg_name(ops[0].reg)[-1] == "l" else (t, u)
                n_, w_ = self.temp(), self.temp()
                self.emit(k, "shl", [sh], [hi, "8:1004"])
                self.emit(k, "or", [n_], [lo, sh])
                self.emit(k, "and", [w_], ["%s:1004" % self.var_read(k, r0), "-65536:1004"])
                self.emit(k, "or", [d], [w_, n_])
                return flags
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], esp, ebp)], [u])
            self.emit(k, "OPASSIGN", [self.dst(k, ops[1], esp, ebp)], [t])
            return flags
        if m.startswith("lock "):
            mm = ops[0].mem
            if ops[0].size != 4 or not mm.base or mm.index or self.md.reg_name(mm.base) == "esp":
                raise Unsupported("interlocked address")
            p = "%s:1004" % self.var_read(k, full(self.md.reg_name(mm.base)))
            if mm.disp:
                t = self.temp()
                self.emit(k, "add", [t], [p, "%d:1004" % mm.disp])
                p = t
            r = self.temp()
            if m in ("lock inc", "lock dec"):
                self.lib(k, m[5:], r, [p])
                return Flags(r, "0:1004", "incdec")
            v = self.opnd(k, ops[1], esp, ebp)
            if m == "lock sub":
                n_ = self.temp()
                self.emit(k, "neg", [n_], [v])
                v = n_
            self.lib(k, "xadd", r, [p, v])
            self.carry = None
            if self.flag_reads(k):
                t = self.temp()
                self.emit(k, "add", [t], [r, v])
                r = t
            return Flags(r, "0:1004", "add")
        # the string instructions, forwards (cl never sets the direction flag)
        si, di, cx = ("%s:1004" % self.var_read(k, r) for r in ("esi", "edi", "ecx"))
        n = szof(m)
        ty = MTY[n]
        if m[:4] in ("movs", "stos", "lods", "cmps", "scas"):
            step = "%d:1004" % n
            if m[:4] == "movs":
                self.emit(k, "OPASSIGN", ["[%s]:%s" % (di, ty)], ["[%s]:%s" % (si, ty)])
            elif m[:4] == "stos":
                self.emit(k, "OPASSIGN", ["[%s]:%s" % (di, ty)], [eax[:-4] + ty])
            elif m[:4] == "lods":
                d = self.part_dst(k, "eax", ty) if n < 4 else "%s:1004" % self.var_written(k, "eax")
                self.emit(k, "OPASSIGN", [d], ["[%s]:%s" % (si, ty)])
            else:
                a, b = self.temp(ty), self.temp(ty)
                self.emit(k, "OPASSIGN", [a], ["[%s]:%s" % (si, ty) if m[0] == "c" else eax[:-4] + ty])
                self.emit(k, "OPASSIGN", [b], ["[%s]:%s" % (di, ty)])
                flags = Flags(a, b, "cmp")
                self.carry = (a, b, "b")
            if m[:4] in ("movs", "lods", "cmps"):
                self.step(k, "esi", step)
            if m[:4] != "lods":
                self.step(k, "edi", step)
            return flags
        if m == "repne scasb":                               # ecx = what is left of the count
            old = self.temp()
            self.emit(k, "OPASSIGN", [old], [cx])
            left = self.temp()
            self.lib(k, "scasb", left, [di, eax[:-4] + "2001", cx])
            if dead("edi"):
                t = self.temp()
                self.emit(k, "sub", [t], [old, left])
                self.step(k, "edi", t)
            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "ecx")], [left])
            self.carry = None
            return None
        nb = cx
        if n > 1:
            nb = self.temp()
            self.emit(k, "shl", [nb], [cx, "%d:1004" % (n // 2)])
        if m.startswith("repe cmps"):
            if dead("esi", "edi", "ecx"):
                raise Unsupported("repe cmps whose pointers are read after it")
            r = self.temp()
            self.lib(k, "memcmp", r, [si, di, nb])
            self.carry = (r, "0:1004", "l") if n == 1 else None
            return Flags(r, "0:1004", "carry")
        if m == "rep movsw":
            self.lib(k, "memcpy", None, [di, si, nb])
            self.string_end(k, nb)
        else:
            self.lib(k, "fill16", None, [di, eax[:-4] + "1002", cx])
            self.string_end(k, nb)
        return flags

    def string_end(self, k, nb):
        """edi, esi and ecx after a rep movs / stos of nb bytes, where something reads them"""
        i = self.ins[k]
        rs = ("edi", "esi") if "movs" in i.mnemonic + " " + i.op_str else ("edi",)
        for r in rs:
            if any(q not in self.skip and self.ins[q].mnemonic not in ("ret", "call", "pop") for q in self.readers((k, r))):
                self.step(k, r, nb)
        if (k, "ecx") in self.merge_old or any(                  # (`rep movsd; mov cl, 3; rep movsb`: ecx = 3)
                q not in self.skip and self.ins[q].mnemonic not in ("ret", "call", "pop") for q in self.readers((k, "ecx"))):
            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "ecx")], ["0:1004"])

    def mask_const(self, k, op, w):
        """"neg" / "abs" when an operand of a scalar xorps / andps is the sign mask or its complement (a constant in
        the image, or a register loaded from one); None: something else"""
        for _ in range(3):
            if op.type == X.X86_OP_MEM:
                if op.mem.base or op.mem.index:
                    return None
                a = op.mem.disp & 0xFFFFFFFF
                v = (self.dword(a + w - 4), self.dword(a) if w == 8 else None)
                return {(0x80000000, None if w == 4 else 0): "neg",
                        (0x7FFFFFFF, None if w == 4 else 0xFFFFFFFF): "abs"}.get(v)
            d = self.one_def(k, self.md.reg_name(op.reg))
            if d is None or self.ins[d].mnemonic not in SSE_MOVES or len(self.ins[d].operands) < 2:
                return None
            k, op = d, self.ins[d].operands[1]
        return None

    def sse_extra(self, k, i, esp, ebp, flags):
        """Scalar SSE / SSE2 instructions outside the moves and arithmetic; None: not one of them"""
        m, ops = i.mnemonic, i.operands
        x0, x1 = self.xmm_of(i, 0), self.xmm_of(i, 1) if len(ops) > 1 else None
        rd = lambda n, ty: self.opnd(k, ops[n], esp, ebp).rsplit(":", 1)[0] + ":" + ty
        wr = lambda ty: "%s:%s" % (self.var_written(k, x0), ty) if x0 else self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" + ty
        if m in ("andps", "andnps", "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd"):
            w, ty = (8, "e008") if m.endswith("d") else (4, "e004")
            if m[0] == "x" and x0 == x1:
                return None
            c = self.mask_const(k, ops[1], w)
            c0 = self.mask_const(k, ops[0], w) if c is None and m[:3] != "and" else None   # (the mask loaded first)
            if m[:3] == "xor" and "neg" in (c, c0):
                self.emit(k, "neg", [wr(ty)], [rd(0 if c else 1, ty)])
            elif m[:4] in ("andp",) and (c == "abs" or self.mask_const(k, ops[0], w) == "abs"):
                self.lib(k, "abs", wr(ty), [rd(0 if c == "abs" else 1, ty)])
            elif m[:4] == "andn" and self.mask_const(k, ops[0], w) == "neg":
                self.lib(k, "abs", wr(ty), [rd(1, ty)])
            else:
                self.lib(k, "f%s%d" % (m[:-2], w), wr(ty), [rd(0, ty), rd(1, ty)])
            return flags
        if m in ("minsd", "maxsd"):
            a, b = rd(0, "e008"), rd(1, "e008")
            self.emit(k, "OPSELECT", [wr("e008")], [a, b, a, b], "cc=%s" % ("l" if m == "minsd" else "g"))
            return flags
        if m in SCMP:                                        # all ones or all zeros, as a float's bits
            c, w = SCMP[m]
            ty = "e00%d" % w
            self.lib(k, "fcmp%s%d" % (c, w), wr(ty), [rd(0, ty), rd(1, ty)])
            return flags
        if m in ("sqrtsd", "sqrtss"):
            ty = "e008" if m == "sqrtsd" else "e004"
            self.lib(k, "sqrt", wr(ty), [rd(1, ty)])
            return flags
        if m == "cvtsd2si":
            self.lib(k, "cvtsd2si", self.dst(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":1004", [rd(1, "e008")])
            return flags
        if m in ("cvtps2pd", "cvtpd2ps"):                    # (of a scalar: cl uses them for the partial-register stall)
            a, b = ("e004", "e008") if m == "cvtps2pd" else ("e008", "e004")
            self.emit(k, "OPASSIGN", [wr(b)], [rd(1, a)])
            return flags
        if m in ("cvtdq2ps", "cvtdq2pd"):
            self.emit(k, "OPASSIGN", [wr("e004" if m == "cvtdq2ps" else "e008")], [rd(1, "1004")])
            return flags
        if m == "movd":
            if x0:
                us = self.readers((k, x0))
                if us and all(self.ins[q].mnemonic in ("cvtdq2ps", "cvtdq2pd") for q in us):
                    self.emit(k, "OPASSIGN", [wr("1004")], [rd(1, "1004")])       # an int on its way to a float
                elif ops[1].type == X.X86_OP_MEM:
                    self.emit(k, "OPASSIGN", [wr("e004")], [rd(1, "e004")])
                else:
                    self.lib(k, "asfloat", wr("e004"), [rd(1, "1004")])
            elif ops[0].type == X.X86_OP_MEM:
                self.emit(k, "OPASSIGN", [wr("e004")], [rd(1, "e004")])
            else:
                self.lib(k, "asint", self.dst(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":1004", [rd(1, "e004")])
            return flags
        if m == "movq" or m == "movlpd" and not (x0 and x1):      # (movq xmm, xmm: a double's copy, the rest zeroed)
            self.emit(k, "OPASSIGN", [wr("e008")], [rd(1, "e008")])
            return flags
        if m in ("movlps", "movhps"):                        # half a vector
            hl = "h" if m == "movhps" else "l"
            if x0:
                mem = rd(1, "e004")
                self.vcall(k, "load%s_pi" % hl, wr("e016"), [self.vread(k, i, 0, esp, ebp), mem])
            else:
                self.vcall(k, "store%s_pi" % hl, None, [rd(0, "e004"), self.vread(k, i, 1, esp, ebp)])
            return flags
        return None

    def interlocked(self, k, i, esp, ebp):
        """`lock xadd [m], r` is r = _InterlockedExchangeAdd(&m, r), `xchg [m], r` r = _InterlockedExchange(&m, r)
        (the intrinsics compile to exactly these; a refcount's ++ / -- is xadd with 1 / -1)."""
        ops = i.operands
        mo, ro = (ops[0], ops[1]) if ops[0].type == X.X86_OP_MEM else (ops[1], ops[0])
        if ro.type != X.X86_OP_REG or ro.size != 4:
            raise Unsupported("interlocked operand")
        mm = mo.mem
        base = self.md.reg_name(mm.base) if mm.base else None
        if not base or mm.index or base == "esp" or (base == "ebp" and ebp is not None):
            raise Unsupported("interlocked address")
        addr = "%s:1004" % self.var_read(k, full(base))
        if mm.disp:
            t = self.temp()
            self.emit(k, "add", [t], [addr, "%d:1004" % mm.disp])
            addr = t
        r = full(self.md.reg_name(ro.reg))
        fn = "?__lift_%s@@YAXXZ" % ("xadd" if "xadd" in i.mnemonic else "xchg")
        v = self.const_at(k, r)
        d = self.one_def(k, r)
        if v is None and d is not None and self.ins[d].mnemonic in ("mov", "or") and \
                self.ins[d].operands[1].type == X.X86_OP_IMM and (self.ins[d].mnemonic == "mov" or
                                                                  self.ins[d].operands[1].imm & 0xFFFFFFFF == 0xFFFFFFFF):
            v = self.ins[d].operands[1].imm & 0xFFFFFFFF       # `or r, -1`: cl's short way to load -1
        nx = self.ins[k + 1] if k + 1 < len(self.ins) else None
        if "xadd" in i.mnemonic and v is not None and (v & 0xFFFFFFFF) in (1, 0xFFFFFFFF) and nx is not None and \
                nx.mnemonic == ("inc" if v & 0xFFFFFFFF == 1 else "dec") and nx.op_str == r:
            # `mov r, 1; lock xadd [m], r; inc r`: _InterlockedIncrement's new value (or -1 / dec: Decrement)
            fn = "?__lift_%s@@YAXXZ" % ("inc" if v & 0xFFFFFFFF == 1 else "dec")
            self.skip.add(k + 1)
            a = [self.temp()]
            self.emit(k, "OPARG", [a[0]], [addr])
            res = "%s:1004" % self.var_written(k + 1, r)
            self.emit(k, "OPCALL", [res], [fn + ":1004"] + a, "s0=" + fn)
            return (res, "0:1004")                        # the inc / dec's flags: the new value against 0
        a = [self.temp(), self.temp()]
        self.emit(k, "OPARG", [a[0]], [addr])
        self.emit(k, "OPARG", [a[1]], ["%s:1004" % self.var_read(k, r)])
        res = "%s:1004" % self.var_written(k, r)
        self.emit(k, "OPCALL", [res], [fn + ":1004"] + a, "s0=" + fn)
        if "xadd" in i.mnemonic and v is not None:
            v &= 0xFFFFFFFF                               # the sum's ZF: the old value was -v
            return (res, "%d:1004" % -(v - (1 << 32) if v & 0x80000000 else v))
        return None

    def block_fill(self, k, i):
        """`rep stosd` (edi, eax, ecx dwords): memset when eax is 0 or one byte repeated (cl's zeroing of a struct
        or array, the memset intrinsic); another fill value is no memset."""
        v = self.const_at(k, "eax")
        v32 = v & 0xFFFFFFFF if v is not None else None
        notbyte = v32 is not None and v32 not in (0, 0xFFFFFFFF) and \
            len({(v32 >> s_) & 0xFF for s_ in (0, 8, 16, 24)}) != 1     # (no memset of one byte)
        if (v is None or notbyte) and i.mnemonic == "rep stosd" and os.environ.get("L2C_FILLN", "1") == "1":
            # a fill of n dwords with a value (cl's loop idiom: `for (; n; --n, ++p) *p = v;`), or of n words:
            # `shr ecx, 1; rep stosd (v | v << 16); adc ecx, ecx; rep stosw` (std::fill_n of shorts)
            nx1 = self.ins[k + 1] if k + 1 < len(self.ins) else None
            nx2 = self.ins[k + 2] if k + 2 < len(self.ins) else None
            ds = self.one_def(k, "ecx")
            w16 = nx1 is not None and nx2 is not None and nx1.mnemonic == "adc" and nx1.op_str == "ecx, ecx" and \
                nx2.mnemonic == "rep stosw" and ds is not None and self.ins[ds].mnemonic == "shr" and \
                self.ins[ds].op_str == "ecx, 1"
            p_ = "%s:1004" % self.var_read(k, "edi")
            n_ = "%s:1004" % (self.var_read(ds, "ecx") if w16 else self.var_read(k, "ecx"))
            v_ = "%s:1004" % self.var_read(k, "eax")
            a = [self.temp(), self.temp(), self.temp()]
            for t_, x_ in zip(a, (p_, v_, n_)):
                self.emit(k, "OPARG", [t_], [x_])
            f_ = "?__lift_fill%d@@YAXXZ" % (16 if w16 else 32)
            self.emit(k, "OPCALL", [], [f_ + ":1004"] + a, "s0=" + f_)
            ke = k + 2 if w16 else k
            if w16:
                self.skip.update({k + 1, k + 2})
            if self.readers((ke, "edi")):             # the end pointer: p + n units
                t_ = self.temp()
                self.emit(k, "shl", [t_], [n_, "%d:1004" % (1 if w16 else 2)])
                self.emit(k, "add", ["%s:1004" % self.var_written(ke, "edi")], [p_, t_])
            if self.readers((ke, "ecx")) or (ke, "ecx") in self.merge_old:
                self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(ke, "ecx")], ["0:1004"])
            return
        if v is None and i.mnemonic != "rep stosb":
            raise Unsupported("rep stos of a non-constant")
        vt = None if v is not None else "%s:2001" % self.var_read(k, "eax")
        v = 0 if v is None else v & 0xFFFFFFFF
        unit = 4 if i.mnemonic.endswith("d") else 1
        if unit == 4 and v not in (0, 0xFFFFFFFF) and len({(v >> s_) & 0xFF for s_ in (0, 8, 16, 24)}) != 1:
            raise Unsupported("rep stosd of 0x%x" % v)
        n = "%s:1004" % self.var_read(k, "ecx")
        self.note_aggregate(k, ("edi",), n, unit)
        c = self.const_at(k, "ecx")
        nb = self.var_tail(k, unit, c, kind="stos")
        if nb is not None:
            n, unit = nb, 1
        elif c and c > 0:
            extra = 0
            if unit == 4 and k + 1 < len(self.ins) and self.ins[k + 1].mnemonic == "stosb":
                extra = 1
                self.skip.add(k + 1)
            n, unit = "%d:1004" % (c * unit + extra), 1
        if unit > 1:
            t = self.temp()
            self.emit(k, "shl", [t], [n, "2:1004"])
            n = t
        a = [self.temp(), self.temp(), self.temp()]
        self.emit(k, "OPARG", [a[0]], ["%s:1004" % self.var_read(k, "edi")])
        self.emit(k, "OPARG", [a[1]], [vt or "%d:1004" % (v & 0xFF)])
        self.emit(k, "OPARG", [a[2]], [n])
        self.emit(k, "OPCALL", [], ["?__lift_memset@@YAXXZ:1004"] + a, "s0=?__lift_memset@@YAXXZ")
        self.string_end(k, n)

    def crt_math(self, va):
        """(name, argument count) when va is a CRT x87 math helper (`__CIsqrt` ..), by fingerprint."""
        if not hasattr(self, "_crt"):
            self._crt = {}
        if va not in self._crt:
            import crtfp
            self._crt[va] = crtfp.match(self.img, va)
        return self._crt[va]

    def note_aggregate(self, k, regs, n, unit):
        """A block copy / fill of a constant count on a frame address: those bytes are one object (an array or a
        struct), not separate scalars; a memcpy from one scalar's address would read past it, and cl drops it."""
        c = self.const_at(k, "ecx")
        if not c or c <= 0:
            return
        for r in regs:
            off = self.frame_addr.get(self.var_read(k, r))
            if off is not None and off < 0:
                self.aggregates.add((off, c * unit))

    def block_copy(self, k, i):
        """`rep movsd` (edi <- esi, ecx dwords): the IL of a struct copy is OPMBASSIGN, which il2c does not write;
        a memcpy of the same size is what cl /O2 turns back into `mov ecx, N; rep movsd` (an intrinsic)."""
        unit = 4 if "movsd" in (i.mnemonic + " " + i.op_str) else 1
        n = "%s:1004" % self.var_read(k, "ecx")
        c = self.const_at(k, "ecx")
        ds = self.reach_defs.get((k, "edi"), set())
        d = next(iter(ds))[0] if len(ds) == 1 else None
        if isinstance(d, int) and d in self.esp_alias and c and c > 0 and self.out_top is not None:
            # `sub esp, 32; mov edi, esp; mov ecx, 8; lea esi, [x]; rep movsd`: a struct passed by value, copied
            # into the argument area (M&B 00411920): one argument, the source's address, written *(S32*)addr
            off = self.esp_alias[d]
            self.note_aggregate(k, ("esi",), n, unit)
            self.out_args[off] = ("%s:1004" % self.var_read(k, "esi"), c * unit)
            self.bv_block[off] = c * unit
            return
        self.note_aggregate(k, ("esi", "edi"), n, unit)
        nb = self.var_tail(k, unit, c)
        if nb is not None:                                 # memcpy(d, s, n) of a variable n: one copy
            n, unit = nb, 1
        elif c and c > 0:                                  # a constant count: the literal byte size, so cl
            n, unit = "%d:1004" % (c * unit), 1               # inlines the copy again (`mov ecx, 9; rep movsd`)
        if unit > 1:
            t = self.temp()
            self.emit(k, "shl", [t], [n, "2:1004"])
            n = t
        a = [self.temp(), self.temp(), self.temp()]
        n0 = len(self.lines)
        over = c and c > 0 and unit == 1 and self.laps(k, c * (4 if "movsd" in (i.mnemonic + " " + i.op_str) else 1))
        fn = "memcpy" if not over else "movsd" if over > 3 else "movsb"
        if over:                                           # (__movsd counts dwords)
            n = "%d:1004" % c
        self.emit(k, "OPARG", [a[0]], ["%s:1004" % self.var_read(k, "edi")])
        self.emit(k, "OPARG", [a[1]], ["%s:1004" % self.var_read(k, "esi")])
        self.emit(k, "OPARG", [a[2]], [n])
        self.emit(k, "OPCALL", [], ["?__lift_%s@@YAXXZ:1004" % fn] + a, "s0=?__lift_%s@@YAXXZ" % fn)
        if unit == 1 and not over and len(self.lines) == n0 + 4:
            self.hoist_copy(n0)
        self.string_end(k, n)

    def laps(self, k, size):
        """A string copy whose destination starts inside its source, D bytes up: it repeats the first D bytes over the
        block (`movaps [ebx], xmm0; mov esi, ebx; lea edi, [ebx+16]; rep movsd` clears it), which memcpy does not promise.
        -> D or 0."""
        at = []
        for r in ("esi", "edi"):
            f = self.frame_addr.get(self.var_read(k, r))
            d = self.one_def(k, r)
            i = self.ins[d] if d is not None else None
            if f is not None:
                at.append((None, f))
            elif i is not None and i.mnemonic == "lea" and i.operands[1].mem.base and not i.operands[1].mem.index:
                at.append((self.var_read(d, self.md.reg_name(i.operands[1].mem.base)), i.operands[1].mem.disp))
            elif i is not None and i.mnemonic == "mov" and i.operands[1].type == X.X86_OP_REG:
                at.append((self.var_read(d, self.md.reg_name(i.operands[1].reg)), 0))
            else:
                return 0
        n = at[1][1] - at[0][1]
        return n if at[0][0] == at[1][0] and 0 < n < size else 0

    def copy_root(self, k, r):
        """The value r holds at k, through register copies (`mov eax, ecx`): the first non-copy definition."""
        for _ in range(8):
            d = self.one_def(k, r)
            if d is None:
                return None
            i = self.ins[d]
            if i.mnemonic == "mov" and i.operands[1].type == X.X86_OP_REG and i.operands[1].size == 4:
                k, r = d, self.md.reg_name(i.operands[1].reg)
                continue
            return (d, r)
        return None

    def var_tail(self, k, unit, c, kind="mov"):
        """cl's memcpy/memset of a variable byte count n: `shr ecx, 2; rep movsd/stosd; [mov ecx, n;] and ecx, 3; rep movsb/stosb`
        (ecx = n both times). -> n's IL token, the tail in self.skip; None when it is not that shape."""
        if unit != 4 or c:
            return None
        ds = self.one_def(k, "ecx")
        if ds is None or self.ins[ds].mnemonic != "shr" or self.ins[ds].op_str != "ecx, 2":
            return None
        root = self.copy_root(ds, "ecx")
        tail_mn = "stosb" if kind == "stos" else "movsb"
        for j in range(k + 1, min(k + 4, len(self.ins))):
            i = self.ins[j]
            if i.mnemonic == "and" and i.op_str == "ecx, 3":
                nx = self.ins[j + 1] if j + 1 < len(self.ins) else None
                if root is None or self.copy_root(j, "ecx") != root or nx is None or \
                        tail_mn not in nx.mnemonic + " " + nx.op_str:
                    return None
                if any(("esi" if kind == "mov" else "eax") in self.regs(self.ins[x])[1] or
                       "edi" in self.regs(self.ins[x])[1]
                       for x in range(k + 1, j)):
                    return None
                self.skip.update(x for x in range(k + 1, j + 2) if x >= j or "ecx" in self.regs(self.ins[x])[1])
                return "%s:1004" % self.var_read(ds, "ecx")
            if i.mnemonic != "mov" or i.operands[0].type != X.X86_OP_REG:
                return None
        return None

    def hoist_copy(self, n0):
        """The copy's IL (lines n0..) goes up to just after its operands' last definition: cl schedules a loop's
        pointer increments and the count's `mov ecx, N` ahead of `rep movsd`, but the source copies first
        (`*d = *s; ++s; ++d;`: M&B 0040fcf0), and the copy's place in the source decides that order. Only past
        register arithmetic in the same block: no label, branch, call or memory operand."""
        used = set()
        for l in self.lines[n0:n0 + 3]:
            used |= set(re.findall(r"([A-Za-z_?$@][\w?$@]*):[0-9a-f]+", l.split("<-", 1)[1].split(";")[0]))
        j = n0
        while j > 0:
            l = self.lines[j - 1]
            if not l.startswith("I ") or "[" in l or re.match(r"^I \w+ (OPCALL|OPBRANCH|OPRET|OPARG|OPCMP)", l):
                break
            ds = set(re.findall(r"([A-Za-z_?$@][\w?$@]*):[0-9a-f]+", l.split("|", 1)[1].split("<-", 1)[0]))
            if ds & used or not ds or any(re.match(r"_[al]m?\d", x) for x in ds):
                break                                  # (a frame slot's store may fill the structure copied)
            j -= 1
        if j < n0:
            self.lines[j:n0 + 4] = self.lines[n0:n0 + 4] + self.lines[j:n0]

    def ret_leftover(self):
        """Whether the eax that reaches the rets is a void function's leftover: "void", "maybe" or None (a value).
        A value made to be returned is read by nothing else, or is a copy of a register; in a void function eax at the
        ret is whatever the last statement computed with it: a pointer loaded and tested, a call's clobber. On Spore's
        matched /O2 functions (the source's return type known, docs/c2/lift2il.md "Answer key") an eax only the ret reads was a
        value in 320 of 324, and one with every definition read elsewhere and a call's clobber or a constant, an
        address or arithmetic among them void in about 95 of 105; a load read elsewhere alone is either ("maybe")."""
        load = other = call = False
        acc = os.environ.get("L2C_RETACC", "1") == "1"
        rdefs = {d[0] for k, i in enumerate(self.ins) if i.mnemonic == "ret" for d in self.reach_defs.get((k, "eax"), ())}
        for k, i in enumerate(self.ins):
            if i.mnemonic != "ret":
                continue
            for d in self.reach_defs.get((k, "eax"), ()):
                if not isinstance(d[0], int):
                    continue
                q = self.ins[d[0]]
                if q.mnemonic == "call":
                    call = True
                    continue
                nx = self.ins[d[0] + 1] if d[0] + 1 < len(self.ins) else None
                if q.mnemonic in ("sub", "add", "dec", "inc") and nx is not None and nx.mnemonic in ("je", "jne"):
                    other = True                       # `sub eax, 1; je`: a switch's compare
                    continue
                if not any(r == "eax" and d in ds and self.ins[kk].mnemonic != "ret" and not (
                               acc and kk in rdefs and self.ins[kk].mnemonic in ACC)
                           for (kk, r), ds in self.reach_defs.items()):
                    return None                        # only the ret reads it (a count's `inc eax` aside)
                if q.mnemonic == "mov" and len(q.operands) == 2 and q.operands[1].type == X.X86_OP_REG:
                    return None                        # `mov eax, esi`
                if q.mnemonic == "mov" and len(q.operands) == 2 and q.operands[1].type == X.X86_OP_MEM:
                    load = True
                else:
                    other = True
        if not (load or other):
            return None
        if self.float_fn():                            # st0 is what it returns
            return "void"
        return "void" if call or other else "maybe"

    def ret_pair(self, k):
        """The 8-byte value in edx:eax at the ret at k (ret8): one sign extension, one load, or its two halves joined"""
        a, d = self.one_def(k, "eax"), self.one_def(k, "edx")
        t = self.temp("1008")
        if a is not None and d is not None:
            ia, id_ = self.ins[a], self.ins[d]
            if a == d and ia.mnemonic == "call":
                self.call64.add(a)
                return "%s:1008" % self.var_written(a, "eax")
            if id_.mnemonic == "cdq" and self.reach_defs.get((d, "eax")) == self.reach_defs.get((k, "eax")):
                self.emit(k, "OPASSIGN", [t], ["%s:1004" % self.var_read(k, "eax")])
                return t
            if a == d and a in self.mul64:
                self.emit(k, "OPASSIGN", [t], [self.mul64[a]])
                return t
            if ia.mnemonic == id_.mnemonic == "mov" and self.mem_pair(a, ia.operands[1], d, id_.operands[1]) and not any(
                    x.mnemonic == "call" or x.operands and x.operands[0].type == X.X86_OP_MEM and x.mnemonic not in (
                        "cmp", "test", "push") or x.mnemonic[0] == "j" for x in self.ins[min(a, d):k]):
                self.emit(k, "OPASSIGN", [t], [self.pair_tok(("mem", a, ia.operands[1]))])
                return t
        t2, t3 = self.temp("1008"), self.temp("1008")
        self.emit(k, "OPASSIGN", [t], ["%s:2004" % self.var_read(k, "edx")])
        self.emit(k, "shl", [t2], [t, "32:1004"])
        lo = self.temp("1008")
        self.emit(k, "OPASSIGN", [lo], ["%s:2004" % self.var_read(k, "eax")])
        self.emit(k, "or", [t3], [t2, lo])
        return t3

    def ret_width(self, k):
        """The width of the writes reaching the ret at k in eax: 1 when every one writes al (`mov al, 1`, `xor al,
        al`, `setcc al`, `and al, 1`): c2's spelling of a bool / char return; else 4."""
        ws = set()
        for d in self.reach_defs.get((k, "eax"), set()):
            if d[0] in ("entry", "undef"):
                continue
            i = self.ins[d[0]]
            op = i.operands[0] if i.operands else None
            ws.add(op.size if op is not None and op.type == X.X86_OP_REG and full(self.md.reg_name(op.reg)) == "eax"
                   else 4)
        return 4 if getattr(self, "wide_ret", False) else 1 if ws == {1} else 2 if ws == {2} else 4

    def x87_flow(self):
        """The depth of the x87 stack everywhere and the calls that leave a value on it (x87flow.py): self.x87f. And the
        status word of a compare, from its fcom to the `test ah` that reads it: self.xlive[k] says what of it code after
        instruction k still reads: 1 the status word, 2 its copy in ax, 4 the flags of the test."""
        n = len(self.ins)
        eff, succ, self.x87_takes = [], [[] for _ in range(n)], set()
        for q, b in enumerate(self.bl):
            for x, y in zip(b, b[1:]):
                succ[x].append(y)
            succ[b[-1]] = [self.bl[t][0] for t in self.succ.get(q, ())]
        for k, i in enumerate(self.ins):
            m, op = i.mnemonic, i.operands[0] if i.operands else None
            e = ("x", 0, 0)
            if m == "ret":
                e = ("r",)
            elif m == "call" or self.is_tailjmp(i):
                e = ("c", None)
                t = op.imm & 0xFFFFFFFF if op.type == X.X86_OP_IMM else None
                if t is not None and (self.crt_math(t) or self.is_ftol(t)):
                    takes = (self.crt_math(t) or (0, 1))[1]
                    e = ("x", takes, bool(self.crt_math(t)) - takes)
                elif t is None and m == "call" and any(self.ins[q].mnemonic not in ("call", "ret", "push", "test", "lahf") or self.ins[q].mnemonic == "test" and
                                                       self.ins[q].operands[0].size == 4 for q in self.readers((k, "eax"))):
                    e = ("c", False)                       # (a function through a pointer whose eax is read: no float too)
            elif m[0] == "f" or m == "wait":
                q = x87flow.effect(i)
                if q is None and not self.partial:
                    raise Unsupported("x87 %s" % m)
                e = ("x",) + (q or (0, 0))
            eff.append(e)

        def ask(k):
            op = self.ins[k].operands[0]
            if op.type != X.X86_OP_IMM:
                return 0, x87flow.import_result(self.img, self.import_slot(k)) if self.import_slot(k) is not None else None
            if self.inside(op.imm & 0xFFFFFFFF):
                return 0, None
            got = x87flow.signature(self.img, op.imm & 0xFFFFFFFF)
            if got[0]:
                self.x87_takes.add(k)
            return got
        self.x87f = x87flow.depths(eff, succ, ask, more=[k for k, i in enumerate(self.ins) if i.address in self.resumes]
                                   if self.given else ())
        if self.x87f is None or self.x87f.clash and not self.partial:
            if not self.partial:
                raise Unsupported("the x87 stack does not add up%s" % (
                    " at %x" % self.ins[self.x87f.clash[0]].address if self.x87f else ""))
            self.x87f = self.x87f or x87flow.Depths(n)
        self.xlive, self.xlive_in = [0] * n, [0] * len(self.bl)
        change = any(m.mnemonic in ("fnstsw", "fstsw") for m in self.ins)
        while change:
            change = False
            for q in range(len(self.bl) - 1, -1, -1):
                L = 0
                for t in self.succ.get(q, ()):
                    L |= self.xlive_in[t]
                for k in reversed(self.bl[q]):
                    self.xlive[k] = L
                    m = self.ins[k].mnemonic
                    if m in ("fnstsw", "fstsw"):
                        L = L & ~3 | (1 if L & 2 else 0)
                    elif m == "call" or m == "lahf":
                        L &= ~3 if m == "call" else ~2
                    elif m in ("ftst", "ficom", "ficomp", "fcom", "fcomp", "fcompp", "fucom", "fucomp", "fucompp"):
                        L &= ~1
                    elif m == "sahf" or m == "test" and self.status_test(k):
                        L = L & ~4 | (2 if self.status_test(k) else 0)
                    elif m[0] == "j" and m != "jmp":
                        L |= 4
                    elif self.sets_flags(k):
                        L &= ~4
                L &= 3
                if L != self.xlive_in[q]:
                    self.xlive_in[q], change = L, True

    def wide_dividend(self, k):
        """Does the div / idiv at k divide a real 64-bit value: is what edx holds neither 0 nor eax's sign on any path?"""
        def narrow(d, r, deep=0):
            if not isinstance(d, int) or deep > 4:
                return True
            i = self.ins[d]
            o = i.operands
            if i.mnemonic == "cdq":
                return True
            if len(o) == 2 and o[1].type == X.X86_OP_IMM:
                return o[1].imm == 0 and i.mnemonic in ("mov", "and")
            if len(o) == 2 and o[0].type == o[1].type == X.X86_OP_REG:
                if i.mnemonic in ("xor", "sub") and o[0].reg == o[1].reg:
                    return True
                if i.mnemonic == "mov":
                    s_ = full(self.md.reg_name(o[1].reg))
                    return any(narrow(x[0], s_, deep + 1) for x in self.reach_defs.get((d, s_), ())) or \
                        not self.reach_defs.get((d, s_))
            return i.mnemonic in ("pop", "xchg")
        ds = self.reach_defs.get((k, "edx"), ())
        return bool(ds) and not any(narrow(d[0], "edx") for d in ds)

    def tested(self, k):
        """Are the flags at k those of a `test ah, MASK` of the status word (in the same block)?"""
        q = k - 1
        while q >= 0 and not self.sets_flags(q):
            if self.ins[q + 1].address in self.bstart:
                return False
            q -= 1
        return q >= 0 and self.ins[q + 1].address not in self.bstart and bool(self.status_test(q))

    def status_test(self, k):
        """Is k a `test ah, MASK` (or a sahf) of what fnstsw (or lahf) put in ax?"""
        i = self.ins[k]
        if i.mnemonic != "sahf" and not (i.mnemonic == "test" and self.status_mask(k) is not None):
            return False
        seen, todo = set(), list(self.reach_defs.get((k, "eax"), ()))
        while todo:
            d = todo.pop()
            if d in seen:
                continue
            seen.add(d)
            if not isinstance(d[0], int):
                return False
            if self.part_writes(d[0]).get("eax") == (0, 0xFF):
                todo += self.reach_defs.get((d[0], "eax"), ())       # (`fnstsw ax; mov al, [m]; test ah, 5`: ah is as it was)
            elif self.ins[d[0]].mnemonic not in ("fnstsw", "fstsw", "lahf"):
                return False
        return bool(seen)

    def fpu_state(self, bn):
        """The x87 state block bn starts from, as this place leaves it: the stack, then the operands of the compare whose
        status word, or its copy in ax, bn still reads."""
        out = list(self.fpu)
        for bit, x in ((1, self.fcmp), (2, self.fax)):
            if self.xlive_in[bn] & bit:
                if x is None and not self.partial:
                    raise Unsupported("a float compare's status from nowhere known")
                out += x or ("0:" + F4, "0:" + F4)
        return out

    def fpu_branch(self, tgt, pos):
        """A jump to tgt whose IL (its compare, or the jump) is at position pos. To code still to come: fpu_enter puts there
        what the join needs. Back to code already lifted: that code reads the state fpu_entry has, so what differs here
        is copied into its variables. A slot that is no variable there yet makes run_checked walk again with one."""
        if tgt not in self.bstart:
            return
        st = self.fpu_state(self.bstart[tgt])
        if self.x87f.d[self.fpu_from] is None and len(st) != (self.x87f.d[self.bl[self.bstart[tgt]][0]] or 0):
            return                                        # (a jump no path reaches: /Od's `jmp L; jmp L`)
        if tgt not in self.fpu_entry:
            self.fpu_pend.setdefault(tgt, []).append([pos, st])
            return
        there = self.fpu_entry[tgt]
        if len(there) != len(st):
            if not self.partial:
                raise Unsupported("x87 depth of the jump back to %x" % tgt)
            return
        copies = []
        for j, (v, x) in enumerate(zip(there, st)):
            if v == x:
                continue
            ty = self.fpu_type([x])
            if j not in self.fpu_joins.get(tgt, {}):
                self.fpu_wrong(tgt, j, self.fpu_type([v, x]))
            elif self.fpu_joins[tgt][j] is None or ty == F8 != self.fpu_joins[tgt][j]:
                self.fpu_wrong(tgt, j, ty)
            copies.append((v, x))
        if copies and tgt not in self.fpu_back:
            self.fpu_copies(pos, copies)

    def fpu_type(self, toks):
        return F8 if any(re.search(r":.008$", x) for x in toks) else F4

    def fpu_wrong(self, a0, j, ty):
        old = self.fpu_back.setdefault(a0, {}).get(j)
        self.fpu_back[a0][j] = F8 if F8 in (old, ty) else F4

    def fpu_insert(self, pos, new):
        """Lines into the IL already written, and every position noted behind them moved"""
        self.lines[pos:pos] = new
        for xs in self.fpu_pend.values():
            for x in xs:
                if x[0] >= pos:
                    x[0] += len(new)
        self.call_rets = [(j + len(new) if j >= pos else j, c) for j, c in self.call_rets]

    def fpu_copies(self, pos, copies):
        """The copies [(variable, token)] on the edge of the jump at pos, all at once. In front of a conditional jump they
        run on both its ways: only where neither its compare nor the code it falls through to reads the variables
        (`do x *= f; while (x > e);`: the compare is of x itself). Else they go to a place of their own, which the
        branch jumps to and which jumps on."""
        name = lambda t: t.rsplit(":", 1)[0]
        reads = lambda x, v: re.search(r"(?<!\w)%s:" % re.escape(name(v)), x) is not None
        at, hd = self.lines[pos].split()[1:3]
        seq, left = [], list(copies)
        while left:
            c = next((c for c in left if not any(reads(x, c[0]) for v, x in left if v != c[0])), None)
            if c is None:                                 # a cycle (fxch): one of them through a temporary
                v, x = left.pop(0)
                t = self.temp(x.rsplit(":", 1)[1])
                seq.append((t, x))
                left.append((v, t))
                continue
            left.remove(c)
            seq.append(c)
        new = ["I %s OPASSIGN 0 0 | %s <- %s" % (at, v, x) for v, x in seq]
        if hd == "OPGOTO":
            return self.fpu_insert(pos, new)
        k = next(q for q, i in enumerate(self.ins) if i.address == int(at, 16))
        vs = [v for v, _x in copies]
        fall = self.fpu_state(self.bstart[self.ins[k + 1].address]) if hd == "OPCMP" and k + 1 < len(self.ins) else []
        after = fall + [str(x) for x in self.out_args.values()]
        cmp_ = self.lines[pos]
        if hd == "OPCMP":                                 # the compare of the value itself: of the variable
            h_, _, tl = cmp_.partition(" <- ")
            for v, x in copies:
                if not re.match(r"\[|_|\?|-?\d", x):
                    tl = " ".join(v if t == x else t for t in tl.split(" "))
            cmp_ = h_ + " <- " + tl
            after = after + [t for t in tl.split(" ") if t not in vs or t in self.lines[pos].partition(" <- ")[2].split(" ")]
        if not any(reads(x, v) for x in after + ([cmp_.partition(" <- ")[2]] if hd != "OPCMP" else []) for v in vs):
            self.lines[pos] = cmp_
            return self.fpu_insert(pos, new)
        if hd != "OPCMP":
            raise Unsupported("x87 values swapped by a switch's jump back")
        lab = "%x" % (int(at, 16) + 1)
        m = re.search(r"\bs0=L([0-9a-f]+)", self.lines[pos + 1])
        self.lines[pos + 1] = self.lines[pos + 1].replace("s0=L" + m[1], "s0=L" + lab)
        self.fpu_far += ["L " + lab] + new + ["I %s OPGOTO 0 0 |  <- s0:0 -> ; s0=L%s" % (at, m[1])]

    def fpu_enter(self, bn, a0):
        """The x87 state block bn starts with, from every edge into it: a value that is the same on all of them stays what it
        is; one that is not (`if (x > max) x = max;`: st0 is x on one edge, max on the other), or that a jump back
        changes (self.fpu_force), or that no edge known yet brings, is a variable each edge sets."""
        k = self.fpu_from = self.bl[bn][0]
        prev = self.ins[self.bl[bn - 1][-1]] if bn else None
        fall = self.fpu_state(bn) if prev is not None and prev.mnemonic not in ("ret", "jmp") and not (
            self.x87f.d[self.bl[bn - 1][0]] is None and self.x87f.d[k] is not None) else None
        #                                                 (a pad no path reaches, `jmp L; lea ebx, [ebx]; L:`, is no edge)
        pend = self.fpu_pend.pop(a0, [])
        edges = [p[1] for p in pend] + ([fall] if fall is not None else [])
        deep = self.x87f.d[k] or 0
        n = deep + 2 * bin(self.xlive_in[bn]).count("1") if bn else 0
        if self.partial:
            for e in edges:
                e[:] = (e + ["0:" + F4] * n)[:n]
        elif any(len(e) != n for e in edges):
            raise Unsupported("x87 depth at %x" % a0)
        force = self.fpu_force.get(a0, {})
        if not edges and (self.x87f.d[k] is None or self.od_ret and self.x87_tail(k)):
            deep = n = 0                                  # (never reached; /Od: each `return f();` returned already)
        out, joins, copies = [], {}, [[] for _ in edges]
        for j in range(n):
            xs = [e[j] for e in edges]
            if xs and j not in force and all(x == xs[0] for x in xs):
                out.append(xs[0])
                continue
            same = {p[1][j] for p in pend}
            par = re.match(r"^_a(\d+):", next(iter(same))) if j not in force and fall is not None and len(same) == 1 else None
            if par and int(par[1]) not in self.fpu_force.get(None, ()) and \
                    not any(x.startswith("_a%s:" % par[1]) for e in edges for q, x in enumerate(e) if q != j):
                v = next(iter(same))                      # `if (x > max) { ..; x = max; }`: the parameter itself
                self.fpu_par[int(par[1])] = v
                copies[-1].append((v, fall[j]))
                out.append(v)
                continue
            ty = force.get(j) or (self.fpu_type(xs) if xs else None)
            if xs and F8 != ty and self.fpu_type(xs) == F8:
                ty = F8
            v = self.temp(ty or F8)
            joins[j] = ty
            out.append(v)
            for c, x in zip(copies, xs):
                c.append((v, x))
        for p, cs in sorted(zip(pend, copies), key=lambda x: -x[0][0]):
            if not cs:
                continue
            c = self.lines[p[0]] if p[0] < len(self.lines) else ""
            if " OPCMP " in c:                            # the branch compares the variable itself:
                hd, _, tl = c.partition(" <- ")           # `x = a; if (x > max) ..`
                for v, x in cs:
                    if not x.startswith("["):
                        tl = " ".join(v if t == x else t for t in tl.split(" "))
                self.lines[p[0]] = hd + " <- " + tl
            self.fpu_insert(p[0], ["I %x OPASSIGN 0 0 | %s <- %s" % (self.ins[k].address, v, x) for v, x in reversed(cs)])
        if fall is not None:
            self.lines += ["I %x OPASSIGN 0 0 | %s <- %s" % (self.ins[k].address, v, x) for v, x in copies[-1]]
        self.fpu_joins[a0], self.fpu_entry[a0] = joins, out
        self.fpu, more = out[:deep], out[deep:]
        got = []
        for bit in (1, 2):
            got.append(tuple(more[:2]) if self.xlive_in[bn] & bit and more else None)
            more = more[2:] if self.xlive_in[bn] & bit else more
        return got

    def is_ftol(self, va):
        """Is the function at va the CRT's float to int helper (_ftol, _ftol2, _ftol2_sse)? It reads st0 (fistp / fstp
        qword through its own frame) within its first instructions and no argument."""
        cache = self.__dict__.setdefault("_is_ftol", {})
        if va not in cache:
            ins = self.img.insns(va, 0x40) if hasattr(self.img, "insns") else []
            cache[va] = False
            for i in ins[:14]:
                if i.mnemonic == "jmp":
                    break                                 # an import: unknown (or a loop: no helper has one)
                if i.mnemonic in ("fistp", "fst", "fstp", "fisttp") and i.operands[0].type == X.X86_OP_MEM or (i.mnemonic == "fld" and i.op_str == "st(0)"):
                    cache[va] = True
                    break
                if i.mnemonic.startswith("f") or i.mnemonic in ("call", "ret"):
                    break
        return cache[va]

    def edx_half(self, k):
        """The call at k returns one __int64 (call64: an add / sub reads edx:eax): where other code reads edx by itself
        (`adc esi, edx; mov [m], edx`), the high half split off. The low half is the same variable read as an int."""
        used = self.skip | self.pair_pieces | set(self.pairs) | set(self.st64) | set(self.chains64)
        used = used.union(*(d.get("pushes", ()) for d in self.dvrm.values()))
        if any(x not in used and
               self.ins[x].mnemonic not in ("call", "ret") for x in self.readers((k, "edx"))):
            t2 = self.temp("1008")
            self.emit(k, "sar", [t2], ["%s:1008" % self.var_written(k, "eax"), "32:1004"])
            self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "edx")], [t2])

    def wr_esp(self, k):
        i = self.ins[k]
        return {full(self.md.reg_name(x)) for x in i.regs_access()[1]} & {"esp"}

    def x87_tail(self, j):
        """Is the code from index j (through one `jmp`) only the epilogue and its ret?"""
        byaddr = getattr(self, "_byaddr", None)
        if byaddr is None:
            byaddr = self._byaddr = {i.address: q for q, i in enumerate(self.ins)}
        seen = 0
        while j < len(self.ins) and seen < 8:
            i = self.ins[j]
            if i.mnemonic == "ret":
                return True
            if i.mnemonic == "jmp" and i.operands and i.operands[0].type == X.X86_OP_IMM and \
                    i.operands[0].imm in byaddr:
                j = byaddr[i.operands[0].imm]
            elif i.mnemonic in ("leave", "pop") or (i.mnemonic == "mov" and i.op_str == "esp, ebp"):
                j += 1
            else:
                return False
            seen += 1
        return False

    def float_fn(self):
        """Does another path return a float (an x87 load right before the epilogue)?"""
        if not hasattr(self, "_float_fn"):
            self._float_fn = any(i.mnemonic.startswith("fld") and self.x87_tail(q + 1)
                                 for q, i in enumerate(self.ins))
        return self._float_fn

    def st(self, op):
        """The x87 stack entry an st(i) operand names."""
        n = self.md.reg_name(op.reg)
        j = int(n[3:-1]) if n.startswith("st(") else 0
        if j >= len(self.fpu):
            raise Unsupported("x87 stack underflow (a value from the caller or a call)")
        return len(self.fpu) - 1 - j

    def call_ftype(self, k):
        """The type of the x87 result of the call at k: float when the first x87 memory operand after it, up to a
        branch or call, is a dword (a float callee compared with `0.75f`, Spore 009932c0: typed double, its constant
        is widened to a qword one), else double; double also when the code is not /fp:fast and the callee does not round
        what it returns. L2C_CALLFLOAT=0: always double."""
        op = self.ins[k].operands[0]
        if os.environ.get("L2C_CALLFLOAT", "1") != "1" or PRECISE[0] and op.type == X.X86_OP_IMM and not \
                self.inside(op.imm & 0xFFFFFFFF) and x87flow.wide_result(self.img, op.imm & 0xFFFFFFFF):
            return F8
        for x in self.ins[k + 1:k + 16]:
            if x.mnemonic.startswith("j") or x.mnemonic in ("call", "ret"):
                break
            if x.mnemonic.startswith("f") and not x.mnemonic.startswith(("fi", "fnst", "fstsw", "fx", "fnc", "fldcw")):
                op = next((o for o in x.operands if o.type == X.X86_OP_MEM), None)
                if op is not None:
                    return F4 if op.size == 4 else F8
        return F8

    def find_unsigned_filds(self):
        """cl's conversion of an unsigned int: `mov [m], r; fild [m]; test r, r; jge L; fadd dword [4294967296.0]; L:`
        -> {index of the fild: index of the fadd}; the test, the jump and the fadd go in self.skip. (119 of 5,000
        benchmark functions have one, 2026-12-10.)"""
        out = {}
        ins = self.ins
        if os.environ.get("L2C_UFILD", "1") != "1":
            return out
        for k in range(2, len(ins) - 1):
            j, f = ins[k], ins[k + 1]
            kt = k - 1                                 # the test, the last instruction that sets flags
            while max(0, k - 5) < kt and ins[kt].mnemonic in ("mov", "fild", "movss", "push", "pop", "je") and (
                    kt == k - 1 or ins[kt + 1].address not in self.bstart or ins[kt].mnemonic == "je"):
                kt -= 1
            i = ins[kt]
            if j.mnemonic not in ("jge", "jns") or f.mnemonic != "fadd" or i.mnemonic != "test" or \
                    i.operands[0].type != X.X86_OP_REG or i.operands[0].size != 4 or \
                    i.op_str.split(", ")[0] != i.op_str.split(", ")[-1] or \
                    j.operands[0].type != X.X86_OP_IMM or j.operands[0].imm != f.address + f.size or \
                    f.operands[0].type != X.X86_OP_MEM or f.operands[0].size != 4 or f.operands[0].mem.base or \
                    f.operands[0].mem.index or self.dword(f.operands[0].mem.disp & 0xFFFFFFFF) != 0x4F800000:
                continue
            r, q = i.op_str.split(", ")[0], k - 1
            while q >= 0 and q > k - 10 and ins[q].mnemonic[0] not in "fj" and ins[q].mnemonic not in ("call", "ret") and \
                    ins[q + 1].address not in self.bstart:
                q -= 1
            if q < 0 or ins[q].mnemonic != "fild" or ins[q].operands[0].size != 4 or ins[q + 1].address in self.bstart:
                continue
            m = ins[q].op_str
            if not any(x.mnemonic == "mov" and x.op_str in ("%s, %s" % (m, r), "%s, %s" % (r, m))
                       for x in ins[max(0, q - 12):k]):
                continue
            out[q] = k + 1
            self.skip.update((k, k + 1) if q > kt else (kt, k, k + 1))
        return out

    def fild_type(self, k):
        """The precision of a fild's value: the source converted the integer to float when the first float memory
        operand the value meets is a dword (`(float)d * 1e-5f` is `fild; fmul dword`; as a double cl multiplies by
        a qword constant), else to double."""
        for x in self.ins[k + 1:k + 12]:
            if x.mnemonic.startswith("j") or x.mnemonic in ("call", "ret", "fild", "fld", "fldz", "fld1"):
                break
            if x.mnemonic.startswith("f") and not x.mnemonic.startswith(("fi", "fnst", "fstsw", "fx")) and \
                    any(o.type == X.X86_OP_MEM for o in x.operands):
                op = next(o for o in x.operands if o.type == X.X86_OP_MEM)
                return F4 if op.size == 4 else F8
        return F8

    def trunc_cw(self, k):
        """cl's inline truncation (/fp:fast, `(int)x` / `(unsigned char)x` of an x87 value): `fnstcw [A]; movzx r,
        word [A]; or r, 0xc00; mov [B], r; fldcw [B]; .. fistp [D]; .. fldcw [A]`, pushes / pops between (the
        slots compared at the same esp). -> (the pieces to drop, the fistp's index) or None"""
        ins = self.ins
        if os.environ.get("L2C_TRUNCCW", "1") != "1":
            return None

        def key(op, d):                               # a memory operand as (base, index, disp at k's esp)
            if op.type != X.X86_OP_MEM:
                return None
            b = self.md.reg_name(op.mem.base) if op.mem.base else None
            return (b, op.mem.index, op.mem.disp + (d if b == "esp" else 0))
        d = 0
        A = key(ins[k].operands[0], 0)
        want = ["movzx", "or", "mov", "fldcw"]
        drop, B, fi, rs, r = set(), None, None, None, None
        for q in range(k + 1, min(len(ins), k + 40)):
            j = ins[q]
            m = j.mnemonic
            if m.startswith(("j", "call", "ret")):
                return None
            if m in ("push", "pop"):
                d += -4 if m == "push" else 4
                continue
            if m in ("add", "sub") and j.op_str.startswith("esp, ") and j.operands[1].type == X.X86_OP_IMM:
                d += j.operands[1].imm if m == "add" else -j.operands[1].imm
                continue
            o = j.operands
            rn = lambda x: full(self.md.reg_name(x.reg)) if x.type == X.X86_OP_REG else None
            if want:
                w = want[0]
                if w == "movzx" and m == "movzx" and key(o[1], d) == A:
                    r = rn(o[0])
                elif w == "or" and m == "or" and rn(o[0]) == r and o[1].type == X.X86_OP_IMM and o[1].imm == 0xc00:
                    pass
                elif w == "mov" and m == "mov" and len(o) == 2 and rn(o[1]) == r and o[0].type == X.X86_OP_MEM:
                    B = key(o[0], d)
                elif w == "fldcw" and m == "fldcw" and key(o[0], d) == B:
                    pass
                elif m in ("fldcw", "fnstcw", "fistp", "fist") or (r is not None and r in self.regs(j)[0] |
                                                                   self.regs(j)[1]):
                    return None
                else:
                    continue                          # other code scheduled into the sequence
                drop.add(q)
                want.pop(0)
                continue
            if m in ("fistp", "fist") and fi is None:
                fi = q
            elif m == "fldcw" and key(o[0], d) == A:
                rs = q
                break
            elif m.startswith("f"):
                return None                           # other x87 work under the truncating mode
        if want or fi is None or rs is None or any(x not in drop for x in self.readers((min(
                q for q in drop if ins[q].mnemonic == "or"), r)) if ins[x].mnemonic not in ("ret", "call")):
            return None
        return drop | {rs}, fi

    LOG10SEQ = [("fldlg2", ""), ("fxch", "st(1)"), ("fyl2x", "")]
    LOGSEQ = [("fldln2", ""), ("fxch", "st(1)"), ("fyl2x", "")]
    EXPSEQ = [("fldl2e", ""), ("fmulp", "st(1)"), ("fld", "st(0)"), ("frndint", ""), ("fxch", "st(1)"),
              ("fsub", "st(1)"), ("f2xm1", ""), ("fld1", ""), ("faddp", "st(1)"), ("fscale", ""), ("fstp", "st(1)")]

    def x87(self, k, i, esp, ebp):
        m, ops = i.mnemonic, i.operands
        for o in ops:                       # a float at a fixed address an x87 instruction reads (rdata_floats)
            if o.type == X.X86_OP_MEM and o.size == 4 and not o.mem.base and not o.mem.index and \
                    m.startswith(("fadd", "fsub", "fmul", "fdiv")):      # (`fld dword` also of a literal: `return 1.5f`)
                self.x87_f4.add(o.mem.disp & 0xFFFFFFFF)
            elif o.type == X.X86_OP_MEM and o.size == 10 and m != "fld":      # (fld: put together below)
                raise Unsupported("an 80-bit x87 value in memory (%s)" % m)      # (no type of cl's holds one)
        for seq_, fn_ in ((self.LOGSEQ, "log"), (self.LOG10SEQ, "log10"), (self.EXPSEQ, "exp")):
            # cl's inline log / exp (/fp:fast): ln 2 * log2(x); 2^(x log2 e) through f2xm1 / fscale
            if m == seq_[0][0] and os.environ.get("L2C_X87MATH", "1") == "1" and self.fpu and \
                    [(j.mnemonic, j.op_str) for j in self.ins[k:k + len(seq_)]] == seq_:
                self.skip.update(range(k + 1, k + len(seq_)))
                t = self.temp(F8)
                f = "?__lift_%s@@YAXXZ" % fn_
                self.emit(k, "OPCALL", [t], [f + ":1004", self.fpu.pop()], "s0=" + f)
                self.fpu.append(t)
                return
        if m == "fnstcw" and ops and ops[0].type == X.X86_OP_MEM and self.trunc_cw(k):
            drop, fi = self.trunc_cw(k)
            self.skip.update(drop)
            self.trunc_fistp = getattr(self, "trunc_fistp", set()) | {fi}
            return
        if m in ("fistp", "fist") and k in getattr(self, "trunc_fistp", ()) and ops[0].type == X.X86_OP_MEM and \
                ops[0].size in (4, 8) and self.fpu:
            v = self.fpu.pop() if m == "fistp" else self.fpu[-1]
            d = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + (":1004" if ops[0].size == 4 else ":1008")
            self.emit(k, "OPASSIGN", [d], [v])           # (int)x: a truncating conversion
            return
        if m in ("fnstcw", "fldcw", "fnstsw") and ops and ops[0].type == X.X86_OP_MEM and \
                os.environ.get("L2C_ASMCW", "1") == "1":
            # the control word through inline asm (`__asm fnstcw cw` / `__asm fldcw cw`: no intrinsic in VC8):
            # the slot is a named local the asm writes / reads (Spore 00689560)
            v = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0]
            if not re.match(r"^_[la]\d+$", v):
                raise Unsupported("x87 %s of a non-frame operand" % m)
            if m != "fldcw":                             # (two bytes: the rest of the slot stays)
                self.emit(k, "OPASM", [v + ":1002"], [], "asm=" + m)
            else:
                self.emit(k, "OPASM", [], [v + ":1004"], "asm=fldcw")
            return
        if m in ("fld", "fild"):
            if ops[0].type == X.X86_OP_REG:
                self.fpu.append(self.fpu[self.st(ops[0])])
            elif m == "fild":
                un = self.unsigned_fild.get(k)
                t = self.temp(self.fild_type(k if un is None else un))
                src = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" + (
                    {2: "1002"}.get(ops[0].size, MTY.get(ops[0].size, "1004")) if un is None else "2004")
                self.emit(k, "OPASSIGN", [t], [src])
                self.fpu.append(t)
            elif ops[0].size == 10:                       # (cl has no such type: the three pieces, put together by a helper)
                x = self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0]

                def at(n):
                    if x[0] == "[":
                        z = re.match(r"^\[(.*?)([+-]\d+)?\]$", x)
                        d = int(z[2] or 0) + n
                        return "[%s%s]" % (z[1], "%+d" % d if d else "")
                    z = re.match(r"^_([la])(\d+)$", x)
                    d = z and (int(z[2]) + n if z[1] == "a" else n - int(z[2]))
                    if not z or z[1] == "l" and d >= 0:
                        raise Unsupported("an 80-bit value of %s" % x)
                    return "_%s%d" % (z[1], abs(d))
                self.fpu.append(self.lib(k, "x87load80", self.temp(F8), [at(0) + ":2004", at(4) + ":2004", at(8) + ":2002"]))
            else:
                self.fpu.append(self.opnd(k, ops[0], esp, ebp))
            return
        if m in ("fldz", "fld1"):
            self.fpu.append(("0:%s" if m == "fldz" else "1:%s") % F4)
            return
        if m in ("fstp", "fst"):
            if not self.fpu and m == "fstp" and ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) in (
                    "st(0)", "st") and os.environ.get("L2C_FSTP0", "1") == "1":
                return                                    # dropping a value a later block's back edge left
            if not self.fpu:
                raise Unsupported("x87 stack underflow")
            if ops[0].type == X.X86_OP_MEM and ops[0].size == 10:
                raise Unsupported("an 80-bit value stored: no type of this compiler's")
            if ops[0].type == X.X86_OP_REG:
                j = self.st(ops[0])
                self.fpu[j] = self.fpu[-1]
            else:
                self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], esp, ebp)], [self.fpu[-1]])
            if m == "fstp":
                self.fpu.pop()
            return
        if m in FIOPS:                                    # fimul dword [m]: st0 = st0 * (double)int
            if not self.fpu:
                raise Unsupported("x87 stack underflow")
            c = self.temp(F8)
            self.emit(k, "OPASSIGN", [c], [self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" +
                                           {2: "1002"}.get(ops[0].size, "1004")])
            op = FOPS[FIOPS[m]]
            a, b = self.fpu[-1], c
            if op in ("subr", "divr"):
                op, a, b = ("sub" if op == "subr" else "OPDIV"), b, a
            t = self.temp(F8)
            self.emit(k, op, [t], [a, b])
            self.fpu[-1] = t
            return
        if m in FUNARY or m in ("fpatan", "fsincos", "fptan"):
            if not self.fpu or (m == "fpatan" and len(self.fpu) < 2):
                raise Unsupported("x87 stack underflow")
            def lib(fn, args):
                f = "?__lift_%s@@YAXXZ" % fn
                t = self.temp(F8)
                self.emit(k, "OPCALL", [t], [f + ":1004"] + args, "s0=" + f)
                return t
            if m in FUNARY:
                self.fpu[-1] = lib(FUNARY[m], [self.fpu[-1]])
            elif m == "fpatan":                           # st1 = atan2(st1, st0), pop
                t = lib("atan2", [self.fpu[-2], self.fpu[-1]])
                self.fpu.pop()
                self.fpu[-1] = t
            elif m == "fptan":                            # st0 = tan(st0), then push 1.0 (usually popped at once)
                self.fpu[-1] = lib("tan", [self.fpu[-1]])
                self.fpu.append("1:%s" % F4)
            else:                                         # fsincos: st0 = sin, then push cos
                x = self.fpu[-1]
                self.fpu[-1] = lib("sin", [x])
                self.fpu.append(lib("cos", [x]))
            return
        if m in ("fcomi", "fcomip", "fucomi", "fucomip", "fcompi", "fucompi"):
            if not self.fpu:
                raise Unsupported("x87 stack underflow")
            other = self.fpu[self.st(ops[1] if len(ops) > 1 else ops[0])] if ops else self.fpu[-2]
            self.xflags = (self.fpu[-1], other)           # the flags themselves: the next jcc reads them
            self.fcmp = self.fmask = None
            if m.endswith("p") or m in ("fcompi", "fucompi"):   # capstone's names for fcomip / fucomip
                self.fpu.pop()
            return
        base = m[:-1] if m.endswith("p") and m[:-1] in FOPS else m
        if base in FOPS:
            if not ops:                                   # faddp: st1 = st1 op st0, pop
                dst, src = len(self.fpu) - 2, len(self.fpu) - 1
                a, b = self.fpu[dst], self.fpu[src]
            elif len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
                dst = len(self.fpu) - 1
                a, b = self.fpu[dst], self.opnd(k, ops[0], esp, ebp)
            elif len(ops) == 1 and base != m:             # faddp st(i): st(i) = st(i) op st0, pop
                dst, src = self.st(ops[0]), len(self.fpu) - 1
                a, b = self.fpu[dst], self.fpu[src]
            elif len(ops) == 1:                           # fmul st(i) (capstone's `fmul st(0), st(i)`): st0 op= st(i)
                dst, src = len(self.fpu) - 1, self.st(ops[0])
                a, b = self.fpu[dst], self.fpu[src]
            else:                                         # fadd st(a), st(b): st(a) = st(a) op st(b)
                dst, src = self.st(ops[0]), self.st(ops[1])
                a, b = self.fpu[dst], self.fpu[src]
            if dst < 0:
                raise Unsupported("x87 stack underflow")
            op = FOPS[base]
            if op in ("subr", "divr"):
                op, a, b = ("sub" if op == "subr" else "OPDIV"), b, a
            t = self.temp(F8 if any(x.endswith(F8) for x in (a, b)) else F4)
            self.emit(k, op, [t], [a, b])
            self.fpu[dst] = t
            if m.endswith("p") and base != m:
                self.fpu.pop()
            return
        if m in ("fsqrt", "fabs", "fchs", "fxch") and len(self.fpu) < 1 + (m == "fxch" and not ops):
            raise Unsupported("x87 stack underflow")
        if m in ("fsqrt", "fabs"):
            fn = "?__lift_%s@@YAXXZ" % m[1:]
            # of a float: C++'s float overload (`sqrt(f)`, `fabs(f)`: cl's (float)sqrt((double)f)), so a float
            # literal it meets stays a float (`fld dword [3.0f]`, Spore 005737d0), not cl's double of it
            t = self.temp(F4 if self.fpu[-1].endswith(":" + F4) and os.environ.get("L2C_FUNARY_F4", "1") == "1"
                          else F8)
            self.emit(k, "OPCALL", [t], [fn + ":1004", self.fpu[-1]], "s0=" + fn)
            self.fpu[-1] = t
            return
        if m == "fchs":
            # (a double stays one: C++ rounds `-(float)x`)
            t = self.temp(F8 if self.fpu[-1].endswith((":" + F8, ":4008", ":5008", ":e008")) else F4)
            self.emit(k, "neg", [t], [self.fpu[-1]])
            self.fpu[-1] = t
            return
        if m == "fxch":
            j = self.st(ops[-1]) if ops else len(self.fpu) - 2   # capstone: fxch st(1) is [st(0), st(1)]
            self.fpu[-1], self.fpu[j] = self.fpu[j], self.fpu[-1]
            return
        if m in ("fcom", "fcomp", "fcompp", "fucom", "fucomp", "fucompp"):
            if not self.fpu:
                raise Unsupported("x87 stack underflow")
            if ops and ops[0].type == X.X86_OP_MEM:
                other = self.opnd(k, ops[0], esp, ebp)
            else:
                other = self.fpu[self.st(ops[0])] if ops else self.fpu[-2]
            self.fcmp = (self.fpu[-1], other)
            for _ in range(2 if m.endswith("pp") else 1 if m.endswith("p") else 0):
                self.fpu.pop()
            return
        if m in ("fnstsw", "fstsw") and ops and ops[0].type == X.X86_OP_REG:
            self.fax = self.fcmp
            return
        if m in ("fnstsw", "fstsw") and ops and ops[0].type == X.X86_OP_MEM and self.fcmp is None and re.match(
                r"^_[la]\d+:", self.opnd(k, ops[0], esp, ebp)):
            # the status word itself (_statusfp): no compare stands in front of it, and no intrinsic gives it
            self.emit(k, "OPASM", [self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":1002"], [], "asm=fnstsw")
            return
        if m in ("fnstsw", "fstsw", "wait", "fwait"):
            return
        if m == "ftst":
            if not self.fpu:
                raise Unsupported("x87 stack underflow")
            self.fcmp = (self.fpu[-1], "0:%s" % F4)
            return
        if m in ("ficom", "ficomp"):
            if not self.fpu:
                raise Unsupported("x87 stack underflow")
            c = self.temp(F8)
            self.emit(k, "OPASSIGN", [c], [self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" +
                                           {2: "1002"}.get(ops[0].size, "1004")])
            self.fcmp = (self.fpu[-1], c)
            if m == "ficomp":
                self.fpu.pop()
            return
        if m in X87FN:
            take, give = X87FN[m]
            if len(self.fpu) < take:
                raise Unsupported("x87 stack underflow")
            t = self.temp(F8)
            self.lib(k, m, t, [self.fpu[-1 - n] for n in range(take)])
            keep = [self.fpu[-2]] if give == 2 else []         # fprem, fscale: st1 stays
            del self.fpu[len(self.fpu) - take:]
            self.fpu += keep + [t]
            return
        if m in ("fist", "fistp") and ops and ops[0].type == X.X86_OP_MEM and (m == "fist" or ops[0].size == 2) and \
                ops[0].size < 8 and self.fpu:
            t = self.temp()                                    # rounded to nearest; the value stays for fist
            self.lib(k, "x87round" + ("16" if ops[0].size == 2 else ""), t, [self.fpu[-1]])
            self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":" +
                                      {2: "1002"}.get(ops[0].size, "1004")], [t])
            if m == "fistp":
                self.fpu.pop()
            return
        if m == "fistp" and ops and ops[0].type == X.X86_OP_MEM and ops[0].size == 8 and \
                os.environ.get("C2_BUILD", "").startswith("15"):
            # `fld dword [f]; fistp qword [r]`: Spore's vetted X87RoundToInt64 (sse_helpers.h), round to nearest
            # into an __int64 (a C cast would call _ftol2, truncating)
            if not self.fpu:
                raise Unsupported("x87 stack underflow")
            x = self.fpu.pop()
            a = self.temp(F4)
            self.emit(k, "OPARG", [a], [x])
            f = "?__lift_X87RoundToInt64@@YAXXZ"
            self.emit(k, "OPCALL", [self.dst(k, ops[0], esp, ebp)], [f + ":1004", a], "s0=" + f)
            return
        if m == "fistp" and ops and ops[0].type == X.X86_OP_MEM and ops[0].size == 8 and self.fpu:
            t = self.temp("1008")
            self.lib(k, "x87round64", t, [self.fpu.pop()])
            self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":1008"], [t])
            return
        if m == "fistp" and ops and ops[0].type == X.X86_OP_MEM and ops[0].size == 4 and self.fpu and \
                os.environ.get("L2C_FISTP", "1") == "1":
            # `fld dword [f]; fistp dword [r]`: an inline-asm round to nearest (no intrinsic in VC8)
            x = self.fpu.pop()
            a = self.temp(F4)
            self.emit(k, "OPARG", [a], [x])
            f = "?__lift_x87round@@YAXXZ"
            d = self.dst(k, ops[0], esp, ebp).rsplit(":", 1)[0] + ":1004"
            self.emit(k, "OPCALL", [d], [f + ":1004", a], "s0=" + f)
            return
        raise Unsupported("x87 %s" % m)

    def ea_tok(self, k, op, esp, ebp):
        """the address of memory operand op, in a temporary (or as the constant it is)"""
        m, i = op.mem, self.ins[k]
        if not m.base and not m.index:
            return "%d:1004" % m.disp if m.segment == X.X86_REG_FS else "?ga_%08x@@3HA:1004" % (m.disp & 0xFFFFFFFF)
        if not m.index and not m.disp and self.md.reg_name(m.base) not in ("esp", "ebp"):
            return "%s:1004" % self.var_read(k, full(self.md.reg_name(m.base)))
        d = self.temp()
        self.lea(k, (None, op), esp, ebp, d)
        return d

    def lea(self, k, ops, esp, ebp, d=None):
        """`lea d, [b + i*s + D]` as IL arithmetic: a shift for the scale, then adds (lift.md: a lea that is not a
        frame address is an add). A frame slot's address is IL's `s0=&` operand (an address-taken local)."""
        other = d is not None                            # (ea_tok: the address of another instruction's operand)
        d = d or self.dst(k, ops[0], esp, ebp)
        m = ops[1].mem
        base = self.md.reg_name(m.base) if m.base else None
        idx = self.md.reg_name(m.index) if m.index else None
        if (base == "esp" and not idx) or (base == "ebp" and not idx and ebp is not None):
            slot = self.frame_name((esp if base == "esp" else ebp) + m.disp, "1004")
            self.emit(k, "OPASSIGN", [d], [slot], "s0=&")
            return
        if idx and (base == "esp" or (base == "ebp" and ebp is not None)):
            o = (esp if base == "esp" else ebp) + m.disp     # `lea eax, [esp + esi*4 + 0x2c]`: &types[i]
            if o >= 0 and os.environ.get("L2C_ARGINDEX", "1") != "1":
                raise Unsupported("an indexed argument")
            t = self.temp()
            self.emit(k, "OPASSIGN", [t], [self.frame_name(o, "1004")], "s0=&")
            if o < 0:
                self.indexed.setdefault(o, m.scale)
            iv = "%s:1004" % self.var_read(k, full(idx))
            if m.scale > 1:
                t2 = self.temp()
                self.emit(k, "shl", [t2], [iv, "%d:1004" % {2: 1, 4: 2, 8: 3}[m.scale]])
                iv = t2
            self.emit(k, "add", [d], [t, iv])
            return
        terms = []
        if base and (k, full(base)) in self.zero_reads:
            base = None
        if idx and (k, full(idx)) in self.zero_reads:
            idx = None
        if base:
            terms.append("%s:1004" % self.var_read(k, full(base)))
        if idx:
            iv = "%s:1004" % self.var_read(k, full(idx))
            if m.scale > 1:
                t = self.temp()
                sh = {2: 1, 4: 2, 8: 3}[m.scale]
                ds = self.reach_defs.get((k, full(idx)), set())
                dk = next(iter(ds))[0] if len(ds) == 1 else None
                if isinstance(dk, int) and self.ins[dk].mnemonic in ("sar", "shr") and \
                        self.ins[dk].operands[1].type == X.X86_OP_IMM and self.ins[dk].operands[1].imm == sh:
                    # `sar ebx, 2; lea eax, [eax + ebx*4]`: an element count scaled back (`p + n`, n = bytes / 4):
                    # as a multiply cl keeps both; `(n << 2)` it folds into `and ebx, -4` (Spore 00a9a7f0)
                    self.emit(k, "OPMUL", [t], [iv, "%d:1004" % m.scale])
                else:
                    self.emit(k, "shl", [t], [iv, "%d:1004" % sh])
                iv = t
            terms.append(iv)
        if m.disp:
            v = m.disp & 0xFFFFFFFF
            i = self.ins[k]
            off = i.address + i.size - 4 - self.va
            if (self.disp_reloc(i) if other else self.mask is not None and self.masked(off) and
                    getattr(i, "disp_size", 4) == 4) and 0x400000 <= v < 0x7fffffff:
                terms.append("?ga_%08x@@3HA:1004" % v)             # a relocated displacement: an address
            else:
                terms.append("%d:1004" % (m.disp))
        if not terms:
            terms = ["0:1004"]
        if len(terms) == 1:
            self.emit(k, "OPASSIGN", [d], terms)
            return
        acc = terms[0]
        for n, t in enumerate(terms[1:]):
            out = d if n == len(terms) - 2 else self.temp()
            self.emit(k, "add", [out], [acc, t])
            acc = out

    def find_tls(self):
        """`mov a, [_tls_index]; mov b, fs:[0x2c]; mov c, [b + a*4]`: c is this thread's TLS block; `[c+D]` is the
        __declspec(thread) variable at D (a SECREL displacement)."""
        self.tls_base = set()                 # instruction indices whose written register is a TLS block base
        ins = self.ins
        for k in range(len(ins) - 1):
            i = ins[k]
            if not (i.mnemonic == "mov" and "fs:[0x2c]" in i.op_str):
                continue
            b = i.op_str.split(",")[0]
            j = next((q for q in range(k + 1, min(k + 4, len(ins))) if ins[q].mnemonic == "mov" and
                      ins[q].operands[1].type == X.X86_OP_MEM and ins[q].operands[1].mem.base and
                      self.md.reg_name(ins[q].operands[1].mem.base) == b and ins[q].operands[1].mem.scale == 4), None)
            if j is None:
                continue
            a = self.md.reg_name(ins[j].operands[1].mem.index)
            q = next((q for q in range(max(0, k - 3), j) if ins[q].mnemonic == "mov" and
                      ins[q].op_str.startswith(a + ", dword ptr [0x")), None)
            if q is None:
                continue
            self.skip.update({q, k})
            self.tls_base.add(j)
            self.skip.add(j)

    def find_cdq(self):
        """What `cdq` is for when no idiv follows: a signed division by a power of two (`cdq; sub eax, edx; sar
        eax, 1`, `cdq; and edx, 2^n - 1; add eax, edx; sar eax, n`, the shift perhaps on a copy and unrelated
        instructions between) or abs (`cdq; xor eax, edx; sub eax, edx`); anything else reads the sign itself.
        self.cdq_at: the sub / add -> ("div", D) or ("abs", 0); self.cdq_sar: the shifts folded; self.cdq_sign: the
        cdqs whose edx is x >> 31. Without this edx would be a variable nothing sets. L2C_CDQ=0: off."""
        self.cdq_at, self.cdq_sar, self.cdq_sign = {}, set(), set()
        if os.environ.get("L2C_CDQ", "1") != "1":
            return
        ins = self.ins

        def reg(o):
            return full(self.md.reg_name(o.reg)) if o.type == X.X86_OP_REG and o.size == 4 else None
        for k, i in enumerate(ins):
            if i.mnemonic != "cdq":
                continue
            rd = sorted(set(self.readers((k, "edx"))))
            if any(ins[x].mnemonic in ("idiv", "call", "ret") for x in rd):
                rd = [x for x in rd if ins[x].mnemonic not in ("idiv", "call", "ret")]
                if rd and not all(x in self.pair_pieces or x in self.pairs or x in self.st64 or x in self.skip for x in rd):
                    self.cdq_sign.add(k)
                elif any(ins[x].mnemonic == "call" and ins[x].operands[0].type == X.X86_OP_IMM and not self.is_allshl(x) and
                         self.callee_edx(ins[x].operands[0].imm & 0xFFFFFFFF) for x in self.readers((k, "edx"))):
                    self.cdq_sign.add(k)                    # a callee that reads edx itself
                continue
            if not rd or all(x in self.pair_pieces or x in self.pairs or x in self.st64 or x in self.skip for x in rd):
                continue
            x0 = self.reach_defs.get((k, "eax"))
            same = lambda q, r="eax": self.reach_defs.get((q, r)) == x0

            def ok(q, m, a, b):
                j = ins[q]
                return j.mnemonic == m and len(j.operands) == 2 and reg(j.operands[0]) == a and reg(j.operands[1]) == b
            got = None                                    # (index, result register, divisor, its other instructions)
            if len(rd) == 1 and ok(rd[0], "sub", "eax", "edx") and same(rd[0]):
                got = (rd[0], "eax", 2, 1, set())
            elif len(rd) == 1 and ins[rd[0]].mnemonic == "and" and reg(ins[rd[0]].operands[0]) == "edx" and \
                    ins[rd[0]].operands[1].type == X.X86_OP_IMM:
                D = (ins[rd[0]].operands[1].imm & 0xFFFFFFFF) + 1
                r2 = self.readers((rd[0], "edx"))
                if D & (D - 1) == 0 and len(r2) == 1 and (ok(r2[0], "add", "eax", "edx") or
                                                          ok(r2[0], "add", "edx", "eax")) and same(r2[0]):
                    got = (r2[0], reg(ins[r2[0]].operands[0]), D, D.bit_length() - 1, {rd[0]})
            elif len(rd) == 2 and ok(rd[0], "xor", "eax", "edx") and ok(rd[1], "sub", "eax", "edx") and same(rd[0]) and \
                    set(self.readers((rd[0], "eax"))) == {rd[1]} and \
                    self.reach_defs.get((rd[1], "eax")) == {(rd[0], "eax")}:
                # (emitted at the sub, from the variable x was in before the xor)
                if all(self.names.get(self.find((rd[0], "eax"))) != self.names.get(self.find(d)) for d in x0):
                    self.skip.add(rd[0])
                    self.cdq_at[rd[1]] = ("abs", rd[0], "eax")
                    continue
            if got:
                j, r, D, n, extra = got
                q, rr, hops = j, r, 0
                while True:
                    r2 = [x for x in self.readers((q, rr)) if ins[x].mnemonic != "call" or rr != "eax"]
                    if len(r2) != 1 or hops > 4 or self.reach_defs.get((r2[0], rr)) != {(q, rr)}:
                        q = None
                        break
                    y = ins[r2[0]]
                    if y.mnemonic == "sar" and reg(y.operands[0]) == rr and y.operands[1].type == X.X86_OP_IMM and \
                            y.operands[1].imm == n:
                        q = r2[0]
                        break
                    if y.mnemonic == "mov" and reg(y.operands[1]) == rr and reg(y.operands[0]):
                        q, rr, hops = r2[0], reg(y.operands[0]), hops + 1
                        continue
                    q = None
                    break
                if q is not None:
                    self.cdq_at[j] = ("div", D, r)
                    self.cdq_sar.add(q)
                    self.skip |= extra
                    continue
            self.cdq_sign.add(k)

    def find_divs(self):
        """cl's division by a constant, found before the walk: `mov eax, M; imul x` (signed) or `mul x` (unsigned),
        then the fix-ups on edx: [add / sub edx, x;] [sar / shr edx, S;] and for a signed quotient `mov t, edx;
        shr t, 31; add t, edx` (or `add edx, t`). cl's scheduler may put unrelated instructions between them.
        D is recovered from M, the fix-up and S and checked on sample dividends (D < 0 too: cl divides by -D and
        negates in one step). -> {index of the mul: (operand x, D, signed, index of the last step, result reg)};
        the mov and the fix-ups go in self.skip."""
        out = {}
        self.div_dead = set()                 # instructions whose eax is a division's leftover, no return value
        self.zero_reads = set()               # (instruction, register): the sign bit div_linear folded, 0 there
        blk = {}
        for n, b in enumerate(self.bl):
            for k in b:
                blk[k] = n
        ins = self.ins
        for k, i in enumerate(ins):
            if i.mnemonic not in ("imul", "mul") or len(i.operands) != 1 or i.operands[0].size != 4:
                continue
            defs = self.reach_defs.get((k, "eax"), set())
            if not defs or any(not isinstance(d[0], int) or ins[d[0]].mnemonic != "mov" or not ins[d[0]].op_str.startswith(
                    "eax, ") or ins[d[0]].operands[1].type != X.X86_OP_IMM for d in defs) or \
                    len({ins[d[0]].operands[1].imm & 0xFFFFFFFF for d in defs}) != 1:
                continue
            km = min(d[0] for d in defs)
            far = len(defs) > 1 or blk.get(km) != blk.get(k)     # loaded before a branch (`mov eax, M; je L; imul x`)
            if far and os.environ.get("L2C_DIVFAR", "1") != "1":
                continue
            mi = ins[km]
            M = mi.operands[1].imm & 0xFFFFFFFF
            xop = i.operands[0]
            src = full(self.md.reg_name(xop.reg)) if xop.type == X.X86_OP_REG else None
            if src == "eax":
                continue
            if i.mnemonic == "mul" and src and src != "edx" and os.environ.get("L2C_DIV33", "1") == "1":
                u = self.div_33(k, src, M, blk)
                if u is not None:
                    D, steps, kend, dreg = u
                    out[k] = (xop, D, False, kend, dreg)
                    self.skip.update(steps)
                    for d in defs:
                        if not far or all(x in out or ins[x].mnemonic in ("ret", "call") for x in self.readers(d)):
                            self.skip.add(d[0])
                    continue
            if src == "edx":
                src = None                                # `imul edx`: x is gone after it (a fix-up reads a copy)
            signed = i.mnemonic == "imul"
            watch = {"edx"}                               # eax (the low half) and x may be reused by other code
            steps = []                                    # the chain, in order, skipping unrelated instructions
            j, t, fix, S, dreg = k + 1, None, 0, 0, "edx"
            want = ["fix", "shift", "mov", "shr31", "add"] if signed else ["fix", "shift"]
            while j < len(ins) and blk.get(j) == blk.get(k) and want:
                x = ins[j]
                o = x.op_str
                rd, wr = self.acc[j]
                if want[0] == "fix" and x.mnemonic in ("add", "sub") and o.startswith("edx, ") and \
                        x.operands[1].type in (X.X86_OP_REG, X.X86_OP_MEM) and (o == "edx, " + src if src else
                                                                                x.operands[1].type == X.X86_OP_MEM):
                    fix, steps = (1 if x.mnemonic == "add" else -1), steps + [j]
                    want = want[1:]
                elif want[0] in ("fix", "shift") and x.mnemonic == ("sar" if signed else "shr") and \
                        o.startswith((t if (not signed and t) else "edx") + ", ") and x.operands[1].type == X.X86_OP_IMM:
                    S, steps, want = x.operands[1].imm, steps + [j], want[want.index("shift") + 1:]
                    if not signed and t:
                        dreg = t
                elif not signed and not t and want and want[0] in ("fix", "shift") and x.mnemonic == "mov" and \
                        o.endswith(", edx") and x.operands[0].type == X.X86_OP_REG:
                    # `mul ecx; mov esi, edx; shr esi, 4`: the quotient moved out of edx before its shift (Spore)
                    t = full(self.md.reg_name(x.operands[0].reg))
                    watch.add(t)
                    if os.environ.get("L2C_DIVMOVED", "1") == "1":
                        watch.discard("edx")              # the quotient left edx: edx may be reused (`xor edx,
                        #                                   edx; div r` for another division, Spore 0087deb0)
                    steps = steps + [j]
                elif signed and want[0] in ("fix", "shift", "mov") and x.mnemonic == "mov" and o.endswith(", edx") \
                        and x.operands[0].type == X.X86_OP_REG:
                    t = full(self.md.reg_name(x.operands[0].reg))
                    watch.add(t)
                    steps, want = steps + [j], want[want.index("mov") + 1:]
                elif signed and want[0] == "shr31" and x.mnemonic == "shr" and o == t + ", 0x1f":
                    steps, want = steps + [j], want[1:]
                elif signed and want[0] == "add" and x.mnemonic == "add" and \
                        sorted(o.replace(" ", "").split(",")) == sorted([t, "edx"]):
                    dreg = o.split(",")[0]
                    steps, want = steps + [j], []
                elif x.mnemonic in ("call", "ret") or x.mnemonic.startswith("j") or (rd | wr) & watch:
                    break                                 # something else touches the chain's registers
                elif src in wr and want and want[0] == "fix":
                    want = want[1:]                       # x overwritten: no fix-up from it
                j += 1
            lin = None
            if signed and (want or dreg not in self.acc[steps[-1]][1]) and os.environ.get("L2C_DIVLIN", "1") == "1":
                lin = self.div_linear(k, src, xop, blk)      # the quotient's last add merged into other arithmetic
                if lin is not None:
                    fix, S, kq, steps, zeros = lin
                    t, dreg = None, "edx"
            if signed and want and lin is None:
                continue
            if not signed and not steps:
                pass                                      # `mul x` with edx used as is: S = 0
            kend = steps[-1] if steps else k
            # the chain's other registers must die: only dreg's value is read later
            chain = {k} | set(steps)
            others = ({"eax", "edx", t} - {dreg, None}) if signed else ({"eax", "edx"} - {dreg})
            if lin is not None:
                others = set()                            # (div_linear followed every register of it)

            def read_outside(d):
                return any(kk not in chain and self.ins[kk].mnemonic != "ret" for kk in self.readers(d))
            if any(read_outside((s2, r)) for s2 in chain for r in others & self.acc[s2][1]):
                continue
            if lin is None and signed and dreg not in self.acc[kend][1]:
                continue
            if signed:
                Meff = (M - (1 << 32) if M & 0x80000000 else M) + fix * (1 << 32)
                if not Meff:
                    continue
                D = round((1 << (32 + S)) / Meff)

                def q(x):
                    hi = (x * (M - (1 << 32) if M & 0x80000000 else M)) >> 32
                    hi = (hi + fix * x) >> S
                    return hi + (1 if hi < 0 else 0)

                def tdiv(x, d):
                    r = abs(x) // abs(d)
                    return r if (x < 0) == (d < 0) else -r
                samples = (0, 1, abs(D) - 1, abs(D), abs(D) + 1, 12345, 7 * abs(D) + 3, (1 << 31) - 1, -1, -abs(D),
                           -(1 << 31), 99991, -77777, 3 * abs(D) - 1, -(5 * abs(D)) - 1)
                if abs(D) < 2 or any(q(x) != tdiv(x, D) for x in samples):
                    continue
            else:
                if fix:
                    continue
                D = round((1 << (32 + S)) / M) if M else 0
                samples = (0, 1, D - 1, D, D + 1, 12345, 7 * D + 3, (1 << 32) - 1, (1 << 31), 99991, 3 * D - 1)
                if D < 2 or any(((x * M) >> 32 >> S) != x // D for x in samples):
                    continue
            out[k] = (xop, D, signed, kq if lin is not None else kend, dreg)
            if lin is not None:
                self.zero_reads.update(zeros)
            elif dreg != "eax":
                self.div_dead.add(next((q_ for q_ in reversed(steps) if "eax" in self.acc[q_][1]), k))
            self.skip.update(steps)
            for d in defs:
                if not far or all(x in out or ins[x].mnemonic in ("ret", "call") for x in self.readers(d)):
                    self.skip.add(d[0])
        return out

    def div_33(self, k, src, M, blk):
        """`mul x; [mov r, x;] sub r, edx; shr r, 1; add r, edx; shr r, S`: an unsigned x / D whose multiplier is 2^32 + M.
        -> (D, the fix-ups, index of the last, its register) or None."""
        ins = self.ins
        r, steps, want, S = src, [], ["sub", "shr", "add", "shr"], 0
        for j in range(k + 1, min(k + 16, len(ins))):
            if blk.get(j) != blk.get(k) or not want:
                break
            x, o = ins[j], ins[j].op_str
            if want[0] == "sub" and x.mnemonic == "mov" and o.endswith(", " + src) and r == src and \
                    x.operands[0].type == X.X86_OP_REG and x.operands[0].size == 4:
                r = o.split(",")[0]
                steps.append(j)
            elif want[0] == "sub" and x.mnemonic == "sub" and o == r + ", edx":
                steps, want = steps + [j], want[1:]
            elif len(want) == 3 and x.mnemonic == "shr" and o in (r + ", 1", r):
                steps, want = steps + [j], want[1:]
            elif len(want) == 2 and x.mnemonic == "add" and o == r + ", edx":
                steps, want = steps + [j], want[1:]
            elif len(want) == 1 and x.mnemonic == "shr" and o.startswith(r + ", ") and x.operands[1].type == X.X86_OP_IMM:
                S, steps, want = x.operands[1].imm, steps + [j], []
            else:
                rd, wr = self.acc[j]
                if x.mnemonic.startswith("j") or x.mnemonic in ("call", "ret") or (rd | wr) & {r, "edx"} and steps or \
                        wr & {r, "edx"}:
                    break
        if len(want) > 1:
            return None
        F = (1 << 32) + M
        D = round((1 << (33 + S)) / F)
        if D < 3 or any((x * F) >> (33 + S) != x // D for x in (0, 1, D - 1, D, D + 1, 12345, 7 * D + 3, (1 << 32) - 1,
                                                                1 << 31, 99991, (1 << 32) // D * D - 1)):
            return None
        chain = set(steps) | {k}
        if any(x not in chain and ins[x].mnemonic != "ret" for x in self.readers((k, "edx")) + self.readers((k, "eax"))):
            return None
        return D, steps, steps[-1], r

    def div_linear(self, k, src, xop, blk):
        """A signed division whose last step (quotient = q + (q >>> 31)) cl merged with what follows: `lea edx, [edx +
        eax - 1]` (x / D - 1), `add esi, edx; lea ecx, [eax + esi + 8]` (y + x / D + 8), `add edi, edx; ..; add eax,
        edi`. q is taken as the whole quotient and the sign bit as 0: right when every value either reaches is a sum in
        which both have one coefficient. Followed through mov / add / sub / lea / inc / dec from the multiply to the
        block's end; any other reader of a value that has only one of them refuses the fold.
        -> (fix, S, index of q's last write, instructions to drop, {(index, register) reads that are 0}) or None."""
        ins = self.ins
        lin = {"edx": (1, 0), "eax": (1, -1)}                  # register -> (coefficient of q, of the sign bit)
        at = {"edx": k, "eax": k}                              # where that value was written
        fix, S, t, kq, steps, zeros, pure = 0, None, None, k, [], set(), set()
        phase, srcok = 0, src is not None
        fl = False                                             # the flags come from a one-sided value
        srcm = xop.mem if xop.type == X.X86_OP_MEM else None
        reg = lambda op: full(self.md.reg_name(op.reg)) if op.type == X.X86_OP_REG else None
        same_mem = lambda op: srcm is not None and op.type == X.X86_OP_MEM and (
            op.mem.base, op.mem.index, op.mem.scale, op.mem.disp) == (srcm.base, srcm.index, srcm.scale, srcm.disp)

        def one(r):
            a, b = lin.get(r, (0, 0))
            return a != b

        def put(r, v, j):
            lin[r], at[r] = v, j
            pure.discard(r)
        j = k + 1
        while j < len(ins) and blk.get(j) == blk.get(k):
            x = ins[j]
            m, o, ops = x.mnemonic, x.op_str, x.operands
            rd, wr = self.acc[j]
            r0 = reg(ops[0]) if ops else None
            r1 = reg(ops[1]) if len(ops) > 1 else None
            dw = bool(ops) and ops[0].size == 4
            if fl and (m.startswith(("j", "set", "cmov")) and m != "jmp" or m in ("adc", "sbb")):
                return None
            if m.startswith("j") or m == "ret":
                break
            if m == "call":
                if lin.get("ecx", (0, 0)) not in ((0, 0), (1, -1)) and one("ecx"):
                    return None
                for r in ("eax", "ecx", "edx"):
                    lin.pop(r, None)
                    pure.discard(r)
                fl = False
            elif phase == 0 and not steps and m in ("add", "sub") and r0 == "edx" and (
                    (srcok and r1 == src) or (src is None and same_mem(ops[1]))):
                fix = 1 if m == "add" else -1
                kq = j
                steps.append(j)
                put("edx", (1, 0), j)
            elif phase == 0 and S is None and m == "sar" and r0 == "edx" and ops[1].type == X.X86_OP_IMM:
                S, kq = ops[1].imm, j
                steps.append(j)
                put("edx", (1, 0), j)
            elif phase == 0 and m == "mov" and r0 and r0 != "edx" and r1 == "edx" and dw:
                t, phase = r0, 1
                steps.append(j)
                put(t, (1, 0), j)
            elif phase == 1 and m == "shr" and r0 == t and o.endswith(", 0x1f"):
                phase = 2
                steps.append(j)
                put(t, (0, 1), j)
                pure.add(t)
            elif phase == 0:
                if rd & set(lin) or "edx" in wr:
                    return None
                for r in wr & set(lin):
                    lin.pop(r)
                if src in wr:
                    srcok = False
            elif phase == 1 and t in rd | wr:
                return None
            elif dw and m == "mov" and r0 and r1:
                p = r1 in pure
                put(r0, lin.get(r1, (0, 0)), j)
                if p:
                    pure.add(r0)
                    steps.append(j)
            elif dw and m in ("add", "sub") and r0 and r1 and (r0 in lin or r1 in lin):
                a, b = lin.get(r0, (0, 0)), lin.get(r1, (0, 0))
                if r0 in pure and (m == "sub" or r1 in pure):
                    return None
                if r1 in pure:
                    zeros.add((j, r1))
                elif r0 in pure:
                    zeros.add((j, r0))
                sg = 1 if m == "add" else -1
                put(r0, (a[0] + sg * b[0], a[1] + sg * b[1]), j)
                fl = one(r0)
            elif dw and r0 in lin and (m in ("inc", "dec") or (m in ("add", "sub") and (
                    ops[1].type == X.X86_OP_IMM or (ops[1].type == X.X86_OP_MEM and not any(
                        one(r) for r in rd - {r0}))))):
                if r0 in pure:
                    return None
                put(r0, lin[r0], j)
                fl = one(r0)
            elif dw and m == "lea" and rd & set(lin):
                c, z = [0, 0], []
                for r_, sc in ((ops[1].mem.base, 1), (ops[1].mem.index, ops[1].mem.scale)):
                    if r_:
                        r_ = full(self.md.reg_name(r_))
                        v = lin.get(r_, (0, 0))
                        c = [c[0] + sc * v[0], c[1] + sc * v[1]]
                        if r_ in pure:
                            z.append((j, r_))
                if len(z) > 1:
                    return None
                zeros.update(z)
                put(r0, tuple(c), j)
            else:
                if any(one(r) for r in rd):
                    return None                                # one of the two read alone
                if m in ARITH or m in ("cmp", "test", "imul", "mul", "neg", "inc", "dec", "adc", "sbb", "idiv", "div"):
                    fl = False
                for r in wr:
                    lin.pop(r, None)
                    pure.discard(r)
            j += 1
        if phase != 2:
            return None
        for r in list(lin):                                    # a one-sided value must die with the block
            if one(r) and any(x not in range(k, j) and ins[x].mnemonic != "ret" for x in self.readers((at[r], r))):
                return None
            if one(r) and r == "eax":
                self.div_dead.add(at[r])                       # (at a ret: the leftover of a void function)
        return fix, S or 0, kq, steps, zeros

    # ---- __int64 arithmetic: register / memory pairs
    def mem_pair(self, k1, o1, k2, o2):
        """Are o1 (at k1) and o2 (at k2) the low and high dwords of one 8-byte memory operand?"""
        if o1.type != X.X86_OP_MEM or o2.type != X.X86_OP_MEM or o1.size != 4 or o2.size != 4:
            return False
        m1, m2 = o1.mem, o2.mem
        if (m1.base, m1.index, m1.scale, m1.segment) != (m2.base, m2.index, m2.scale, m2.segment) or \
                m2.disp != m1.disp + 4:
            return False
        for r in (m1.base, m1.index):
            if r and self.md.reg_name(r) not in ("esp", "ebp"):
                n = full(self.md.reg_name(r))
                if self.reach_defs.get((k1, n)) != self.reach_defs.get((k2, n)):
                    return False
        return True

    def const_at(self, k, r):
        """The constant register r holds at instruction k, or None. self.consts knows what was written so far; a jump from
        further down can bring another value (`mov ecx, 13; L: rep movsd; .. mov ecx, 18; jmp L`: M&B 004014f0)."""
        v = self.consts.get(self.var_read(k, r))
        for d in self.reach_defs.get((k, r), ()) if v is not None else ():
            if isinstance(d[0], int) and d[0] >= k:
                i = self.ins[d[0]]
                x = self.const_of(d[0], i.operands[1]) if i.mnemonic == "mov" and i.operands[0].size == 4 else \
                    0 if i.mnemonic in ("xor", "sub") and i.operands[0].type == i.operands[1].type == X.X86_OP_REG and \
                    i.operands[0].reg == i.operands[1].reg else 0xFFFFFFFF if i.mnemonic == "or" and i.op_str.endswith(("-1", "0xffffffff")) else None
                if x is None or x != v & 0xFFFFFFFF:
                    return None
        return v

    def const_of(self, k, op):
        """The 32-bit value of an immediate, or of a register whose one definition is `mov r, imm` / `xor r, r`."""
        if op.type == X.X86_OP_IMM:
            return op.imm & 0xFFFFFFFF
        if op.type != X.X86_OP_REG:
            return None
        d = self.one_def(k, full(self.md.reg_name(op.reg)))
        if d is None:
            return None
        i = self.ins[d]
        if i.mnemonic == "mov" and i.operands[1].type == X.X86_OP_IMM and i.operands[0].size == 4:
            return i.operands[1].imm & 0xFFFFFFFF
        if i.mnemonic == "xor" and i.operands[1].type == X.X86_OP_REG and i.operands[0].reg == i.operands[1].reg:
            return 0
        if i.mnemonic == "or" and i.operands[1].type == X.X86_OP_IMM and (i.operands[1].imm & 0xFFFFFFFF) == 0xFFFFFFFF:
            return 0xFFFFFFFF
        return None

    def find_strlens(self):
        """cl's strlen intrinsic: `lea d, [p+1]; L: mov c8, byte [p]; inc p (add p, 1); test c8, c8; jne L;
        sub p, d` -> p = strlen(p), and wcslen's (`[p+2]`, `word [p]`, `add p, 2`, a `sar p, 1` after the sub). What
        cl schedules between the loop and the sub reads no p and stores nothing. -> {index of the sub (the sar):
        (index of the lea, p, the function)}; the lea and the loop go in self.skip (the loop's label stays, unused). Refused when d, the 0 left in c8 or the pointer past the
        terminator is read anywhere else."""
        out = {}
        ins = self.ins
        for b in self.bl:
            if len(b) != 4:
                continue
            k0 = b[0]
            i0, i1, i2, i3 = (ins[k] for k in b)
            if not (i0.mnemonic == "mov" and len(i0.operands) == 2 and i0.operands[0].type == X.X86_OP_REG and
                    i0.operands[0].size in (1, 2) and i0.operands[1].type == X.X86_OP_MEM and
                    i0.operands[1].size == i0.operands[0].size):
                continue
            w = i0.operands[0].size
            if w == 2 and os.environ.get("L2C_WCSLEN", "1") != "1":
                continue
            mm = i0.operands[1].mem
            if not mm.base or mm.index or mm.disp:
                continue
            p, c = self.md.reg_name(mm.base), self.md.reg_name(i0.operands[0].reg)
            if not ((w == 1 and i1.mnemonic == "inc" and i1.op_str == p) or
                    (i1.mnemonic == "add" and i1.op_str == "%s, %d" % (p, w))) \
                    or i2.mnemonic != "test" or i2.op_str != "%s, %s" % (c, c) or i3.mnemonic != "jne" or \
                    i3.operands[0].type != X.X86_OP_IMM or i3.operands[0].imm != i0.address or b[-1] + 1 >= len(ins):
                continue
            ks = b[-1] + 1
            while os.environ.get("L2C_WCSLEN", "1") == "1" and ks + 1 < len(ins) and ks < b[-1] + 8 and (
                    ins[ks].mnemonic in ("mov", "lea", "movzx", "xor", "push", "pop")) and ins[ks].operands and (
                    ins[ks].mnemonic in ("push", "pop") or ins[ks].operands[0].type == X.X86_OP_REG) and \
                    (ks == b[-1] + 1 or ins[ks].address not in self.bstart) and \
                    not {p} & (set(self.regs(ins[ks])[0]) | set(self.regs(ins[ks])[1])):
                ks += 1
            sb = ins[ks]
            if sb.mnemonic != "sub" or not sb.op_str.startswith(p + ", ") or sb.operands[1].type != X.X86_OP_REG:
                continue
            dreg = self.md.reg_name(sb.operands[1].reg)
            kl = self.one_def(ks, dreg)
            if kl is None or kl >= k0 or ins[kl].mnemonic != "lea" or ins[kl].op_str != "%s, [%s + %d]" % (dreg, p, w):
                continue
            if any(p in self.regs(ins[j])[1] for j in range(kl + 1, k0)):     # p moves between the lea and the loop
                continue
            if set(self.readers((kl, dreg))) != {ks} or [x for x in self.readers((k0, full(c))) if x != b[2]] or \
                    [x for x in self.readers((b[1], p)) if x not in (k0, b[1], ks)]:
                continue
            if w == 2:
                rd = self.readers((ks, p))
                if len(rd) != 1 or ins[rd[0]].mnemonic != "sar" or ins[rd[0]].op_str not in (p, p + ", 1") or \
                        not ks < rd[0] < ks + 8 or any(ins[j].mnemonic[0] == "j" or ins[j].mnemonic == "call"
                                                       for j in range(ks, rd[0])):
                    continue
                self.skip.add(ks)
                ks = rd[0]
            out[ks] = (kl, p, "wcslen" if w == 2 else "strlen")
            self.skip.update([kl] + b)
            self.len_skip.update(b)
        return out

    ASM_X87 = ("fistp", "fist", "fild", "fld", "fstp", "fnstcw", "fldcw", "fimul", "fmul", "fadd", "fsub")

    def find_asm_blocks(self):
        """/Od: a basic block that is an inline-asm block inside compiled code (`if (1) __asm { .. } else __asm
        { .. }`, Spore 004f8f70). cl's /Od code reloads every value from its home per statement; a block that
        keeps a register across a store, or whose x87 work is not cl's (`fld; fld; fld; fistp x3`, a control word
        set by hand), is asm. Its frame operands become the slots' C names. -> {index of its first instruction:
        (indices, text with @n placeholders, operand tokens, written tokens)}; the rest go in self.skip. A trailing
        jmp is cl's (the else's skip) and stays."""
        out = {}
        if not self.od_ret or os.environ.get("L2C_ASMBLK", "1") != "1":
            return out
        ins = self.ins
        cand = []
        for b in self.bl:
            ks = list(b)
            if ks and ins[ks[-1]].mnemonic.startswith("j"):
                ks = ks[:-1]
            if len(ks) < 3:
                continue
            body = [ins[q] for q in ks]
            x87 = [i for i in body if i.mnemonic in self.ASM_X87]
            hand = len([i for i in x87 if i.mnemonic in ("fistp", "fist")]) >= 2 or \
                any(i.mnemonic in ("fnstcw", "fldcw") for i in x87) and not any(
                    self.trunc_cw(q) for q in ks if ins[q].mnemonic == "fnstcw")
            kept = False                              # a register read again after a store, without a reload
            for n, i in enumerate(body):
                if i.mnemonic != "mov" or i.operands[0].type != X.X86_OP_REG or \
                        i.operands[1].type != X.X86_OP_MEM:
                    continue
                r = full(self.md.reg_name(i.operands[0].reg))
                stored = False
                for j in body[n + 1:]:
                    rd, wr = j.regs_access()
                    rd = {full(self.md.reg_name(x)) for x in rd}
                    wr = {full(self.md.reg_name(x)) for x in wr}
                    if j.operands and j.operands[0].type == X.X86_OP_MEM and j.mnemonic.startswith("mov"):
                        if stored is False and r in rd:
                            pass
                        stored = True if stored is not None else stored
                    if r in rd and stored is True and j.mnemonic not in ("mov",) or \
                            (r in rd and stored is True and j.operands and j.operands[1].type == X.X86_OP_MEM):
                        kept = True
                        break
                    if r in wr and not (r in rd):
                        break
                if kept:
                    break
            if not hand and not (kept and any(i.mnemonic.startswith("cvt") for i in body)):
                continue
            cand.append((ks, body, hand))
        # a register kept across a store is proof only next to a hand-written block (the other arm of `if (1)
        # __asm {..} else __asm {..}`): alone it is cl keeping an xmm value within one expression (Spore 004e5960)
        if not any(h for _ks, _b, h in cand):
            cand = []
        for ks, body, hand in cand:
            toks, wrote, lines = [], set(), []
            ok = True
            for q, i in zip(ks, body):
                o = i.op_str
                for op_n, op in enumerate(i.operands):
                    if op.type != X.X86_OP_MEM:
                        continue
                    mm = op.mem
                    base = self.md.reg_name(mm.base) if mm.base else None
                    if base == "ebp" and not mm.index:
                        esp_, ebp_ = self.at.get(q, (None, None)) if hasattr(self, "at") else (None, None)
                        t = ("_a%d" % (mm.disp - 4)) if mm.disp >= 8 else ("_l%d" % -mm.disp)
                        if t not in toks:
                            toks.append(t)
                        if op_n == 0 and i.mnemonic in ("mov", "fnstcw", "fistp", "fist", "fstp"):
                            wrote.add(t)
                        o = re.sub(r"\[ebp [+-] (0x[0-9a-f]+|\d+)\]", "@%d" % toks.index(t), o, count=1)
                    elif base in ("esp",) or (not base and not mm.index):
                        ok = False                    # stack or absolute memory: not handled
                if i.mnemonic.startswith(("j", "call", "push", "pop")):
                    ok = False
                lines.append("%s %s" % (i.mnemonic, o) if o else i.mnemonic)
            if not ok:
                continue
            out[ks[0]] = (ks, " ; ".join(lines), toks, wrote)
            self.skip.update(ks[1:])
        return out

    def find_wcscmps(self):
        """/Od /Oi's wcscmp intrinsic: two frame pointers stored (`mov [ebp+P], a; .. mov [ebp+Q], b`), then
          H: mov r, [ebp+P]; mov cx, word [r]; mov [ebp+T], cx; mov r2, [ebp+Q]; cmp cx, word [r2]; jne N;
             cmp word [ebp+T], 0; je Z; (the same for the next word, +2); add [ebp+P], 4; add [ebp+Q], 4;
             cmp word [ebp+T2], 0; jne H
          Z: mov [ebp+R], 0; jmp E
          N: sbb x, x; sbb x, -1; mov [ebp+R], x
          E: mov y, [ebp+R]
        is y = wcscmp(a, b) (Spore 004be100 and eight more). -> {index of the second store: (k1, k2, kE, y)};
        the stores, the loop and E's load go in self.skip. Refused when a slot it uses is touched elsewhere."""
        out = {}
        if os.environ.get("L2C_WCSCMP", "1") != "1":
            return out
        ins = self.ins
        def fr(op):                                   # an ebp-relative frame operand's displacement
            if op.type != X.X86_OP_MEM or not op.mem.base or op.mem.index or \
                    self.md.reg_name(op.mem.base) != "ebp":
                return None
            return op.mem.disp
        for kS in range(1, len(ins) - 3):
            a, b2, c = ins[kS], ins[kS + 1], ins[kS + 2]
            if a.mnemonic != "sbb" or a.operands[0].type != X.X86_OP_REG or a.op_str.split(", ")[0] != \
                    a.op_str.split(", ")[-1] or b2.mnemonic != "sbb" or not b2.op_str.endswith(", -1") or \
                    c.mnemonic != "mov" or fr(c.operands[0]) is None:
                continue
            R = fr(c.operands[0])
            kE = kS + 3
            e = ins[kE]
            if e.mnemonic != "mov" or e.operands[0].type != X.X86_OP_REG or fr(e.operands[1]) != R:
                continue
            kZ = kS - 2                               # Z: mov [ebp+R], 0; jmp E
            z, zj = ins[kZ], ins[kZ + 1]
            if z.mnemonic != "mov" or fr(z.operands[0]) != R or z.operands[1].type != X.X86_OP_IMM or \
                    z.operands[1].imm != 0 or zj.mnemonic != "jmp" or zj.operands[0].imm != e.address:
                continue
            back = ins[kZ - 1]                        # jne H
            if back.mnemonic != "jne" or back.operands[0].type != X.X86_OP_IMM:
                continue
            kH = next((q for q in range(kZ) if ins[q].address == back.operands[0].imm), None)
            if kH is None or kZ - kH != 18:
                continue
            body = ins[kH:kZ]
            if [j.mnemonic for j in body] != ["mov", "mov", "mov", "mov", "cmp", "jne", "cmp", "je", "mov", "mov",
                                              "mov", "mov", "cmp", "jne", "add", "add", "cmp", "jne"]:
                continue
            P, Q = fr(body[0].operands[1]), fr(body[3].operands[1])
            if P is None or Q is None or body[1].operands[1].size != 2 or \
                    body[5].operands[0].imm != ins[kS].address or body[13].operands[0].imm != ins[kS].address or \
                    body[7].operands[0].imm != z.address or fr(body[14].operands[0]) != P or \
                    fr(body[15].operands[0]) != Q:
                continue
            # the two stores before H (the latest of each, straight-line)
            k1 = k2 = None
            for q in range(kH - 1, max(-1, kH - 12), -1):
                j = ins[q]
                if j.mnemonic.startswith(("j", "call", "ret")):
                    break
                if j.mnemonic == "mov" and j.operands[1].type in (X.X86_OP_REG, X.X86_OP_IMM) and \
                        j.operands[0].size == 4:            # (an immediate: a string literal's address)
                    if fr(j.operands[0]) == P and k1 is None:
                        k1 = q
                    elif fr(j.operands[0]) == Q and k2 is None:
                        k2 = q
            if k1 is None or k2 is None:
                continue
            region = set(range(kH, kE + 1))
            slots = {fr(op) for q in region for op in ins[q].operands} - {None}
            if any(fr(op) in slots for q in range(len(ins)) if q not in region and q not in (k1, k2)
                   for op in ins[q].operands):
                continue                              # a slot of the loop used elsewhere
            out[max(k1, k2)] = (k1, k2, kE, full(self.md.reg_name(e.operands[0].reg)))
            self.skip.update(region | {min(k1, k2)})
        return out

    def find_strcmps(self):
        """cl's strcmp / wcscmp intrinsic at /O2:
          H: mov c, [p]; cmp c, [q]; jne N; test c, c; je Z; mov c, [p+w]; cmp c, [q+w]; jne N; add p, 2w; add q, 2w;
             test c, c; jne H
          Z: xor r, r; jmp E
          N: sbb r, r; sbb r, -1
          E: ..
        (a zero register may stand for `test c, c`; the two adds in either order). Where the two ways do not join
        right after (cl copied the code after it for each result), the branch on the result stays.
        -> {index of H: (function, p, q, (the xor, the second sbb, H's compare, r))}; the rest go in self.skip."""
        out = {}
        if os.environ.get("L2C_STRCMP", "1") != "1":
            return out
        ins = self.ins
        idx = {i.address: k for k, i in enumerate(ins)}
        rn = lambda o: self.md.reg_name(o.reg) if o.type == X.X86_OP_REG else None
        tgt = lambda k: idx.get(ins[k].operands[0].imm & 0xFFFFFFFF) if ins[k].operands and \
            ins[k].operands[0].type == X.X86_OP_IMM else None
        for kH in range(len(ins) - 14):
            m = [ins[kH + n].mnemonic for n in range(12)]
            if [x if x != "cmp" else "test" for x in m] != ["mov", "test", "jne", "test", "je", "mov", "test", "jne", "add",
                                                          "add", "test", "jne"]:
                continue
            i0, i1, i5, i6 = ins[kH], ins[kH + 1], ins[kH + 5], ins[kH + 6]
            w = i0.operands[0].size
            c = rn(i0.operands[0])
            if w not in (1, 2) or c is None or any(i.operands[1].type != X.X86_OP_MEM for i in (i0, i1, i5, i6)) or \
                    any(rn(i.operands[0]) != c for i in (i1, i5, i6)) or i1.mnemonic != "cmp" or i6.mnemonic != "cmp":
                continue
            mp, mq, mp2, mq2 = (i.operands[1].mem for i in (i0, i1, i5, i6))
            if any(x.index or not x.base for x in (mp, mq, mp2, mq2)) or mp.disp or mq.disp or mp2.disp != w or \
                    mq2.disp != w or mp2.base != mp.base or mq2.base != mq.base:
                continue
            rp, rq = full(self.md.reg_name(mp.base)), full(self.md.reg_name(mq.base))

            def zero(k_):
                i = ins[k_]
                if rn(i.operands[0]) != c:
                    return False
                return (i.mnemonic == "test" and rn(i.operands[1]) == c) or (
                    i.mnemonic == "cmp" and self.const_of(k_, i.operands[1]) == 0 and i.operands[1].type == X.X86_OP_IMM) \
                    or (i.mnemonic == "cmp" and rn(i.operands[1]) is not None and (lambda d: d is not None and
                        ins[d].mnemonic == "xor" and ins[d].operands[0].type == X.X86_OP_REG and
                        ins[d].operands[1].type == X.X86_OP_REG and ins[d].operands[0].reg == ins[d].operands[1].reg)(
                        self.one_def(k_, full(rn(i.operands[1])))))
            adds = {full(rn(ins[kH + n].operands[0]) or ""): ins[kH + n].operands[1] for n in (8, 9)}
            if not (zero(kH + 3) and zero(kH + 10)) or set(adds) != {rp, rq} or any(
                    o.type != X.X86_OP_IMM or o.imm != 2 * w for o in adds.values()) or tgt(kH + 11) != kH:
                continue
            kZ, kN = tgt(kH + 4), tgt(kH + 2)
            if kZ is None or kN is None or tgt(kH + 7) != kN or kZ != kH + 12 or kN + 2 >= len(ins):
                continue
            z, zj, n1, n2 = ins[kZ], ins[kZ + 1], ins[kN], ins[kN + 1]
            r = rn(z.operands[0]) if z.operands else None
            if z.mnemonic != "xor" or z.op_str != "%s, %s" % (r, r) or n1.mnemonic != "sbb" or \
                    n1.op_str != "%s, %s" % (r, r) or n2.mnemonic != "sbb" or n2.op_str not in (
                        "%s, -1" % r, "%s, 0xffffffff" % r):
                continue
            join = zj.mnemonic == "jmp" and tgt(kZ + 1) == kN + 2
            copy = set()                                  # the same code twice, up to a ret: one of them
            for n in range(min(40, len(ins) - kN - 2)):
                iz, iN = ins[kZ + 1 + n], ins[kN + 2 + n]
                if (iz.mnemonic, iz.op_str) != (iN.mnemonic, iN.op_str):
                    break
                if iz.mnemonic == "ret":
                    copy = set(range(kN, kN + 3 + n))
                    break
                if iz.mnemonic.startswith("j"):
                    break
            join = join or bool(copy)
            loop = set(range(kH, kH + 12))
            if any(x not in loop | {kZ, kN} and ins[x].mnemonic not in ("ret", "call")
                   for n in (0, 5, 8, 9) for x in self.readers((kH + n, full(rn(ins[kH + n].operands[0]))))):
                continue                                  # the pointers past the end, or the last character, read
            out[kH] = ("wcscmp" if w == 2 else "strcmp", rp, rq, (kZ, kN + 1, kH + 1, r, None if join else ins[kN].address))
            self.skip.update((loop - {kH}) | {kN, kN + 1} | copy | ({kZ} if join else set()))
        return out

    def find_newsizes(self):
        """`new T[n]`'s size with its overflow check (cl 15.00): `xor c, c; mov eax, n; mov r, K; mul r; seto cl; neg c;
        or c, eax` is n * K, or all ones. -> {index of the mul: ("mul", K), index of the or: ("or", K)}."""
        out = {}
        ins = self.ins
        for k, i in enumerate(ins):
            if i.mnemonic != "mul" or len(i.operands) != 1 or i.operands[0].size != 4 or \
                    i.operands[0].type != X.X86_OP_REG or os.environ.get("L2C_NEWSZ", "1") != "1":
                continue
            K = self.const_of(k, i.operands[0])
            if not K or any(ins[x].mnemonic != "ret" for x in self.readers((k, "edx"))):
                continue
            ko = next((q for q in range(k + 1, min(k + 24, len(ins))) if ins[q].mnemonic == "or" and
                       ins[q].op_str.endswith(", eax") and self.one_def(q, "eax") == k), None)
            if ko is None or ins[ko].operands[0].type != X.X86_OP_REG or ins[ko].operands[0].size != 4:
                continue
            c = full(self.md.reg_name(ins[ko].operands[0].reg))
            kn = self.one_def(ko, c)
            if kn is None or ins[kn].mnemonic != "neg":
                continue
            ks = self.one_def(kn, c)
            if ks is None or ins[ks].mnemonic != "seto" or not k < ks < kn < ko or any(
                    x != ko and ins[x].mnemonic != "ret" for x in self.readers((k, "eax"))):
                continue
            out[k], out[ko] = ("mul", K), ("or", K)
            self.skip.update({ks, kn})
        return out

    def readers(self, d):
        """Instructions that read the value defined at d = (index, reg); a partial write (`fnstsw ax`,
        `mov al, 1`) keeps the rest of the register but does not read the value."""
        r = d[1]
        out = []
        if getattr(self, "_uses_of", None) is not self.reach_defs:
            self._uses_of, self._uses = self.reach_defs, collections.defaultdict(list)
            for (kk, rr), ds in self.reach_defs.items():
                for q in ds:
                    if q[1] == rr:
                        self._uses[q].append(kk)
        for kk in self._uses.get(d, ()):
            if True:
                rd = {full(self.md.reg_name(x)) for x in self.ins[kk].regs_access()[0]}
                i_ = self.ins[kk]
                if i_.mnemonic == "lahf" and self.lahf_al(kk):
                    rd.add("eax")
                if i_.mnemonic.startswith("cmov"):            # (capstone: a write only; not taken, it keeps the value)
                    rd.add(full(self.md.reg_name(i_.operands[0].reg)))
                if i_.mnemonic in ("xor", "sub") and len(i_.operands) == 2 and i_.operands[0].type == X.X86_OP_REG and \
                        i_.operands[1].type == X.X86_OP_REG and i_.operands[0].reg == i_.operands[1].reg and \
                        os.environ.get("L2C_XORAL", "1") == "1":
                    continue                              # `xor al, al` writes 0, reading nothing
                # a call's ecx read only asks whether it is a __thiscall: a sub / sbb result in ecx is no `this`
                if r in rd or self.ins[kk].mnemonic == "ret" or (r != "ecx" and (
                        self.ins[kk].mnemonic == "call" or self.is_tailjmp(self.ins[kk]))):
                    out.append(kk)
        return out

    def one_def(self, k, r):
        ds = self.reach_defs.get((k, r), set())
        if len(ds) != 1:
            return None
        (d, _), = ds
        return d if isinstance(d, int) else None

    def pair_value(self, kl, ol, kh, oh, used, depth=0):
        """The 64-bit value of the pair (ol at kl, oh at kh): ("mem", k, op) for an 8-byte memory operand (read at
        k), ("imm", v), ("sx", k, op) / ("zx", k, op) for a 32-bit value sign- / zero-extended. Registers loaded
        for it go in used (index, reg)."""
        cl_, ch_ = self.const_of(kl, ol), self.const_of(kh, oh)
        if cl_ is not None and ch_ is not None:          # constants, also kept in registers (`xor ebx, ebx`)
            v = (ch_ << 32) | cl_
            return ("imm", v - (1 << 64) if v >> 63 else v)
        if ch_ == 0 and ol.type in (X.X86_OP_REG, X.X86_OP_MEM) and oh.type == X.X86_OP_REG:
            return ("zx", kl, ol)
        if self.mem_pair(kl, ol, kh, oh):
            return ("mem", kl, ol)
        if oh.type == X.X86_OP_IMM and oh.imm & 0xFFFFFFFF == 0 and ol.type in (X.X86_OP_REG, X.X86_OP_MEM):
            return ("zx", kl, ol)
        if (ol.type == X.X86_OP_REG) != (oh.type == X.X86_OP_REG) and X.X86_OP_IMM not in (ol.type, oh.type):
            # one half loaded into a register first: `mov edx, [m]; ...; sub ecx, edx; sbb eax, [m+4]`
            kr, orr = (kl, ol) if ol.type == X.X86_OP_REG else (kh, oh)
            r = full(self.md.reg_name(orr.reg))
            d = self.one_def(kr, r)
            if d is None or self.ins[d].mnemonic != "mov" or self.ins[d].operands[1].type != X.X86_OP_MEM:
                return None
            ml = (d, self.ins[d].operands[1]) if orr is ol else (kl, ol)
            mh = (d, self.ins[d].operands[1]) if orr is oh else (kh, oh)
            if not self.mem_pair(ml[0], ml[1], mh[0], mh[1]):
                return None
            used.append((d, r))
            return ("mem", ml[0], ml[1])
        if ol.type == X.X86_OP_REG and oh.type == X.X86_OP_REG:
            rl, rh = full(self.md.reg_name(ol.reg)), full(self.md.reg_name(oh.reg))
            dh = self.one_def(kh, rh)
            if dh is not None and self.ins[dh].mnemonic == "cdq" and rl == "eax" and rh == "edx" and \
                    self.reach_defs.get((dh, "eax")) == self.reach_defs.get((kl, "eax")):
                return ("sx", kl, ol)
            dl, dh = self.one_def(kl, rl), self.one_def(kh, rh)
            if rl == "ecx" and rh == "ebx" and dl in getattr(self, "dvrm", {}) and dl < kh and \
                    all(not self.ins[q].mnemonic.startswith(("j", "call", "ret")) and
                        "ebx" not in self.regs(self.ins[q])[1] for q in range(dl + 1, kh)):
                dh = dl                                  # _alldvrm writes ebx too (the def-use chains see a call
                #                                          keep the callee-saved registers)
            if dl is None or dh is None:
                return None
            if dl == dh and dl in getattr(self, "dvrm", {}) and ((rl, rh) == ("eax", "edx") or
                                                                (rl, rh) == ("ecx", "ebx") and "r" in self.dvrm[dl]):
                return ("ptemp", self.dvrm[dl]["q" if rl == "eax" else "r"])   # _alldvrm's quotient / remainder
            if (dl, dh) in getattr(self, "preg", {}):    # an __int64 add / sub kept in registers (find_i64)
                return ("ptemp", self.preg[(dl, dh)])
            il, ih = self.ins[dl], self.ins[dh]
            if il.mnemonic == ih.mnemonic == "mov" and il.operands[1].type == ih.operands[1].type == X.X86_OP_REG \
                    and depth < 4:                       # a copy of a pair: `mov edi, eax; mov esi, edx`
                u2 = []
                v = self.pair_value(dl, il.operands[1], dh, ih.operands[1], u2, depth + 1)
                if v is not None and v[0] in ("call", "ptemp", "mem"):
                    used += [(dl, rl), (dh, rh)] + u2
                    return v
            if il.mnemonic == ih.mnemonic == "mov" and self.mem_pair(dl, il.operands[1], dh, ih.operands[1]):
                used += [(dl, rl), (dh, rh)]
                return ("mem", dl, il.operands[1])
            if dl == dh and il.mnemonic == "call" and rl == "eax" and rh == "edx":
                return ("call", dl)                       # an __int64 returned in edx:eax (`_allmul`, a callee)
            if ih.mnemonic == "cdq" and rl == "eax" and rh == "edx" and self.one_def(dh, "eax") == dl:
                return ("sx", kl, ol)
            if ih.mnemonic == "cdq" and rh == "edx" and il.mnemonic == "mov" and il.op_str == rl + ", eax" and \
                    self.reach_defs.get((dh, "eax")) == self.reach_defs.get((dl, "eax")):
                return ("sx", kl, ol)                     # (through a copy: `cdq; push edx; mov ebp, eax; push ebp`)
            if ih.mnemonic == "xor" and ih.operands[0].reg == ih.operands[1].reg:
                return ("zx", kl, ol)
            ml, mh = self.origin(kl, ol), self.origin(kh, oh)  # each half copied from one load of a memory pair
            if ml and mh and self.mem_pair(ml[0], ml[1], mh[0], mh[1]) and self.esp_still(ml[0], mh[0]):
                return ("mem", ml[0], ml[1])
        return None

    def pair_regs(self, kl, rl, kh, rh, used, depth=0):
        """pair_value for two registers named, not operands (a ret's edx:eax): a ptemp or a call, through copies."""
        def dof(k, r):
            d = self.one_def(k, r)
            if d is not None or self.ins[k].mnemonic != "ret":
                return d
            blk = next((b for b in self.bl if k in b), [])   # a ret records only eax as read: edx's def in its block
            for q in range(k - 1, blk[0] - 1 if blk else k, -1):
                if r in self.regs(self.ins[q])[1]:
                    return q
            return None
        dl, dh = dof(kl, rl), dof(kh, rh)
        if dl is None or dh is None:
            return None
        if (dl, dh) in getattr(self, "preg", {}):
            return ("ptemp", self.preg[(dl, dh)])
        il, ih = self.ins[dl], self.ins[dh]
        if dl == dh and il.mnemonic == "call" and (rl, rh) == ("eax", "edx"):
            return ("call", dl)
        if il.mnemonic == ih.mnemonic == "mov" and il.operands[1].type == ih.operands[1].type == X.X86_OP_REG and \
                depth < 4:
            u2 = []
            v = self.pair_regs(dl, full(self.md.reg_name(il.operands[1].reg)), dh,
                               full(self.md.reg_name(ih.operands[1].reg)), u2, depth + 1)
            if v is not None:
                used += [(dl, rl), (dh, rh)] + u2
                return v
        return None

    def origin(self, k, op):
        """The memory load a register's value was copied from: (index, operand), through `mov r, r2` copies."""
        for _ in range(4):
            if op.type != X.X86_OP_REG:
                return None
            d = self.one_def(k, full(self.md.reg_name(op.reg)))
            if d is None or self.ins[d].mnemonic != "mov" or self.ins[d].operands[0].size != 4:
                return None
            k, op = d, self.ins[d].operands[1]
            if op.type == X.X86_OP_MEM:
                return (k, op)
        return None

    def esp_still(self, ka, kb):
        """No esp change between instructions ka and kb (one block): an esp-relative pair is one object."""
        a, b = sorted((ka, kb))
        blk = next((x for x in self.bl if a in x), [])
        if b not in blk:
            return all(not (self.ins[x].operands and any(o.type == X.X86_OP_MEM and o.mem.base and
                                                         self.md.reg_name(o.mem.base) == "esp"
                                                         for o in self.ins[x].operands)) for x in (ka, kb))
        return not any(self.ins[x].mnemonic in ("push", "pop", "call") or (self.ins[x].operands and
                       self.ins[x].operands[0].type == X.X86_OP_REG and self.md.reg_name(self.ins[x].operands[0].reg)
                       == "esp") for x in range(a + 1, b))

    def find_pairs(self):
        """cl's __int64 add / sub: `add lo, x; adc hi, y` (`sub` / `sbb`) on a register pair loaded from memory or
        on memory in place, the result stored to memory. -> {index of the last instruction: (op, dst, a, b)};
        the pieces go in self.skip."""
        out = {}
        blk = {k: n for n, b in enumerate(self.bl) for k in b}
        ins = self.ins
        for kh, ih in enumerate(ins):
            if ih.mnemonic not in ("adc", "sbb") or len(ih.operands) != 2:
                continue
            if ih.operands[0].type == X.X86_OP_REG and ih.operands[1].type == X.X86_OP_REG and \
                    ih.operands[0].reg == ih.operands[1].reg:
                continue                                  # `sbb r, r`: a carry mask (setcc)
            kl = kh - 1
            while kl >= 0 and blk.get(kl) == blk.get(kh) and (ins[kl].mnemonic in ("mov", "lea", "push", "pop") or (
                    ins[kl].mnemonic.startswith("f") and not ins[kl].mnemonic.startswith(("fcomi", "fucomi"))) or (
                    ins[kl].mnemonic.startswith(("movss", "movzx", "movsx", "movaps", "cvt")))):
                kl -= 1                                   # nothing that writes EFLAGS (x87 code keeps them)
            want = "add" if ih.mnemonic == "adc" else "sub"
            if kl < 0 or blk.get(kl) != blk.get(kh) or ins[kl].mnemonic != want or len(ins[kl].operands) != 2:
                continue
            il = ins[kl]
            Lo, Ho = il.operands[0], ih.operands[0]
            used = []
            b = self.pair_value(kl, il.operands[1], kh, ih.operands[1], used)
            if b is None:
                continue
            pieces = [kl, kh]
            if Lo.type == X.X86_OP_MEM:                   # in place: `sub [m], x; sbb [m+4], y`
                if not self.mem_pair(kl, Lo, kh, Ho):
                    continue
                dst = a = ("mem", kl, Lo)
                kend = kh
            else:
                if Ho.type != X.X86_OP_REG:
                    continue
                rl, rh = full(self.md.reg_name(Lo.reg)), full(self.md.reg_name(Ho.reg))
                a = self.pair_value(kl, Lo, kh, Ho, used)
                if a is None or a[0] != "mem":
                    continue
                # the result: read only by `mov [p], lo` and `mov [p+4], hi`
                # (a ret's read of eax is the conservative "maybe returned": a store's register is not the result)
                rdl = [x for x in self.readers((kl, rl)) if x != kh and ins[x].mnemonic != "ret"]
                rdh = [x for x in self.readers((kh, rh)) if ins[x].mnemonic != "ret"]
                if len(rdl) != 1 or len(rdh) != 1:
                    continue
                sl, sh = ins[rdl[0]], ins[rdh[0]]
                if not (sl.mnemonic == sh.mnemonic == "mov" and sl.operands[1].type == sh.operands[1].type ==
                        X.X86_OP_REG and full(self.md.reg_name(sl.operands[1].reg)) == rl and
                        full(self.md.reg_name(sh.operands[1].reg)) == rh and
                        self.mem_pair(rdl[0], sl.operands[0], rdh[0], sh.operands[0])):
                    continue
                if blk.get(rdl[0]) != blk.get(kh) or blk.get(rdh[0]) != blk.get(kh):
                    continue
                dst = ("mem", rdl[0], sl.operands[0])
                kend = max(rdl[0], rdh[0], kh)
                pieces += [rdl[0], rdh[0]]
            # the loaded registers must serve only this operation
            ok = True
            for d, r in used:
                if any(x not in (kl, kh) for x in self.readers((d, r))):
                    ok = False
            if not ok:
                continue
            out[kend] = (ARITH[want], dst, a, b)
            self.call64.update(v[1] for v in (a, b) if v[0] == "call")
            self.skip.update(set(pieces) - {kend} | {d for d, _ in used})
            self.pair_pieces.update(pieces)
            self.pair_end.add(kend)
        return out

    AULLDVRM = [("push", "esi"), ("mov", "eax, dword ptr [esp + 0x14]"), ("or", "eax, eax"), ("jne", ""),
                ("mov", "ecx, dword ptr [esp + 0x10]"), ("mov", "eax, dword ptr [esp + 0xc]"), ("xor", "edx, edx")]
    ALLDVRM = [("push", "edi"), ("push", "esi"), ("push", "ebp"), ("xor", "edi, edi"), ("xor", "ebp, ebp"),
               ("mov", "eax, dword ptr [esp + 0x14]"), ("or", "eax, eax")]

    def dvrm_kind(self, va):
        """"s" / "u" for the CRT's _alldvrm / _aulldvrm (by their first instructions), else None."""
        cache = self.__dict__.setdefault("_dvrm_kind", {})
        if va not in cache:
            cache[va] = None
            if os.environ.get("L2C_ALLDVRM", "1") == "1" and hasattr(self.img, "insns"):
                head = [(j.mnemonic, "" if j.mnemonic[0] == "j" else j.op_str) for j in self.img.insns(va, 32)][:7]
                cache[va] = "u" if head == self.AULLDVRM else "s" if head == self.ALLDVRM else None
        return cache[va]

    def dvrm_args(self, k, esp):
        """The two operands of the _aulldvrm / _alldvrm call at k, whose four dwords are the pushed arguments: a pair
        read as one 64-bit value where the code shows one, else put together from its halves."""
        d_, uns = self.dvrm[k], self.dvrm[k].get("uns")
        out = []
        for at, name in ((esp, "A"), (esp + 8, "B")):
            v = d_[name]
            if v is not None and v[0] == "imm":
                out.append("%d:%s" % (v[1] & (1 << 64) - 1 if uns else v[1], "2008" if uns else "1008"))
            elif v is not None and v[0] == "sx" and uns:       # (unsigned __int64)(int)x
                out.append(self.temp("2008"))
                self.emit(k, "OPASSIGN", [out[-1]], [self.pair_tok(v)])
            elif v is not None:
                t = self.pair_tok(v)
                out.append(t[:-5] + ":2008" if uns and t.endswith(":1008") else t)
            elif self.out_args[at][1] == 8:                    # (pushed as one 64-bit value: push64)
                t = self.out_args[at][0]
                out.append(t.rsplit(":", 1)[0] + (":2008" if uns else ":1008"))
            else:
                lo, hi = (self.out_args[o][0].rsplit(":", 1)[0] + ":2004" for o in (at, at + 4))
                h, h2, l_, t = (self.temp("2008") for _ in range(4))
                self.emit(k, "OPASSIGN", [h], [hi])
                self.emit(k, "shl", [h2], [h, "32:1004"])
                self.emit(k, "OPASSIGN", [l_], [lo])
                self.emit(k, "or", [t], [h2, l_])
                out.append(t if uns else t[:-5] + ":1008")
        return out

    def is_allshl(self, k):
        """Is the direct call at k one of the CRT's _allshl (by its first instructions)?"""
        if os.environ.get("L2C_ALLSHL", "1") != "1" or not hasattr(self.img, "insns"):
            return False
        head = [(j.mnemonic, j.op_str) for j in self.img.insns(self.ins[k].operands[0].imm & 0xFFFFFFFF, 32)][:7]
        return [h[0] for h in head[:5]] == ["cmp", "jae", "cmp", "jae", "shld"] and head[0][1] == "cl, 0x40" and \
            head[4][1] == "edx, eax, cl"

    def find_dvrm(self):
        """Calls of the CRT's _alldvrm (recognised by its first instructions): `push b_hi; push b_lo; push a_hi;
        push a_lo; call _alldvrm` is `q = a / b; r = a % b` on __int64, q in edx:eax and r in ebx:ecx (the
        helper pops its arguments). cl calls it where one function divides and takes the remainder of the same
        operands (Spore 011ecfa0, a recursive __int64 to decimal). -> {k: dict(q, r, A, B, pieces)}"""
        out = {}
        if os.environ.get("L2C_ALLDVRM", "1") != "1" or not hasattr(self.img, "insns"):
            return out
        ins = self.ins
        for k, i in enumerate(ins):
            if i.mnemonic != "call" or not i.operands or i.operands[0].type != X.X86_OP_IMM or k < 4:
                continue
            if self.is_allshl(k):
                # _allshl: edx:eax << cl, in place (`(__int64)x << n`, `((unsigned __int64)hi << 32) | lo`)
                def last_w(r_):                           # the call reads edx:eax, which the def-use chains do
                    for q_ in range(k - 1, max(-1, k - 12), -1):   # not model: the last write before it
                        j_ = self.ins[q_]
                        if j_.mnemonic.startswith(("j", "call", "ret")):
                            return None
                        if r_ in self.regs(j_)[1]:
                            return q_
                    return None
                A = None
                dl_, dh_ = last_w("eax"), last_w("edx")
                if A is None and isinstance(dl_, int) and isinstance(dh_, int) and \
                        self.ins[dl_].mnemonic == "mov" and len(self.ins[dl_].operands) == 2:
                    ih_ = self.ins[dh_]                     # a 32-bit value widened: `mov eax, x; xor edx, edx`
                    if ih_.mnemonic == "xor" and ih_.op_str == "edx, edx":
                        A = ("zx", dl_, self.ins[dl_].operands[1])
                    elif ih_.mnemonic == "cdq" and dh_ > dl_:
                        A = ("sx", dl_, self.ins[dl_].operands[1])
                if (A is None or any(ins[q_].address in self.bstart for q_ in range(dl_ + 1, k + 1))) and \
                        isinstance(dh_, int) and not any(ins[q_].address in self.bstart for q_ in range(dh_ + 1, k + 1)):
                    # the low half another way (computed, or one value per path): eax as the call has it, when the high
                    # half is made from it or is 0
                    e_ = types.SimpleNamespace(type=X.X86_OP_REG, reg=X.X86_REG_EAX, size=4)
                    A = ("zx", k, e_) if ins[dh_].mnemonic == "xor" and ins[dh_].op_str == "edx, edx" else \
                        ("sx", k, e_) if ins[dh_].mnemonic == "cdq" and \
                        self.reach_defs.get((dh_, "eax")) == self.reach_defs.get((k, "eax")) else None
                if os.environ.get("I64_DEBUG"):
                    sys.stderr.write("allshl %x: A=%r dl=%r dh=%r\n" % (i.address, A, dl_, dh_))
                if A is not None:
                    out[k] = dict(q=self.temp("1008"), A=A, shl=True, pieces={k})
                continue
            kind = self.dvrm_kind(i.operands[0].imm & 0xFFFFFFFF)
            if kind is None:
                continue
            ps, q = [], k - 1                            # its four pushes (cl puts other code between them)
            while q >= 0 and len(ps) < 4 and not ins[q].mnemonic.startswith(("j", "call", "ret", "pop")) and \
                    ins[q].address not in self.bstart and not (ins[q].mnemonic != "push" and "esp" in self.wr_esp(q)):
                if ins[q].mnemonic == "push":
                    ps.append(q)
                q -= 1
            if len(ps) < 4 and not (q >= 0 and ins[q].mnemonic == "push" and len(ps) == 3):
                continue
            if len(ps) == 3:                             # (the first push starts the block)
                ps.append(q)
            if self.od_ret:
                continue

            def pair(lo, hi):
                v = self.pair_value(lo, ins[lo].operands[0], hi, ins[hi].operands[0], [])
                # read at the call: nothing between may change what the pushes read
                rs = {full(self.md.reg_name(r)) for q_ in (lo, hi) for r in ins[q_].regs_access()[0]} - {"esp"}
                mem = any(ins[q_].operands[0].type == X.X86_OP_MEM for q_ in (lo, hi)) or v is not None and v[0] == "mem"
                for x in range(min(lo, hi) + 1, k):
                    if rs & set(self.regs(ins[x])[1]) or mem and ins[x].mnemonic != "push" and ins[x].operands and \
                            ins[x].operands[0].type == X.X86_OP_MEM:
                        return None
                return v
            A, B = pair(ps[0], ps[1]), pair(ps[2], ps[3])
            ty = "2008" if kind == "u" else "1008"
            out[k] = dict(q=self.temp(ty), r=self.temp(ty), A=A, B=B, pieces={k}, pushes=set(ps), uns=kind == "u")
        return out

    def written_between(self, lo, hi, v):
        """Does an instruction between lo and hi write a half of the 8 bytes in memory that v = ("mem", at, operand) is?"""
        o = v[2]
        for q in range(lo + 1, hi):
            i = self.ins[q]
            if i.mnemonic == "call":
                return True
            w = i.operands[0] if i.operands and i.mnemonic not in ("cmp", "test", "push", "fld", "fild") else None
            if w is not None and w.type == X.X86_OP_MEM and w.mem.base == o.mem.base and w.mem.index == o.mem.index and \
                    w.mem.disp < o.mem.disp + 8 and o.mem.disp < w.mem.disp + w.size:
                return True
        return False

    def find_i64(self):
        """__int64 values kept in registers, beyond find_pairs' stored results (cl at /O2, 13.10 and 15.00):
          - `add lo, x; adc hi, y` (sub / sbb) whose result stays in a register pair: one __int64 temp (a ptemp),
            its operands any pair_value (a call's edx:eax, copies of it, memory, cdq, constants, another ptemp);
          - the 64-bit compare `cmp hiA, hiB; jl T / jg F (either order; jb / ja unsigned); cmp loA, loB; jb T`
            (jbe / ja / jae): one `if (A cc B) goto T`, its three blocks reached only through the chain.
        A fold is kept only when every reader of every register it drops is another kept fold (a fixpoint), so a
        half also read as an int keeps the 32-bit lifting. `__int64 s = tm() + k; while (tm() < s);` is Spore
        0094c9d0's loop. -> {k: chain} (index of the hi cmp); the ptemps go into self.pairs."""
        ins = self.ins
        blk = {k: n for n, b in enumerate(self.bl) for k in b}
        preds = collections.defaultdict(set)
        for n, ss in self.succ.items():
            for t in ss:
                preds[t].add(n)
        self.preg = {}
        self.st64 = {}
        self.ret64 = {}
        self.mul64 = {}                                # a one-operand mul / imul -> its 8-byte product
        self.push64 = {}
        items = []
        self.dvrm = self.find_dvrm()
        for _round in range(3):                       # a fold can read one found later in the scan
            for kh, ih in enumerate(ins):
                if kh in self.pair_pieces or ih.mnemonic not in ("adc", "sbb") or len(ih.operands) != 2 or \
                        ih.operands[0].type != X.X86_OP_REG:
                    continue
                if ih.operands[1].type == X.X86_OP_REG and ih.operands[0].reg == ih.operands[1].reg:
                    continue
                kl = kh - 1
                while kl >= 0 and blk.get(kl) == blk.get(kh) and ins[kl].mnemonic in ("mov", "lea", "push", "cdq") and \
                        not (ins[kl].operands and ins[kl].operands[0].type == X.X86_OP_REG and
                             ins[kl].operands[0].reg in (ih.operands[0].reg,)):
                    kl -= 1
                want = "add" if ih.mnemonic == "adc" else "sub"
                if kl < 0 or blk.get(kl) != blk.get(kh) or ins[kl].mnemonic != want or len(ins[kl].operands) != 2 or \
                        ins[kl].operands[0].type != X.X86_OP_REG:
                    continue
                il = ins[kl]
                used = []
                b = self.pair_value(kl, il.operands[1], kh, ih.operands[1], used)
                a = self.pair_value(kl, il.operands[0], kh, ih.operands[0], used)
                if a is None or b is None or a[0] == "imm":
                    continue
                if (kl, kh) in self.preg:
                    continue
                tok = self.temp("1008")
                self.preg[(kl, kh)] = tok
                items.append(dict(kind="op", op=ARITH[want], kl=kl, kh=kh, tok=tok, vals=[a, b], used=used,
                                  pieces={kl, kh}, rl=full(self.md.reg_name(il.operands[0].reg)),
                                  rh=full(self.md.reg_name(ih.operands[0].reg))))
            # constant shifts: `shld hi, lo, n; .. shl lo, n` (<<), `shrd lo, hi, n; .. shr / sar hi, n` (>> / signed)
            for k1, i1 in enumerate(ins):
                if i1.mnemonic not in ("shld", "shrd") or len(i1.operands) != 3 or i1.operands[2].type != X.X86_OP_IMM or \
                        i1.operands[0].type != X.X86_OP_REG or i1.operands[1].type != X.X86_OP_REG:
                    continue
                n_ = i1.operands[2].imm & 31
                r0, r1 = (full(self.md.reg_name(o.reg)) for o in i1.operands[:2])     # shld: hi, lo; shrd: lo, hi
                k2 = k1 + 1
                while k2 < len(ins) and blk.get(k2) == blk.get(k1) and not ins[k2].mnemonic.startswith(("j", "call")) \
                        and not ({r1} & (self.regs(ins[k2])[0] | self.regs(ins[k2])[1])):
                    k2 += 1
                if k2 >= len(ins) or blk.get(k2) != blk.get(k1):
                    continue
                i2 = ins[k2]
                want = ("shl",) if i1.mnemonic == "shld" else ("shr", "sar")
                if i2.mnemonic not in want or len(i2.operands) != 2 or i2.operands[0].type != X.X86_OP_REG or \
                        full(self.md.reg_name(i2.operands[0].reg)) != r1 or i2.operands[1].type != X.X86_OP_IMM or \
                        i2.operands[1].imm & 31 != n_:
                    continue
                if self.reach_defs.get((k1, r1)) != self.reach_defs.get((k2, r1)):
                    continue
                used = []
                if i1.mnemonic == "shld":                     # hi = r0, lo = r1; lo's new value at k2, hi's at k1
                    v = self.pair_value(k1, i1.operands[1], k1, i1.operands[0], used)
                    kl, kh, rl, rh = k2, k1, r1, r0
                else:                                         # lo = r0, hi = r1
                    v = self.pair_value(k1, i1.operands[0], k1, i1.operands[1], used)
                    kl, kh, rl, rh = k1, k2, r0, r1
                if v is None:
                    if os.environ.get("I64_DEBUG"):
                        sys.stderr.write("i64: %x %s: no 64-bit value for the input\n" % (i1.address, i1.mnemonic))
                    continue
                op = "shl" if i1.mnemonic == "shld" else i2.mnemonic
                if op == "shr" and v[0] == "sx":
                    continue                                  # (unsigned)(sign-extended) >> n: not this IL's shr
                if (kl, kh) in self.preg:
                    continue
                tok = self.temp("1008")
                self.preg[(kl, kh)] = tok
                items.append(dict(kind="op", op=op, kl=kl, kh=kh, tok=tok, vals=[v, ("imm", n_)], used=used,
                                  pieces={k1, k2}, rl=rl, rh=rh, at=max(k1, k2), shift=True))
            # bitwise pairs: `or lo, x; .. or hi, y` (and / xor), one block, the halves in either order
            for b in self.bl:
                bw = [k for k in b if ins[k].mnemonic in ("or", "and", "xor") and len(ins[k].operands) == 2 and
                      ins[k].operands[0].type == X.X86_OP_REG and ins[k].operands[0].size == 4 and
                      not (ins[k].operands[1].type == X.X86_OP_REG and ins[k].operands[1].reg == ins[k].operands[0].reg)]
                for ka in bw:
                    for kb in bw:
                        if ka == kb or ins[ka].mnemonic != ins[kb].mnemonic:
                            continue
                        lo, hi = ins[ka], ins[kb]
                        rl, rh = (full(self.md.reg_name(x.operands[0].reg)) for x in (lo, hi))
                        if rl == rh or (kb > ka and rl in self.regs(hi)[1] | self.regs(hi)[0] - {rh}) or \
                                (ka > kb and rh in self.regs(lo)[1] | self.regs(lo)[0] - {rl}):
                            continue
                        used = []
                        a = self.pair_value(ka, lo.operands[0], kb, hi.operands[0], used)
                        b_ = self.pair_value(ka, lo.operands[1], kb, hi.operands[1], used) if a is not None else None
                        if a is None or b_ is None or not ({a[0], b_[0]} & {"ptemp", "call", "mem"}):
                            continue
                        if any(v[0] == "mem" and self.written_between(min([ka, kb] + [d for d, _r in used if isinstance(d, int)]),
                                                                      max(ka, kb), v) for v in (a, b_)):
                            continue               # (two dwords side by side, one done with before the other's turn)
                        if (ka, kb) in self.preg:
                            continue
                        tok = self.temp("1008")
                        self.preg[(ka, kb)] = tok
                        items.append(dict(kind="op", op=lo.mnemonic, kl=ka, kh=kb, tok=tok, vals=[a, b_], used=used,
                                          pieces={ka, kb}, rl=rl, rh=rh, at=max(ka, kb), shift=True))
        # `add [m], lo; .. adc [m+4], hi` (sub / sbb) of a pair: `*(__int64*)m += v`
        for kh, ih in enumerate(ins):
            if kh in self.pair_pieces or ih.mnemonic not in ("adc", "sbb") or len(ih.operands) != 2 or \
                    ih.operands[0].type != X.X86_OP_MEM or os.environ.get("L2C_MEM64", "1") != "1":
                continue
            kl = kh - 1
            while kl >= 0 and blk.get(kl) == blk.get(kh) and (ins[kl].mnemonic in ("mov", "lea", "push", "pop") or
                                                              ins[kl].mnemonic.startswith(("movss", "movzx"))):
                kl -= 1
            want = "add" if ih.mnemonic == "adc" else "sub"
            if kl < 0 or blk.get(kl) != blk.get(kh) or ins[kl].mnemonic != want or len(ins[kl].operands) != 2 or \
                    not self.mem_pair(kl, ins[kl].operands[0], kh, ih.operands[0]):
                continue
            used = []
            v = self.pair_value(kl, ins[kl].operands[1], kh, ih.operands[1], used)
            if v is None or v[0] not in ("ptemp", "call", "zx", "sx"):
                continue
            items.append(dict(kind="mop", kl=kl, kh=kh, op=ARITH[want], vals=[v], used=used, pieces={kl, kh}))
        # stores of a register pair: `mov [m], lo; .. mov [m+4], hi` (either order, one block) of a ptemp
        for b in self.bl:
            st = [k for k in b if ins[k].mnemonic == "mov" and len(ins[k].operands) == 2 and
                  ins[k].operands[0].type == X.X86_OP_MEM and ins[k].operands[0].size == 4 and
                  ins[k].operands[1].type == X.X86_OP_REG]
            for ka in st:
                for kb in st:
                    if ka == kb or not self.mem_pair(ka, ins[ka].operands[0], kb, ins[kb].operands[0]):
                        continue
                    used = []
                    v = self.pair_value(ka, ins[ka].operands[1], kb, ins[kb].operands[1], used)
                    if v is None or v[0] != "ptemp":
                        continue
                    items.append(dict(kind="st", ka=ka, kb=kb, vals=[v], used=used, pieces={ka, kb}))
        # a ret of edx:eax holding one ptemp (through copies): an __int64 return
        for k, i in enumerate(ins):
            if i.mnemonic != "ret":
                continue
            used = []
            v = self.pair_regs(k, "eax", k, "edx", used)
            if v is not None and v[0] == "ptemp":
                items.append(dict(kind="ret", k=k, vals=[v], used=used, pieces={k}))
        # an __int64 pushed as one argument: `push hi; push lo` of a ptemp (_alldvrm's quotient, f(p, v / 10))
        for b in self.bl:
            for ka, kb in zip(b, b[1:]):
                if ins[ka].mnemonic != "push" or ins[kb].mnemonic != "push" or \
                        ins[ka].operands[0].type != X.X86_OP_REG or ins[kb].operands[0].type != X.X86_OP_REG:
                    continue
                v = self.pair_value(kb, ins[kb].operands[0], ka, ins[ka].operands[0], [])
                if v is not None and v[0] == "ptemp" and os.environ.get("L2C_PUSH64", "1") == "1":
                    items.append(dict(kind="push64", ka=ka, kb=kb, vals=[v], used=[], pieces={kb}))
        tgt = lambda j: j.operands[0].imm if j.operands and j.operands[0].type == X.X86_OP_IMM else None
        for n, b in enumerate(self.bl):
            if len(b) < 2 or n + 2 >= len(self.bl):
                continue
            k1, c1, j1 = b[-2], ins[b[-2]], ins[b[-1]]
            b2, b3 = self.bl[n + 1], self.bl[n + 2]
            istest = lambda c: c.mnemonic == "test" and c.operands[0].type == X.X86_OP_REG and \
                c.operands[1].type == X.X86_OP_REG and c.operands[0].reg == c.operands[1].reg
            aux = []
            if len(b2) == 2 and istest(c1) and ins[b2[0]].mnemonic == "mov" and \
                    ins[b2[0]].operands[0].type == X.X86_OP_REG and ins[b2[0]].operands[1].type == X.X86_OP_MEM and \
                    os.environ.get("L2C_TEST64", "1") == "1":
                aux = [b2[0]]                             # `test hi, hi; jl; mov lo, [m]; jg; test lo, lo; jbe`:
                b2 = b2[1:]                               # cl loads the low half between the jumps (v > 0)
            # `cmp hi, [m+4]; jb; ja; mov lo, [n]; cmp lo, [m]; jae`: a half loaded between the jumps
            early = []
            if c1.mnemonic == "cmp" and os.environ.get("L2C_LOAD64", "1") == "1":
                isld = lambda x: ins[x].mnemonic == "mov" and ins[x].operands[0].type == X.X86_OP_REG and \
                    ins[x].operands[0].size == 4 and ins[x].operands[1].type == X.X86_OP_MEM
                while len(b2) > 1 and isld(b2[0]):
                    early, b2 = early + [b2[0]], b2[1:]
                while len(b3) > 2 and isld(b3[0]):
                    early, b3 = early + [b3[0]], b3[1:]
            if (c1.mnemonic != "cmp" and not istest(c1)) or j1.mnemonic not in ("jl", "jg", "jb", "ja") or \
                    len(b2) != 1 or len(b3) != 2:
                continue
            j2, c3, j3 = ins[b2[0]], ins[b3[0]], ins[b3[1]]
            if istest(c1) != istest(c3) or (istest(c1) and os.environ.get("L2C_TEST64", "1") != "1"):
                continue
            signed = j1.mnemonic in ("jl", "jg")
            if {j1.mnemonic, j2.mnemonic} != ({"jl", "jg"} if signed else {"jb", "ja"}) or c3.mnemonic not in ("cmp", "test") or \
                    j3.mnemonic not in ("jb", "jae", "jbe", "ja") or preds[n + 1] != {n} or preds[n + 2] != {n + 1}:
                continue
            TL = tgt(j1) if j1.mnemonic in ("jl", "jb") else tgt(j2)
            TG = tgt(j1) if j1.mnemonic in ("jg", "ja") else tgt(j2)
            T3 = tgt(j3)
            F3 = ins[b3[1] + 1].address if b3[1] + 1 < len(ins) else None
            if None in (TL, TG, T3, F3):
                continue
            m3 = j3.mnemonic
            if TL != (T3 if m3 in ("jb", "jbe") else F3) or TG != (T3 if m3 in ("ja", "jae") else F3):
                continue
            used = []
            if istest(c1):                                # against 0; the halves' loads stay (other readers)
                A = self.pair_value(b3[0], c3.operands[0], k1, c1.operands[0], [])
                B = ("imm", 0)
            else:
                A = self.pair_value(b3[0], c3.operands[0], k1, c1.operands[0], used)
                B = self.pair_value(b3[0], c3.operands[1], k1, c1.operands[1], used)
            if A is None or B is None or set(early) - {d for d, _ in used}:
                continue
            cc = {"jb": "l", "jbe": "le", "ja": "g", "jae": "ge"}[m3] if signed else m3[1:]
            items.append(dict(kind="cmp", k1=k1, cc=cc, T=T3, vals=[A, B], used=used,
                              pieces={k1, b[-1], b2[0], b3[0], b3[1]}, aux=aux + early))
        for it in items:
            it["ok"] = True
        changed = True
        while changed:
            changed = False
            live = [it for it in items if it["ok"]]
            toks = {it["tok"] for it in live if it["kind"] == "op"} | \
                {d[x] for d in self.dvrm.values() for x in ("q", "r") if x in d}
            covered = lambda its: set().union(*[it["pieces"] | {d for d, _ in it["used"]} for it in its]) if its \
                else set()
            for it in live:
                bad = any(v[0] == "ptemp" and v[1] not in toks for v in it["vals"])
                if not bad:                               # the copies it reads serve only it
                    mine = it["pieces"] | {d for d, _ in it["used"]}
                    bad = any(set(x for x in self.readers((d, r)) if ins[x].mnemonic != "ret") - mine
                              for d, r in it["used"])
                if not bad and it["kind"] == "op":        # its result: read only by folds that take the ptemp
                    users = [u for u in live if ("ptemp", it["tok"]) in u["vals"]]
                    rd = (set(self.readers((it["kl"], it["rl"]))) - {it["kh"]}) | set(self.readers((it["kh"], it["rh"])))
                    rd = {x for x in rd if ins[x].mnemonic != "ret" or x in covered(users)}
                    other = rd - covered(users)
                    # other readers take the halves split back out (`lo = (int)t`, `hi = (int)(t >> 32)`: cl
                    # compiles a split to the registers, unlike a join): for a shift (refused otherwise) or a fold
                    # that has a 64-bit user
                    em = max(it["pieces"])
                    if other and (users or it.get("shift")) and all(x > em or blk.get(x) != blk.get(em)
                                                                    for x in other):
                        it["split"] = (bool(set(self.readers((it["kl"], it["rl"]))) - {it["kh"]} - covered(users)),
                                       bool(set(self.readers((it["kh"], it["rh"]))) - covered(users)))
                        bad = False
                    else:
                        it.pop("split", None)
                        bad = not users or bool(other)
                if not bad:                               # a call's edx:eax: read only by folds
                    for v in it["vals"]:
                        if v[0] == "call":
                            users = [u for u in live if v in u["vals"]]
                            rd = set(self.readers((v[1], "eax"))) | set(self.readers((v[1], "edx")))
                            rd = {x for x in rd if ins[x].mnemonic not in ("ret", "call")}
                            if rd - covered(users):
                                bad = True
                if bad:
                    if os.environ.get("I64_DEBUG"):
                        sys.stderr.write("i64: drop %s at %x\n" % (it["kind"], ins[min(it["pieces"])].address))
                    it["ok"] = False
                    changed = True
            if not changed:                               # one instruction is half of one pair: four dwords in a row
                own = {}                                  # (`or ecx, [eax]; or edx, [eax+4]; or edi, [eax+8]; ..`,
                for it in live:                           # Spore 0057ac00) are two pairs, not three
                    if any(own.setdefault(x, it) is not it for x in it["pieces"]):
                        it["ok"] = False
                        changed = True
                        break
        chains = {}
        self.split64 = {}
        for it in items:
            if it["ok"] and it.get("split"):
                self.split64[max(it["pieces"]) if it.get("shift") else it["kh"]] = (
                    it["tok"], it["kl"], it["rl"], it["kh"], it["rh"]) + it["split"]
            if not it["ok"]:
                if it["kind"] == "op":
                    self.preg.pop((it["kl"], it["kh"]), None)
                continue
            self.skip.update({d for d, _ in it["used"]})
            self.call64.update(v[1] for v in it["vals"] if v[0] == "call")
            if it["kind"] == "op" and it.get("shift"):
                self.pairs[it["at"]] = (it["op"], ("ptemp", it["tok"]), it["vals"][0], it["vals"][1])
                self.skip.update(it["pieces"])
                self.pair_pieces.update(it["pieces"])
            elif it["kind"] == "op":
                self.pairs[it["kh"]] = (it["op"], ("ptemp", it["tok"]), it["vals"][0], it["vals"][1])
                self.skip.add(it["kl"])
                self.pair_pieces.update(it["pieces"])
            elif it["kind"] == "mop":
                m64 = ("mem", it["kl"], ins[it["kl"]].operands[0])
                self.pairs[it["kh"]] = (it["op"], m64, m64, it["vals"][0])
                self.skip.add(it["kl"])
                self.pair_pieces.update(it["pieces"])
            elif it["kind"] == "ret":
                self.ret64[it["k"]] = it["vals"][0][1]
            elif it["kind"] == "push64":
                self.push64[it["ka"]] = it["vals"][0]
                self.skip.add(it["kb"])
            elif it["kind"] == "st":
                ka, kb = it["ka"], it["kb"]
                self.st64[max(ka, kb)] = (("mem", ka, ins[ka].operands[0]), it["vals"][0])
                self.skip.update(it["pieces"])
                self.pair_pieces.update(it["pieces"])
            else:
                chains[it["k1"]] = it
                self.skip.update(it["pieces"] - {it["k1"]})
        # `sub lo, x; sbb hi, y; js T; jg F; cmp lo, 0; jb T; F:` (a - b >= 0): below 0 is never so, both ways of the jg end
        # at F, and what it asks of an overflow decides nothing
        for n in range(len(self.bl) - 3):
            j1, j2, b3 = ins[self.bl[n][-1]], ins[self.bl[n + 1][0]], self.bl[n + 2]
            z = ins[b3[-2]] if len(b3) > 1 else None
            if j1.mnemonic == "js" and len(self.bl[n + 1]) == 1 and j2.mnemonic == "jg" and z is not None and \
                    ins[b3[-1]].mnemonic == "jb" and tgt(ins[b3[-1]]) == tgt(j1) and tgt(j2) == ins[self.bl[n + 3][0]].address and \
                    (z.mnemonic == "cmp" and z.operands[1].type == X.X86_OP_IMM and z.operands[1].imm == 0 or
                     z.mnemonic == "test" and z.operands[0].type == z.operands[1].type == X.X86_OP_REG and
                     z.operands[0].reg == z.operands[1].reg) and all(ins[q].mnemonic == "mov" for q in b3[:-2]) and \
                    preds[n + 1] == {n} and preds[n + 2] == {n + 1}:
                self.skip.update((self.bl[n + 1][0], b3[-1]))
        for k_, d_ in self.dvrm.items():
            self.skip.update(d_["pieces"] - {k_})
            for n_ in "AB":                               # a callee's edx:eax divided: one __int64
                if d_.get(n_) and d_[n_][0] == "call" and set(self.readers((d_[n_][1], "eax"))) <= d_["pushes"] | set(
                        self.pair_pieces):
                    self.call64.add(d_[n_][1])
                elif d_.get(n_) and d_[n_][0] == "call" and d_[n_][1] not in self.call64:
                    d_[n_] = None                         # (its halves read by themselves: put together again)
        return chains

    def wide_pair(self, k, a, b):
        """The operands of a 64-bit compare, one that is a widened 32-bit value made 64 bits as the code widens it: `cdq`
        or a high half of 0. (Two widened alike compare the same at 32 bits.)"""
        ts, kinds = [self.pair_tok(a), self.pair_tok(b)], (a[0], b[0])
        if kinds[0] == kinds[1] or not {"sx", "zx"} & set(kinds) or "imm" in kinds:
            return ts
        for n, v in enumerate((a, b)):
            if v[0] in ("sx", "zx"):
                t = self.temp("1008" if v[0] == "sx" else "2008")
                self.emit(k, "OPASSIGN", [t], [ts[n]])
                ts[n] = t.rsplit(":", 1)[0] + ":1008"
        return ts

    def pair_tok(self, v):
        if v[0] == "ptemp":
            return v[1]
        if v[0] == "imm":
            return "%d:1008" % v[1]
        if v[0] == "call":
            return "%s:1008" % self.var_written(v[1], "eax")
        k, op = v[1], v[2]
        esp, ebp = self.at[k]
        t = self.opnd(k, op, esp, ebp)
        base, ty = t.rsplit(":", 1)
        if v[0] == "mem":
            return base + ":1008"
        return base + (":1004" if v[0] == "sx" else ":2004")

    def frame_offsets(self):
        """Entry-relative offsets of the frame slots the lifted code names (`_lN` is -N)."""
        return {-int(m) for l in self.lines for m in re.findall(r"\b_l(\d+):", l)}

    def all_caller_popped(self, k, own, below=0):
        """After the call at k (own bytes of stack arguments), the first `add esp, N` before a branch or ret pops
        exactly every argument pushed since (this call's and later calls'): the callees popped none of them."""
        pend = own
        for q in range(k + 1, len(self.ins)):
            i = self.ins[q]
            m = i.mnemonic
            if m == "push":
                pend += 4
            elif m == "add" and i.op_str.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM:
                imm = i.operands[1].imm
                if imm == pend and pend > own or bool(below) and imm == pend + below:
                    return True
                # more than that: what an earlier block pushed is pending too (an argument pushed before the branch
                # that picks the call: 007106d0). Not where the frame's own locals could be in the sum
                return pend > own and 0 < imm - pend <= 0x20 and imm % 4 == 0 and not any(
                    self.ins[x].mnemonic == "sub" or self.ins[x].op_str == "ecx" for x in getattr(self, "pro", ()))
            elif m in ("ret", "jmp") or m.startswith("j") or m == "pop" or (m == "sub" and "esp" in i.op_str):
                return False
        return False

    def com_call(self, k, op, args):
        """`call [R+K]` where R is the vtable (`mov R, [B]`) of the call's first stack argument B, or R is ecx itself
        (ecx then holds the vtable, not `this`)."""
        r = full(self.md.reg_name(op.mem.base))
        if r == "ecx":
            return True
        ds = self.reach_defs.get((k, r), set())
        if len(ds) != 1 or not args:
            return False
        d = next(iter(ds))[0]
        if not isinstance(d, int):
            return False
        i = self.ins[d]
        if i.mnemonic != "mov" or i.operands[1].type != X.X86_OP_MEM or not i.operands[1].mem.base or \
                i.operands[1].mem.disp or i.operands[1].mem.index:
            return False
        b = full(self.md.reg_name(i.operands[1].mem.base))
        return args[0].rsplit(":", 1)[0] == self.var_read(d, b)

    def own_cleanup(self, k, own):
        """The first stack cleanup after the call at k, before the next call, branch or ret, pops exactly `own` bytes
        (`add esp, own`, or `pop ecx` for 4) and is not the epilogue's frame teardown."""
        pro = getattr(self, "pro", set())
        self.caller_cleans(k)
        for q in range(k + 1, len(self.ins)):
            i = self.ins[q]
            if i.mnemonic in ("call", "ret") or i.mnemonic.startswith("j"):
                return False
            if q in self.eh_ins:
                continue
            if i.mnemonic == "add" and i.op_str.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM:
                if q in pro and i.operands[1].imm <= self.frame_alloc:
                    continue
                return i.operands[1].imm == own
            if i.mnemonic == "pop" and i.op_str in ("ecx", "edx") and q not in pro:
                return own == 4
            if i.mnemonic == "push" or (i.mnemonic == "sub" and i.op_str.startswith("esp, ")):
                return False
        return False

    def pending_below(self, k, top):
        """Bytes of earlier calls' arguments still on the stack below the call at k's (a deferred cdecl cleanup):
        the esp where k's block starts (after the prologue's pushes in it) minus the top of k's outgoing area."""
        if getattr(self, "_starts", (None,))[0] is not self.bl:
            self._starts = self.bl, [b_[0] for b_ in self.bl]
        b = self.bl[bisect.bisect_right(self._starts[1], k) - 1]
        if b[0] not in self.at:
            return None
        base = self.at[b[0]][0]
        for q in b:
            if q >= k:
                break
            if q in self.pro and q in self.at:
                base = self.stack_effect(self.ins[q], *self.at[q])[0]
        return max(0, base - top)

    def cleans_before_next_call(self, k):
        """An `add esp, N` / `pop ecx` cleanup after the call at k and before the next call, branch or ret (cl may
        schedule a `mov esi, eax` in between), not the epilogue's: this call's own arguments popped by the caller.
        Unlike caller_cleans it does not look past later calls (their merged cleanup is not this call's)."""
        pro = getattr(self, "pro", set())
        self.caller_cleans(k)                       # sets self.frame_alloc (the prologue's reservation)
        for q in range(k + 1, len(self.ins)):
            i = self.ins[q]
            if i.mnemonic in ("call", "ret") or i.mnemonic.startswith("j"):
                return False
            if q in self.eh_ins or (self.eh and q in pro):
                continue                            # the EH frame's unregistration / teardown
            if q in pro and not (i.mnemonic == "add" and i.op_str.startswith("esp, ") and
                                 i.operands[1].type == X.X86_OP_IMM and i.operands[1].imm > self.frame_alloc):
                continue                            # the epilogue's own teardown (an add larger is a cleanup)
            if (i.mnemonic == "add" and i.op_str.startswith("esp, ")) or (i.mnemonic == "pop" and
                                                                          i.op_str in ("ecx", "edx")):
                return True
        return False

    def later_cdecl(self, k, op, P):
        """How many of the P pending argument bytes at the method call at k belong to a later cdecl call: a method pops
        its own arguments, so when the next cleanup (`add esp, M`, same block) pops more than was pushed since k, the
        rest was pushed before k and is not k's (`push 0; push 0x900; mov ecx, o; call [vt]; push eax; call f;
        add esp, 0xc`: f(o->m(), 0x900, 0), Spore 005cb060; also a getter whose body reads no stack argument)."""
        if op.type == X.X86_OP_IMM:
            va = op.imm & 0xFFFFFFFF
            if va == self.va or self.callee_pop(va) != 0:
                return 0
            first = next(iter(self.img.insns(va, 16)), None) if hasattr(self.img, "insns") else None
            if first is None or first.mnemonic == "ret" or not (self.no_stack_args(va) or self.callee_reads_arg(va) is False):
                return 0                               # (an empty function may have been given arguments)
        elif not self.method_call(k) or self.pop_of(k):
            return 0
        self.caller_cleans(k)                          # (sets frame_alloc)
        pro, B, calls = getattr(self, "pro", set()), 0, 0
        for q in range(k + 1, len(self.ins)):
            i = self.ins[q]
            m = i.mnemonic
            if m == "push" and q not in pro:
                B += 4
            elif m == "call":
                calls += 1
                B -= self.pop_of(q) or 0
            elif m == "add" and i.op_str.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM:
                over = i.operands[1].imm - B - (self.frame_alloc if q in pro else 0)
                return over if calls and 0 < over <= P and over % 4 == 0 else 0
            elif m.startswith("j") or m == "ret" or m == "pop" or m == "sub" and i.op_str.startswith("esp"):
                return 0
        return 0

    def both_cleaned(self, k, j, pro):
        """`push a; call [f]; ..; push b; call [g]; add esp, 8`: everything pushed for both calls is popped behind the
        second, so f popped nothing (_time64 before _localtime64, 0091ecf0)."""
        if os.environ.get("L2C_BOTHCLEAN", "1") == "0":
            return False
        n = 0
        for q in range(j - 1, -1, -1):
            i = self.ins[q]
            if q != k and (i.mnemonic == "call" or i.mnemonic.startswith("j") or i.mnemonic == "ret"):
                break
            if q not in pro and i.mnemonic in ("push", "pop", "sub", "add"):
                if i.mnemonic == "push":
                    n += 4
                elif i.mnemonic == "pop" or i.op_str.startswith("esp"):
                    return False
        else:
            q = -1
        if q >= 0 and self.ins[q].mnemonic == "call":
            return False
        for i in self.ins[j + 1:j + 5]:
            if i.mnemonic == "add" and i.op_str.startswith("esp, "):
                return n > 0 and i.operands[1].imm == n
            if i.mnemonic in ("call", "push", "pop", "ret") or i.mnemonic.startswith("j"):
                break
        return False

    def onward(self, k):
        """The instructions behind k in the order they run, through each `jmp` inside the function, up to the next
        conditional jump, ret or jump out of it (that one too)."""
        seen, q = set(), k + 1
        while q < len(self.ins) and q not in seen:
            seen.add(q)
            i = self.ins[q]
            if i.mnemonic == "jmp" and i.operands[0].type == X.X86_OP_IMM and self.index_at(i.operands[0].imm) is not None:
                q = self.index_at(i.operands[0].imm)
                continue
            yield q
            q += 1

    def index_at(self, va):
        """the index of the instruction at va, None outside the function"""
        if getattr(self, "_index_at", (None,))[0] is not self.ins:
            self._index_at = self.ins, {i.address: n for n, i in enumerate(self.ins)}
        return self._index_at[1].get(va & 0xFFFFFFFF)

    def cleaned_next(self, k):
        """Are arguments taken off right behind the call at k, with no push or call between: this call's own?"""
        for j in self.onward(k):
            i = self.ins[j]
            if i.mnemonic in ("push", "call", "ret") or i.mnemonic[0] == "j":
                return False
            if i.mnemonic == "add" and i.op_str.startswith("esp, ") or i.mnemonic == "pop" and i.op_str in ("ecx", "edx", "eax"):
                return True
        return False

    def caller_cleans(self, k):
        """Does the caller pop this call's arguments? Yes when an `add esp, N` / `pop ecx` (not the epilogue's)
        follows before the next branch or ret: cl merges the cleanup of consecutive cdecl calls
        (`push; call a; push; call b; add esp, 8`), so intervening calls do not end the search."""
        pro = getattr(self, "pro", set())
        if not hasattr(self, "frame_alloc"):       # bytes the prologue reserves (sub esp, a `push ecx` slot)
            self.frame_alloc = sum(i.operands[1].imm if i.mnemonic == "sub" else 4 for q, i in enumerate(self.ins)
                                   if q in pro and q < (self.first_flow() if hasattr(self, "first_flow") else len(self.ins))
                                   and ((i.mnemonic == "sub" and i.op_str.startswith("esp, ")) or
                                        (i.mnemonic == "push" and i.op_str in ("ecx", "eax", "edx")))) + \
                (self.chkstk[1] if getattr(self, "chkstk", None) else 0)        # (the stack probe's reservation)
        op = self.ins[k].operands[0] if self.ins[k].operands else None
        imp = op is not None and op.type == X.X86_OP_MEM and not op.mem.base and not op.mem.index
        for j in self.onward(k):
            i = self.ins[j]
            m = i.mnemonic
            if imp and m == "call":
                return self.both_cleaned(k, j, pro)   # `call [import]`: its cleanup would come before the next call
            if j in pro:
                if m == "add" and i.op_str.startswith("esp, ") and i.operands[1].imm > self.frame_alloc:
                    return True                    # the epilogue's `add esp` pops this call's arguments too
                if m == "add" and i.op_str.startswith("esp, ") and self.frame_alloc and \
                        i.operands[1].imm != self.frame_alloc and j + 1 < len(self.ins) and \
                        self.ins[j + 1].mnemonic == "add" and self.ins[j + 1].op_str == "esp, %#x" % self.frame_alloc:
                    return True                    # `add esp, 4; add esp, 0x10`: this call's cleanup, then the frame's
                continue
            if (m == "add" and i.op_str.startswith("esp, ")) or (m == "pop" and i.op_str in ("ecx", "edx", "eax")):
                return True
            if m == "ret" or m.startswith("j"):
                return False
        return False

    def bv_ctor(self, k, esp):
        """`sub esp, N; mov ecx, esp; push src; call C`: C copy-constructs a class argument passed by value in the
        outgoing area. The N bytes become one argument (src's address, the class FUN_<C>); no call is emitted."""
        i = self.ins[k]
        if not i.operands or i.operands[0].type != X.X86_OP_IMM:
            return False
        if os.environ.get("L2C_BVPOP", "1") == "1":
            pop_ = self.callee_pop(i.operands[0].imm & 0xFFFFFFFF)
            if pop_ is not None and pop_ != 4:
                return False                          # a copy constructor pops its one argument: a cdecl call
                #                                       with ecx left over from an in-place copy is none (0040ac70)
        ds = self.reach_defs.get((k, "ecx"), set())
        if len(ds) != 1:
            return False
        d = next(iter(ds))[0]
        if isinstance(d, int) and d not in self.esp_alias and os.environ.get("L2C_BVCOPY", "1") == "1" and \
                self.ins[d].mnemonic == "mov" and self.ins[d].operands[1].type == X.X86_OP_REG:
            # through a copy: `sub esp, N; mov edx, esp; push ecx; mov ecx, edx; call C` (Spore 00410dd0)
            d2 = self.one_def(d, full(self.md.reg_name(self.ins[d].operands[1].reg)))
            if isinstance(d2, int) and d2 in self.esp_alias:
                d = d2
        if not (isinstance(d, int) and d in self.esp_alias and d >= 1):
            return False
        p = None
        # /Od reloads the object's address from the slot it saved esp in (`sub esp, N; mov [ebp-x], esp; mov ecx,
        # [ebp+8]; push ecx; mov ecx, [ebp-x]; call C`: Spore 00449420): the constructor's own argument pushes
        # come between
        od_alias = d in getattr(self, "inplace_alias", ()) and os.environ.get("L2C_ODBVCTOR", "1") == "1"
        for q in range(d - 1, max(-1, d - (9 if od_alias else 5)), -1):   # cl may schedule a `lea` / `mov` between
            c = self.ins[q]
            if c.mnemonic == "sub" and c.op_str.startswith("esp, ") and c.operands[1].type == X.X86_OP_IMM:
                p = c
                break
            if od_alias and c.mnemonic == "push":
                continue
            if c.mnemonic == "push" and self.pushes_room(q) and self.pushed_object(k, q):
                p = c
                break
            if c.mnemonic in ("push", "pop", "call") or c.mnemonic.startswith("j") or "esp" in c.op_str.split(",")[0]:
                return False
        if p is None:
            return False
        n, a = self.pushed_object(k, q) if p.mnemonic == "push" else p.operands[1].imm, self.esp_alias[d]
        if esp not in self.out_args or a != esp + 4 or n % 4:
            return False
        src, _ = self.out_args.pop(esp)
        t = self.temp()
        self.lines.append("I %x OPASSIGN 0 0 | %s <- %s" % (i.address, t, src))
        self.out_args[a] = (t, n)
        self.bvctor[a] = (i.operands[0].imm & 0xFFFFFFFF, n)
        if od_alias:
            # the spilled address is an inline copy constructor's `this` calling a member's out-of-line one
            # (`S(const S& o) : b(o.b) {}` [M: probe, 15.00 /Od: sub esp, N; mov [ebp-x], esp; push src;
            # mov ecx, [ebp-x]; call B::B])
            self.bvwrap.add(a)
        return True

    def room_is_args(self, k, flow):
        """`sub esp, 8; mov [esp], eax; mov [esp+4], ecx; call f; add esp, 8`: the room is f's arguments, not the frame: its
        lowest dword is stored (or all of it: `mov edi, esp; rep movsd`), no code reads it again, and it goes with the
        call: f pops it, or the cleanup after the call takes it and what was pushed below it, or f reads that much.
        (A frame's local stored and never read is a store cl does not make.)"""
        ins = self.ins
        c = ins[flow] if flow < len(ins) else None
        if self.od_ret or c is None or c.mnemonic != "call" or ins[k].operands[1].type != X.X86_OP_IMM:
            return False
        N, down, bottom = ins[k].operands[1].imm, 0, False
        for q in range(k + 1, flow):
            i = ins[q]
            if i.mnemonic == "push" and i.op_str not in CALLEE_SAVED and "esp" not in i.op_str:
                down += 4
            elif i.op_str == "edi, esp" and i.mnemonic == "mov" and not down and any(
                    x.mnemonic == "rep movsd" for x in ins[q + 1:flow]):
                bottom = True
            elif "esp" in i.op_str or i.mnemonic in ("push", "pop"):
                m = re.match(r"\w+ ptr \[esp(?: \+ (\w+))?\](?:, (.*))?$", i.op_str)
                if not m or i.mnemonic not in ("mov", "movss", "movsd", "fstp", "fst") or "esp" in (m.group(2) or ""):
                    return False
                off = int(m.group(1) or "0", 0) - down
                if off >= N and i.mnemonic in ("fst", "fstp", "mov", "movss") and self.crt_call(flow) == N + down:
                    continue                                  # (a store above the room)
                if not 0 <= off < N:
                    return False
                bottom = bottom or off == 0
        if not bottom:
            return False
        t = c.operands[0].imm & 0xFFFFFFFF if c.operands[0].type == X.X86_OP_IMM else None
        pop = self.callee_pop(t) if t is not None else None
        if pop or t is not None and self.callee_reads(t)[0] == N + down:
            return not pop or pop == N + down
        for i in ins[flow + 1:]:
            if i.mnemonic == "add" and i.op_str.startswith("esp, "):
                return i.operands[1].type == X.X86_OP_IMM and i.operands[1].imm == N + down
            if "esp" in i.op_str or i.mnemonic in ("push", "pop", "call", "ret") or i.mnemonic[0] == "j":
                return False
        return False

    def pushed_object(self, k, q):
        """`push ecx` at q makes the room of the object the constructor called at k builds, with the arguments of an
        earlier call still on the stack above it (`push a; push b; push c; call f; push ecx; mov ecx, esp; push s; call C;
        push x; call g; add esp, 0x14`: g(x, C(s)), a C of 16 bytes: M&B 00500ad0). Its size when what g's caller takes
        off the stack and what C stores through `this` say the same, else None."""
        n = 0
        for j in range(k + 1, min(k + 16, len(self.ins) - 1)):
            i = self.ins[j]
            if i.mnemonic == "push":
                n -= 4
            elif i.mnemonic == "call":
                i = self.ins[j + 1]
                if self.pop_of(j) or i.mnemonic != "add" or not i.op_str.startswith("esp, "):
                    n = 0
                else:
                    n += i.operands[1].imm
                break
            elif i.mnemonic[0] in "jr" or "esp" in self.wr_esp(j):
                return None
        this, top = {"ecx"}, 0
        for i in self.img.insns(self.ins[k].operands[0].imm & 0xFFFFFFFF, 0x100):
            if i.mnemonic in ("ret", "int3", "jmp"):
                break
            o = i.operands
            if i.mnemonic == "mov" and o[0].type == o[1].type == X.X86_OP_REG and self.md.reg_name(o[1].reg) in this:
                this.add(self.md.reg_name(o[0].reg))
                continue
            if i.mnemonic == "mov" and (i.op_str.rsplit(", ", 1)[1] in this or i.op_str.split(", ", 1)[1] in this) and \
                    "ptr [ebp - " in i.op_str:                  # (/Od: `this` kept in the frame)
                this.add(i.op_str.split(", ", 1)[0])
                continue
            if o and o[0].type == X.X86_OP_MEM and o[0].access & capstone.CS_AC_WRITE and o[0].mem.base and \
                    not o[0].mem.index and self.md.reg_name(o[0].mem.base) in this:
                top = max(top, o[0].mem.disp + o[0].size)
            this -= {full(self.md.reg_name(x)) for x in i.regs_access()[1]}
            if i.mnemonic == "call":
                this -= {"eax", "ecx", "edx"}
        if n >= 4 and n == (top + 3) // 4 * 4:
            return n
        return 4 if 0 < top <= 4 and any(i.op_str == "ecx, esp" for i in self.ins[q + 1:q + 5]) else None

    def sub_is_frame(self, k, flow):
        """`mov eax, [esp+0Ch]; sub esp, 8; test eax, eax; jne`: the frame, though cl merged its release with the last
        call's cleanup (`add esp, 18h`; 0091ecf0, 00a35ef0): a conditional jump follows, nothing was stored at esp."""
        return os.environ.get("L2C_SUBFRAME", "1") != "0" and flow < len(self.ins) and \
            self.ins[flow].mnemonic.startswith("j") and self.ins[flow].mnemonic != "jmp" and \
            not any(i.mnemonic.startswith("fst") or i.mnemonic == "movss" for i in self.ins[k + 1:flow])

    def take_args(self, esp):
        """The call's stack arguments: the slots from esp up to where argument setup began, in address order,
        each written by a push or by a store (`fstp [esp+4]`; an 8-byte store is one argument)."""
        args, offs = [], []
        self.taken = 0                                        # (bytes of the argument area the arguments cover)
        if self.out_top is not None:
            o = esp
            while o < self.out_top:
                if o not in self.out_args and self.strict and self.dead_top is not None and o < self.dead_top and \
                        o > esp and self.stale_ok:
                    break                                 # an uncleaned call's slot: not this call's
                if o not in self.out_args:
                    raise Unsupported("an argument slot the code does not write (esp%+d)" % (o - esp))
                tok, n = self.out_args[o]
                args.append(tok)
                offs.append(o)
                o += n
                self.taken = o - esp
        # a struct passed by value (`sub esp, 12; mov eax, esp; mov [eax], ..; mov [eax+4], ..`): a run of dwords
        # stored through the esp copy, each loaded from consecutive offsets of one base, is `*(S12*)(base + off)`
        self.byval = []
        for q, o in enumerate(offs):
            if o in self.bv_block:
                self.byval.append((q, None, 0, self.bv_block.pop(o)))   # copied in by rep movsd: args[q] is the source
            if o in self.bn_block:
                self.byval.append((q, None, self.bn_block.pop(o), "bn"))   # a nested copy: args[q] is the source
            if o in self.sret_block:
                self.byval.append((q, None, self.sret_block.pop(o), "bs"))   # a call's returned struct
            if o in self.bvctor and o in self.bvwrap:
                cv, n = self.bvctor.pop(o)
                self.bvwrap.discard(o)
                self.byval.append((q, None, cv, ("bw", n)))    # wrapped: an inline copy constructor around C
            if o in self.bvctor:
                cv, n = self.bvctor.pop(o)
                self.byval.append((q, None, cv, -n))        # a class with a copy constructor (FUN_<cv>)
        if self.inplace_written:
            # /Od: an object built in the argument area by an inline constructor (`mov [ebp-x], esp`; stores through
            # its reloads): one argument of a class with that constructor (and a copy constructor, so cl builds it
            # in place instead of copying a temporary)
            w = self.inplace_written
            starts = sorted(set(a_ for a_ in self.inplace_ats if a_ in offs and
                                (a_ in w or os.environ.get("L2C_INPLACEW", "1") != "1")))
            # (a start whose slot was not written is an object built otherwise: a copy constructor's, bv_ctor)
            multi = True
            covered = set()
            if len(starts) > 1 and os.environ.get("L2C_MULTIINPLACE", "1") == "1":
                # several objects built in place for one call (`f(Vector3(a, b, c), Vector3(d, e, f))`: Spore
                # 004a0900): one argument per object, each the run of slots up to the next one's start
                for si_, a_ in enumerate(starts):
                    end_ = starts[si_ + 1] if si_ + 1 < len(starts) else None
                    q0_ = offs.index(a_)
                    run = []
                    q = q0_
                    while q < len(offs) and offs[q] in w and (end_ is None or offs[q] < end_):
                        run.append(q)
                        q += 1
                    order = [w[offs[q]][0] for q in run]
                    if not run or order != sorted(order) or \
                            any(self.out_args.get(offs[q], (0, 4))[1] != 4 for q in run) or \
                            any(w[offs[q]][1] not in ("1004", "e004", F4) for q in run):
                        raise Unsupported("an object built in the argument area of another shape")
                    sig = "".join("f" if w[offs[q]][1] != "1004" else "i" for q in run)
                    self.byval.append((q0_, None, sig, "bi"))
                    self.alias_written -= {offs[q] for q in run}
                    covered.update(offs[q] for q in run)
                if set(w) - covered:
                    raise Unsupported("an object built in the argument area of another shape")
            else:
                multi = False
            if len(starts) == 1:
                self.inplace_at = starts[0]           # (not a later object's that a copy constructor built)
            if not multi:
              q0 = offs.index(self.inplace_at) if self.inplace_at in offs else None
              run = []
              q = q0
              while q is not None and q < len(offs) and offs[q] in w:
                  run.append(q)
                  q += 1
              order = [w[offs[q]][0] for q in run]
              if q0 is None or len(run) != len(w) or order != sorted(order) or \
                      any(self.out_args.get(offs[q], (0, 4))[1] != 4 for q in run) or \
                      any(w[offs[q]][1] not in ("1004", "e004", F4) for q in run):
                  raise Unsupported("an object built in the argument area of another shape")
              sig = "".join("f" if w[offs[q]][1] != "1004" else "i" for q in run)
              self.byval.append((q0, None, sig, "bi"))
              self.alias_written -= {offs[q] for q in run}
            self.inplace_written, self.slot_esp, self.inplace_at = {}, {}, None
            self.inplace_ats = []
        i = 0
        starts_ = set(self.esp_alias.values())                # (each copy of esp begins another object)
        while i < len(args):
            j = i
            while j < len(args) and offs[j] in self.alias_written and args[j].endswith(":1004") and \
                    (j == i or offs[j] not in starts_):
                j += 1
            if j - i >= 2:
                src = [self.load_src.get(args[q].rsplit(":", 1)[0]) for q in range(i, j)]
                if all(src) and len({b for b, _ in src}) == 1 and \
                        all(src[q][1] == src[0][1] + 4 * q for q in range(len(src))) and \
                        not self.source_changed(args[i:j], src[0], 4 * (j - i)):
                    self.byval.append((i, src[0][0], src[0][1], 4 * (j - i)))
                    i = j
                    continue
            if os.environ.get("L2C_BVBUILD", "1") == "1" and not self.od_ret:
                # an object built in the argument area from any values (`sub esp, 8; mov eax, esp; mov [eax], x;
                # mov [eax+4], y`): a class with an inline constructor (its members pushed one by one otherwise)
                j = i
                while j < len(args) and offs[j] in self.alias_written and args[j].rsplit(":", 1)[-1] in (
                        "1004", "e004", F4):
                    j += 1
                if j > i and not any(q_ <= j - 1 and q_ >= i for q_, *_x in self.byval):
                    small = [self.narrow_out.get(offs[q]) if args[q].endswith(":1004") else None for q in range(i, j)]
                    self.byval.append((i, None, "".join({"2001": "c", "2002": "h"}.get(w_, "i" if args[q].endswith(
                        ":1004") else "f") for q, w_ in zip(range(i, j), small)), "bi"))
                    for q, w_ in zip(range(i, j), small):       # (`push ecx; mov eax, esp; mov byte [eax], 1`: a class of
                        if w_:                                  # one bool; the other three bytes are nobody's)
                            args[q] = args[q][:-4] + w_
            i = max(j, i + 1)
        if any(not isinstance(n, tuple) and n not in ("bi", "bn", "bs") and n > 0 for *_r, n in self.byval):
            for i, b, disp, n in reversed([x for x in self.byval if not isinstance(x[3], tuple) and
                                           x[3] not in ("bi", "bn", "bs") and x[3] > 0 and
                                           x[1] is not None]):
                t = self.temp()
                if b[0] == "&":                       # a struct parameter passed on, a local one
                    if b == "&l":
                        self.aggregates.add((disp, n))
                    self.lines.append("I 0 OPASSIGN 0 0 | %s <- _%s%d:1004 ; s0=&" % (t, b[1], abs(disp)))
                else:
                    self.lines.append("I 0 add 0 0 | %s <- %s:1004 %d:1004" % (t, b, disp))
                args[i:i + n // 4] = [t]
            gone = [(x[0], x[3] // 4 - 1) for x in self.byval if not isinstance(x[3], (tuple, str)) and x[3] > 0 and
                    x[1] is not None]
            self.byval = [(x[0] - sum(c for i_, c in gone if i_ < x[0]),) + tuple(x[1:]) for x in self.byval]
        self.alias_written = set()
        self.inplace_written, self.slot_esp, self.inplace_at = {}, {}, None
        self.inplace_ats = []
        self.out_args, self.out_top = {}, None
        self.kept_out, self.kept_by = set(), None
        return args

    def source_changed(self, toks, src, n):
        """Is the object the dwords toks were loaded from (src: base and offset, n bytes) stored to after a load? (`T t =
        *p; *p = *q; f(t);`: the registers hold the old value, and p no longer points at it: Spore 008d4320)"""
        base, disp = src
        new = {" | %s <- " % t for t in toks}
        at = next((q for q, l in enumerate(self.lines) if any(x in l for x in new)), None)
        if at is None:
            return False
        for l in self.lines[at:]:
            d = l.partition(" | ")[2].partition(" <- ")[0]
            g = re.match(r"\[(\w+):1004(?:([+-]\d+))?\]:", d) if base[0] != "&" else re.match(r"_%s(\d+):" % base[1], d)
            if g:
                o = int(g.group(2) or 0) if base[0] != "&" else int(g.group(1)) * (-1 if base[1] == "l" else 1)
                if (base[0] == "&" or g.group(1) == base) and disp <= o < disp + n:
                    return True
        return False

    def written_before(self, k):
        """Registers written by some instruction before index k (in address order: a conservative 'maybe')."""
        out = set()
        for j in range(k):
            out |= self.acc[j][1]
        return out

    def od_tail(self, d, k):
        """/Od: `return e;` evaluates e into eax and leaves; so a definition of eax at d is a return value only when
        nothing but jumps and the epilogue lie between it and the ret at k. Anything else is a leftover (Spore 00537d90:
        `mov eax, [this]; ..; mov [eax+0x44], 0; ret` returns nothing)."""
        q, n = d, 0
        while q + 1 != k and n < 100:
            q, n = q + 1, n + 1
            if q >= len(self.ins):
                return False
            i = self.ins[q]
            if i.mnemonic == "jmp" and os.environ.get("L2C_ODTAILJMP", "1") == "1" and i.operands and \
                    i.operands[0].type == X.X86_OP_IMM:
                # to the shared epilogue, past another arm (`mov eax, [t]; jmp E; <else arm>; E: mov esp, ebp`: 007fa180)
                t = next((j for j, x in enumerate(self.ins) if x.address == i.operands[0].imm), None)
                if t is None or t <= q:
                    return False
                if t == k:
                    return True
                q = t - 1
                continue
            if i.mnemonic in ("jmp", "leave", "pop", "nop") or q in getattr(self, "pro", ()):
                continue
            if i.mnemonic == "mov" and i.op_str == "esp, ebp":
                continue
            if i.mnemonic.startswith("j") and not i.mnemonic == "jmp":
                return False
            return False
        return True

    def used_after(self, d, k=None, reg=None):
        """Is the value defined at d (insn index, reg) read anywhere? With k/reg: is reg's value at k defined
        inside the function (not the caller's leftover eax)?"""
        if d is None:
            # eax at a ret is the return value when some instruction of the function wrote it, except a call's
            # clobber: `call f; ret` leaves f's result there, which a void source does too (0056b620, 00c8c950)
            defs = self.reach_defs.get((k, reg), set())
            def arg_only(j):                 # `mov eax, x; push eax`: loaded to be pushed as an argument
                nx = self.ins[j + 1] if j + 1 < len(self.ins) else None
                return nx is not None and nx.mnemonic == "push" and nx.op_str == reg
            def zero_for_stores(j):          # EH units: `xor eax, eax` that zeroes fields (`mov [esi+4], eax`)
                i = self.ins[j]
                if not self.eh or i.mnemonic != "xor" or i.op_str != "%s, %s" % (reg, reg):
                    return False
                return any(u.mnemonic == "mov" and u.operands[0].type == X.X86_OP_MEM and
                           u.op_str.endswith(", " + reg) for u in self.ins[j + 1:j + 8])
            def converted(j):                # `call _ftol` whose result no instruction reads: made to be returned
                i = self.ins[j]
                return i.mnemonic == "call" and i.operands[0].type == X.X86_OP_IMM and self.is_ftol(i.operands[0].imm & 0xFFFFFFFF) and \
                    not self.crt_math(i.operands[0].imm & 0xFFFFFFFF) and not any(r == "eax" and self.ins[q].mnemonic != "ret" and any(x[0] == j for x in ds)
                            for (q, r), ds in self.reach_defs.items())
            if reg == "eax" and any(x[0] not in ("entry", "undef") and converted(x[0]) for x in defs):
                return True
            # `fnstsw ax` / `lahf`: a float compare's status word, never a return value (M&B 0048e5d0)
            return any(x[0] not in ("entry", "undef") and self.ins[x[0]].mnemonic not in ("call", "fnstsw", "lahf")
                       and not arg_only(x[0]) and not (self.od_ret and reg == "eax" and not self.od_tail(x[0], k))
                       and not zero_for_stores(x[0]) and x[0] not in self.pair_pieces for x in defs)   # (folded
            #                                                         into an __int64 store: not a return value)
        if self.__dict__.get("_read_of") is not self.reach:
            self._read_of, self._read_roots = self.reach, {(self.find(v), rr) for (_k, rr), v in self.reach.items()}
        return (self.find(d), d[1]) in self._read_roots

    def pushed_ecx(self, k, flow):
        """`push ebx; push ecx; xor bl, bl; call F; add esp, 4; ..; pop ebx; ret`: the first call's cdecl argument, as no
        epilogue gives the four bytes back (Spore 00f25490)."""
        ins = self.ins
        if flow + 1 >= len(ins) or ins[flow].mnemonic != "call" or ins[flow + 1].mnemonic != "add" or \
                ins[flow + 1].op_str != "esp, 4" or any(i.mnemonic == "sub" and i.op_str.startswith("esp") for i in ins[:flow]) or \
                sum(i.mnemonic == "push" and i.op_str in ("ecx", "eax", "edx") for i in ins[:flow]) != 1 or \
                any("esp" in i.op_str for i in ins[:flow]):
            return False
        for r, i in enumerate(ins):
            if i.mnemonic != "ret":
                continue
            q = r - 1
            while q > flow + 1 and ins[q].mnemonic in ("pop", "mov", "xor") and ins[q].op_str != "ecx":
                q -= 1
            if q <= flow + 1 or ins[q].mnemonic == "pop" or ins[q].mnemonic == "add" and ins[q].op_str.startswith("esp"):
                return False
        return True

    def entry_room(self, k):
        """`push ecx; fld [esp+8]; fstp [esp]; call f; add esp, 4` at the entry: is the push the room of a call's argument,
        not a local's slot? The walk follows the dword down to the calls below which it lies. It is an argument when a
        callee takes it: its `ret N` pops that far, or its code reads that far. Else, when the function stores it before
        the call, never reads it nor takes its address, and the cleanup right after the call gives it back: a local is
        not only written (but for what an exception handler reads)."""
        if self.od_ret or not hasattr(self.img, "insns"):
            return False
        ins, at, stored, called, q, n = self.ins, 0, False, False, k + 1, 0      # at: where the dword is, from esp
        fr = None                                                                # .. and from ebp
        if any(i.op_str == "ebp, esp" and i.mnemonic == "mov" for i in ins[:k]):
            fr = 0
            for i in reversed(ins[:k + 1]):
                if i.op_str == "ebp, esp":
                    break
                fr -= 4 if i.mnemonic == "push" else i.operands[1].imm if i.mnemonic == "sub" and i.op_str.startswith("esp, ") else 0
        where = {i.address: j for j, i in enumerate(ins)}
        while q < len(ins) and n < 200:
            i, m, o = ins[q], ins[q].mnemonic, ins[q].operands
            n, q = n + 1, q + 1
            for j, x in enumerate(o):
                b = self.md.reg_name(x.mem.base) if x.type == X.X86_OP_MEM and x.mem.base else None
                off = x.mem.disp - at if b == "esp" else x.mem.disp - fr if b == "ebp" and fr is not None else None
                if off is None or (off or m == "lea") and (off >= 4 or off + x.size <= 0) and not x.mem.index:
                    continue
                if m == "lea" and off or x.mem.index and off > 0:
                    continue
                if j or m not in ("mov", "fstp", "fst", "movss", "movsd", "movlps", "movq", "movlpd", "movsd"):
                    return False                           # read, or its address taken: a local
                stored, called = True, False
            if m in ("push", "pop") or m[0] == "j":
                called = False
            if m == "push":
                at += 4
            elif m == "pop":
                if at == 0:
                    return False
                at -= 4
            elif m in ("add", "sub") and i.op_str.startswith("esp, ") and o[1].type == X.X86_OP_IMM:
                if m == "add" and o[1].imm > at:
                    return called and stored and not self.eh
                at += o[1].imm * (1 if m == "sub" else -1)
            elif m == "call":
                t = o[0].imm & 0xFFFFFFFF if o[0].type == X.X86_OP_IMM else None
                pop = self.pop_of(q - 1)
                if pop:
                    if pop > at:
                        return True
                    at -= pop
                elif t is not None and self.callee_reads(t)[0] > at:
                    return True
                called = True
            elif m == "ret" or m == "jmp" and (o[0].type != X.X86_OP_IMM or (o[0].imm & 0xFFFFFFFF) not in where):
                return False
            elif m == "jmp":
                q = where[o[0].imm & 0xFFFFFFFF]
            elif m in ("mov", "lea", "and") and i.op_str.startswith("esp,") or m == "leave" or i.op_str.endswith(", esp"):
                return False
        return False

    def first_args(self, out):
        """Of the frame setup `out`, what is room for arguments of a call before the first branch: the callee reads or
        pops those bytes (`sub esp, 0xc; fstp [esp+8]; ..; call f; add esp, 0xc; ret`: Spore 00624a40; `push ecx; mov
        ecx, [m]; fstp [esp]; push eax; call f`: 00a03e80; `sub esp, 0x1c; mov ecx, esp; push p; call ctor; push b; push
        a; call f`, an object by value: 00e2d430)."""
        if self.od_ret:
            return set()
        room, st = set(), []                                    # st: [who made it, bytes, dwords of it written]
        for k, i in enumerate(self.ins):
            m = i.mnemonic
            if m[0] == "j" or m == "ret" or k in self.eh_ins and i.op_str.startswith("esp"):
                break
            if m == "push":
                st.append([k, 4, set()])
            elif m == "sub" and i.op_str.startswith("esp, "):
                if i.operands[1].type != X.X86_OP_IMM:
                    break
                st.append([k, i.operands[1].imm, set()])
            elif m == "call" or m == "add" and i.op_str.startswith("esp, "):
                if self.chkstk and k == self.chkstk[0]:
                    break
                n = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == X.X86_OP_IMM else None
                if m == "add":
                    if i.operands[1].type != X.X86_OP_IMM:
                        break
                    p = i.operands[1].imm
                elif n is None:
                    break
                else:
                    p = self.callee_pop(n)
                    rd, sure = self.callee_reads(n)
                    seen, rd = rd, max(self._callee_named.get(n, rd if sure else 0), p or 0)
                    at, got, back = 0, set(), 0                   # back: what the caller takes off after a cdecl call
                    for x in self.ins[k + 1:k + 12] if p == 0 else ():
                        if x.mnemonic in ("push", "pop", "call", "ret") or x.mnemonic[0] == "j":
                            break
                        if x.mnemonic == "add" and x.op_str.startswith("esp, ") and x.operands[1].type == X.X86_OP_IMM:
                            back = x.operands[1].imm
                            break
                    if seen <= back:                              # (seen on the ways that could be followed: it reads them)
                        rd = max(rd, seen)
                    for q, N, w in reversed(st):
                        if at >= rd or q in out and self.ins[q].mnemonic == "push" and self.ins[q].op_str in CALLEE_SAVED:
                            break
                        if q in out:
                            if not (at + N <= max(rd, back) or N <= 16 and w >= set(range(0, N, 4))):
                                break
                            got.add(q)
                        at += N
                    if at >= rd:
                        room |= got
                    if p is None:
                        break
                while p and st:
                    c = min(p, st[-1][1])
                    p -= c
                    st[-1][1] -= c
                    st[-1][2] = {x - c for x in st[-1][2] if x >= c}
                    if not st[-1][1]:
                        st.pop()
                if p:
                    break
            elif i.operands and i.operands[0].type == X.X86_OP_REG and self.md.reg_name(i.operands[0].reg) == "esp" and \
                    m != "and" or m in ("pop", "pushal", "leave"):
                break
            elif i.operands and i.operands[0].type == X.X86_OP_MEM and i.operands[0].mem.base and st and \
                    self.md.reg_name(i.operands[0].mem.base) == "esp" and not i.operands[0].mem.index and m[0] in "mf":
                x = i.operands[0].mem.disp
                st[-1][2] |= {x + q for q in range(0, i.operands[0].size, 4) if x + q < st[-1][1]}
        return room

    def prologue(self):
        """Indices of the frame setup and the callee-saved pushes / pops around it (they leave no tuples)."""
        out = set()
        # the frame setup: everything before the first call or branch that only saves registers or makes room.
        # cl interleaves the callee-saved pushes with the body (`push ebx; push esi; mov esi, [ebp+8]; ...; push
        # edi`), and an aligned frame has `and esp, -8` (M&B 00403b40), so the setup is not one leading run.
        ck = self.chkstk[0] if self.chkstk else -1      # the stack probe is frame setup, not the first call
        if self.chkstk:
            out |= {self.chkstk[2], ck}
        first_flow = next((k for k, i in enumerate(self.ins) if (i.mnemonic == "call" and k != ck) or i.mnemonic.startswith("j")
                           or i.mnemonic == "ret"), len(self.ins))
        ends = [k for k, i in enumerate(self.ins) if i.mnemonic == "ret" or not self.od_ret and self.is_tailjmp(i) and
                i.operands[0].type != X.X86_OP_IMM]            # (`pop edi; add esp, 0x40; jmp eax`: a virtual call)
        restored = set()                            # registers an epilogue pops before a ret
        for k, i in enumerate(self.ins):
            if k in ends:
                j = k - 1
                while j >= 0 and (self.ins[j].mnemonic in ("pop", "add", "mov", "leave", "popfd") or j in self.eh_ins):
                    if self.ins[j].mnemonic == "pop":
                        restored.add(self.ins[j].op_str)
                    elif self.ins[j].mnemonic == "leave":       # mov esp, ebp; pop ebp
                        restored.add("ebp")
                    j -= 1
        out |= self.eh_ins
        if self.prolog:                             # (written out: these are the frame, whatever the epilogue does)
            made = set(self.prolog["made"])
            out |= {k for k, i in enumerate(self.ins) if i.address in made}
        # `add esp, N` in an epilogue (before a ret, among the pops): a `sub esp, N` before the first call or branch
        # is the frame, wherever cl scheduled it (`mov ecx, [ecx]; sub esp, 0x200`: M&B 0049ccc0)
        frame_adds = set()
        for k, i in enumerate(self.ins):
            if k in ends:
                j = k - 1
                while j >= 0 and self.ins[j].mnemonic in ("pop", "add", "mov", "leave", "popfd"):
                    if self.ins[j].mnemonic == "add" and self.ins[j].op_str.startswith("esp, "):
                        frame_adds.add(self.ins[j].op_str[5:])
                        o_ = self.ins[j].operands[1]
                        if self.eh and o_.type == X.X86_OP_IMM and o_.imm > 0xc and \
                                os.environ.get("L2C_EHFRAMEADD", "1") == "1":
                            # an EH frame's epilogue pops its 12-byte registration with the frame (`add esp, 0x18`
                            # after `sub esp, 0xc`: Spore 00a681e0)
                            frame_adds.add(hex(o_.imm - 0xc))
                    j -= 1
        lead, aligned, again = True, False, False      # again: ebp is saved, or a value of its own, past `and esp`
        saved, written = set(), set()
        for k, i in enumerate(self.ins[:first_flow]):
            m, o = i.mnemonic, i.op_str
            if k in self.eh_ins:
                continue
            if m == "push" and o in CALLEE_SAVED and o in restored and (
                    (o not in saved and o not in written) or (o == "ebp" and aligned and not again)):   # an aligned frame saves
                #                                                                         ebp again after `and esp`
                again = again or o == "ebp" and aligned
                saved.add(o)
                out.add(k)                          # saved here (once, before any write), restored before the ret
                continue
            if m == "push" and o in CALLEE_SAVED and o not in saved and o not in written:
                # restored past a call in the epilogue (`pop esi; test ecx, ecx; je L; call edx; L: add esp, N;
                # ret`: Spore 00f93790): the first pop of it, before any ret, that nothing between reads as an argument
                later = [q for q in range(k + 1, len(self.ins))
                         if self.ins[q].mnemonic == "pop" and self.ins[q].op_str == o and not self.pops_other(k, q) and not self.pops_near(k, q)]
                if later and not any(self.ins[q].mnemonic == "ret" for q in range(k + 1, later[0])) and \
                        not self.consumed(k, later[0]):
                    saved.add(o)
                    out.add(k)
                    out.add(later[0])
                    continue
            if i.operands and i.operands[0].type == X.X86_OP_REG and m not in ("push", "cmp", "test"):
                written.add(full(self.md.reg_name(i.operands[0].reg)))
                again = again or aligned and full(self.md.reg_name(i.operands[0].reg)) == "ebp"
            q = self.popped_back(k, first_flow) if m == "push" and o in GPR and k not in out else None
            if q:
                lead = False
                out |= {k, q}
            elif m == "push" and o == "ecx" and not lead and self.room_ecx(k) and not self.entry_room(k):
                out.add(k)
            elif m == "push" and o == "ecx" and lead and k + 2 < len(self.ins) and \
                    any(self.ins[q].mnemonic == "sub" and self.ins[q].op_str.startswith("esp, ") for q in out) and \
                    self.ins[k + 1].mnemonic == "fld" and self.ins[k + 2].mnemonic == "fstp" and \
                    self.ins[k + 2].op_str == "dword ptr [esp]":
                lead = False                        # the frame is already made: `sub esp, 0x80; push ecx; fld [ebp+0x10];
                #                                     fstp [esp]` is the first call's float argument (Spore 004bef40)
            elif m == "push" and o == "ecx" and lead and self.entry_room(k):
                lead = False                        # `push ecx; fld [esp+8]; fstp [esp]; call f; add esp, 4; ret`
            elif m == "push" and o == "ecx" and lead and self.entry_ecx_arg(k):
                lead = False                        # `push ecx; xor bl, bl; call f; add esp, 4`, no other room made or
                #                                     given back: f(this) of a method without arguments (Spore 00f25490)
            elif m == "push" and o in ("ecx", "eax", "edx") and lead and not (
                    o != "ecx" and k + 1 < len(self.ins) and self.ins[k + 1].mnemonic == "call" and
                    os.environ.get("L2C_ENTRYARG", "1") == "1") and not (o == "ecx" and self.pushed_this(k)) and not (
                    self.od_ret and any(self.ins[q].mnemonic == "fstp" or self.ins[q].mnemonic == "movss"
                                        for q in range(k + 1, min(k + 3, len(self.ins)))
                                        if self.ins[q].op_str.startswith("dword ptr [esp]")) and
                    os.environ.get("L2C_ODPUSHF", "1") == "1") and not (
                    o == "ecx" and any(self.ins[q].mnemonic == "sub" and self.ins[q].op_str.startswith("esp, ")
                                       for q in range(k)) and k + 2 < len(self.ins) and
                    any(self.ins[q].mnemonic in ("fstp", "movss") and self.ins[q].op_str.startswith("dword ptr [esp]")
                        for q in (k + 1, k + 2)) and os.environ.get("L2C_FSTPUSH", "1") == "1") and not (
                    o == "ecx" and os.environ.get("L2C_FSTPUSH", "1") == "1" and self.pushed_ecx(k, first_flow)):
                # (/Od: `push ecx; fld x; fstp [esp]` is a float argument, also right after the frame's `sub esp`:
                # Spore 004bef40)
                # `push ecx` at entry: a local slot reserved, not an argument. (`push eax; call f` at the entry is
                # f's argument, eax a register parameter of a custom convention: Spore 008e2580)
                out.add(k)
            elif m == "mov" and o == "ebp, esp" or k == 1 and self.bias or m == "lea" and self.biased(i):
                out.add(k)
            elif m == "sub" and o.startswith("esp, ") and (lead or any(
                    self.ins[q].mnemonic == "push" for q in range(k + 1, first_flow)) or o[5:] in frame_adds or
                    self.sub_is_frame(k, first_flow)) and not (not lead and self.room_is_args(k, first_flow)) and \
                    not ((not lead or any(self.ins[q].mnemonic == "sub" and self.ins[q].op_str.startswith("esp, ") for q in out)) and
                         k + 1 < len(self.ins) and self.ins[k + 1].mnemonic == "mov" and
                         self.ins[k + 1].op_str.endswith(", esp") and os.environ.get("L2C_ARGROOM", "1") == "1") and \
                    not (not lead and o == "esp, 8" and k + 1 < len(self.ins) and self.ins[k + 1].mnemonic == "fstp" and
                         self.ins[k + 1].op_str == "qword ptr [esp]"):
                # (nor `fld [eax]; ..; sub esp, 8; fstp qword [esp]`: a double argument, 00694fc0)
                # (not when esp is copied right after: `sub esp, 0x24; mov [ebp-0x38], esp` / `mov ecx, esp` is
                # room for an object built in the argument area, Spore 0043ffa0; also right behind the frame's own
                # `sub esp`, 0056a3f0)
                out.add(k)                          # also a late one: pushes follow before the first call, so
                #                                     the room is the frame (a local passed by address), not arguments
            elif m == "and" and o.startswith("esp, "):
                aligned = True
                out.add(k)                          # an aligned frame: offsets stay relative to the aligned esp
            else:
                lead = False
        out -= self.first_args(out)
        # a shrink-wrapped save: cl pushes a callee-saved register only on the path that needs it (`jp L; ...;
        # ret; L: push esi`). A push past the first branch of a register still holding the caller's value, popped
        # before a ret, is a save, not an argument
        # The pop need not be in the run before the ret: when the epilogue calls an inlined destructor first, cl pops
        # the registers only the body used before that call (`pop edi; mov [esp+N], -1; pop ebx; ...; call;
        # pop esi; pop ebp; ret`: Spore 0068f0b0); such a pop goes with its push
        for k in range(first_flow, len(self.ins)):
            i = self.ins[k]
            if i.mnemonic == "push" and i.op_str in CALLEE_SAVED and i.op_str not in saved:
                ds = self.reach_defs.get((k, i.op_str), set())
                if not (ds and all(d[0] == "entry" for d in ds)):
                    continue
                if i.op_str in restored:
                    out.add(k)
                    continue
                later = [q for q in range(k + 1, len(self.ins))
                         if self.ins[q].mnemonic == "pop" and self.ins[q].op_str == i.op_str and not self.pops_other(k, q) and not self.pops_near(k, q)]
                if later and not any(self.ins[q].mnemonic == "ret" for q in range(k + 1, later[0])) and \
                        not self.consumed(k, later[0]):
                    out.add(k)
                    out.add(later[0])
        # the `push ecx` slots the entry reserved come back as `pop ecx` in an esp frame's epilogue (not a cleanup)
        nslots = sum(1 for q in out if q < first_flow and self.ins[q].mnemonic == "push" and
                     self.ins[q].op_str in ("ecx", "eax", "edx"))
        ebpf = any(self.ins[q].op_str == "ebp, esp" or self.biased(self.ins[q]) for q in out)
        # an aligned frame that keeps its arguments' address in ebx (cl 14.00 on, 16-byte vectors): `push ebx; mov ebx,
        # esp; sub esp, 8; and esp, -16; add esp, 4; push ebp; mov ebp, [ebx+4]; mov [esp+4], ebp` (the return address
        # copied for a debugger's stack walk); `mov ebp, esp` .. `mov esp, ebp; pop ebp; mov esp, ebx; pop ebx; ret`
        ebxf = [i.op_str for i in self.ins[:2]] == ["ebx", "ebx, esp"]
        if ebxf:
            c = next((q for q in range(2, min(first_flow, 14)) if self.ins[q].op_str == "ebp, dword ptr [ebx + 4]"), None)
            if c and self.ins[c + 1].op_str == "dword ptr [esp + 4], ebp":
                out |= {c, c + 1}
        for k in ends:
            j = k - 1
            movesp = added = False
            slots = nslots
            while j >= 0 and slots and self.ins[j].mnemonic == "pop" and self.ins[j].op_str in ("ecx", "eax", "edx") \
                    and not ebpf:
                out.add(j)                          # `pop edi; pop esi; pop ecx; ret`: the slot (Spore 00c8f470)
                slots -= 1
                j -= 1
            while j >= 0 and (j in self.eh_ins or self.bias and self.unbias(j) or (self.ins[j].mnemonic == "pop" and self.ins[j].op_str in CALLEE_SAVED) or
                              self.ins[j].op_str in ("esp, ebp",) or ebxf and self.ins[j].op_str == "esp, ebx" or self.ins[j].mnemonic == "leave" or
                              (self.ins[j].mnemonic == "add" and self.ins[j].op_str.startswith("esp, "))):
                if self.bias and self.unbias(j):
                    out.add(j)
                    j -= 1
                    continue
                if self.ins[j].mnemonic == "add" and j not in self.eh_ins and (movesp or added):
                    break                           # `add esp, N; mov esp, ebp` (/Od) and `add esp, N; pop edi; ..;
                    #                                 add esp, M; ret`: the frame has one teardown, the earlier add
                    #                                 is a call's cleanup (Spore 00656b80)
                movesp = movesp or self.ins[j].op_str == "esp, ebp" or self.ins[j].mnemonic == "leave"
                added = added or (self.ins[j].mnemonic == "add" and j not in self.eh_ins)
                out.add(j)
                j -= 1
        return out

    @staticmethod
    def given_back(ins, k):
        """Does a pop before the next call or jump give the register pushed at k its value back?"""
        n = 4
        for i in ins[k + 1:]:
            n += {"push": 4, "pop": -4}.get(i.mnemonic, 0)
            if n == 0 or i.op_str.startswith("esp") or i.mnemonic[0] == "j" or i.mnemonic in ("call", "ret"):
                return n == 0 and i.op_str == ins[k].op_str
        return False

    def popped_back(self, k, end):
        """The pop before `end` that gives the register pushed at k its value back, which nobody reads after it (`push
        eax; push ebx; ..; cpuid; ..; pop ebx; pop eax` around inline assembly: Spore 006b80e0); None."""
        n = 4
        for q in range(k + 1, end):
            i = self.ins[q]
            n += {"push": 4, "pop": -4}.get(i.mnemonic, 0)
            if n == 0 or i.op_str.startswith("esp"):
                return q if n == 0 and i.op_str == self.ins[k].op_str and all(
                    self.ins[x].mnemonic == "ret" for x in self.readers((q, i.op_str))) else None
        return None

    def unbias(self, j):
        """the end of a frame_bias frame: `add ebp, N`, or `lea esp, [ebp - M]` in front of the pops"""
        i = self.ins[j]
        return i.mnemonic == "add" and i.op_str in ("ebp, %d" % self.bias, "ebp, %s" % hex(self.bias)) or \
            i.mnemonic == "lea" and i.op_str.startswith("esp, [ebp - ")

    def pops_saved(self, q):
        """Is q a pop that gives a register its caller's value back (no `push 3; pop eax`, a constant by way of the stack)?"""
        if self.ins[q].mnemonic != "pop":
            return False
        deep = 0
        for i in reversed(self.ins[max(0, q - 12):q]):
            if i.mnemonic == "push" and not deep:
                return i.op_str == self.ins[q].op_str
            if i.mnemonic in ("call", "ret", "leave") or i.mnemonic[0] == "j" or i.op_str.startswith("esp"):
                break
            deep += (i.mnemonic == "pop") - (i.mnemonic == "push")
        return True

    def pops_other(self, k, q):
        """Does the pop at q take a later push than the one at k (`push esi; push 6; ..; pop esi`: esi = 6)? Only told
        where no call or branch stands between them."""
        deep = 0
        for i in self.ins[k + 1:q]:
            if i.mnemonic == "call" or i.mnemonic[0] == "j":
                return False
            deep += (i.mnemonic == "push") - (i.mnemonic == "pop")
        return deep > 0

    def pops_near(self, k, q):
        """The same told from the pop's side: the push it takes stands above it with no call or branch between, and is
        not the one at k (`push ebx; ..; push 0x64; cdq; pop ebx; idiv ebx`)."""
        deep = 0
        for j in range(q - 1, k, -1):
            m = self.ins[j].mnemonic
            if m == "call" or m[0] == "j" or m == "ret" or self.ins[j].op_str.startswith("esp"):
                return False
            deep += (m == "pop") - (m == "push")
            if deep < 0:
                return True
        return False

    def consumed(self, k, q):
        """Does code between the push at k and the pop at q take the pushed dword off the stack: a cdecl call's
        `add esp, N` (or pops) reaching below it (the push was an argument, the later pop an unrelated one)?"""
        depth = 4                                    # bytes on the stack from the push at k up
        for j in range(k + 1, q):
            i = self.ins[j]
            if i.mnemonic == "push":
                depth += 4
            elif i.mnemonic == "pop":
                depth -= 4
            elif i.mnemonic in ("add", "sub") and i.op_str.startswith("esp, ") and i.operands[1].type == X.X86_OP_IMM:
                depth += i.operands[1].imm if i.mnemonic == "sub" else -i.operands[1].imm
            if depth <= 0:
                return True
        return False

    def frame_ebp(self, k):
        """Is the ebp the instruction at k reads the frame's? Not where another write than the setup reaches it (`push ebp;
        mov ebp, esp; and esp, -8; ..; push ebp; mov ebp, ecx`: an aligned frame saves ebp again and uses it as any
        register; a `pop ebp` gives the frame's back)."""
        ds = self.reach_defs.get((k, "ebp"), ())
        own = [d for d in ds if isinstance(d[0], int) and self.ins[d[0]].mnemonic != "pop" and
               self.ins[d[0]].op_str != "ebp, esp" and not (d[0] in self.pro and self.bias) and not self.biased(self.ins[d[0]])]
        if own and len(own) != len(ds):
            raise Unsupported("ebp is the frame's on one path only")
        return not own

    def biased(self, i):
        """`push ebp; lea ebp, [esp - N]; sub esp, M`: a frame with ebp inside the locals (their displacements are short).
        Where an exception goes on, ebp is all there is: it has to be read as the frame's, not as a pointer into it."""
        return self.given and i.mnemonic == "lea" and re.match(r"ebp, \[esp - ", i.op_str) is not None and \
            i.address <= self.ins[2].address

    def stack_effect(self, i, esp, ebp):
        m, o = i.mnemonic, i.op_str
        if self.chkstk and i.address == self.ins[self.chkstk[0]].address:
            return esp - self.chkstk[1], ebp
        if m in ("push", "pushfd"):
            return esp - 4, ebp
        if m in ("pop", "popfd"):
            return esp + 4, ebp
        if m == "mov" and o == "ebp, esp":
            return esp, esp
        if self.bias and i.address == self.ins[1].address:
            return esp, esp - self.bias
        if m == "lea" and self.biased(i):
            return esp, esp + i.operands[1].mem.disp
        if m == "sub" and o.startswith("esp, "):
            return esp - i.operands[1].imm, ebp
        if m == "add" and o.startswith("esp, "):
            return esp + i.operands[1].imm, ebp
        return esp, ebp                             # `and esp, -8`: no change to the offsets


def unset_esp(il):
    """Does the IL read esp itself, or a register the webs do not know?"""
    return any("_u_" in l and re.search(r"[\s\[+]_u_e\w\w[:*]", l) for l in (il if isinstance(il, list) else il.split("\n")))


def argument_area(lf, il):
    """The general form knows the frame alone, not esp: what the code does through esp is said with the frame's slots.
      `mov esi, esp` (an object built where a later call's argument lies)    -> the slot's address
      a call's stack argument at a place whose address was taken so          -> what is in that slot at the call
      a word the callee pops and the IL gives no argument for: stored through such an address -> that slot"""
    at = {i.address: (lf.at[k][0], i) for k, i in enumerate(lf.ins) if k in lf.at and isinstance(lf.at[k][0], int)}
    made, taken_, out = {l.split("|", 1)[1].split("<-")[0].strip().split(":")[0] for l in il if "|" in l and "<-" in l}, {}, []
    by_name = {}
    for k, i in enumerate(lf.ins):
        if i.mnemonic == "mov" and i.op_str.endswith(", esp") and k in lf.at and i.op_str[:3] != "ebp":
            n = lf.names.get(lf.find((k, i.op_str[:3])))
            if n:
                by_name.setdefault(n, []).append(k)
    late = []
    for n, ks in by_name.items():
        if n not in made and len(ks) == 1 and isinstance(lf.at[ks[0]][0], int) and any(re.search(r"\b%s:" % n, l) for l in il):
            late.append((lf.ins[ks[0]].address, "I %x OPASSIGN 0 0 | %s:1004 <- _l%d:1004 ; s0=&" % (
                lf.ins[ks[0]].address, n, -lf.at[ks[0]][0])))
    for q, l in enumerate(il):
        a = int(l.split()[1], 16)
        for x in [x for x in late if l[:2] == "I " and x[0] <= a and not any(
                p[:2] == "I " and x[0] <= int(p.split()[1], 16) for p in il[max(0, q - 1):q])]:
            out.append(x[1])
            late.remove(x)
            taken_[-int(re.search(r"_l(\d+)", x[1])[1])] = a
        m = re.match(r"^(I (\S+) OPASSIGN 0 0 \| (?:t\d+):1004 <- )_u_esp:1004$", l)
        if m and a in at and at[a][0] < 0:
            l = "%s_l%d:1004 ; s0=&" % (m[1], -at[a][0])
            taken_[at[a][0]] = a
        out.append(l)
    il, out = out, []
    for l in il:
        m = re.match(r"^(I (\S+) OPCALL .*?<- \?FUN_([0-9a-f]{8})@@YAXXZ:1004)(.*?)((?: ;.*)?)$", l)
        a = int(m[2], 16) if m else None
        if m and a in at and at[a][1].mnemonic == "call" and "sret" not in m[5]:
            esp, args = at[a][0], m[4].split()
            regs = list(lf.call_regs.get(a, ())) + [""] * len(args)
            size = lambda k: next((int(x) for x in re.findall(r"\bb[a-z]%d=(\d+)" % k, m[5])), 8 if args[k][-3:] in ("008",) else 4)
            off, n = 0, 0
            for k, x in enumerate(args):
                if regs[k]:
                    continue
                if size(k) == 4 and not re.search(r"\bb[a-z]%d=" % k, m[5]) and taken_.get(esp + off, 1 << 40) < a:
                    q = next((q for q in range(len(out) - 1, max(-1, len(out) - 1 - 2 * len(args)), -1) if
                              re.search(r" OPARG .*\| %s <- " % re.escape(x), out[q])), None)
                    if q is not None:
                        src = out[q].split(" <- ")[1].split()[0]
                        out[q] = out[q].split(" <- ")[0] + " <- _l%d:1004" % -(esp + off)
                        if not src.startswith("_u_") and (src.split(":")[0] in made or not re.match(r"t\d+:", src)):     # (a value pushed there first: it is stored)
                            w = next((j for j in range(q, -1, -1) if out[j].startswith("I ") and " OPARG " not in out[j] and
                                      int(out[j].split()[1], 16) <= taken_[esp + off]), None)
                            if w is not None:
                                out.insert(w, "I %x OPASSIGN 0 0 | _l%d:1004 <- %s" % (taken_[esp + off], -(esp + off), src))
                off += size(k)
            pop = lf.callee_pop(int(m[3], 16)) or 0
            more = []
            while off < pop and esp + off < 0 and any(re.search(r"\b_l%d:" % -(esp + off), z) for z in il):
                t = "t%d:1004" % (900000 + a % 0x10000 * 8 + len(more))
                out.append("I %s OPARG 0 0 | %s <- _l%d:1004" % (m[2], t, -(esp + off)))
                more.append(t)
                off += 4
            if more:
                l = "%s%s %s%s" % (m[1], m[4], " ".join(more), m[5])
                if "stdcall=1" not in l and "thiscall=1" not in l and "fastcall=1" not in l:
                    l += " stdcall=1" if ";" in l else " ; stdcall=1"
        out.append(l)
    return out


# instructions cl writes neither by itself nor for an intrinsic
ASM = {"pushal", "popal", "pushaw", "popaw", "cld", "std", "lcall", "ljmp", "fnclex", "fnsave", "frstor", "fnstenv", "fldenv",
       "popfd", "enter", "iretd", "retf", "fxsave", "fxrstor"}


def assembly(img, va, size):
    """What in the code at va shows that no C compiler wrote it (a runtime function in assembly, an __asm block), or None"""
    try:
        import x87flow
        lf = Lifter(img, va, size, partial=True)
        takes = x87flow.signature(img, va)[0]
    except Exception:
        return None
    end = lf.ins[-1].address + lf.ins[-1].size
    for k, i in enumerate(lf.ins):
        m = i.mnemonic
        if m in ASM:
            return "%s at %x" % (m, i.address)
        t = i.operands[0].imm & 0xFFFFFFFF if i.operands and i.operands[0].type == X.X86_OP_IMM else None
        if m[0] == "j" and m != "jmp" and t is not None and not va <= t < end:
            return "a conditional jump to another function at %x" % i.address
        if m == "call" and t == i.address + i.size:
            return "a call of the next instruction, for its own address, at %x" % i.address
        if m == "xchg" and "esp" in i.op_str:
            return "xchg with esp at %x" % i.address
    return "it takes values from its caller on the x87 stack, which no calling convention does" if takes else None


def standing_jump(lf):
    """Refuse a function that jumps into another one with its own pushes still on the stack (strcpy into strcat's loop):
    a compiler's tail call takes its frame down first, and no call of the C++ stands for this one."""
    import calleefacts
    whole = [lf] + getattr(lf, "parts", [])
    own = [(q.ins[0].address, q.ins[-1].address + q.ins[-1].size) for q in whole if q.ins]
    for q in whole:
        for k, i in enumerate(q.ins):
            if i.mnemonic == "jmp" and i.operands[0].type == X.X86_OP_IMM:
                t, e = i.operands[0].imm & 0xFFFFFFFF, q.at.get(k)
                if e and isinstance(e[0], int) and e[0] < 0 and not any(a <= t < b for a, b in own) and \
                        not calleefacts.starts(lf.img, t):   # (`jmp terminate`: a call that does not come back)
                    raise Unsupported("hand-written assembly (it goes on at %x, in another function, with its own pushes on the stack)" % t)


LIFT = 1000                       # textmemo.work: a lift, per instruction


def run_checked(img, va, size, mask=None, partial=False, od=False):
    """checked_whole, or why not: its reason, in front of it what shows that the code is hand-written assembly. An
    IL whose stack contradicts itself is wrong somewhere: refused (L2C_FLOWBAD=1 gives it anyway)."""
    try:
        got = checked_whole(img, va, size, mask, partial, od)
        bad = [x for q in [got[0]] + getattr(got[0], "parts", []) for x in q.flow_bad]
        if bad and not partial and os.environ.get("L2C_FLOWBAD") != "1":
            raise Unsupported("the stack does not add up (%s)" % bad[0] if "flags" not in bad[0]
                              else bad[0])
        if not partial and not od:
            standing_jump(got[0])
        if not partial:
            ps = {"%x" % i.address for i in got[0].ins[2:] if i.mnemonic == "push" and i.op_str == "ebp"}
            no = unset(got[1], ps) if ps else None
            if no:
                raise Unsupported("hand-written assembly (it passes its frame pointer at %s)" % no[1])
            no = unset(got[1]) or unwritten(got[1], got[0].mem_slots)
            if no:
                raise Unsupported("a value that nothing sets (%s at %s)" % no)
            i = frame_moved(got[0].ins)
            if i is not None:
                raise Unsupported("hand-written assembly (another function's frame pointer is loaded at %x)" % i.address)
        return got
    except Unsupported as ex:
        why = None if partial or str(ex).startswith(("EH", "part of", "a piece", "hand-written")) else assembly(img, va, size)
        if why:
            raise Unsupported("hand-written assembly (%s): %s" % (why, ex))
        raise


TEMP = re.compile(r"\bt\d+(?=:)")


def unset(il, at=None):
    """(a temporary the IL reads, at one of the addresses `at` if given, and no line writes, the address), or None. `push ebp` of the
    frame pointer as an argument reads one: assembly that hands its frame to another function (_global_unwind2). (An
    uninitialised variable is one too: compiled code has those.)"""
    if isinstance(il, str):
        il = il.splitlines()
    read, wrote = {}, set()
    for x in il:
        if not x.startswith("I ") or "<-" not in x:
            continue
        head, _, body = x.partition(" |")
        d, _, u = body.partition(" ; ")[0].partition("<-")
        for t in TEMP.findall(d):
            if "[" in d:
                read.setdefault(t, head.split()[1])         # (a store's address; the value of `t1:1004` is a write)
            else:
                wrote.add(t)
        for t in TEMP.findall(u):
            read.setdefault(t, head.split()[1])
    return next(((t, a) for t, a in read.items() if t not in wrote and (at is None or a in at)), None)


def unwritten(il, slots):
    """As unset, for the argument slots of a walk with the arguments as memory (_lN, N in slots): (a slot a call takes that no
    line stores to and whose address, or that of what it lies in, no line takes, the address), or None."""
    if not slots:
        return None
    wrote, at, read = set(), [], {}
    for x in il if isinstance(il, list) else il.splitlines():
        if not x.startswith("I ") or "<-" not in x:
            continue
        head, _, body = x.partition(" |")
        body, _, note = body.partition(" ; ")
        d, _, u = body.partition("<-")
        g = re.match(r" _l(\d+):(\w+) $", d)
        if g:
            n = {"08": 8, "10": 16, "16": 16}.get(g.group(2)[-2:], 4)
            wrote.update(range(int(g.group(1)), int(g.group(1)) - n, -4))
        if "s0=&" in note:
            at += [int(n) for n in re.findall(r"\b_l(\d+):", u)]
        elif " OPARG " in head + " ":
            for n in re.findall(r"^ _l(\d+):", u):
                read.setdefault(int(n), head.split()[1])
    return next((("_l%d" % n, a) for n, a in read.items() if n in slots and n not in wrote and
                 not any(m >= n for m in at)), None)


def frame_moved(ins):
    """The instruction that loads ebp from the frame ebp itself stands for (`push ebp; mov ebp, esp; ..; mov ebp, [ebp-4]`:
    the runtime calling a handler in another function's frame), or None. In an aligned frame ebp is free for values."""
    if len(ins) < 3 or ins[0].op_str != "ebp" or ins[1].op_str != "ebp, esp" or \
            any(i.mnemonic == "and" and i.op_str.startswith("esp, ") for i in ins[2:12]):
        return None
    return next((i for i in ins[2:] if i.mnemonic == "mov" and i.op_str.startswith("ebp, dword ptr [ebp")), None)


def checked_whole(img, va, size, mask=None, partial=False, od=False):
    """(a Lifter after run(), its IL) for the function at va: all of it, also where the list's size ends it early, with
    its exception handlers (ehlift.py). A row that is a part of another function raises ehlift.PartOf."""
    import ehlift, ehtables
    if partial or os.environ.get("L2C_EHLIFT", "1") != "1" or not hasattr(img, "is_code"):
        return checked(lambda: Lifter(img, va, size, mask, partial=partial), od, partial)
    if va in ehtables.index(img) or not ehtables.called(img, va) and ehtables.in_frame(img, va):
        p = ehtables.part_of(img, va)
        if p is not None and p != va:
            raise ehlift.PartOf(p)
    try:
        return ehlift.run(img, va, size, mask, partial, od)
    except Unsupported as ex:
        if "a piece of a function" not in str(ex):
            raise
        p = ehtables.part_of(img, va)
        if p is None or p == va:
            raise
        raise ehlift.PartOf(p)


def behind(il, at):
    """the lines that can run after line `at`: those below it, or all when a jump below goes back above it"""
    over = {x.split()[1] for x in il[:at] if x.startswith("L ")}
    return il if any("L" + a in x for x in il[at:] if x.startswith("I ") and (" OPBRANCH " in x or " OPGOTO " in x or
                     " OPSWITCH " in x) for a in re.findall(r"\bL([0-9a-f]+)", x) if a in over) else il[at + 1:]


def checked(make, od=False, partial=False, values=True):
    """(a Lifter after run(), its IL), the Lifter from make(). The plain walk, unless what it assumed of the stack
    contradicts itself (flow_bad: two depths at one join, a return with bytes left, a callee that pops another count, an
    argument slot nothing wrote): then the stricter walks, the first that agrees with itself."""
    region = balanced = memargs = False
    callees = {n: {} for n in Lifter.OF_CALLEES}

    def walk1(strict, rv, force, late={}, took={}):
        lf = make()
        lf.__dict__.update(callees)             # (what one walk read of the callees holds for the next)
        lf.od_ret, lf.strict, lf.fpu_force = od, strict, force
        lf.od_region, lf.balanced, lf.memargs = region, balanced, memargs
        if rv:
            lf.returns_value = True
        lf.depth_known, lf.took_known = dict(late), dict(took)
        il = lf.run()
        textmemo.work(LIFT * len(lf.ins))
        if lf.depth_late and any(late.get(a) != e for a, e in lf.depth_late.items()):
            return walk1(strict, rv, force, {**late, **lf.depth_late}, took)
        if any(took.get(a) != o for a, o in lf.took.items()):
            return walk1(strict, rv, force, late, {**took, **lf.took})
        if lf.fpu_back:                         # an x87 value a jump back changes (fpu_branch): again, a variable
            more = {a: {**force.get(a, {}), **{j: F8 if F8 in (t, force.get(a, {}).get(j)) else t for j, t in s_.items()}}
                    for a, s_ in lf.fpu_back.items()}
            if all(force.get(a) == s_ for a, s_ in more.items()):
                raise Unsupported("x87 values on a jump back")
            return walk1(strict, rv, {**force, **more}, late, took)
        if not od and not partial and lf.lost_alias(il):
            whole = argument_area(lf, il.split("\n") if isinstance(il, str) else il)
            if lf.lost_alias(whole) or unset_esp(whole):
                raise Unsupported("an argument slot filled through a copy of esp")
            il = "\n".join(whole) if isinstance(il, str) else whole
        return lf, il

    def walk(strict):
        lf, il = walk1(strict, False, {})
        if not od and values and lf.returns_object():
            lf, il = walk1(strict, True, {})
        for l in [l for l in il if l.endswith(" <- _u_esp:1004")] if isinstance(il, list) else ():
            n = re.search(r"\| (_[al]\d+):1004 <-", l)      # (`mov [esp+0x14], esp`: where the object pushed is; nobody reads it)
            if n and not any(re.search(r"(<-.*[\s\[]|\[)%s:" % n.group(1), x) for x in behind(il, il.index(l))):
                il.remove(l)
        if not partial and unset_esp(il):
            whole = argument_area(lf, il.split("\n") if isinstance(il, str) else il)
            if not unset_esp(whole):
                il = "\n".join(whole) if isinstance(il, str) else whole
        for l in il if isinstance(il, list) else il.split("\n"):
            if "_u_" in l and re.search(r"[\s\[+]_u_e\w\w[:*]", l):    # (esp's own value, or a read the webs do not know)
                lf.flow_bad.append("%s's value at %s" % (l.split("_u_")[1][:3], l.split()[1]))
                break
        lf.doubt = None
        if not od and not partial and not lf.flow_bad and any(i.mnemonic == "call" and lf.pop_of(k) is None for k, i in enumerate(lf.ins)):
            # `ret 4` and a read of the third argument, or one of the return address: the calls before it took more, or fewer,
            # than was thought (00765d30)
            for l in il if isinstance(il, list) else il.split("\n"):
                n = max((int(x) for x in re.findall(r"\b_a(\d+):", l)), default=0) if lf.ret_pop else 0
                if n > lf.ret_pop or re.search(r"(<-.*[\s\[]|\[)_l0:", l) and "s0=&" not in l:
                    lf.doubt = l.split()[1]
                    break
        return lf, il
    err = loose = None
    try:
        best = walk(0)
        if not best[0].flow_bad and not best[0].doubt:
            if partial or not unset(best[1]):
                return best
            loose = best                      # reads a register no line sets: a walk that finds what it holds is right
    except Unsupported as ex:
        if od and not partial and "of another shape" in str(ex) and os.environ.get("L2C_ODREGION", "1") == "1":
            region = True
            return walk(0)
        if od or partial or not values:
            why = None
        else:
            q = make()
            why = Lifter(q.img, q.va, q.size, q.mask, partial=True).cut_out()
        if why:                                 # (what stopped the walk follows from that)
            raise Unsupported(why)
        if "argument slot" not in str(ex):
            raise
        best, err = None, ex
    if partial or os.environ.get("L2C_STRICT", "1") != "1":
        if best is None:
            raise err
        return best
    short = []
    for strict in (1, 2, 3, 11, 12, 13, 21):
        # after the plain ones: with what the stack's balance says of unknown callees; last the arguments as memory
        balanced, memargs, strict = strict > 10, strict > 20, strict % 10
        try:
            got = walk(strict)
        except Unsupported as ex:
            continue
        short.append(next((x for x in got[0].flow_bad if x.endswith(", 0 written")), None))
        if not got[0].flow_bad and not got[0].doubt:
            if not unset(got[1]) and not unwritten(got[1], got[0].mem_slots):
                return got
            loose = loose or got
        if best is not None and len(got[0].flow_bad) < len(best[0].flow_bad):
            best = got
        elif best is None and got[0].flow_bad:
            err = Unsupported("the stack does not add up (%s)" % got[0].flow_bad[0])
    if loose:                                  # (or it is an uninitialised variable: compiled code has those)
        return loose
    if best is None:
        raise err
    if short and all(short) and best[0].flow_bad:                    # a callee pops arguments no walk finds: wrong for certain
        raise Unsupported("the stack does not add up (%s)" % short[0])
    out = next((x for x in best[0].flow_bad if x.startswith("the jump out")), None)
    if out:
        raise Unsupported("the stack does not add up (%s)" % out)
    return best


def temp_names(il, lf):
    """The IL with the entry registers' names (name_entry_regs) back to temporaries: the C++ writer declares those as
    locals and refuses, or tries a static function, where one is read (cl has no spelling for such a parameter)."""
    back = {n: t for t, n in getattr(lf, "entry_temps", {}).items()}
    return [re.sub(r"(?<![\w?@])_ae\w\w\b", lambda m: back.get(m.group(0), m.group(0)), l) for l in il] if back else il


def lift(img, va, size, mask=None):
    return Lifter(img, va, size, mask).run()


# --------------------------------------------------------------------------------------------------------- check

def _check_one(args):
    corpus_head, r = args
    import il2c, lift as L
    from w8_emit import Image
    os.environ["C2_BUILD"] = corpus_head["c2"]
    va = int(r["va"], 16)
    res = dict(va=r["va"], size=r["size"])
    try:
        img = Image(corpus_head["image"])
        import corpus as corpusmod
        mine = lift(img, va, r["size"], corpusmod.unpack(r["mask"]))
    except Unsupported as e:
        res["status"] = "unsupported: %s" % e
        return res
    except Exception as e:
        res["status"] = "error: %s" % (str(e)[:120])
        return res
    try:
        flags = corpus_head["flags"].split() + corpus_head.get("src_inc", []) + ["/c"]
        real = il2c.trace_il(r["src"], r["sym"], flags, None)
    except Exception as e:
        res["status"] = "no real IL: %s" % (str(e)[:100])
        return res
    a = [x[1] for x in L.lift_il(mine)]
    b = [x[1] for x in L.lift_il(real)]
    pairs = L.match(a, b)
    res.update(status="ok", ours=len(a), real=len(b), agree=round(len(pairs) / max(len(a), len(b), 1), 3))
    miss_a = collections.Counter(a[i] for i in range(len(a)) if i not in pairs)
    got = set(pairs.values())
    miss_b = collections.Counter(b[j] for j in range(len(b)) if j not in got)
    res["lifted_only"] = dict(miss_a.most_common(6))
    res["real_only"] = dict(miss_b.most_common(6))
    return res


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("il", "check"))
    ap.add_argument("corpus")
    ap.add_argument("va", nargs="?")
    ap.add_argument("--sample", type=int, default=40)
    ap.add_argument("--max-size", type=int, default=256)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    f = open(a.corpus)
    head = json.loads(f.readline())
    rows = [json.loads(l) for l in f]
    if a.cmd == "il":
        from w8_emit import Image
        r = next(x for x in rows if x["va"] == a.va.lower().replace("0x", "").zfill(8))
        for l in lift(Image(head["image"]), int(r["va"], 16), r["size"]):
            print(l)
        return 0
    pool = [r for r in rows if r.get("status") == "matched" and r["size"] <= a.max_size and r.get("src")]
    step = max(1, len(pool) // a.sample)
    pick = pool[::step][:a.sample]
    with ProcessPoolExecutor(a.jobs) as ex:
        res = list(ex.map(_check_one, [(head, r) for r in pick]))
    st = collections.Counter(r["status"].split(":")[0] for r in res)
    ok = [r for r in res if r["status"] == "ok"]
    print("%d functions: %s" % (len(res), dict(st)))
    if ok:
        ag = sorted(r["agree"] for r in ok)
        print("token agreement: median %.0f%%, mean %.0f%%, >=90%%: %d, 100%%: %d" % (
            100 * ag[len(ag) // 2], 100 * sum(ag) / len(ag), sum(x >= 0.9 for x in ag), sum(x == 1 for x in ag)))
        la, rb = collections.Counter(), collections.Counter()
        for r in ok:
            la.update(r["lifted_only"])
            rb.update(r["real_only"])
        print("tokens only in the lifted IL:", la.most_common(10))
        print("tokens only in the real IL:  ", rb.most_common(10))
    un = collections.Counter(r["status"] for r in res if r["status"] != "ok")
    for s, n in un.most_common(10):
        print("  %3d  %s" % (n, s))
    if a.json:
        with open(a.json, "w") as fh:
            for r in res:
                fh.write(json.dumps(r) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
