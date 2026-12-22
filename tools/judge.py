#!/usr/bin/env python3
"""Static equivalence judge: our compile of a function against the original's code, by value graphs.

usage: judge.py SRC --func DECORATED --asm-vs ORIG.s [--show] -- <cl args>      compile ours, judge
       judge.py --listing OURS.asm --func DECORATED --asm-vs ORIG.s [--show]    judge an existing listing (/FAsc)
       judge.py export ROWS.jsonl -o JOBS.jsonl     rows {id, func, orig, asm}: decode both sides (capstone, here)
       judge.py mutants JOBS.jsonl [--ids FILE] -o MUTANTS.jsonl   single-instruction mutants of the originals
       judge.py hints OUT.jsonl --out DIR           the pairings of a run, one <id>.json each, for another prover
       judge.py run JOBS.jsonl -o OUT.jsonl [--jobs N] [--timeout S] [--budget STEPS]
                                                    judge exported jobs, one subprocess each (standard library only:
                                                    runs on a machine without the project's environment)

Both functions are executed symbolically, one basic block at a time: every register, local stack slot and x87
stack entry holds an expression over the block's entry values instead of a name. What instruction selection,
register allocation and scheduling change does not survive that: `lea` against `add`, `inc` against `add 1`,
`test r, r` against `cmp r, 0`, a folded load against a separate one, a split read-modify-write against one
instruction, another register or frame slot for a value, the order of independent instructions. What is compared,
block by block, is what the code does: stores to memory, calls (target, stack arguments, ecx/edx where the
convention passes them), the branch condition (either sense: block layout inverts it) and the returned value.
The two sides' names meet through one consistent pairing built while comparing: a block's entry value in our code
with the one in the original's (then checked on every incoming edge: induction over the paths, so loops are
covered), our global symbol with the original's address, our frame slot whose address escapes with the original's.

Verdicts:
  EQUIVALENT  every paired block does the same, every entry pairing holds on every paired edge. Sound up to the
              instruction model below (and the pairing of globals and callees it assumes, printed with --show).
  MISMATCH    the first effect, condition or edge value that differs (with both expressions): very likely a real
              difference; the model does not prove it (another pairing or a code motion across blocks could hide
              an equivalence), so confirm with an emulator (M&B / Spore tools/difftest/equiv.py) before acting.
  UNKNOWN     an instruction or structure the model does not cover (the reason is printed): a jump table, a block
              structure that does not pair, a construct outside the instruction subset.
docs/c2/judge.md has the model and the measurements.
"""
import bisect, argparse, collections, itertools, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import judgesmt as SMT

M32 = 0xffffffff
FAM = {}
for _f, _names in dict(eax="eax ax al ah", ecx="ecx cx cl ch", edx="edx dx dl dh", ebx="ebx bx bl bh",
                       esi="esi si", edi="edi di", ebp="ebp bp", esp="esp sp").items():
    for _n in _names.split():
        FAM[_n] = _f
CALLEE_SAVED = ("ebx", "esi", "edi", "ebp")
CC_NEG = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "le": "g", "g": "le", "b": "ae", "ae": "b", "be": "a",
          "a": "be", "s": "ns", "ns": "s", "p": "np", "np": "p", "o": "no", "no": "o"}
CC_SWAP = {"e": "e", "ne": "ne", "l": "g", "g": "l", "le": "ge", "ge": "le", "b": "a", "a": "b", "be": "ae",
           "ae": "be"}
CC_ALIAS = {"z": "e", "nz": "ne", "nge": "l", "nl": "ge", "ng": "le", "nle": "g", "c": "b", "nae": "b", "nb": "ae",
            "nc": "ae", "na": "be", "nbe": "a", "pe": "p", "po": "np"}


class Unknown(Exception):
    """A construct the model does not cover: the verdict is UNKNOWN."""


# ---------------------------------------------------------------------------------------------------- expressions
# Expressions are tuples. ("c", k) a constant; ("a", kind, key) an atom local to one side (a block's entry value,
# an initial register, a call's result, a symbol, an escaped frame slot); ("sum", const, ((coef, term), ...)) a
# linear form (add, sub, lea, shl by a constant, neg, inc, dec all end here); other nodes ("op", name, args...).

def C(k):
    return ("c", k & M32)


def is_c(e):
    return e[0] == "c"


def lin(e):
    """(const, {term: coef}) of an expression."""
    if e[0] == "c":
        return e[1], {}
    if e[0] == "sum":
        return e[1], dict((t, c) for c, t in e[2])
    return 0, {e: 1}


def mk_sum(const, terms):
    terms = {t: c & M32 for t, c in terms.items() if c & M32}
    const &= M32
    if not terms:
        return ("c", const)
    if const == 0 and len(terms) == 1:
        (t, c), = terms.items()
        if c == 1:
            return t
    return ("sum", const, tuple(sorted(((c, t) for t, c in terms.items()), key=lambda x: (x[0], shape(x[1])))))


def add(*es):
    const, terms = 0, collections.Counter()
    for e in es:
        c, ts = lin(e)
        const += c
        for t, k in ts.items():
            terms[t] = (terms[t] + k) & M32
    return mk_sum(const, terms)


def scale(e, k):
    c, ts = lin(e)
    return mk_sum(c * k, {t: v * k for t, v in ts.items()})


def neg(e):
    return scale(e, -1)


COMMUTATIVE = {"and", "or", "xor", "mul", "fadd", "fmul"}


def width(x):
    """Bits the value can occupy at most (its higher bits are 0), or 32 when not known."""
    if x[0] == "c":
        return x[1].bit_length()
    if x[0] == "ld" and x[1] < 32:
        return x[1]
    if x[0] == "op":
        if x[1] == "zext":
            return min(x[2], width(x[3]))
        if x[1] == "trunc":
            return min(x[2], width(x[3]))
        if x[1] == "shr" and is_c(x[3]):
            return max(0, width(x[2]) - (x[3][1] & 31))
        if x[1] == "and":
            return min(width(a) for a in x[2:])
        if x[1] in ("or", "xor"):
            return max(width(a) for a in x[2:])
        if x[1] == "bool":
            return 1
    if x[0] == "sum" and all(c < 256 for c, _ in x[2]) and x[1] < 1 << 24:
        top = x[1] + sum(c * ((1 << width(t)) - 1) for c, t in x[2])
        return min(32, top.bit_length())
    return 32


def narrow(x, bits):
    """The low bits of a wider load are the narrower load of the same address (little endian)."""
    return ("ld", bits) + x[2:] if x[0] == "ld" and x[1] in (16, 32) and x[1] > bits else x


def low(x, n):
    """x with the truncations and extensions gone that cannot change its low n bits (sums, masks: a low bit of the
    result depends on no higher bit of an operand)."""
    if x[0] == "op" and x[1] in ("trunc", "zext", "sext") and n <= x[2]:
        return low(x[3], n)
    if x[0] == "op" and x[1] == "merge" and x[3] == "lo" and n <= x[2]:     # mov al, [m]; and eax, 1Fh
        return low(x[5], n)
    if x[0] == "sum":
        return add(C(x[1]), *(scale(low(t, n), c) for c, t in x[2]))
    if x[0] == "op" and x[1] in ("and", "or", "xor"):
        new = tuple(low(a, n) for a in x[2:])
        return op(x[1], *new) if new != x[2:] else x
    return x


ESP0 = ("a", "init", "esp")


def is_esp(x):
    """esp at entry plus a constant: only /GS's cookie code xors one."""
    if x == ESP0:
        return True
    return x[0] == "sum" and set(lin(x)[1]) == {ESP0}


def op(name, *args):
    if name == "bool" and args[0][0] == "cond" and args[0][1] in ("ne", "e") and args[0][2] == "cmp" and \
            args[0][3] == C(0) and args[0][4][:2] == ("op", "and") and len(args[0][4]) == 4:
        args = (args[0][:2] + ("test",) + args[0][4][2:],)  # canon_cond's form of test x, k
    if name == "bool" and args[0][0] == "cond" and args[0][1] in ("ne", "e") and args[0][2] == "test":
        a, b = args[0][3], args[0][4]                      # setne after test x, 2^k is bit k of x
        if is_c(a):
            a, b = b, a
        if is_c(b) and b[1] and b[1] & (b[1] - 1) == 0:
            k = b[1].bit_length() - 1
            bit = op("and", op("shr", a, C(k)), C(1)) if k else op("and", a, C(1))
            return bit if args[0][1] == "ne" else op("xor", bit, C(1))
    if name in ("zext", "trunc") and not is_c(args[1]) and width(args[1]) <= args[0]:
        return args[1]                                     # its bits above `bits` are already 0
    if name in ("and", "or", "xor", "mul"):
        flat = []
        for a in args:
            if a[0] == "op" and a[1] == name:
                flat.extend(a[2:])
            else:
                flat.append(a)
        consts = [a[1] for a in flat if is_c(a)]
        rest = [a for a in flat if not is_c(a)]
        if name == "mul" and len(rest) <= 1:
            k = 1
            for c in consts:
                k = (k * c) & M32
            return scale(rest[0], k) if rest else C(k)
        if consts:
            k = consts[0]
            for c in consts[1:]:
                k = (k & c) if name == "and" else (k | c) if name == "or" else (k ^ c) if name == "xor" else k * c
            k &= M32
            if name == "and" and k == M32 or name in ("or", "xor") and k == 0:
                pass
            elif name == "and" and k == 0:
                return C(0)
            elif name == "or" and k == M32:                 # or eax, -1: the constant, whatever eax was
                return C(M32)
            else:
                rest.append(C(k))
        if name == "and" and consts and k < M32:            # a mask within the low bits: a trunc/zext under it
            rest = [a if is_c(a) else low(a, k.bit_length()) for a in rest]
            rest = [narrow(a, 8 if k < 256 else 16) if k < 65536 else a for a in rest]
            w = min([width(a) for a in rest if not is_c(a)] or [32])     # mask bits above the value's width say
            if w < 32:                                      # nothing, and a mask of all its bits is none
                rest = [a for a in rest if not is_c(a)]
                if k & ((1 << w) - 1) == 0:
                    return C(0)
                if k & ((1 << w) - 1) != (1 << w) - 1:
                    rest.append(C(k & ((1 << w) - 1)))
        if name == "xor":                                   # x ^ x = 0
            rest = [ESP0 if is_esp(a) else a for a in rest] # /GS: cookie ^ esp, whatever the frame's size
            cnt = collections.Counter(rest)
            rest = [a for a, n in cnt.items() for _ in range(n % 2)]
            for t in rest:                                  # x ^ ((x ^ v) & m), a bit field's store: x & ~m | v & m
                if t[:2] == ("op", "and") and len(t) == 4 and (is_c(t[2]) or is_c(t[3])) and len(rest) > 1:
                    m_, in_ = (t[2][1], t[3]) if is_c(t[2]) else (t[3][1], t[2])
                    x_ = [a for a in rest if a is not t]
                    parts = list(in_[2:]) if in_[:2] == ("op", "xor") else [in_]
                    if all(a in parts for a in x_):
                        for a in x_:
                            parts.remove(a)
                        return op("or", op("and", op("xor", *x_), C(~m_)),
                                  op("and", op("xor", *parts), C(m_)) if parts else C(0))
        if name in ("and", "or"):
            rest = list(dict.fromkeys(rest))
        if not rest:
            return C(0) if name in ("xor", "or") else C(M32)
        if len(rest) == 1:
            return rest[0]
        return ("op", name) + tuple(sorted(rest, key=shape))
    if name in COMMUTATIVE:
        return ("op", name) + tuple(sorted(args, key=shape))
    if name in ("shl", "shr", "sar") and len(args) == 2:    # the processor takes a shift count's low five bits
        k_ = args[1]
        while k_[0] == "op" and ((k_[1] == "and" and len(k_) == 4 and any(is_c(a_) and a_[1] & 31 == 31 for a_ in k_[2:])) or
                                 (k_[1] in ("zext", "sext", "trunc") and k_[2] >= 8)):
            k_ = next(a_ for a_ in k_[2:] if not is_c(a_)) if k_[1] == "and" else k_[3]
        args = (args[0], k_)
    if name in ("shl",) and is_c(args[1]):
        return scale(args[0], 1 << (args[1][1] & 31))
    if name in ("shr", "sar") and is_c(args[0]) and is_c(args[1]):
        x, k = args[0][1], args[1][1] & 31
        if name == "shr":
            return C(x >> k)
        return C((x - (1 << 32) if x & 0x80000000 else x) >> k)
    if name == "trunc":                                    # ("trunc", bits, x)
        bits, x = args
        x = low(x, bits)
        if is_c(x):
            return C(x[1] & ((1 << bits) - 1))
        if x[0] == "op" and x[1] in ("zext", "sext") and x[2] == bits:
            return x[3]
        if x[0] == "op" and x[1] == "trunc" and x[2] >= bits:
            return op("trunc", bits, x[3])
        if x[0] == "op" and x[1] == "merge" and x[2] == bits and x[3] == "lo":
            return x[5]
        if x[0] == "sum" and bits < 32:                    # trunc(2 * trunc(2 * x)) is trunc(4 * x)
            y = low(x, bits)
            if y != x:
                return op("trunc", bits, y)
        if width(x) <= bits:
            return x
        if x != args[1]:
            return op("trunc", bits, x)
    if name == "merge" and args[1] == "lo" and is_c(args[2]) and args[2][1] == 0:
        return op("zext", args[0], args[3])               # xor r, r; setcc r8 is movzx
    if name == "merge" and args[1] == "lo" and args[2][:2] == ("op", "merge") and args[2][3] == "lo" and args[2][2] <= args[0]:
        return op("merge", args[0], "lo", args[2][4], args[3])     # the second write covers the first
    if name in ("zext", "sext") and is_c(args[1]):
        bits, x = args[0], args[1][1]
        x &= (1 << bits) - 1
        if name == "sext" and x & (1 << (bits - 1)):
            x -= 1 << bits
        return C(x)
    return ("op", name) + tuple(args)


def shape(e):
    """A key that does not depend on atoms' identities (both sides sort operands the same way)."""
    if e[0] == "c":
        return ("c", e[1])
    if e[0] == "a":
        return ("a", e[1])
    if e[0] == "sum":
        return ("sum", e[1], tuple((c, shape(t)) for c, t in e[2]))
    return tuple(shape(x) if isinstance(x, tuple) else x for x in e)


def show(e, depth=0):
    if not isinstance(e, tuple):
        return str(e)
    if depth > 4:
        return "…"
    if e[0] == "c":
        return hex(e[1]) if e[1] > 9 else str(e[1])
    if e[0] == "chain":
        return "%d effects" % (len(e) - 1)
    if e[0] == "mem":
        return "mem@%s" % show(e[2], depth + 1)
    if e[0] == "a":
        return "%s(%s)" % (e[1], ",".join(map(str, e[2])) if isinstance(e[2], tuple) else e[2])
    if e[0] == "sum":
        parts = [("%s*" % hex(c) if c not in (1, M32) else "-" if c == M32 else "") + show(t, depth + 1)
                 for c, t in e[2]]
        if e[1]:
            parts.append(hex(e[1]) if e[1] < 0x80000000 else "-" + hex((1 << 32) - e[1]))
        return "(" + " + ".join(parts) + ")"
    if e[0] == "op":
        return "%s(%s)" % (e[1], ", ".join(show(x, depth + 1) for x in e[2:]))
    return "%s(%s)" % (e[0], ", ".join(show(x, depth + 1) for x in e[1:]))


# --------------------------------------------------------------------------------------------------- instructions

def split_ops(s):
    out, d, cur = [], 0, ""
    for ch in s:
        d += ch == "["
        d -= ch == "]"
        if ch == "," and d == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return out + [cur.strip()] if cur.strip() else out


SIZE = {"byte": 8, "word": 16, "dword": 32, "qword": 64, "tbyte": 80, "xmmword": 128}
REGBITS = {r: (8 if r[-1] in "lh" and len(r) == 2 else 16 if len(r) == 2 else 32) for r in FAM}


class Ins:
    __slots__ = ("addr", "mn", "ops", "sym", "target", "text")

    def __init__(self, addr, mn, ops, sym=None, target=None, text=""):
        self.addr, self.mn, self.ops, self.sym, self.target, self.text = addr, mn, ops, sym, target, text


def _num(t):
    t = t.strip().lower()
    neg_ = t.startswith("-")
    t = t.lstrip("+-").strip()
    v = int(t, 16) if t.startswith("0x") else int(t)
    return (-v if neg_ else v) & M32


LISTING_SYM = re.compile(r"(?:OFFSET\s+(?:FLAT:)?)?([?@$_A-Za-z][\w?@$.]*)")


def _listing_symbol(ops):
    """The first non-frame, non-register symbol in a listing operand string (the relocation's target)."""
    for o in split_ops(ops):
        o = re.sub(r"^(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD)\s+PTR\s+", "", o.strip())
        o = re.sub(r"^(?:FLAT:|[cdefgs]s:)", "", o)
        m = re.match(r"(?:OFFSET\s+(?:FLAT:)?)?([?@$_A-Za-z][\w?@$.]*)\s*(\[[^\]]*\])?", o)
        if not m:
            continue
        name = m.group(1)
        if name.lower() in FAM or re.fullmatch(r"st|xmm\d|SHORT|NEAR|\$LN\w*|\$L\w*", name, re.I):
            continue
        if m.group(2) and re.match(r"\[\s*e[sb]p\b", m.group(2)) and name.endswith("$"):
            continue                                       # a frame variable
        if name.endswith("$") and m.group(2):
            continue
        return name
    return None


FRAME_TEXT = re.compile(r"([?@$_A-Za-z][\w?@$]*\$)\[([^\]]*)\]")


def listing_frame(texts):
    """The frame variables of a listing given as its instructions' text (`_n$[esp+4]`: the operand's own offset), as
    {name: value}: `a` for each variable read as a whole. A frame map for a listing that declares none (a synthetic
    text side). The real path is frame_objects' declarations (cl.exe's `_n$ = 8`); `addr_of` adds a declaration to the
    operand's own offset (`_n$[esp]` with `_n$ = 8` is the reader's `[esp + 8]`)."""
    def off(t):
        c = 0
        for sign, x in re.findall(r"([+-]?)\s*([^+-]+)", t):
            x = x.strip()
            if x and x not in FAM and "*" not in x:
                c += (-1 if sign == "-" else 1) * (int(x, 16) if x.lower().startswith("0x") else int(x))
        return c
    out = {}
    for t_ in texts:
        for name, t in FRAME_TEXT.findall(str(t_ or "")):
            out.setdefault(name, off(t))
    return out


def frame_objects(asm, func):
    """[(name, value, size, escaped)] of our listing's frame variables (`_x$ = -12 ; size = 12` before the PROC
    line; cl.exe's /FA prints the value alone). The value is the frame offset the declaration states (`_n$ = 8`),
    which the text's operands show as `_n$[esp + 4]` and `addr_of` turns into the reader's +8; without declarations
    the text's own offsets (listing_frame). Escaped: its address is taken (`lea` of it) in the function."""
    import c2trace
    text = open(asm, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    head = text[:i].splitlines()[-400:]
    decls = []
    for ln in reversed(head):
        m = re.match(r"([$\w?@]+\$\d*)\s*=\s*(-?\d+)(?:\s*;\s*size\s*=\s*(\d+))?", ln.strip())
        if m:                                              # /FAsc prints the size, cl.exe's /FA the value alone
            decls.append((m.group(1), int(m.group(2)), int(m.group(3) or 4)))
        elif re.search(r"\bSEGMENT\b|\bENDP\b", ln):
            break
    body = text[i:j]
    if decls and not any(re.search(r"\b%s\[" % re.escape(name), body) for name, v, size in decls):
        decls = []                                         # no operand shows a declared variable (a self-check's
    names = listing_frame(body.splitlines())               # synthetic text): the text's own offsets
    out = []
    for name, v, size in decls or [(n, names[n], 4) for n in names]:
        esc = bool(re.search(r"\blea\b[^\n]*\b%s\[" % re.escape(name), body))
        out.append((name, v, size, esc))
    return out


def ours_instrs(lst):
    """[Ins] of our listing (tsweep.listing_instrs: capstone text of the code bytes, relocated fields known)."""
    if lst.decoded is None:
        raise Unknown("our listing has no code bytes (/FAsc needed)")
    out = []
    main = next((k for k in range(1, len(lst.addrs)) if lst.addrs[k] < lst.addrs[k - 1]), len(lst.addrs))
    for k in range(main):                                  # EH funclets after the function are not judged
        mn, ops, imm_sym, mem_sym = lst.decoded[k][:4]
        if mn in ("npad",):
            continue
        if mn in ("db", "dd"):
            if lst.cold is not None and k < lst.cold:      # .. of the hot part: the cold part follows them
                continue
            break                                          # the jump tables after the code (load_our_tables)
        sym = _listing_symbol(lst[k][1]) if (imm_sym or mem_sym or mn in ("call", "jmp")) else None
        if mn == "jmp" and sym and sym[0].startswith("$"):
            sym = None                                     # a label of ours, not a tail call's callee
        if mn == "call" and sym is None and re.match(r"^\s*(?:0x)?[0-9a-f]+\s*$", ops):
            sym = "?unnamed@" + ops.strip()
        tref = None
        m = re.search(r"PTR\s+(\$\w+@\S*?)\[", lst[k][1])
        if m and mn == "jmp":
            tref = ("jt", m.group(1))
        elif m and mn == "movzx":
            tref = ("bt", m.group(1))
        isym = None
        if imm_sym and mem_sym:                            # two relocations (`mov DWORD PTR _a, OFFSET _b`): the
            m2 = re.search(r"OFFSET\s+(?:FLAT:)?([?@$_A-Za-z][\w?@$.]*)", lst[k][1])   # immediate is the OFFSET one
            if m2:
                isym = m2.group(1)
                ms = [x for x in re.findall(r"(?<!OFFSET )(?<!FLAT:)\b(_[\w?@$.]+|[?@][\w?@$.]+)", lst[k][1])
                      if x != isym]
                if ms:
                    sym = ms[0]
        out.append(Ins(lst.addrs[k], mn, ops, sym=(sym, imm_sym, mem_sym, isym) if sym and not tref else None,
                       target=tref, text=lst[k][0] + " " + lst[k][1]))
    return out


def orig_instrs(lst):
    out = []
    for k, (mn, ops) in enumerate(lst):
        if mn == "npad":
            continue
        out.append(Ins(lst.addrs[k], mn, ops, text=mn + " " + ops))
    return out


# ------------------------------------------------------------------------------------------------------- CFG

JCC = re.compile(r"j(n?[a-z]{1,3})$")


def is_jcc(mn):
    return mn.startswith("j") and mn != "jmp" and not mn.startswith("jecxz")


TABLES = {"o": {"jt": {}, "bt": {}}, "r": {"jt": {}, "bt": {}}}   # jump / byte index tables per side (judge_files)
JT_ORIG = re.compile(r"\[(e\w\w)\*4 \+ 0x([0-9a-f]+)\]")
BT_ORIG = re.compile(r"byte ptr \[(e\w\w) \+ 0x([0-9a-f]+)\]")


def table_ref(i):
    """(side, kind, key, index register) of an instruction that reads a jump table (jmp) or a byte index table
    (movzx), or None. Ours carry the listing label in i.target; the original's address is in its operand."""
    if isinstance(i.target, tuple) and i.target and i.target[0] in ("jt", "bt"):
        m = re.search(r"\[(e\w\w)", i.ops)
        return ("o", i.target[0], i.target[1], m.group(1) if m else None)
    if i.mn == "jmp":
        m = JT_ORIG.search(i.ops)
        if m and int(m.group(2), 16) in TABLES["r"]["jt"]:
            return ("r", "jt", int(m.group(2), 16), m.group(1))
    if i.mn == "movzx":
        m = BT_ORIG.search(i.ops)
        if m and int(m.group(2), 16) in TABLES["r"]["bt"]:
            return ("r", "bt", int(m.group(2), 16), m.group(1))
    return None


def load_orig_tables(path):
    t = {"jt": {}, "bt": {}}
    for ln in open(path):
        p = ln.split()
        if p and p[0] == "#table":
            t["jt"][int(p[1], 16)] = [int(x, 16) for x in p[2:]]
        elif p and p[0] == "#btable":
            t["bt"][int(p[1], 16)] = [int(x) for x in p[2:]]
    return t


def load_our_tables(asm, func, at=None):
    """{jt: {label: [our offsets]}, bt: {label: [bytes]}} from the listing's DD / DB runs under their labels.
    at: the labels' addresses where they are no plain offsets (tsweep.listing_instrs: a function with a cold part)."""
    import c2trace
    text = open(asm, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    labels, pending, cur, t = {}, [], None, {"jt": {}, "bt": {}}
    rows = []
    for ln in text[i:j].splitlines():
        m = re.match(r"^(\$\w+@\S*):", ln)
        if m:
            pending.append(m.group(1))
            cur = m.group(1)
            continue
        m = re.match(r"\s+([0-9a-f]{5})\t[0-9a-f ]+\t+ (\w+)\s*(.*)$", ln)
        if not m:
            continue
        off, mn, ops = int(m.group(1), 16), m.group(2), re.sub(r"\s*;.*", "", m.group(3)).strip()
        for l in pending:
            labels[l] = off
        pending = []
        if mn == "DD" and cur:
            rows.append(("jt", cur, ops))
        elif mn == "DB" and cur:
            rows.append(("bt", cur, ops))
        else:
            cur = None
    for kind, lab, ops in rows:
        if kind == "jt":
            t["jt"].setdefault(lab, []).append(ops)
        else:
            t["bt"].setdefault(lab, []).append(int(ops.rstrip("Hh"), 16 if ops.endswith(("H", "h")) else 10))
    labels.update(at or {})
    t["jt"] = {k: [labels.get(x) for x in v] for k, v in t["jt"].items()}
    return t


def switch_targets(i):
    r = table_ref(i)
    if r and r[1] == "jt":
        return [x for x in TABLES[r[0]]["jt"].get(r[2], []) if x is not None]
    return None


def blocks_of(ins):
    """{start address: [Ins]} and the entry address. Leaders: the entry, jump targets, the instruction after a
    jump or a ret. A block that is only `jmp X` is folded away by succ()."""
    if not ins:
        raise Unknown("empty function")
    addrs = [i.addr for i in ins]
    at = {a: k for k, a in enumerate(addrs)}
    lead = {addrs[0]}
    for k, i in enumerate(ins):
        if i.mn == "jmp" and target(i) is None and switch_targets(i):
            for t in filter(None, switch_targets(i)):
                if t not in at:
                    raise Unknown("a jump table entry outside the function: %#x" % t)
                lead.add(t)
            if k + 1 < len(ins):
                lead.add(addrs[k + 1])
            continue
        if is_jcc(i.mn) or i.mn == "jmp":
            t = target(i)
            if t is None and "*" not in i.ops:             # a tail call through a register or a vtable slot
                if k + 1 < len(ins):
                    lead.add(addrs[k + 1])
                continue
            if t is None:
                raise Unknown("indirect jump (a jump table): %s" % i.text)
            if t not in at or (i.mn == "jmp" and i.sym):  # our relocated jmp decodes to the next address
                if i.mn != "jmp":
                    raise Unknown("jump outside the function: %s" % i.text)
                if k + 1 < len(ins):                       # a tail call: `call t; ret` (Exec.run)
                    lead.add(addrs[k + 1])
                continue
            lead.add(t)
            if k + 1 < len(ins):
                lead.add(addrs[k + 1])
        elif i.mn.startswith("ret") and k + 1 < len(ins):
            lead.add(addrs[k + 1])
    out, cur = {}, None
    for i in ins:
        if i.addr in lead:
            cur = i.addr
            out[cur] = []
        out[cur].append(i)
    return out, addrs[0]


def target(i):
    m = re.fullmatch(r"\s*(0x[0-9a-f]+|\d+)\s*", i.ops)
    return _num(m.group(1)) if m else None


# --------------------------------------------------------------------------------------------- symbolic execution

SPLIT = []          # non-empty: _judge_once may let one side branch alone (see `joint_sat`)


def pred_of(c, truth):
    """A branch condition's outcome as a test of one value: ("v", base, steps, cc, k) is cc(steps(base), k);
    ("p", a, b, cc) compares two values; ("x", condition without its code, code) is anything else."""
    if not truth:
        c = negate(c)
    if c[2] == "cmp" and c[1] in CC_NEG:
        cc, a, b = c[1], c[3], c[4]
        if is_c(a) and cc in CC_SWAP:
            a, b, cc = b, a, CC_SWAP[cc]
        if is_c(b) and cc in CC_SWAP:
            steps, x = [], a
            signed = cc in ("l", "le", "g", "ge")
            while True:
                if x[0] == "op" and x[1] == "and" and len(x) == 4 and is_c(x[2]) != is_c(x[3]):
                    m, x = (x[2], x[3]) if is_c(x[2]) else (x[3], x[2])
                    steps.append(("and", m[1]))
                elif x[0] == "op" and x[1] == "shl" and x[2] == C(1):
                    steps.append(("bit", 0))
                    x = x[3]
                elif x[0] == "op" and x[1] in ("trunc", "zext") and isinstance(x[2], int) and x[2] < 32 and not (signed and not steps):
                    steps.append(("and", (1 << x[2]) - 1))
                    x = x[3]
                elif x[0] == "op" and x[1] == "shr" and is_c(x[3]) and x[3][1] < 32:
                    steps.append(("shr", x[3][1]))
                    x = x[2]
                elif x[0] == "sum" and len(x[2]) == 1:
                    if x[1]:
                        steps.append(("add", x[1]))
                    if x[2][0][0] != 1:
                        steps.append(("mul", x[2][0][0]))
                    x = x[2][0][1]
                elif x[0] == "ld" and x[1] in (8, 16) and not (signed and not steps):   # the low part of the dword
                    steps.append(("and", (1 << x[1]) - 1))
                    x = ("ld", 32) + x[2:]
                else:
                    break
            if not (signed and not steps and width(x) < 32):
                out = []
                for s in reversed(steps):
                    if out and s[0] == out[-1][0] == "and":
                        s = ("and", s[1] & out.pop()[1])
                    out.append(s)
                return ("v", x, tuple(out), cc, b[1] & M32)
        elif cc in CC_SWAP:
            return ("p", a, b, cc)
    return ("x", c[2:], c[1])


_REL = {"e": lambda a, b: a == b, "ne": lambda a, b: a != b, "b": lambda a, b: a < b, "ae": lambda a, b: a >= b,
        "be": lambda a, b: a <= b, "a": lambda a, b: a > b}
_REL.update({n: (lambda f: lambda a, b: f(a ^ 0x80000000, b ^ 0x80000000))(_REL[u])
             for n, u in (("l", "b"), ("ge", "ae"), ("le", "be"), ("g", "a"))})


def _holds(p, v):
    for o, k in p[2]:
        v = v & k if o == "and" else (v + k) & M32 if o == "add" else v * k & M32 if o == "mul" else \
            v >> k if o == "shr" else 1 << (v & 31)
    return _REL[p[3]](v, p[4])


def _value_sat(ps, wide):
    """Is there a value all the tests of it accept? True also when that is not known (only False is a proof)."""
    for p in ps:
        if p[3] == "e" and all(o == "add" for o, _ in p[2]):
            v = (p[4] - sum(k for _, k in p[2])) & M32
            return all(_holds(q, v) for q in ps)
    if all(p[2] and p[2][0][0] == "and" for p in ps):      # only the bits under the masks count: one test fixes all
        u = 0
        for p in ps:
            u |= p[2][0][1]
        for p in ps:
            if p[3] == "e" and len(p[2]) == 1 and p[2][0][1] == u:
                return not p[4] & ~u and all(_holds(q, p[4]) for q in ps)
    if wide <= 8:
        return any(all(_holds(q, v) for q in ps) for v in range(1 << wide))
    for p in ps:                                           # one test and its opposite
        if any(p[2:3] == q[2:3] and p[4] == q[4] and CC_NEG.get(p[3]) == q[3] for q in ps):
            return False
    if all(p[2] and p[2][0][0] == "and" for p in ps):      # only some bits are looked at: every setting of those
        u, fixed, val = 0, 0, 0
        for p in ps:
            m = p[2][0][1]
            u |= m
            n = 0 if len(p[2]) == 1 else p[2][1][1] if len(p[2]) == 2 and p[2][1][0] == "shr" else None
            if p[3] == "e" and n is not None:              # these bits are known
                m, v = m >> n << n, p[4] << n
                if v & ~m or (val ^ v) & fixed & m:
                    return False
                fixed, val = fixed | m, val | v
        bits = [1 << k for k in range(32) if (u & ~fixed) >> k & 1]
        if len(bits) > 12:
            return True
        return any(all(_holds(q, val | sum(b for j, b in enumerate(bits) if n >> j & 1)) for q in ps)
                   for n in range(1 << len(bits)))
    if all(all(o == "add" for o, _ in p[2]) or p[2][0][0] == "bit" for p in ps):    # between two bounds every test is
        pts, per = {0, 0x80000000}, any(p[2] and p[2][0][0] == "bit" for p in ps)   # constant (a bit test: repeats)
        for p in ps:
            if not (p[2] and p[2][0][0] == "bit"):
                c = sum(k for _, k in p[2])
                pts |= {(p[4] - c) & M32, (0x80000000 - c) & M32, -c & M32}
        return any(all(_holds(q, (v + d) & M32) for q in ps) for v in pts for d in range(33 if per else 2))
    return True


def joint_sat(preds, P):
    """Can one run take the path with these branch outcomes of both sides ([(side, predicate)])? False is a proof;
    it rests on pairings of `P`, which the induction checks like any other."""
    def same(sx, x, sy, y, bind):
        if sx == sy:
            return x == y
        if sx == "r":
            x, y = y, x
        m = P.mark()
        if not bind:
            HELD_OFF.append(1)
        try:
            if eq(x, y, P):
                return True
        except Unknown:
            pass
        finally:
            if not bind:
                HELD_OFF.pop()
        P.undo(m)
        return False
    groups = []                                            # [[(side, predicate)]]: tests of the same value(s)
    for s, p in preds:
        for g in groups:
            s0, q = g[0]
            if q[0] == p[0] and (any(x == s and y[1] == p[1] and (p[0] != "p" or y[2] == p[2]) for x, y in g) or
                                 same(s0, q[1], s, p[1], q[2:] == p[2:] or p[0] == "v" and q[2] == p[2] and q[4] == p[4])
                                 and (p[0] != "p" or same(s0, q[2], s, p[2], False))):
                g.append((s, p))
                break
        else:
            groups.append([(s, p)])
    for g in groups:
        ps = [p for _, p in g]
        if len(ps) < 2 and ps[0][0] != "v":
            continue
        if ps[0][0] == "v":
            w = min(width(p[1]) for p in ps)
            if not _value_sat(ps, w):
                return False
        elif ps[0][0] == "p":
            rel = [(0, 0), (1, 0x7fffffff), (1, 0), (0x80000000, 0), (0, 0x80000000)]   # =; every order, signed and not
            if not any(all(_REL[p[3]](*v) for p in ps) for v in rel):
                return False
        elif any(CC_NEG.get(p[2]) == q[2] for p in ps for q in ps):
            return False
    return True


CUT_MODE = {}       # "o" / "r" -> Side._shift's mode: where the loops are cut, None: at their heads


class Side:
    """One function's symbolic execution: per block, the effects and the values at its end."""

    def __init__(self, name, ins, image=None, listing=False):
        self.name = name
        self.listing = listing
                             # our listing's text: symbols, a frame form with no bytes
        self.blocks, self.entry = blocks_of(ins)
        self.addrs = {i.addr for i in ins}
        self.order = sorted(self.blocks)
        self.image = image                                 # (lo, hi) image range: constants there are addresses
        self.escaped = self._escaped(ins)
        self.reach = None                                  # --linked: [(first, past the last)] frame bytes an address
                                                           # the function takes can reach (tools/ptrext.py), None: any
        self.wild, self.eff_at = {None}, {}                # --linked: stores that may go through a frame address;
                                                           # effect atom -> the instruction it comes from
        self.ran = set()                                   # blocks executed
        self.same = {}                                     # --linked: block -> {place: the place whose value it also
                                                           # holds there, or a constant} (tools/ptrext.py Copies)
        self.loads, self._after, self._early = {}, {}, {}  # (is_memory's)
        self.regions = None                                # [(base, size)]: the frame bytes that are memory (pass 2)
        self.escapes = set()                               # frame offsets whose address became a value
        self.slot_acc = {}                                 # frame byte -> {(offset, bits)} of the slot accesses on it
        self.fsyms = {}                                    # our listing's frame variable -> its value
        self.fcands = []                                   # entry offset - value of each access: the frame base
        self.npred = collections.Counter()
        for a in self.order:
            for t in self.static_succ(a):
                self.npred[t] += 1
        self.cuts = self._loop_heads()
        self.shifted = self._shift(CUT_MODE.get(name)) if CUT_MODE.get(name) else False
        w = [i for i in ins if i.ops.split(",")[0].strip() == "ebp" and i.mn not in ("push", "cmp", "test")]
        self.ebp_fixed = any(i.mn == "mov" for i in w) and all(     # ebp is the frame pointer all through: set by one
            i.mn == "pop" or i.mn == "mov" and re.match(r"\s*ebp\s*,\s*esp\s*$", i.ops) for i in w) and \
            sum(i.mn == "mov" for i in w) == 1             # `mov ebp, esp`, else only restored
        self.ebp_at = None                                 # the frame offset it holds
        self.reads, self.taken, self.flow, self.seq = [], [], collections.defaultdict(set), 0   # dead_out's records
        self.lea_only = set()                              # frame offsets of ours accessed only by taking their address
        self.passes = set()                                # callee-saved registers that arrive as parameters and are
                                                           # never popped: pushing one passes it, it is no save
        self.alloc_pushes = set()                          # `push ecx` at entry: a frame slot, not an argument
        k = 0                                              # (unless the run of pushes ends in a call)
        while k < len(ins) and ins[k].mn == "push":
            k += 1
        if k < len(ins) and ins[k].mn != "call":
            self.alloc_pushes = {ins[j].addr for j in range(k) if ins[j].ops.strip() in ("eax", "ecx", "edx")}

    def not_run(self):
        """Blocks a branch leads to that were never executed."""
        seen, todo = {self.entry}, [self.entry]
        while todo:
            for n in self.static_succ(todo.pop()):
                if n not in seen and n in self.blocks:
                    seen.add(n)
                    todo.append(n)
        return sorted(b for b in seen if b not in self.ran and self.succ(b) not in self.ran)

    def unreached(self):
        """[(block, instructions)] that no branch from the entry leads to and that are not padding."""
        seen, todo = {self.entry}, [self.entry]
        while todo:
            for n in self.static_succ(todo.pop()):
                if n not in seen and n in self.blocks:
                    seen.add(n)
                    todo.append(n)
        pad = lambda i: i.mn in ("nop", "int3", "npad") or i.mn in ("lea", "mov") and re.fullmatch(
            r"(\w+)\s*,\s*\[?\1\]?", i.ops.strip()) is not None
        out = [(b, sum(not pad(i) for i in self.blocks[b])) for b in self.order if b not in seen and
               self.succ(b) not in seen]                   # (a block that is only `jmp X` is folded into X: succ)
        return [x for x in out if x[1]]

    def after(self, x, avoid=None):
        """The instructions that can run after the one at x (without running the one at avoid first)."""
        if (x, avoid) not in self._after:
            def part(b, start=None):
                """(instructions of block b after start and before avoid, whether its end is reached)"""
                got = set()
                for i in self.blocks[b]:
                    if start is not None and i.addr <= start:
                        continue
                    if i.addr == avoid:
                        return got, False
                    got.add(i.addr)
                return got, True
            b = next(b for b in self.order if any(i.addr == x for i in self.blocks[b]))
            out, through = part(b, x)
            seen, todo = set(), [b] if through else []
            while todo:
                for n in self.static_succ(todo.pop()):
                    if n not in seen and n in self.blocks:
                        seen.add(n)
                        got, through = part(n)
                        out |= got
                        if through:
                            todo.append(n)
            self._after[x, avoid] = out
        return self._after[x, avoid]

    def live_at(self, r, at, done=False):
        """Can frame address r (an entry of `reach`) still be used at the instruction `at` (done: after it)? It was
        taken before, and either someone may have kept it, or an instruction that uses it can still run before the
        address is taken anew (the next pass of a loop)."""
        return at in self.after(r[2]) and (not r[3] or any(
            u in self.after(at, r[2]) or u == at and not done for u in r[4]))

    def is_memory(self, off, at, bits=32, done=False):
        """--linked: is frame byte off memory at the instruction `at`: can an address the function took reach it?
        No once nothing that uses the address can run any more (`it` after the one call that fills it): an ordinary
        variable from there on. Before the address is taken, a slot that is also read directly at such a point held
        another variable there (the frame slot of a spill, reused): private until then (EARLY_ASSUMED). One only
        written before stays memory: it may be the variable's initial value."""
        c = [r for r in self.reach if r[0] - max(1, bits // 8) < off < r[1]]
        if not c:
            return False
        if at is None or any(self.live_at(r, at, done) for r in c):
            return True
        ahead = [r for r in c if r[2] in self.after(at) or r[2] == at]
        if not ahead:
            return False
        if off not in self._early:
            self._early[off] = any(x in self.addrs and not any(self.live_at(r, x) for r in c) and
                                   any(r[2] in self.after(x) for r in c)
                                   for o in range(off - 3, off + 4) for x in self.loads.get(str(o), ()))
        if not self._early[off]:
            return True
        EARLY_ASSUMED.add((self.name, off))
        return False

    def kept_in(self, off, at):
        """--linked: every address taken so far that reaches frame byte off went only to callees whose use of it is
        bounded (tools/ptrext.py: stored, returned or passed on to unknown code means unbounded). No pointer loaded
        from memory, passed in or returned can be it."""
        return self.reach is not None and at is not None and all(
            r[3] or at not in self.after(r[2]) for r in self.reach if r[0] - 4 < off < r[1])

    def _loop_heads(self):
        """Targets of back edges (a DFS from the entry): every cycle passes one. Execution is cut there only; any
        other join is run through on each path (the two sides merge and duplicate tails differently)."""
        heads, state, stack = set(), {}, [(self.entry, iter(self.static_succ(self.entry)))]
        state[self.entry] = 1
        while stack:
            n, it = stack[-1]
            for t in it:
                if t not in self.blocks:
                    continue
                if state.get(t) == 1:
                    heads.add(t)
                elif t not in state:
                    state[t] = 1
                    stack.append((t, iter(self.static_succ(t))))
                    break
            else:
                state[n] = 2
                stack.pop()
        return heads

    def _shift(self, mode):
        """Cut a loop past its exit test instead of at its head: `while (c) body` tested at the top then meets the
        same loop tested at the bottom (a copy of the test before it) at the body's first block. "top": only the
        loops whose every back edge is an unconditional jump; "one": every loop whose head block is an exit test;
        "far": past all the exit tests in a row. Any set of cuts every cycle passes is sound; checked at the end."""
        succs = {a: [x for x in dict.fromkeys(self.static_succ(a)) if x in self.blocks] for a in self.order}
        preds = collections.defaultdict(list)
        for a, ss in succs.items():
            for x in ss:
                preds[x].append(a)
        new = set(self.cuts)
        for h in sorted(self.cuts):
            loop, todo = {h}, [h]                          # the blocks that reach h again without another head
            while todo:
                for q in preds[todo.pop()]:
                    if q not in loop and q not in self.cuts:
                        loop.add(q)
                        todo.append(q)
            back = [q for q in preds[h] if q in loop and self._from(h, q, succs)]
            if mode == "top" and any(len(succs[q]) > 1 for q in back):
                continue
            at = h
            for _ in range(8):
                inside = [x for x in succs[at] if x in loop and self._from(h, x, succs)]
                if len(inside) != 1 or inside[0] in self.cuts or len(succs[at]) > 2:
                    break
                at = inside[0]
                if mode != "far":
                    break
            if at != h:
                new = new - {h} | {at}
        state = {}                                         # every cycle still passes a cut?

        def cyclic(n):
            stack = [(n, iter(succs.get(n, ())))]
            state[n] = 1
            while stack:
                m, it = stack[-1]
                for x in it:
                    if x in new:
                        continue
                    if state.get(x) == 1:
                        return True
                    if x not in state:
                        state[x] = 1
                        stack.append((x, iter(succs[x])))
                        break
                else:
                    state[m] = 2
                    stack.pop()
            return False
        if new == self.cuts or any(cyclic(a) for a in self.order if a not in state):
            return False
        self.cuts = new
        return True

    def _from(self, h, q, succs):
        """Is q reached from h without passing another loop head?"""
        seen, todo = {h}, [h]
        while todo:
            for x in succs[todo.pop()]:
                if x not in seen and x not in self.cuts:
                    seen.add(x)
                    todo.append(x)
        return q in seen

    def tail(self, i):
        """A jmp to another function (the original's target outside it, ours a relocated symbol): a tail call."""
        if i.mn == "jmp" and target(i) is None:            # through a register or a vtable slot, no jump table
            return "*" not in i.ops and switch_targets(i) is None or False
        return i.mn == "jmp" and target(i) is not None and (target(i) not in self.addrs or bool(i.sym))

    def static_succ(self, a):
        last = self.blocks[a][-1]
        nxt = self.next_addr(a)
        if is_jcc(last.mn):
            return [self.succ(target(last)), self.succ(nxt)]
        if self.tail(last):
            return []
        if last.mn == "jmp" and target(last) is None and switch_targets(last):
            return [self.succ(t) for t in switch_targets(last) if t]
        if last.mn == "jmp":
            return [self.succ(target(last))]
        if last.mn.startswith("ret"):
            return []
        return [self.succ(nxt)] if nxt is not None else []

    def slot_use(self, off, bits):
        """Record a slot access. A byte or word off the dword grid is a slot of its own, keyed by its offset; that holds
        only while no access of another place or width overlaps it, in either order, so such an overlap is Unknown."""
        me = (off, bits)
        for b in range(off, off + bits // 8):
            got = self.slot_acc.setdefault(b, set())
            got.add(me)
            if len(got) > 1 and any(o % 4 for o, _ in got):
                raise Unknown("overlapping frame accesses off the dword grid")

    def _escaped(self, ins):
        """Does any frame address escape (lea of an esp/ebp slot, esp copied)? Then local slots are memory."""
        for i in ins:
            if i.mn == "lea" and re.search(r"\[\s*e[sb]p\b", i.ops):
                return True
            if i.mn == "mov" and re.match(r"\s*e(?!sp|bp)\w\w\s*,\s*esp\s*$", i.ops):
                return True
        return False

    def region_of(self, off):
        """(base, size, object index) of the smallest escaped object holding frame offset off, or None (pass 2
        only). The index is our listing's: the same object on both sides."""
        best = None
        for b, n, k in self.regions or ():
            if b <= off < b + n and (best is None or (n, k) < (best[1], best[2])):
                best = (b, n, k)
        return best

    def succ(self, a):
        """The block a control transfer to address a really reaches (a block that is only `jmp X` folded)."""
        seen = set()
        while a in self.blocks and len(self.blocks[a]) == 1 and self.blocks[a][0].mn == "jmp" and a not in seen \
                and not self.tail(self.blocks[a][0]) and target(self.blocks[a][0]) is not None:
            seen.add(a)
            a = target(self.blocks[a][0])
        return a

    def next_addr(self, a):
        k = self.order.index(a)
        return self.order[k + 1] if k + 1 < len(self.order) else None


class State:
    def __init__(self, side, blk, depth, entry, parent=None, node=None):
        self.side, self.blk = side, blk
        self.node = node if node is not None else blk      # the product node (our block, the original's block)
        self.parent = parent                               # the single predecessor's end state (an extended block)
        self.regs = {}
        self.slots = {}                                    # entry-relative offset -> value (non-escaped frame)
        self.depth = depth                                 # bytes below the entry esp
        self.entry = entry
        self.fst = []                                      # x87 stack, top last
        self.fst_under = 0
        self.flags = None
        self.fsw = None
        self.effects = []
        self.eff_atoms = []                                # one atom per effect: loads name them, not embed them
        self.pushes = []                                   # values pushed since the last call
        self.pushed = set()                                # offsets written by push (state even when escaped)
        self.calls = []
        self.inh = []                                      # (effect, atom) of the predecessors in this extended block
        self.facts = {}                                    # value -> constant, proven by the branches of this path
        if parent is not None:
            self.facts = dict(parent.facts)
            self.fst = list(parent.fst)
            self.fst_under = parent.fst_under
            self.flags, self.fsw = parent.flags, parent.fsw
            self.pushes = list(parent.pushes)
            self.pushed = set(parent.pushed)
            self.inh = parent.inh + list(zip(parent.effects, parent.eff_atoms))
            if getattr(parent, "fst_ret", None) is not None:
                self.fst_ret = parent.fst_ret

    def phi(self, key):
        if self.parent is not None:                        # no entry values of its own: the predecessor's values
            if key == "mem":
                return self.parent.phi("mem")
            if isinstance(key, tuple) and key[0] == "s":
                return self.parent.slot_out(key[1])
            if isinstance(key, tuple) and key[0] == "st":
                return ("a", "phi", (self.side.name, self.node, key))
            return self.parent.get(key)
        if key == "ebp" and self.side.ebp_fixed and self.side.ebp_at is not None:
            return add(("a", "init", "esp"), C(self.side.ebp_at & M32))
        if self.entry:
            if key in CALLEE_SAVED or key in ("eax", "ecx", "edx", "esp") or isinstance(key, tuple):
                return ("a", "init", key)
            return ("a", "init", key)
        rep = self.side.same.get(str(self.blk), {}).get(key if isinstance(key, str) else "s%d" % key[1]
                                                        if key[0] == "s" else None)
        if rep is not None:                                # this place holds what another one holds, on every path in
            if isinstance(rep, list):
                return C(rep[1])
            key = rep if not re.match(r"s-?\d", rep) else ("s", int(rep[1:]))
        return ("a", "phi", (self.side.name, self.node, key))

    def known(self, v):
        """v, or the constant this path's branches have proven it to be. A fact is about the value, so it holds for
        every copy of it: a register, its low part, a stack slot (one side may keep in a register what the other
        reloads)."""
        if not self.facts or v[0] == "c":
            return v
        if v in self.facts:
            EDGE_FACTS_USED.append(1)
            return self.facts[v]
        if v[0] == "op" and v[1] == "merge" and v[3] == "lo" and is_c(self.facts.get(v[5], v)):   # cmp si, 6; je
            EDGE_FACTS_USED.append(1)
            return op("merge", v[2], "lo", v[4], C(self.facts[v[5]][1] & ((1 << v[2]) - 1)))
        if v[0] == "sum":                                  # x plus a constant (sub eax, k; je)
            for x, c in self.facts.items():
                if is_c(c) and lin(v)[1] == lin(x)[1]:
                    EDGE_FACTS_USED.append(1)
                    return C((c[1] + lin(v)[0] - lin(x)[0]) & M32)
        return v

    def get(self, r):
        if r not in self.regs:
            self.regs[r] = self.phi(r)
        self.regs[r] = self.known(self.regs[r])
        return self.regs[r]

    def slot(self, off):
        """The value of frame offset off, the reader's bytes: both sides read the frame alike (`addr_of` has already
        put a listing's operand on those bytes, docs/c2/judge.md section 6)."""
        key = off
        self.slots[key] = self.known(self.slots.setdefault(key, self.phi(("s", key))))
        return self.slots[key]


    def slot_out(self, off):
        """slot(off) as the next block finds it: read from memory if the slot is memory where this block ends."""
        s = self.side
        if s.reach is not None and self.blk in s.blocks and off not in self.pushed:
            x = Exec(s, self)
            x.at = s.blocks[self.blk][-1].addr
            if s.escaped and s.is_memory(off, x.at, 32, True):
                return x.load(add(("a", "init", "esp"), C(off & M32)), 32)
        return self.slot(off)


ALLOC = set(x for x in os.environ.get("JUDGE_ALLOC", "getmem,malloc,calloc,operator new").replace(" ", "").split(",")
            if x) if "JUDGE_ALLOC" in os.environ else {"getmem", "malloc", "calloc", "??2@YAPAXI@Z"}
FRESH = set()       # ret atoms of calls to an allocator (ALLOC; env JUDGE_ALLOC=name,name): memory no global's own
ALLOC_USED = []     # storage and no other allocation overlaps; a verdict that relied on it says so
EARLY_ASSUMED = set()  # (side, frame offset): a spill slot whose address is taken only later (Side.is_memory)
GLOBALS_USED = set()  # globals assumed not reached through a pointer (JUDGE_GLOBALS_PRIVATE=0: off)
_NAMES = None


def callee_name(tgt):
    """Base name of a direct call's target: ours by symbol, the original's by address (JUDGE_CONV's table)."""
    global _NAMES
    if not (isinstance(tgt, tuple) and tgt[:2] == ("a", "sym")):
        return None
    x = tgt[2]
    if isinstance(x, int):
        if _NAMES is None:
            _NAMES = {}
            if os.environ.get("JUDGE_CONV"):
                for k, e in json.load(open(os.environ["JUDGE_CONV"])).items():
                    _NAMES[int(k, 16)] = e.get("sym", "")
        x = _NAMES.get(x, "")
    return re.sub(r"^[@_]|@\d+$", "", str(x).split("#")[0])


NORETURN = {"fatal", "ExitP2", "fatal_sz"} if "JUDGE_NORETURN" not in os.environ else set(os.environ["JUDGE_NORETURN"].split(","))


def noreturn(tgt):
    """Does a direct call's target never return (c2's fatal, ending in exit)? The code after it is never run."""
    return isinstance(tgt, tuple) and tgt[:2] == ("a", "sym") and callee_name(tgt) in NORETURN


_PURE = None
PURE_USED = set()       # callees taken to write no memory (JUDGE_PURE: tools/purefn.py's list, read off the original)


def pure_callee(tgt):
    """Does a direct call's target write no memory but its frame? Ours by the name the original's function has."""
    global _PURE
    if _PURE is None:
        _PURE = (set(), set())
        if os.environ.get("JUDGE_PURE") and os.environ.get("JUDGE_CONV"):
            vas = {int(x, 16) for x in json.load(open(os.environ["JUDGE_PURE"]))}
            names, out = set(), set()
            for k, e in json.load(open(os.environ["JUDGE_CONV"])).items():
                (names if int(k, 16) in vas else out).add(e.get("sym", ""))
            _PURE = (vas, names - out - {""})
    if not (isinstance(tgt, tuple) and tgt[:2] == ("a", "sym")):
        return False
    if (LINK["names"].get(tgt[2]) in _PURE[0]) if LINK and isinstance(tgt[2], str) else \
            tgt[2] in (_PURE[0] if isinstance(tgt[2], int) else _PURE[1]):
        PURE_USED.add(tgt[2])
        return True
    return False


def readonly(c, ts):
    """Is the address in a table of the original's read-only section (`BIT_masks[k]`)? No store reaches it."""
    for t in ts:
        if t[0] == "a" and t[1] == "sym":
            v = t[2] if isinstance(t[2], int) else KNOWN_ADDR.get(t[2])
            return v is not None and LINK["rdata"][0] <= v < LINK["rdata"][1]
    return False


def mem_alias(a1, s1, a2, s2):
    """May the accesses [a1, s1 bits) and [a2, s2 bits) overlap? Same linear base, disjoint ranges: no. Frame
    addresses of the original layout against heap addresses: no."""
    c1, t1 = lin(a1)
    c2, t2 = lin(a2)
    if LINK and (readonly(c1, t1) or readonly(c2, t2)):
        return False
    if t1 == t2:
        d = (c1 - c2) & M32
        d = d - (1 << 32) if d & 0x80000000 else d
        return -(s1 // 8) < d < s2 // 8
    f1 = any(t[0] == "a" and t[1] in ("fa", "fobj") for t in t1)
    f2 = any(t[0] == "a" and t[1] in ("fa", "fobj") for t in t2)
    s1_ = any(t[0] == "a" and t[1] == "sym" for t in t1) and len(t1) == 1
    s2_ = any(t[0] == "a" and t[1] == "sym" for t in t2) and len(t2) == 1
    if s1_ and s2_ and t1 != t2:
        return False                                       # two different globals
    if os.environ.get("JUDGE_GLOBALS_PRIVATE", "1") != "0" and (s1_ or s2_) and not (s1_ and s2_) and \
            not (f1 or f2):                                # a global's own storage against an address through a
        g = next(iter(t1 if s1_ else t2))                  # pointer: not the same (the compiler reorders such stores
        GLOBALS_USED.add(g[2])                             # only when the global's address is not taken; stated)
        return False
    n1 = len(t1) == 1 and next(iter(t1)) in FRESH
    n2 = len(t2) == 1 and next(iter(t2)) in FRESH
    if (n1 and (s2_ or n2)) or (n2 and s1_):
        ALLOC_USED.append(1)
        return False                                       # an allocator's fresh block against a global or another
    if f1 and f2 and t1 != t2:
        return False                                       # two different escaped frame objects
    return True


class Exec:
    """Executes one block of one side."""

    def __init__(self, side, st, cleanups=None):
        self.side, self.st, self.at = side, st, None
        self.cleanups = cleanups                           # the callee stack pops of the paired block's calls

    # operands ---------------------------------------------------------------------------------------------
    def addr_of(self, o, ins):
        """Address expression of a memory operand (capstone text), or ("frame", offset) for a non-escaped local. Our
        side of a /FAsc listing is also capstone text (the code bytes), so its frame operands are the reader's bytes;
        a text listing's operand may instead name a declared variable (`name[esp + N]`), whose frame offset is N plus
        the declaration (docs/c2/judge.md section 6)."""
        extra = 0
        if self.side.listing and self.side.fsyms:          # a declared variable's operand is `name[esp + N]`
            m = FRAME_TEXT.search(o)
            if m and m.group(1) in self.side.fsyms:
                extra = self.side.fsyms[m.group(1)]         # the name's declaration value
                o = re.sub(re.escape(m.group(1)) + r"\s*(?=\[)", "", o, count=1)
        c = re.sub(r"^(\w+)\s+ptr\s+", "", o.strip(), flags=re.I)
        m = re.match(r"^(?:(\w+)\s+ptr\s+)?(?:[cdefgs]s:)?(?:[$\w?@]+\$)?\[(.*)\](?:\s*\[\s*(?:e?[a-d]x|[abcd][lh]|e?[sd]i|e?[sb]p)\s*\])?$",
                     c, re.I)
        if not m:
            raise Unknown("operand %r" % o)
        parts = []
        for sign, t in re.findall(r"([+-]?)\s*([^+-]+)", m.group(2)):
            t = t.strip()
            if not t:
                continue
            k = -1 if sign == "-" else 1
            if "*" in t:
                r, s = t.split("*")
                parts.append(scale(self.reg(r.strip()), int(s) * k))
            elif t in FAM:
                parts.append(scale(self.reg(t), k))
            else:
                parts.append(C(_num(t) * k))
        a = add(*parts)
        if extra:                                          # name[N] -> [N + the declaration]
            a = add(a, C(extra))
        if self.side.fsyms and not self.side.listing:      # measure the frame base (pass 2, capstone texts): our
            mm = re.search(r"([$\w?@]+\$\d*)\[", ins.text or "")   # access minus the variable's declared value
            off = self.frame_off(a) if mm and mm.group(1) in self.side.fsyms else None
            if off is not None:
                self.side.fcands.append(off - self.side.fsyms[mm.group(1)])
        if ins.sym and ins.sym[2]:                         # a relocated displacement: our symbol
            c, ts = lin(a)
            a = mk_sum(c, {**ts, ("a", "sym", ins.sym[0]): 1})
        elif self.side.image:
            c, ts = lin(a)
            if self.side.image[0] <= c < self.side.image[1]:
                a = mk_sum(0, {**ts, ("a", "sym", c): 1})
        return a

    def frame_off(self, a):
        """The entry-relative offset of a frame address (esp-based), or None."""
        c, ts = lin(a)
        if len(ts) == 1:
            (t, k), = ts.items()
            if t == ("a", "init", "esp") and k == 1:
                d = c - (1 << 32) if c & 0x80000000 else c
                return d
        return None

    def fa(self, off):
        """An escaped local's address: an atom paired with the other side's (frame layouts differ)."""
        return ("a", "fa", off)

    def frame_value(self, a):
        """Frame addresses that escape as values become fa atoms (pass 1: one per offset, incoming arguments keep
        their offset; pass 2: the escaped region's base atom plus the offset in it)."""
        off = self.frame_off(a)
        if off is None:
            return a
        self.side.seq += 1
        self.side.taken.append((self.st.node, self.side.seq, off))
        if self.side.regions is not None:
            r = self.side.region_of(off)
            if r is not None:
                return add(("a", "fobj", r[2]), C(off - r[0]))
            return self.fa(off) if off <= 0 else a
        if off <= 0 or self.side.reach is not None and off > 0 and any(r[0] == off for r in self.side.reach):
            self.side.escapes.add(off)                     # (above 0: a parameter's home, or a local put there)
            return self.fa(off)
        return a

    def frame_mem(self, off, bits=32):
        """The memory address of frame offset off if it is memory, else None (a variable of the state)."""
        if off in self.st.pushed:
            return None
        if self.side.regions is not None:
            r = self.side.region_of(off)
            return add(("a", "fobj", r[2]), C(off - r[0])) if r is not None else None
        if self.side.reach is None and off > 0 or not self.side.escaped:
            return None
        if self.side.reach is not None and not self.side.is_memory(off, self.at, bits):
            return None                                    # no address taken (so far) reaches it: a private variable
        return self.fa(off)

    def leave_memory(self, at):
        """After the last instruction that uses a frame address: the slots it reached are variables again, holding what
        memory holds now."""
        for r in self.side.reach or ():
            if r[3] and at in r[4]:
                for o in range(r[0], r[1], 4):
                    if self.side.escaped and o not in self.st.pushed and not self.side.is_memory(o, at, 32, True):
                        self.st.slots[o] = self.load(add(("a", "init", "esp"), C(o & M32)), 32)

    def size(self, o, default=32):
        m = re.match(r"^\s*(\w+)\s+ptr\b", o)
        return SIZE.get(m.group(1), default) if m else default

    def reg(self, r):
        f = FAM[r]
        v = self.st.get(f) if f != "esp" else add(("a", "init", "esp"), C(-self.st.depth))
        b = REGBITS[r]
        if b == 32:
            return v
        if r[-1] == "h" and len(r) == 2:
            return op("trunc", 8, op("shr", v, C(8)))
        return op("trunc", b, v)

    def set_reg(self, r, v):
        f = FAM[r]
        if f == "esp":
            off = self.frame_off(v)
            if off is None and v[0] == "op" and v[1] == "and":   # `and esp, -8`: an aligned frame. Offsets are taken
                ks = [x for x in v[2:] if is_c(x)]                  # as if the entry esp were aligned already: both
                rest = [x for x in v[2:] if not is_c(x)]            # sides assume it, and slots are state compared by
                if len(ks) == 1 and len(rest) == 1:                 # content, so the layouts still pair
                    m = ks[0][1] - (1 << 32) if ks[0][1] & 0x80000000 else ks[0][1]
                    o = self.frame_off(rest[0])
                    if o is not None and m < 0 and (-m) & (-m - 1) == 0:
                        off = o & m
                        v = add(("a", "init", "esp"), C(off & M32))
            if off is None:
                raise Unknown("esp set to %s" % show(v))
            self.st.depth = -off
            return
        b = REGBITS[r]
        if b == 32:
            self.st.regs[f] = v
        elif r[-1] == "h" and len(r) == 2:
            self.st.regs[f] = op("merge", 8, "hi", self.st.get(f), v)
        else:
            old = self.st.get(f)
            self.st.regs[f] = op("merge", b, "lo", old, v)

    def load(self, a, bits):
        return self.st.known(self._load(a, bits))

    def _load(self, a, bits):
        off = self.frame_off(a)
        fm = self.frame_mem(off, bits) if off is not None else None
        if off is not None and fm is None:
            self.side.slot_use(off, bits)
            self.side.seq += 1
            self.side.reads.append((self.st.node, self.side.seq, off, bits // 8))
            if bits != 32:
                return op("trunc", bits, self.st.slot(off))
            return self.st.slot(off)
        if fm is not None:
            a = fm
        kept = fm is not None and self.side.kept_in(off, self.at)
        phi, ch, last = self.st.phi("mem"), [], None
        for e, t in self.st.inh + list(zip(self.st.effects, self.st.eff_atoms)):
            if not self._may_alias(e, a, bits) or kept and e[0] == "st" and \
                    self.side.eff_at.get(t) not in self.side.wild and "fa" not in atoms_of(e[1]):   # (a store that cannot hold a frame address)
                continue
            v = e[2] if e[0] == "st" and e[3] == bits else None
            if v is not None and v[0] == "ld" and v[1] == bits and v[2] == a and v[3][:2] == ("mem", phi) and \
                    v[3][2][1:] == tuple(ch[:len(v[3][2]) - 1]) and all(
                        EFFECT_OF[c][0] == "st" and not mem_alias(EFFECT_OF[c][1], EFFECT_OF[c][3], e[1], bits)
                        for c in ch[len(v[3][2]) - 1:]):   # (stores since then that miss e's address do not matter:
                continue                                   # if e is this address, they missed it too)
                #                                            a store of what this address held: whether it is this
            ch.append(t)                                   # address or not, the load reads the same value
            last = e
        if last is not None and last[0] == "st" and last[1] == a and last[3] == bits:
            return last[2] if bits == 32 else op("trunc", bits, last[2])   # the last store that may reach it is to
                                                           # this very address and width: its value
        if fm is not None and off > 0 and not ch and phi == ("a", "init", "mem"):
            v = ("a", "init", ("s", off))                  # the parameter itself
            return v if bits == 32 else op("trunc", bits, v)
        return ("ld", bits, a, ("mem", phi, ("chain",) + tuple(ch)))

    def effect(self, e):
        st = self.st
        st.effects.append(e)
        # named by the product node too: a block run on two paths (two nodes) has two sets of effects, and one name
        # for both let one path's pairing (its own order of independent stores) contradict the other's
        st.eff_atoms.append(("a", "eff", (self.side.name, st.node, st.blk, len(st.effects))))
        EFFECT_OF[st.eff_atoms[-1]] = e
        self.side.eff_at[st.eff_atoms[-1]] = self.at

    def _may_alias(self, e, a, bits):
        if e[0] == "st":
            return mem_alias(e[1], e[3], a, bits)
        if e[0] == "call" and pure_callee(e[1]):
            return False
        return True                                        # a call, a rep string operation

    def store(self, a, v, bits):
        off = self.frame_off(a)
        fm = self.frame_mem(off, bits) if off is not None else None
        if off is not None and fm is None:
            self.side.slot_use(off, bits)
            if bits != 32:
                old = self.st.slot(off)
                if off < 0 and old == ("a", "init", ("s", off)):      # above a byte put in a local never written: what
                    old = ("a", "init", ("s", "junk"))                # the stack held, the same nothing on both sides
                self.st.slots[off] = op("merge", bits, "lo", old, v)
            else:
                self.st.slots[off] = v
            return
        if fm is not None:
            a = fm
        self.effect(("st", a, v, bits))

    def val(self, o, ins, bits=None):
        """The value of a source operand."""
        o = o.strip()
        if o in FAM:
            return self.reg(o)
        if "[" in o:
            return self.load(self.addr_of(o, ins), self.size(o, bits or 32))
        if re.fullmatch(r"-?(0x[0-9a-f]+|\d+)", o):
            v = _num(o)
            if ins.sym and ins.sym[1]:
                return mk_sum(v, {("a", "sym", (ins.sym[3] if len(ins.sym) > 3 and ins.sym[3] else ins.sym[0])): 1})
            if self.side.image and self.side.image[0] <= v < self.side.image[1]:
                return ("a", "sym", v)
            return C(v)
        raise Unknown("operand %r in %s" % (o, ins.text))

    def write(self, o, v, ins):
        o = o.strip()
        if o in FAM:
            self.set_reg(o, v)
        elif "[" in o:
            self.store(self.addr_of(o, ins), v, self.size(o))
        else:
            raise Unknown("destination %r" % o)

    def bits(self, o):
        o = o.strip()
        return REGBITS[o] if o in FAM else self.size(o)

    # flags ------------------------------------------------------------------------------------------------
    def cond(self, cc):
        cc = CC_ALIAS.get(cc, cc)
        f = self.st.flags
        if f is None:
            raise Unknown("a branch on flags set before the block")
        kind = f[0]
        if kind in ("cmp", "test") and len(f) > 3 and f[3] < 32 and cc in ("l", "ge", "g", "le"):
            f = (kind,) + tuple(op("sext", f[3], v) for v in f[1:3])     # `cmp ax, k; jl`: the sign is bit 15, unlike
        if kind == "cmp":                                  # `movzx eax, ax; cmp eax, k; jl`
            a, b = f[1], f[2]
            return canon_cond(cc, a, b)
        if kind == "test":
            a, b = f[1], f[2]
            if a == b and cc in ("be", "a"):               # unsigned x <= 0
                return canon_cond("e" if cc == "be" else "ne", a, C(0))
            if a == b and cc in ("e", "ne", "s", "ns", "le", "g", "l", "ge"):
                return canon_cond(cc, a, C(0))             # test r, r is cmp r, 0 for these
            if cc in ("e", "ne"):                          # test x, y is and x, y compared with 0
                return canon_cond(cc, op("and", a, b), C(0))
            return ("cond", cc, "test", a, b)
        if kind == "res":
            r = f[1]
            if cc in ("e", "ne", "s", "ns"):
                return canon_cond(cc, r, C(0))
            if f[2] == "neg" and cc in ("b", "ae"):        # neg x sets carry when x is not 0
                return canon_cond("ne" if cc == "b" else "e", neg(r) if r[0] == "sum" else r, C(0))
            if len(f) > 3 and cc in ("b", "ae"):
                return canon_cond("ne" if cc == "b" else "e", f[3], C(0))
            return ("cond", cc, "res", f[2], r)
        if kind == "fcmp":
            return ("cond", cc, "fcmp", f[1], f[2])
        raise Unknown("flags %s" % kind)

    # one instruction --------------------------------------------------------------------------------------
    def step(self, i):
        self.at = i.addr
        st, mn = self.st, i.mn
        if mn in ("rep", "repe", "repne", "repz", "repnz") and i.ops.strip():
            w = i.ops.split()[0]                           # capstone: `rep` + `movsd dword ptr es:[edi], ...`
            mn, i = mn + " " + w, Ins(i.addr, mn + " " + w, "", i.sym, text=i.text)
        ops = split_ops(i.ops)
        mn = mn.replace("lock ", "")
        if self.side.listing and mn in ("offset", "fword", "tbyte", "xmmword") and len(ops) == 2:
            i = Ins(i.addr, mn, ops[1], i.sym, i.target, i.text)   # a listing's operand prefix: a type, not an
            ops = [ops[1]]                                         # instruction
        if mn in ("nop", "npad", "int3", "fwait", "wait") or (mn == "mov" and len(ops) == 2 and ops[0] == ops[1]
                                                               and ops[0] in FAM):
            return
        if mn == "lea" and len(ops) == 2 and "[" in ops[1] and ops[0] in FAM:
            a = self.addr_of(ops[1], i)
            if ops[0] == "esp":
                self.set_reg("esp", a)
            else:
                self.set_reg(ops[0], self.frame_value(a) if FAM[ops[0]] != "ebp" else a)
            return
        if mn == "mov":
            b = self.bits(ops[0])
            v = self.val(ops[1], i, b)
            if ops[0] == "esp" or ops[0] == "ebp" and ops[1] == "esp":
                if ops[0] == "ebp" and self.frame_off(v) is not None:
                    self.side.ebp_at = self.frame_off(v)
                if ops[0] == "esp" and v[:2] == ("a", "fa"):    # the frame pointer saved as an escaped address
                    v = add(("a", "init", "esp"), C(v[2] & M32))
                self.set_reg(ops[0], v)
                return
            self.write(ops[0], self.frame_value(v) if ops[0] not in ("ebp",) else v, i)
            return
        r = table_ref(i) if mn == "movzx" else None
        if r and r[1] == "bt":                             # a byte index table: the case number, kept symbolic
            self.write(ops[0], ("op", "btab", (r[0], r[2]), self.reg(r[3])), i)
            return
        if mn in ("movzx", "movsx"):
            b = self.bits(ops[1])
            v = self.val(ops[1], i, b)
            self.write(ops[0], op("zext" if mn == "movzx" else "sext", b, v), i)
            return
        if mn == "push":                                   # below every local: state, not memory, even when a
            if self.side.listing and ops[0] in FAM:
                v = self.reg(ops[0])                       # a listing without bytes: a saved register is a save
            else:                                          # (the capstone flag `PTR reg` is the other side's)
                v = self.frame_value(self.val(ops[0], i))  # frame address escapes (call arguments, saves)
            st.depth += 4
            self.side.slot_use(-st.depth, 32)
            st.slots[-st.depth] = v
            st.pushed.add(-st.depth)
            if i.addr in self.side.alloc_pushes:
                return
            if not (v[0] == "a" and any(v[1] == k for k in ("init", "phi", "clob")) and
                    (v[2] in CALLEE_SAVED or (isinstance(v[2], tuple) and v[2][0] == "reg" and v[2][1] in CALLEE_SAVED))) \
                    or ops[0] in self.side.passes:
                st.pushes.append(v)                        # a save of a callee-saved register is no argument
            return
        if mn == "pop":
            self.side.slot_use(-st.depth, 32)
            v = st.slot(-st.depth)
            st.depth -= 4
            self.write(ops[0], v, i)
            return
        if mn == "xchg":
            a, b = self.val(ops[0], i), self.val(ops[1], i)
            self.write(ops[0], b, i)
            self.write(ops[1], a, i)
            return
        if mn in ("bsf", "bsr", "add", "sub", "adc", "sbb", "and", "or", "xor", "imul", "shl", "sal", "shr", "sar", "inc", "dec",
                  "neg", "not", "rol", "ror") and not (mn == "imul" and len(ops) == 1):
            return self.arith(mn, ops, i)
        if mn in ("cmp", "test"):
            b = self.bits(ops[0])
            a, c = self.val(ops[0], i, b), self.val(ops[1], i, b)
            st.flags = (mn, a, c, b)
            return
        if mn in ("cdq",):
            st.regs["edx"] = op("sar", self.reg("eax"), C(31))
            return
        if mn in ("idiv", "div", "mul") or (mn == "imul" and len(ops) == 1):
            d = self.val(ops[0], i)
            hi, lo = self.reg("edx"), self.reg("eax")
            if mn in ("idiv", "div"):
                st.regs["eax"] = op("quot", mn, hi, lo, d)
                st.regs["edx"] = op("rem", mn, hi, lo, d)
            else:
                st.regs["eax"] = op("mul", lo, d)
                st.regs["edx"] = op("mulhi", mn, lo, d)
            st.flags = None
            return
        if mn.startswith("set"):
            self.write(ops[0], op("bool", self.cond(mn[3:])), i)
            return
        if mn.startswith("cmov"):
            cnd = self.cond(mn[4:])
            self.write(ops[0], op("sel", cnd, self.val(ops[1], i), self.val(ops[0], i)), i)
            return
        if mn == "call":
            return self.call(i, ops)
        if mn.startswith("rep") or re.fullmatch(r"(movs|stos|lods|scas|cmps)[bwd]", mn.split()[-1]) and (
                not ops or "es:" in i.ops):
            return self.string(re.sub(r"\s+", " ", mn), i)
        if mn in ("cld", "std"):
            return
        if mn == "leave":
            self.set_reg("esp", self.reg("ebp"))
            v = self.load(add(("a", "init", "esp"), C(-st.depth)), 32)
            st.depth -= 4
            st.regs["ebp"] = v
            return
        if mn.startswith("f") or mn.endswith(("ss", "sd")) or mn.startswith(("cvt", "ucomis", "comis", "xorp",
                                                                              "movap", "movup", "pxor", "movd",
                                                                              "movq")):
            return self.flt(mn, ops, i)
        if mn == "sahf":
            st.flags = ("fcmp",) + tuple(st.fsw[1:]) if st.fsw else None
            if st.flags is None:
                raise Unknown("sahf without fnstsw")
            return
        raise Unknown("instruction %s" % i.text)

    def arith(self, mn, ops, i):
        st = self.st
        b = self.bits(ops[0])
        if mn in ("inc", "dec", "neg", "not"):
            x = self.val(ops[0], i, b)
            r = {"inc": lambda: add(x, C(1)), "dec": lambda: add(x, C(-1)), "neg": lambda: neg(x),
                 "not": lambda: add(neg(x), C(-1))}[mn]()
            if b != 32:
                r = op("trunc", b, r)
            self.write(ops[0], r, i)
            if mn != "not":
                st.flags = ("res", r, mn)
            return
        if mn == "imul" and len(ops) == 3:
            x, y = self.val(ops[1], i, b), self.val(ops[2], i, b)
            r = op("mul", x, y)
            self.write(ops[0], r, i)
            st.flags = None
            return
        if mn in ("bsf", "bsr"):                           # ZF: the source is 0 (the result is undefined then)
            y = self.val(ops[1], i, b)
            self.write(ops[0], op(mn, y), i)
            st.flags = ("cmp", y, C(0))
            return
        x, y = self.val(ops[0], i, b), self.val(ops[1], i, b)
        if mn == "xor" and ops[0] == ops[1]:
            r = C(0)
        elif mn == "sub" and ops[0] == ops[1]:
            r = C(0)
        elif mn == "add":
            r = add(x, y)
        elif mn == "sub":
            r = add(x, neg(y))
        elif mn in ("and", "or", "xor"):
            r = op(mn, x, y)
        elif mn == "imul":
            r = op("mul", x, y)
        elif mn in ("shl", "sal"):
            r = op("shl", x, y)
        elif mn in ("shr", "sar", "rol", "ror"):
            r = op(mn, op("sext", b, x) if mn == "sar" and b < 32 else x, y)
        elif mn in ("adc", "sbb"):
            cf = op("bool", self.cond("b"))
            r = add(x, y, cf) if mn == "adc" else add(x, neg(y), neg(cf))
        else:
            raise Unknown(mn)
        if b != 32:
            r = op("trunc", b, r)
        self.write(ops[0], r, i)
        if mn == "sub":
            st.flags = ("cmp", x, y, b)                  # the flags of a - b are cmp a, b's
        elif mn in ("and",):
            st.flags = ("test", x, y) if False else ("res", r, mn)
        else:
            st.flags = ("res", r, mn)
            if mn == "sbb" and x == y and cf[0] in ("op", "c"):    # sbb r, r leaves the carry as it was
                st.flags = ("res", r, mn, cf)

    def call(self, i, ops):
        st = self.st
        # a direct call: `0x401000` (capstone) or `near ptr 401000` (a listing; cl prints hex without 0x)
        m = re.fullmatch(r"\s*(?:near ptr\s+)?(0x[0-9a-f]+|[0-9a-f]*\d[0-9a-f]*)\s*", i.ops, re.I)
        if m:
            name = i.sym[0] if i.sym else None
            tgt = ("a", "sym", name if name else _num(m.group(1)))
        else:                                              # through a register or memory (a virtual call, an import)
            tgt = self.val(ops[0], i)
            name = i.sym[0] if i.sym else None
        self.last_target = tgt
        conv, pop = convention(name.split("#")[0] if name else name, len(st.pushes), indirect=tgt[0] != "a")
        own = False
        if LINK and tgt[0] == "a" and tgt[1] == "sym":     # both sides machine code of a whole link: each by its own
            e = linked_conv(tgt[2])                        # convention table, the parameters by place (eq_places)
            if e:
                self.linked_call(tgt, e)
                return
        imp = import_name(tgt) if LINK else None
        if imp:                                            # a DLL import: its name says how it is called
            self.import_call(tgt, imp)
            return
        if tgt[0] != "a" and name is None:                 # an indirect call: virtual (thiscall) only through a
            c_, ts_ = lin(tgt[2]) if tgt[0] == "ld" else (0, {})   # vtable, `call [[obj] + k]`; else a function
            virtual = len(ts_) == 1 and next(iter(ts_))[0] == "ld"     # pointer: cdecl when the caller cleans up
            nxt = getattr(self, "next_ins", None)
            if not virtual:
                cdecl = nxt is not None and nxt.mn == "add" and re.match(r"\s*esp\s*,", nxt.ops)
                conv, pop = ("cdecl", 0) if cdecl else ("stdcall", 4 * len(st.pushes))
                own = True                                 # each side reads its own cleanup
        k = len(st.calls)
        if (name or "").lstrip("_") in ("chkstk", "alloca_probe", "alloca_probe_16") or (
                self.cleanups is not None and k < len(self.cleanups) and self.cleanups[k][0] == "chkstk"):
            size = self.reg("eax")                         # the stack probe: esp -= eax, nothing else observable
            if not is_c(size):
                raise Unknown("a stack probe of a non-constant size")
            st.depth += size[1]
            st.calls.append(("chkstk", 0))
            st.regs["eax"] = ("a", "clob", (self.side.name, st.node, len(st.effects), "chk"))
            return
        if self.cleanups is not None and not own:          # the original's side: the paired call's cleanup
            if k >= len(self.cleanups):
                pop = 4 * len(st.pushes) if tgt[0] != "a" else 0
            else:
                conv, pop = self.cleanups[k]
        args = ("args",) + tuple(reversed(st.pushes))
        cc = None
        if tgt[0] == "a" and tgt[1] == "sym" and not own:
            if self.cleanups is None:                      # ours: the decoration's convention, every parameter
                e = custom_conv(name=name)
                if LINK:                                   # a cdecl (variadic) function whose first parameter LTCG
                    e = raw_conv(tgt[2])                   # put in a register: `warning(level, number, ...)`
                    if e and not e["args"]:
                        e = None
                    if e:
                        cc = ("cargs", ("rv",) + tuple(self.reg(r) for r in e["args"]), args)
                d = declared_params(name) if e else None
                if cc is not None:
                    pass
                elif e and name in OUR_PROCS:              # built /LTCG with the callee: the same custom convention
                    cc = ("cargs", ("rv",) + tuple(self.reg(r) for r in e["args"]), args)
                    pop = e["pops"]
                elif d:
                    vals = list(args[1:])
                    if d[0] == "fastcall":
                        vals = [self.reg("ecx"), self.reg("edx")][:d[1]] + vals
                    cc = ("pargs",) + tuple(vals[:d[1]])
            else:                                          # the original's: the table's registers and stack bytes
                e = custom_conv(va=tgt[2]) if isinstance(tgt[2], int) else None
                if e:
                    pop = e["pops"]
                    rvt = ("rv",) + tuple(self.reg(r) for r in e["args"])
                    RV_CALLEE[id(rvt)] = (rvt, tgt[2], tuple(e["args"]))
                    cc = ("cargs", rvt, args)
        left = []                                          # pushes for a later call: `f(g(x), 1, 2)` pushes 2 and 1,
        if conv in ("fastcall", "stdcall", "thiscall") and not own and 0 <= pop // 4 < len(st.pushes):   # calls g,
            left = st.pushes[:len(st.pushes) - pop // 4]   # then f. A callee that cleans up takes what it pops
            args = ("args",) + tuple(reversed(st.pushes[len(left):]))
            if cc is not None and cc[0] == "cargs":
                cc = ("cargs", cc[1], args)
            elif cc is not None:
                nreg = min(2, d[1]) if d[0] == "fastcall" else 0
                cc = ("pargs",) + (cc[1:1 + nreg] + args[1:])[:d[1]]
        nx = getattr(self, "next_ins", None)               # cdecl: `add esp, 12` right after it removes its three
        mx = re.match(r"\s*esp\s*,\s*(0x[0-9a-f]+|\d[0-9a-f]*h?)\s*$", nx.ops, re.I) if nx and nx.mn == "add" else None
        if conv == "cdecl" and tgt[0] == "a" and mx:       # arguments; a push below them is the frame's or a later
            n_ = _num(mx.group(1)) // 4                    # call's (`push ecx` at entry reserving a slot)
            if 0 < n_ < len(st.pushes):
                left = st.pushes[:len(st.pushes) - n_]
                args = ("args",) + tuple(reversed(st.pushes[len(left):]))
                if cc is not None:
                    cc = ("cargs", cc[1], args) if cc[0] == "cargs" else ("pargs",) + args[1:1 + n_]
        if cc is not None:
            eff = ("call", tgt, cc, ("regs",))
            self.effect(eff)
            st.calls.append((conv, pop))
            n = len(st.effects)
            ltcg_ours = self.cleanups is None and name in OUR_PROCS
            keep = set(e.get("keeps", [])) if self.cleanups is not None or ltcg_ours else set()
            st.regs["eax"] = ("a", "ret", (self.side.name, st.node, n))
            if callee_name(tgt) in ALLOC:
                FRESH.add(st.regs["eax"])
            if "edx" not in keep:
                st.regs["edx"] = ("a", "ret2", (self.side.name, st.node, n))
            if "ecx" not in keep:
                st.regs["ecx"] = ("a", "clob", (self.side.name, st.node, n))
            if self.cleanups is not None or ltcg_ours:
                for r in e.get("clobbers", []):
                    if r not in ("eax", "ecx", "edx") and r != "esp":
                        st.regs[r] = ("a", "clob", (self.side.name, st.node, n, r))
            st.depth -= pop
            st.pushes = left
            st.flags = None
            st.fst_ret = ("a", "fret", (self.side.name, st.node, n))
            return

        regs = ("regs",)
        if conv in ("thiscall", "fastcall"):
            regs += (self.reg("ecx"),)
        if conv == "fastcall":
            regs += (self.reg("edx"),)
        if conv == "fastcall" and tgt[0] == "a" and tgt[1] == "sym":    # ecx / edx of a callee known to have fewer
            regs = regs[:1 + std_params(tgt[2])]                        # than two parameters are left over, not passed
        if tgt[0] != "a" or LINK and tgt[1] != "sym":      # through a pointer: the convention is not known, ecx and
            regs = ("iregs", self.reg("ecx"), self.reg("edx"))   # edx may be arguments
        eff = ("call", tgt, args, regs)
        self.effect(eff)
        st.calls.append((conv, pop))
        n = len(st.effects)
        st.regs["eax"] = ("a", "ret", (self.side.name, st.node, n))
        if callee_name(tgt) in ALLOC:
            FRESH.add(st.regs["eax"])
        st.regs["edx"] = ("a", "ret2", (self.side.name, st.node, n))
        st.regs["ecx"] = ("a", "clob", (self.side.name, st.node, n))
        st.depth -= pop
        st.pushes = left
        st.flags = None
        st.fst_ret = ("a", "fret", (self.side.name, st.node, n))

    def import_call(self, tgt, name):
        """`call [__imp__malloc]`: cdecl (what `add esp, n` after it removes) or stdcall (`@n`), nothing in registers."""
        st = self.st
        m = re.search(r"@(\d+)$", name)
        nx = getattr(self, "next_ins", None)
        mx = re.match(r"\s*esp\s*,\s*(0x[0-9a-f]+|\d[0-9a-f]*h?)\s*$", nx.ops, re.I) if nx and nx.mn == "add" else None
        n = int(m.group(1)) // 4 if m else _num(mx.group(1)) // 4 if mx else len(st.pushes)
        if not m and not mx:
            n = min(n, IMPORT_ARGS.get(name.lstrip("_"), n))
        left = st.pushes[:len(st.pushes) - n] if n < len(st.pushes) else []
        vals = list(reversed(st.pushes[len(left):]))
        vals += [st.slot(4 * k - st.depth) for k in range(len(vals), n)]   # `push ecx` long before, as the argument
        self.effect(("call", tgt, ("args",) + tuple(vals), ("regs",)))
        pop = 4 * n if m else 0
        st.calls.append(("stdcall" if m else "cdecl", pop))
        k = len(st.effects)
        st.regs["eax"] = ("a", "ret", (self.side.name, st.node, k))
        if name.lstrip("_") in ALLOC:
            FRESH.add(st.regs["eax"])
        st.regs["edx"] = ("a", "ret2", (self.side.name, st.node, k))
        st.regs["ecx"] = ("a", "clob", (self.side.name, st.node, k))
        st.depth -= pop
        st.pushes = left
        st.flags = None
        st.fst_ret = ("a", "fret", (self.side.name, st.node, k))

    def linked_call(self, tgt, e):
        """A direct call between two functions of one link (judge --linked): its arguments are the registers the
        convention table lists and the stack bytes the callee pops, each named by its place."""
        st = self.st
        n = e["pops"] // 4
        left = st.pushes[:len(st.pushes) - n] if n < len(st.pushes) else []
        mine = list(reversed(st.pushes[len(left):]))[:n]
        vals = tuple(self.reg(q) for q in e["args"]) + tuple(mine)
        cc = ("places", tgt[2], ",".join(e["args"] + ["s%d" % (4 * k + 4) for k in range(len(mine))])) + vals
        if pure_callee(tgt):                               # no effect: a value, made from the arguments and what memory
            at = (self.side.name, st.node, 100000 + len(st.calls))   # holds now. Where it is called does not matter,
            mem = ("mem", st.phi("mem"), ("chain",) + tuple(t for _, t in st.inh) + tuple(st.eff_atoms))   # nor whether
            PURE_CALL[at] = ("call", tgt, cc, mem)         # it is when the result is not used
            st.calls.append(("linked", e["pops"]))
        else:
            self.effect(("call", tgt, cc, ("regs",)))
            st.calls.append(("linked", e["pops"]))
            at = (self.side.name, st.node, len(st.effects))
        keep = set(e.get("keeps", []))
        if "eax" in e.get("clobbers", ["eax"]):            # else the callee never writes it: the caller may go on using it
            st.regs["eax"] = ("a", "ret", at)
        if callee_name(tgt) in ALLOC:
            FRESH.add(st.regs["eax"])
        if "edx" not in keep:
            st.regs["edx"] = ("a", "ret2", at)
        if "ecx" not in keep:
            st.regs["ecx"] = ("a", "clob", at)
        for q in e.get("clobbers", []):
            if q not in ("eax", "ecx", "edx", "esp"):
                st.regs[q] = ("a", "clob", at + (q,))
        st.depth -= e["pops"]
        st.pushes = left
        st.flags = None
        st.fst_ret = ("a", "fret", at)

    def string(self, mn, i):
        st = self.st
        self.effect(("rep", mn, self.reg("ecx"), self.reg("esi") if "movs" in mn else self.reg("eax"),
                     self.reg("edi")))
        st.regs["ecx"] = C(0) if mn.split()[0] == "rep" else ("a", "strend", (self.side.name, st.node, len(st.effects), "ecx")) if mn.startswith("rep") else st.get("ecx")
        st.flags = ("res", ("a", "strend", (self.side.name, st.node, len(st.effects), "flags")), mn) if "cmps" in mn or "scas" in mn else st.flags
        n = len(st.effects)
        st.regs["esi"] = ("a", "strend", (self.side.name, st.node, n, "esi"))
        st.regs["edi"] = ("a", "strend", (self.side.name, st.node, n, "edi"))

    # x87 and SSE scalar -------------------------------------------------------------------------------------
    def fpush(self, v):
        self.st.fst.append(v)

    def fpop(self):
        if not self.st.fst:
            if getattr(self.st, "fst_ret", None) is not None and self.st.fst_under == 0:
                self.st.fst_under += 1
                return self.st.fst_ret                     # a float callee's result in st(0)
            self.st.fst_under += 1
            return self.st.phi(("st", self.st.fst_under))
        return self.st.fst.pop()

    def fget(self, k):
        while len(self.st.fst) <= k:
            self.st.fst.insert(0, self.st.phi(("st", "below", len(self.st.fst))))
        return self.st.fst[-1 - k]

    def fset(self, k, v):
        self.fget(k)
        self.st.fst[-1 - k] = v

    def fsrc(self, o, i, integer=False):
        o = o.strip()
        m = re.fullmatch(r"st\((\d)\)", o)
        if m:
            return self.fget(int(m.group(1)))
        if o == "st":
            return self.fget(0)
        v = self.load(self.addr_of(o, i), self.size(o))
        return op("i2f", v) if integer else op("fext", self.size(o), v)

    def flt(self, mn, ops, i):
        st = self.st
        m = re.fullmatch(r"f(i?)ld", mn)
        if m:
            self.fpush(self.fsrc(ops[0], i, integer=bool(m.group(1))))
            return
        if mn in ("fldz", "fld1"):
            self.fpush(("fc", "0" if mn == "fldz" else "1"))
            return
        m = re.fullmatch(r"f(i?)(st|stp)", mn) or re.fullmatch(r"f(i)(sttp)", mn)
        if m:
            v = self.fget(0)
            o = ops[0]
            if re.fullmatch(r"st\(\d\)|st", o.strip()):
                k = int(re.sub(r"\D", "", o) or 0)
                self.fset(k, v)
            else:
                bits = self.size(o)
                self.store(self.addr_of(o, i), op("f2i", bits, v) if m.group(1) else op("fround", bits, v), bits)
            if "p" in m.group(2):
                self.fpop()
            return
        m = re.fullmatch(r"f(i?)(add|sub|subr|mul|div|divr)(p?)", mn)
        if m:
            integer, o, pop = bool(m.group(1)), m.group(2), m.group(3)
            if len(ops) == 2:                              # fop st(i), st(0) / st(0), st(i)
                d = int(re.sub(r"\D", "", ops[0]) or 0)
                s = int(re.sub(r"\D", "", ops[1]) or 0)
                a, b = self.fget(d), self.fget(s)
            elif len(ops) == 1 and re.fullmatch(r"st\(\d\)", ops[0].strip()):
                k = int(re.sub(r"\D", "", ops[0]))           # capstone: `faddp st(i)` is st(i) = st(i) op st(0),
                if pop:                                    # popped; `fadd st(i)` is st(0) = st(0) op st(i)
                    d, a, b = k, self.fget(k), self.fget(0)
                else:
                    d, a, b = 0, self.fget(0), self.fget(k)
            elif len(ops) == 1:
                d, a, b = 0, self.fget(0), self.fsrc(ops[0], i, integer)
            else:
                d, a, b = 1, self.fget(1), self.fget(0)
                pop = "p"
            if o.endswith("r"):
                a, b = b, a
                o = o[:-1]
            r = op("f" + o, a, b) if o in ("add", "mul") else op("f" + o, a, b)
            self.fset(d, r)
            if pop:
                self.fpop()
            return
        if mn in ("fchs", "fabs", "fsqrt", "fsin", "fcos", "frndint"):
            self.fset(0, op(mn, self.fget(0)))
            return
        if mn == "fxch":
            k = int(re.sub(r"\D", "", ops[0]) or 1) if ops else 1
            a, b = self.fget(0), self.fget(k)
            self.fset(0, b)
            self.fset(k, a)
            return
        m = re.fullmatch(r"f(u?)com(i?)(p{0,2})", mn)
        if m:
            b = self.fsrc(ops[-1], i) if ops and not re.fullmatch(r"st\(\d\)", ops[-1].strip()) else None
            if ops and re.fullmatch(r"st\(\d\)", ops[-1].strip()):
                b = self.fget(int(re.sub(r"\D", "", ops[-1])))
            elif not ops:
                b = self.fget(1)
            a = self.fget(0)
            if m.group(2):
                st.flags = ("fcmp", a, b)
            else:
                st.fsw = ("fsw", a, b)
            for _ in m.group(3):
                self.fpop()
            return
        if mn == "ftst":
            st.fsw = ("fsw", self.fget(0), ("fc", "0"))
            return
        if mn in ("fnstsw", "fstsw"):
            if not st.fsw:
                raise Unknown("fnstsw without a compare")
            self.set_reg("ax", op("fswbits", st.fsw[1], st.fsw[2]))
            return
        if mn in ("fstp",) and not ops:
            self.fpop()
            return
        if mn == "fnclex" or mn == "fldcw" or mn == "fnstcw":
            raise Unknown("x87 control word (%s)" % mn)
        # SSE scalar
        m = re.fullmatch(r"(add|sub|mul|div|min|max|sqrt)(ss|sd)", mn)
        if m:
            a, b = self.xval(ops[0], i), self.xval(ops[1], i)
            self.xset(ops[0], op("f" + m.group(1), a, b), i)
            return
        if mn in ("movss", "movsd", "movaps", "movups", "movapd", "movd", "movq") and len(ops) == 2:
            self.xset(ops[0], self.xval(ops[1], i), i)
            return
        if mn in ("xorps", "xorpd", "pxor") and ops[0] == ops[1]:
            self.xset(ops[0], ("fc", "0"), i)
            return
        if mn in ("comiss", "ucomiss", "comisd", "ucomisd"):
            st.flags = ("fcmp", self.xval(ops[0], i), self.xval(ops[1], i))
            return
        if mn.startswith("cvt"):
            self.xset(ops[0], op(mn, self.xval(ops[1], i)), i)
            return
        raise Unknown("float instruction %s" % i.text)

    def xval(self, o, i):
        o = o.strip()
        if re.fullmatch(r"xmm\d", o):
            return self.st.get(o)
        if o in FAM:
            return self.reg(o)
        v = self.load(self.addr_of(o, i), self.size(o))
        return op("fext", self.size(o), v)

    def xset(self, o, v, i):
        o = o.strip()
        if re.fullmatch(r"xmm\d", o):
            self.st.regs[o] = v
        elif o in FAM:
            self.set_reg(o, v)
        else:
            self.store(self.addr_of(o, i), op("fround", self.size(o), v), self.size(o))

    # a block ----------------------------------------------------------------------------------------------
    def run(self, insns):
        """Execute a block and every block it alone enters by an unconditional transfer (a superblock: the other
        side may not split there); returns the terminator: ("jcc", cond, taken, fallthrough) / ("jmp", t) /
        ("ret", n). The blocks taken in are listed in st.absorbed."""
        blk = self.st.blk
        self.st.absorbed = []
        while True:
            self.side.ran.add(blk)
            term = None
            for q, i in enumerate(insns):
                self.next_ins = insns[q + 1] if q + 1 < len(insns) else None
                if is_jcc(i.mn):
                    term = ("jcc", self.cond(i.mn[1:]), target(i), self.side.next_addr(blk))
                    break
                if i.mn == "jmp" and target(i) is None and switch_targets(i):
                    r = table_ref(i)
                    x = self.reg(r[3])
                    tg = switch_targets(i)
                    if x[0] == "op" and x[1] == "btab":            # through a byte index table: compose
                        bs = TABLES[x[2][0]]["bt"].get(x[2][1], [])
                        comp = []
                        for b in bs:
                            comp.append(tg[b] if b < len(tg) else 0)
                        x, tg = x[3], comp
                    term = ("switch", x, tg)
                    break
                if self.side.tail(i):
                    depth = self.st.depth                  # a tail call: the callee returns to our caller with
                    self.call(i, split_ops(i.ops))         # our incoming arguments; nothing of ours is popped
                    self.st.depth = depth
                    if self.st.calls and noreturn(self.last_target):
                        return ("noret", 0)
                    return ("ret", 0)
                if i.mn == "jmp":
                    term = ("jmp", target(i))
                    break
                if i.mn.startswith("ret"):
                    return ("ret", _num(i.ops) if i.ops.strip() else 0)
                self.last_target = None
                self.step(i)
                if i.mn == "call" and noreturn(self.last_target):
                    return ("noret", 0)
                self.leave_memory(i.addr)
            if term is None:
                nxt = self.side.next_addr(blk)
                if nxt is None:
                    body = [x for x in insns if x.mn != "int3"]
                    if (insns and insns[-1].mn == "call") or (insns and insns[-1].mn == "int3" and
                                                             (not body or body[-1].mn == "call")):
                        return ("noret", 0)                # a call that does not return (a throw, exit), the int3
                    #                                        after it (a block of its own when our listing labels it)
                    raise Unknown("falls off the end of the function (%s's disassembly ends without ret/jmp: "
                                  "truncated?)" % ("our listing" if self.side.name == "o" else "the original"))
                term = ("jmp", nxt)
            if term[0] == "jmp":
                t = self.side.succ(term[1])
                if t not in self.side.cuts and t != self.side.entry and t not in self.st.absorbed and t != self.st.blk:
                    self.st.absorbed.append(t)
                    blk, insns = t, self.side.blocks[t]
                    continue
                return ("jmp", t)
            return term


EDGE_FACTS = {}       # (side, product node, successor block) -> (x, constant) known equal on that edge
EDGE_FACTS_USED = []


def edge_equality(c):
    """(taken?, x, constant) for a branch condition that proves x equal to a constant on one edge: `cmp x, k` with e
    (the taken edge) or ne (the fall-through); `test x, x` with e (x == 0 taken) or ne (x == 0 fall-through)."""
    if not (isinstance(c, tuple) and c and c[0] == "cond" and c[1] in ("e", "ne")):
        return None
    taken = c[1] == "e"
    if c[2] == "cmp":
        a, b = c[3], c[4]
        if is_c(a) and not is_c(b):
            a, b = b, a
        if is_c(b) and not is_c(a):
            return (taken, a, b)
        if a[0] == "a" and b[0] != "a" and not is_c(b):    # cmp ebx, [mem] with ebx holding a constant since the loop
            a, b = b, a                                    # head: the loaded value is ebx there
        if b[0] == "a" and a[0] != "a" and not is_c(a):
            return (taken, a, b)
    if c[2] == "test" and c[3] == c[4] and not is_c(c[3]):
        return (taken, c[3], C(0))
    return None


MERGE_AT = int(os.environ.get("JUDGE_MERGE", "60"))        # visits of one block pair before its paths are merged
MAX_NODES = int(os.environ.get("JUDGE_NODES", "20000"))     # block pairings (every path on its own between loop heads)


def canon_cond(cc, a, b):
    if cc in ("e", "ne"):                                  # setcc al; cmp eax, 0 is the condition itself
        x, k = (b, a) if is_c(a) else (a, b)
        while x[0] == "op" and x[1] == "zext":
            x = x[3]
        if is_c(k) and k[1] in (0, 1) and x[:2] == ("op", "bool") and x[2][0] == "cond":
            return x[2] if (cc == "ne") == (k[1] == 0) else negate(x[2])
    if cc in ("e", "ne") and (is_c(a) or is_c(b)):         # equality is unchanged by adding a constant to both:
        if is_c(b):                                        # x - k == 0 is x == k (32-bit wraparound on both sides)
            a, b = b, a
        k, ts = lin(b)
        if k and ts:
            a, b = C(a[1] - k), mk_sum(0, ts)
    if cc in ("l", "ge", "g", "le") and width(a) < 32 and width(b) < 32:    # neither has its sign bit set
        cc = {"l": "b", "ge": "ae", "g": "a", "le": "be"}[cc]
    if shape(a) > shape(b) and cc in CC_SWAP:
        a, b, cc = b, a, CC_SWAP[cc]
    if cc in ("ae", "ge", "be", "le") and is_c(a) and not is_c(b):     # k >= x is k + 1 > x, k <= x is k - 1 < x, away
        k = (a[1] & M32) + (cc in ("ae", "ge"))                        # from the ends of every operand width
        if k & 0xffffffff and k not in (0x80, 0x100, 0x8000, 0x10000, 0x80000000):
            a, cc = C(k if cc in ("ae", "ge") else k - 1), {"ae": "a", "ge": "g", "be": "b", "le": "l"}[cc]
    if is_c(a) and not is_c(b) and (cc, a[1]) in (("a", 1), ("b", 0)):       # unsigned x < 1 is x == 0
        return canon_cond("e" if cc == "a" else "ne", b, C(0))
    return ("cond", cc, "cmp", a, b)


def decided(c):
    """True / False when a branch condition is an equality of two constants (a value an earlier branch fixed)."""
    if c[0] == "cond" and c[1] in ("e", "ne") and c[2] in ("cmp", "test") and is_c(c[3]) and is_c(c[4]):
        same = (c[3][1] == c[4][1]) if c[2] == "cmp" else (c[3][1] & c[4][1]) == 0
        return same == (c[1] == "e")
    return None


def negate(c):
    if c[2] == "cmp" and c[1] in CC_NEG:
        return canon_cond(CC_NEG[c[1]], c[3], c[4])
    return ("cond", CC_NEG.get(c[1], "!" + c[1])) + c[2:]


_CONV = None
LINK = None     # judge --linked: {names: our token -> original address, ours, conv: our address -> convention, orig: the
#                 original's table, bound: the original addresses that are functions of ours, args: JUDGE_ARGMAP}


def load_link(path):
    """tools/linkside.py's output directory, with JUDGE_CONV's table for the original's side."""
    global LINK
    j = json.load(open(os.path.join(path, "link.json")))
    names = {k: int(v, 16) for k, v in j["names"].items()}
    LINK = dict(names=names, ours=j["ours"], bound=set(names.values()),
                conv={int(k, 16): e for k, e in json.load(open(os.path.join(path, "conv.json"))).items()},
                orig={int(k, 16): e for k, e in json.load(open(os.environ["JUDGE_CONV"])).items()})
    LINK["rdata"] = j["rdata"]
    for k in ("ext_ours", "ext_orig"):
        f = os.path.join(path, k + ".json")
        LINK[k] = json.load(open(f)) if os.path.exists(f) else {}
    f = os.path.join(path, "ret.json")                     # what our source declares each function to return; a
    LINK["ret"] = json.load(open(f)) if os.path.exists(f) else {}   # wrong one fails in the callers that use it
    LINK["pubs"] = sorted(set(_symbols_cached(os.environ["JUDGE_SYMBOLS"]).values()))
    LINK["imports"] = {a: n for n, a in _symbols_cached(os.environ["JUDGE_SYMBOLS"]).items() if n.startswith("__imp__")}
    am = os.environ.get("JUDGE_LINKMAP")
    LINK["args"] = {int(k, 16): v for k, v in json.load(open(am)).items()} if am and os.path.exists(am) else {}
    for va in (int(x, 16) for x in j["match"]):            # byte-exact: the same convention, place by place
        e = LINK["orig"].get(va)
        if e:
            LINK["args"].setdefault(va, {q: q for q in e["args"] + ["s%d" % (4 * k + 4) for k in range(e["pops"] // 4)]})


def atoms_of(e):
    """The kinds of the atoms in an expression."""
    if not isinstance(e, tuple) or not e:
        return set()
    if e[0] == "a":
        return {e[1]}
    return set().union(*[atoms_of(x) for x in e if isinstance(x, tuple)])


def frame_reach(va, table):
    """[(first, past the last, the instruction that takes the address, its reach is bounded, its uses)] of the frame bytes
    reachable through an address the function takes, or None (any)."""
    e = LINK[table].get("%08x" % va)
    if e is None or e["lost"] or any(f[1] == -2 for f in e["frame"]):
        return None
    return [(o, (1 if o <= 0 else 1 << 16) if n < 0 else o + n, x, n >= 0, u) for o, n, x, u in e["frame"] if n]


def linked_conv(x):
    """The convention of a call target in its own link, or None (a cdecl function, the library, an import: standard)."""
    if isinstance(x, str):
        va = LINK["names"].get(x)
        e = LINK["conv"].get(int(x.split("#")[1], 16)) if va else None
    else:
        va = x if x in LINK["bound"] else None
        e = LINK["orig"].get(x) if va else None
    o = LINK["orig"].get(va) if va else None
    return real_args(e) if e and o and (declared_params(o["sym"]) or callee_cleans(o["sym"])) else None


def callee_cleans(name):
    """Is it a C++ function whose name says its callee removes the arguments (a method, __stdcall, __fastcall)?"""
    return bool(name) and name.startswith("?") and not name.endswith("ZZ") and \
        convention(name, 1) != ("cdecl", 0)


def real_args(e):
    """The convention entry without register arguments when the callee pops every declared byte: all its parameters are
    on the stack, and the register it seems to read is a scratch push or a variable set on some paths only."""
    d = declared_params((e["sym"] or "").split("#")[0])
    return dict(e, args=[]) if d and e["args"] and 4 * d[1] == e["pops"] else e


def raw_conv(x):
    """Our linked function's convention entry, whatever its name says about parameters."""
    return LINK["conv"].get(int(x.split("#")[1], 16)) if isinstance(x, str) and x in LINK["names"] else None


def link_instrs(path):
    """([Ins], tables) of one of tools/linkside.py's .o files."""
    out, t = [], {"jt": {}, "bt": {}}
    for l in open(path):
        if l.startswith("#"):
            p = l.split()
            kind = "jt" if p[0] == "#table" else "bt"
            t[kind][int(p[1], 16)] = [int(x, 16 if kind == "jt" else 10) for x in p[2:]]
            continue
        a, mn, ops, sym, imm, mem, isym = l.rstrip("\n").split("\t")
        out.append(Ins(int(a, 16), mn, ops, sym=(sym, imm == "1", mem == "1", isym or None) if sym else None,
                       text=mn + " " + ops))
    for k, i in enumerate(out):
        m = JT_ORIG.search(i.ops) if i.mn == "jmp" else BT_ORIG.search(i.ops) if i.mn == "movzx" else None
        kind = "jt" if i.mn == "jmp" else "bt"
        if m and not i.sym and int(m.group(2), 16) in t[kind]:
            out[k] = Ins(i.addr, i.mn, i.ops, target=(kind, int(m.group(2), 16)), text=i.text)
    return out, t


def judge_linked(va, orig_s, show_pairs=False):
    """Our function of the whole link (load_link's directory) against the original at `va` (hex). When that fails and the
    two sides inline different calls, again with the callees' code copied in on both sides (tools/splice.py)."""
    path = os.path.join(os.environ["JUDGE_LINK"], va + ".o")
    if not os.path.exists(path):
        return dict(verdict="UNKNOWN", reason="not in our link (inlined everywhere, or not written)")
    sp = os.path.join(os.environ["JUDGE_LINK"], "sp", va)
    res = judge_files_linked(path, orig_s, show_pairs) if os.environ.get("JUDGE_SPLICE") != "only" else None
    if res and res["verdict"] == "EQUIVALENT" or not os.path.exists(sp + ".json") or os.environ.get("JUDGE_SPLICE") == "0":
        return res
    j = json.load(open(sp + ".json"))
    at = "%08x" % int(LINK["ours"][va], 16)
    LINK["ext_ours"][at], LINK["ext_orig"][va] = j["ours"], j["orig"]
    again = judge_files_linked(sp + ".o", sp + ".s", show_pairs)
    note = "%d callee(s) inlined by one side alone copied in on both" % len(j["names"])
    if res is None or again["verdict"] == "EQUIVALENT":
        again["reason"] += "; " + note
        return again
    res["reason"] += " || %s: %s: %s" % (note, again["verdict"], again["reason"])
    return res


def judge_files_linked(path, orig_s, show_pairs=False):
    import tsweep
    org = tsweep.orig_instrs(orig_s)
    TABLES["r"] = load_orig_tables(orig_s)
    ours, TABLES["o"] = link_instrs(path)
    lo, hi = tsweep._addr_range(org.va0)
    names = {i.sym[0] for i in ours if i.sym} | {i.sym[3] for i in ours if i.sym and i.sym[3]}
    syms = _symbols_cached(os.environ["JUDGE_SYMBOLS"]) if os.environ.get("JUDGE_SYMBOLS") else {}
    known = {n: LINK["names"].get(n, syms.get(n)) for n in names if n in LINK["names"] or n in syms}
    end = max([a for a in syms.values() if isinstance(a, int)] or [lo + 0x10000000 - 0x1000]) + 0x1000   # a mask
    run = lambda: judge_pair(ours, orig_instrs(org), None, image=(lo, max(hi, end)), show_pairs=show_pairs,   # is no address
                             known=known, listing=False)
    t0 = time.time()
    UNPROVEN.clear()
    res = run()
    if res["verdict"] != "EQUIVALENT" and res.get("_home"):    # an output in a dead parameter's home: that rule first
        DEAD_FIRST.append(1)
        try:
            again = run()
        finally:
            DEAD_FIRST.clear()
        if again["verdict"] == "EQUIVALENT" or os.environ.get("JUDGE_RETRY_SHOW"):
            res = again
    took = time.time() - t0
    if res["verdict"] in ("MISMATCH", "UNKNOWN") and took < 60 and "JUDGE_NOSPLIT" not in os.environ and \
            not re.match(r"not in our link|\d+ instructions of the original", res["reason"]):
        for modes in ((None, None), ("top", "top"), (None, "one"), ("one", None), ("far", "far")):
            if modes != (None, None) and not res.get("_loops"):
                break
            CUT_MODE.update(o=modes[0], r=modes[1])
            SPLIT.append(1)
            try:
                again = run()
            except (Unknown, RecursionError):
                continue
            finally:
                CUT_MODE.clear()
                SPLIT.clear()
            if again["verdict"] == "EQUIVALENT":
                again["reason"] += "; branches taken one side at a time" + (
                    ", loops cut past their exit tests (%s/%s)" % modes if modes != (None, None) else "")
                return again
            if os.environ.get("JUDGE_DBG"):
                print("split", modes, again["verdict"], again["reason"][:300])
            if time.time() - t0 > 100:
                break
    un = dict(UNPROVEN)
    if res["verdict"] in ("MISMATCH", "UNKNOWN") and un and took < 8 and "JUDGE_NOSPLIT" not in os.environ:
        t1 = time.time()
        for way in orders(un):
            if time.time() - t1 > 40:
                break
            TRY_ORDER.clear()
            TRY_ORDER.update(way)
            try:
                again = run()
            except (Unknown, RecursionError):
                continue
            finally:
                TRY_ORDER.clear()
            if again["verdict"] == "EQUIVALENT":
                again["reason"] += "; one argument order tried per unproven callee"
                return again
    return res


UNPROVEN, TRY_ORDER = {}, {}        # callees without a proof met in this run -> (our places, the original's); one order
#                                     for every call of such a callee, tried when the order found call by call fails


def orders(un, most=48):
    """Every way to pair the places of the unproven callees, one order per callee, few enough to try."""
    each = []
    for va, (px, py) in sorted(un.items()):
        if len(py) > len(px) or len(px) < 2:
            continue
        ways = [dict(zip(py, q)) for q in itertools.permutations(px, len(py))] if len(px) <= 4 else []
        ways.sort(key=lambda w: -sum(a == b for a, b in w.items()))
        if ways:
            each.append([(va, w) for w in ways])
    n = 1
    for e in each:
        n *= len(e)
    if n > most:                                           # too many together: each callee alone
        return [[c] for e in each for c in e][:most]
    return [list(c) for c in itertools.product(*each)] if each else []


def unread(table, callee, place):
    """Does this callee never read that stack parameter (ptrext's loads: every read of its own, every tail jump)? The
    link leaves such a parameter in some callers' code and drops it in others: its value is no difference."""
    if place[0] != "s" or not place[1:].isdigit():
        return False
    m = re.search(r"#([0-9a-f]{8})$", callee) if isinstance(callee, str) else None
    e = LINK[table].get(m.group(1) if m else "%08x" % callee if isinstance(callee, int) else "")
    if e is None or e.get("lost") or place in e["args"]:
        return False
    k = int(place[1:])
    return not any(k - 3 <= int(o) < k + 4 for o in e["loads"]) and not any(f[0] >= 0 for f in e["frame"])


def eq_places(x, y, P):
    """The arguments of a call between two functions of one link, ours and the original's, each named by its place (a
    register, `s4` the first stack dword). Which of our places is which of the original's comes from the callee's own
    proof (LINK["args"]: {original place: ours}); without one they are paired in any order, and that is counted."""
    px, py = dict(zip(x[2].split(","), x[3:])), dict(zip(y[2].split(","), y[3:]))
    px = {k: v for k, v in px.items() if not unread("ext_ours", x[1], k)}
    py = {k: v for k, v in py.items() if not unread("ext_orig", y[1], k)}
    am = LINK["args"].get(y[1])
    if am is not None:
        am = {a: b for a, b in am.items() if a in py or b in px}
    if am is not None:
        if any(b not in px or a not in py for a, b in am.items()):
            return False
        REGORDER_PROVEN.append(1)
        return all(eq_arg(px[b], py[a], P) for a, b in am.items())   # a place the proof did not pair has no effect
    if not py and not px:
        return True
    REGORDER_ASSUMED.append(1)
    am = TRY_ORDER.get(y[1])
    if am is not None:
        return all(eq_arg(px[b], py[a], P) for a, b in am.items() if a in py and b in px)
    UNPROVEN[y[1]] = (tuple(px), tuple(py))
    m = P.mark()
    same = [k for k in py if k in px]
    if len(same) == len(py) and all(eq_arg(px[k], py[k], P) for k in same):
        return True
    P.undo(m)
    HELD_OFF.append(1)                                     # first without the pairings that claim a new invariant
    try:
        if eq_subbag(list(py.values()), list(px.values()), P):
            return True
    finally:
        HELD_OFF.pop()
    P.undo(m)
    return eq_subbag(list(py.values()), list(px.values()), P)


_STD = {}       # address and decorated name -> decorated name, every function of JUDGE_CONV's table


def custom_conv(name=None, va=None):
    """The original's /LTCG convention of a callee with a custom one (tools/ltcgconv.py's table, path in the
    environment variable JUDGE_CONV): {args, clobbers, keeps, pops, sym}; None when standard or unknown. Ours is
    looked up by decorated name, the original's by address (its calls carry no names)."""
    global _CONV
    if _CONV is None:
        _CONV = ({}, {})
        path = os.environ.get("JUDGE_CONV")
        if path:
            for k, e in json.load(open(path)).items():
                d = declared_params(e["sym"])
                _STD[int(k, 16)] = _STD[e["sym"]] = e["sym"]
                e = real_args(e)
                std = (["ecx", "edx"][:d[1]] if d[0] == "fastcall" else []) if d else None
                if e.get("custom") or e.get("keeps") or (std is not None and sorted(e["args"]) != sorted(std)):
                    _CONV[0][int(k, 16)] = e
                    _CONV[1][e["sym"]] = e
    if va is not None:
        return _CONV[0].get(va)
    return _CONV[1].get(name) if name else None


def std_params(sym):
    """How many parameters of a standard fastcall callee are in registers: from the decorated name in JUDGE_CONV's
    table, by name (ours) or address (the original's); 2 when the table does not have it."""
    custom_conv()                                          # loads the table
    d = declared_params(_STD.get(sym))
    return min(d[1], 2) if d and d[0] == "fastcall" else 2


def declared_params(name):
    """(convention, parameter count) from a fastcall/stdcall decoration; None otherwise."""
    m = re.fullmatch(r"([@_])\w+@(\d+)", name or "")
    if not m or int(m.group(2)) % 4:
        return None
    return ("fastcall" if m.group(1) == "@" else "stdcall"), int(m.group(2)) // 4


IMPORT_ARGS = {"malloc": 1, "free": 1, "calloc": 2, "realloc": 2, "wcslen": 1, "strchr": 2, "wcschr": 2, "wcsrchr": 2,
               "strrchr": 2, "_wtoi": 1, "atoi": 1, "exit": 1, "strncmp": 3, "wcsncmp": 3, "_wcsicmp": 2, "_stricmp": 2,
               "fclose": 1, "fflush": 1, "_close": 1, "longjmp": 2}      # cdecl imports whose cleanup is merged with a later one


def import_name(tgt):
    """`_malloc` of `call [__imp__malloc]` on either side; None for any other target."""
    if not (tgt[0] == "ld" and tgt[2][:2] == ("a", "sym")):
        return None
    x = tgt[2][2]
    x = LINK["imports"].get(x) if isinstance(x, int) else str(x).split("#")[0]
    return x[6:] if x and x.startswith("__imp__") and not x.startswith("__imp_load") else None


def convention(name, npush, indirect=False):
    """(convention, bytes the callee pops) from a decorated name (our side)."""
    if name is None:
        if indirect:
            return "thiscall", 4 * npush                  # a virtual call
        return "cdecl", 0
    n = name
    if n.startswith("__imp_"):
        n = n[6:]
    if n.startswith("?"):
        k = n.find("@@")
        if k < 0 or k + 2 >= len(n):
            return "cdecl", 0
        code = n[k + 2]
        if code == "Y" or code in "CDKLST":
            cc = n[k + 3] if k + 3 < len(n) else "A"
        else:
            cc = n[k + 4] if k + 4 < len(n) else "A"
        if cc in "EF":
            return "thiscall", 4 * npush
        if cc in "GH":
            return "stdcall", 4 * npush
        if cc in "IJ":
            return "fastcall", 4 * npush
        return "cdecl", 0
    m = re.fullmatch(r"_\w+@(\d+)", n)
    if m:
        return "stdcall", int(m.group(1))
    m = re.fullmatch(r"@\w+@(\d+)", n)
    if m:
        return "fastcall", max(0, int(m.group(1)) - 8)    # the first two dwords travel in ecx and edx
    return "cdecl", 0


def returns(name):
    """'void', 'int', 'int8', 'int16', 'float', 'int64' or None (unknown) from a decorated name."""
    if not name or not name.startswith("?"):
        return None
    k = name.find("@@")
    if k < 0:
        return None
    code = name[k + 2]
    j = k + 3 if (code == "Y" or code in "CDKLST") else k + 4
    j += 1                                                 # the convention letter
    if j < len(name) and name[j] == "?":
        j += 2                                             # a cv-qualified return (?B)
    t = name[j:j + 2]
    if t[:1] == "X":
        return "void"
    if t[:1] in "MNO":
        return "float"
    if t[:2] in ("_J", "_K"):
        return "int64"
    if t[:1] in "CDE" or t[:2] == "_N":
        return "int8"                                      # char, signed/unsigned char, bool: only al is set
    if t[:1] in "FG":
        return "int16"
    return "int"


# ---------------------------------------------------------------------------------------------------- comparison

class Pairing:
    """The bijection between our atoms and the original's, with a trail for undo."""

    def __init__(self, budget=2000000):
        self.fw, self.bw, self.trail = {}, {}, []
        self.symoff = {}                                   # our symbol -> the original's address
        self.memo = {}                                     # (id(x), id(y)) -> trail length when proved equal
        self.consts = {}                                   # entry atom -> the constant it is on every path
        self.known = {}                                    # our symbol -> its address in the original (the project's)
        self.extra = set()                                 # further pairings of entry values (second)
        self.arith = False                                 # eq: inside an arithmetic expression (judgesmt.py)
        self.ctx = 32                                      # eq: how many low bits of the value are read
        self.need = {}                                     # our block entry value -> low bits of it ever compared
        self.deferred, self.defer = [], True               # operand bags that match more than one way (eq_operands)
        self.steps, self.budget = 0, budget                # (only grows, also over an undo: stricter, never laxer)

    def mark(self):
        return len(self.trail)

    def undo(self, m):
        if len(self.trail) > m:
            self.memo = {k: v for k, v in self.memo.items() if v[0] <= m}
        while len(self.trail) > m:
            kind, a, b = self.trail.pop()
            if kind == "atom":
                del self.fw[a]
                del self.bw[b]
            elif kind == "const":
                del self.consts[a]
            elif kind == "extra":
                self.extra.discard((a, b))
            elif kind == "defer":
                self.deferred.remove(a)
            else:
                del self.symoff[a]

    def constphi(self, a, c):
        """a block entry value (either side) claimed equal to the constant c: checked on every incoming edge."""
        if a in self.consts:
            return self.consts[a] == c
        if not RELAXED[0] and (a in self.fw or a in self.bw):
            return False
        self.consts[a] = c                                 # it may be paired too: both are checked on every edge
        self.trail.append(("const", a, None))
        return True

    def second(self, a, b):
        """A value held twice (a register and a stack slot): a further pairing of entry values of one node, proven by
        the induction like any other. Only with a slot in it: between registers the search needs the refusal."""
        if a[1] != "phi" or b[1] != "phi" or a[2][1] != b[2][1]:
            return False
        if not any(isinstance(k, tuple) and k[0] == "s" and (RELAXED[0] or k[1] > 0) for k in (a[2][2], b[2][2])):
            return False
        if (a, b) not in self.extra:
            self.extra.add((a, b))
            self.trail.append(("extra", a, b))
        return True

    def bind(self, a, b):
        if a in self.fw:
            return self.fw[a] == b or self.second(a, b)
        if b in self.bw:
            return self.second(a, b)
        if a[1] != b[1] and not (a[1] in ("phi", "init") and b[1] in ("phi", "init")):
            return False
        free = getattr(self, "free", None)                 # the function's own /LTCG convention: its parameters
        if free and a[1] == b[1] == "init" and a[2] in free[0] and b[2] in free[1]:
            pass                                           # arrive elsewhere; paired one to one
        elif a[1] in ("init", "fobj") or b[1] in ("init", "fobj"):
            if a != b:
                return False                               # entry values (the convention), our frame object k
        if a[1] in ("ret", "ret2", "clob", "fret", "strend") and False:
            return False
        self.fw[a], self.bw[b] = b, a
        self.trail.append(("atom", a, b))
        return True


def low_of_phi(v):
    """The pseudo entry value "the low bits of this one" of trunc(bits, entry value), or None."""
    if v[0] == "op" and v[1] == "trunc" and v[3][:2] == ("a", "phi") and isinstance(v[3][2][2], str) and v[3][2][2] != "mem":
        side, node, key = v[3][2]
        return ("a", "phi", (side, node, ("lo", v[2], key)))
    return None


def part_of_phi(v):
    """low_of_phi, or the same for an entry value under a constant mask."""
    if v[0] == "op" and v[1] == "and" and len(v) == 4:
        k, x = (v[2], v[3]) if is_c(v[2]) else (v[3], v[2])
        if is_c(k) and x[:2] == ("a", "phi") and isinstance(x[2][2], str) and x[2][2] != "mem":
            return ("a", "phi", x[2][:2] + (("and", k[1], x[2][2]),))
    return low_of_phi(v)


def entry_addr(a, node):
    """Is the address made of globals and one node's entry values only? Then it can be evaluated on the node's edges."""
    c, ts = lin(a)
    return bool(ts) and all(t[0] == "a" and (t[1] == "sym" or t[1] == "phi" and t[2][1] == node and (
        isinstance(t[2][2], str) and t[2][2] != "mem" or isinstance(t[2][2], tuple) and t[2][2][0] == "s")) for t in ts)


HELD_OFF = []


def held_global(x, y, P):
    """One side reads memory (a global, a field) at a loop head or merge, the other has had its value in a register
    since before it: the invariant `register == [address]` there, proven on every edge into it like any pairing of
    entry values."""
    if (x[0] == "ld") == (y[0] == "ld") or HELD_OFF:
        return False
    ld, reg = (x, y) if x[0] == "ld" else (y, x)
    if not (reg[0] == "a" and reg[1] == "phi" and not (isinstance(reg[2][2], tuple) and reg[2][2][0] == "g") and
            reg[2][2] != "mem" and ld[1] == 32 and entry_addr(ld[2], reg[2][1]) and len(ld[3]) == 3 and
            ld[3][2] == ("chain",) and ld[3][1][:2] == ("a", "phi") and ld[3][1][2][1] == reg[2][1] and
            ld[3][1][2][2] == "mem"):
        return False
    cell = ("a", "phi", (ld[3][1][2][0], reg[2][1], ("g", ld[2])))
    pair = (cell, reg) if x is ld else (reg, cell)
    if pair not in P.extra:
        P.extra.add(pair)
        P.trail.append(("extra",) + pair)
    return True


SMT_IN = ("op", "sum", "cond", "c")
SMT_ROOT = SMT_IN + ("ld", "a")


def eq(x, y, P):
    """Are our x and the original's y the same value under the pairing (extended as needed)?"""
    up = P.ctx                                             # the low bits of this value that its user reads: they
    if x[0] == "op" and x[1] == "trunc" and x[:3] == y[:3]:     # pass down through a sum or a mask (their low bits
        P.ctx = min(up, x[2])                              # depend on no higher ones), never through a load's
    elif up < 32 and x[0] not in ("sum", "a") and not (x[0] == "op" and x[1] in ("and", "or", "xor", "mul")):  # address
        P.ctx = 32
    k = (id(x), id(y), P.ctx)
    if k in P.memo:
        P.ctx = up
        return True
    P.steps += 1
    if P.steps > P.budget:
        raise Unknown("comparison budget exhausted (%d steps)" % P.budget)
    root = not P.arith and x[0] in SMT_ROOT and y[0] in SMT_ROOT    # the outermost arithmetic of a value: its parts are
    was, P.arith = P.arith, x[0] in SMT_IN and y[0] in SMT_IN        # compared as parts of it, a load's address anew
    try:
        m = P.mark()
        r = _eq(x, y, P)
        if not r and root and SMT.Z3:
            P.undo(m)
            P.arith = False
            r = SMT.prove(x, y, P, eq, add, C)
    finally:
        P.ctx, P.arith = up, was
    if r:
        P.memo[k] = (len(P.trail), x, y)                   # x, y kept alive: an id is reused once freed
    return r


_ENTRY_FREE = {}         # id(term) -> (term, does it hold no entry value or frame address?)


def entry_free(x):
    """No parameter, entry register or frame address in x. One shared tuple that does hold one is not the same value on
    both sides (our `s4` is not the original's): the pairing has to be recorded, or a caller would take the place for one
    the callee never looks at."""
    e = _ENTRY_FREE.get(id(x))
    if e is None:
        r = not (x[0] == "a" and len(x) > 1 and x[1] in ("init", "fa")) if x and isinstance(x[0], str) else True
        e = _ENTRY_FREE[id(x)] = (x, r and all(entry_free(q) for q in x if isinstance(q, tuple)))
    return e[1]


def _eq(x, y, P):
    if x is y and entry_free(x):
        return True
    if x[0] == "places" and y[0] == "places":
        return eq_places(x, y, P)
    if x[0] == "cargs" and y[0] == "cargs":              # both /LTCG, read off the same table's registers: by
        return eq(x[1], y[1], P) and eq(x[2], y[2], P)   # register (a swapped argument pair is a difference)
    if x[0] == "args" and y[0] == "cargs":               # ours cdecl (a probe without the callee), the original's
        return eq_conv(("pargs",) + tuple(x[1:]), y, P)   # /LTCG custom one: the same parameters, some in registers
    if x[0] == "pargs" or y[0] == "cargs":
        return x[0] == "pargs" and y[0] == "cargs" and eq_conv(x, y, P)
    for p_, c_, side in ((x, y, "o"), (y, x, "r")):     # a block's entry value that is a constant on every path
        if p_[0] == "a" and p_[1] == "phi" and c_[0] == "c":
            return P.constphi(p_, c_)
        if c_[0] == "c" and low_of_phi(p_):                # `mov bl, 12` before a loop: only the low part is constant
            return P.constphi(low_of_phi(p_), c_)
    if x[0] == "a" and x[1] == "fa" and dead_out(x, y, P):
        return True
    if x[0] != y[0]:
        if held_global(x, y, P):
            return True
        if x[0] == "sum" or y[0] == "sum" or x[0] == "a" and x[1] == "sym" or y[0] == "a" and y[1] == "sym":
            return eq_sum(x, y, P)
        return False
    t = x[0]
    if t == "c":
        return x[1] == y[1]
    if t == "a":
        if x[1] == "sym" and y[1] == "sym":
            return eq_sum(x, y, P)
        if x[1] == "eff" and y[1] == "eff" and x not in P.fw and y not in P.bw and x in EFFECT_OF and y in EFFECT_OF:
            return eq(EFFECT_OF[x], EFFECT_OF[y], P) and P.bind(x, y)
        if x[1] in ("ret", "ret2", "fret") and (x[2] in PURE_CALL or y[2] in PURE_CALL):
            return x[1] == y[1] and x[2] in PURE_CALL and y[2] in PURE_CALL and eq(PURE_CALL[x[2]], PURE_CALL[y[2]], P)
        P.need[x] = max(P.need.get(x, 0), P.ctx)
        if DEAD_FIRST and x[1] == "fa" and y[1] == "fa" and y[2] > 0 and dead_out_linked(x, y, P):
            return True
        return P.bind(x, y) or x[1] == "fa" and dead_out_linked(x, y, P)
    if t == "sum":
        return eq_sum(x, y, P)
    if t == "args" and len(x) != len(y):                   # `push ecx` at entry, for a local, seen as one more argument
        k = min(len(x), len(y))                            # of a call that nothing cleans up after (`fatal(2)`)
        if not (all(leftover(v, P, 0) for v in x[k:]) and all(leftover(v, P, 1) for v in y[k:])):
            return False
        x, y = x[:k], y[:k]
    if len(x) != len(y):
        return False
    if t == "op" and x[1] == y[1] == "trunc" and x[2] == y[2] and all(
            v[3][0] == "a" and v[3][1] == "phi" for v in (x, y)):   # only the low part of an entry value is used
        P.need[x[3]] = max(P.need.get(x[3], 0), x[2])
        return P.bind(x[3], y[3])
    if t == "op" and {x[1], y[1]} == {"trunc", "and"} and not HELD_OFF:    # one side masked before the block, the
        a, b = part_of_phi(x), part_of_phi(y)              # other masks in it: an invariant, proven on every edge
        if a and b and a[2][1] == b[2][1]:
            if (a, b) not in P.extra:
                P.extra.add((a, b))
                P.trail.append(("extra", a, b))
            return True
    if t == "iregs":
        for a, b in zip(x[1:], y[1:]):
            m = P.mark()
            if not eq_arg(a, b, P):
                P.undo(m)                                  # nothing is passed in a register in which the original
                if not leftover(b, P):                     # holds leftovers; otherwise it may be a real difference:
                    INDIRECT_ASSUMED.append(1)             # the verdict says so
        return True
    if t in ("args", "regs"):                          # a call's arguments: low parts of partly written registers
        return all(eq_arg(a, b, P) for a, b in zip(x[1:], y[1:]))
    if t == "chain":                                   # the aliasing effects, already paired in order
        return eq_bag(list(x[1:]), list(y[1:]), P)
    if t == "op" and x[1] in COMMUTATIVE:
        if x[1] != y[1]:
            return False
        return eq_operands(list(x[2:]), list(y[2:]), P)
    if t == "cond" and x[1] in ("e", "ne") and x[2] == "cmp":
        m = P.mark()
        if x[1] == y[1] and eq(x[3], y[3], P) and eq(x[4], y[4], P):
            return True
        P.undo(m)
        return x[1] == y[1] and eq(x[3], y[4], P) and eq(x[4], y[3], P)
    if t == "cond" and x[2] == "cmp" and y[2] == "cmp" and x[1] != y[1] and CC_SWAP.get(x[1]) == y[1]:
        return eq(x[3], y[4], P) and eq(x[4], y[3], P)
    for a, b in zip(x[1:], y[1:]):
        if isinstance(a, tuple) and isinstance(b, tuple):
            if not eq(a, b, P):
                return False
        elif a != b:
            return False
    return True


def lea_only(ours, frame):
    """Indices of our listing's frame variables whose address is taken and that are accessed in no other way."""
    acc = collections.defaultdict(set)
    for i in ours:
        for name in re.findall(r"([?@$_A-Za-z][\w?@$]*\$\d*)\[", str(i.text or "")):
            acc[name].add(i.mn)
    return {k for k, (name, v, n, esc) in enumerate(frame) if acc.get(name) == {"lea"}}


def dead_out(x, y, P):
    """Ours passes the address of a local it never reads or writes (an output it ignores); the original passes a local's
    or an incoming argument's stack slot (its compiler reuses a dead parameter's home for one). Equal if the original
    reads that slot nowhere after it: checked at the end of the walk (dead_outs_ok)."""
    A, B = getattr(P, "sides", (None, None))
    if A is None or x[2] not in A.lea_only:
        return False
    if y[:2] == ("a", "fa"):
        c = y[2]
    else:
        c, ts = lin(y)
        if ts != {("a", "init", "esp"): 1} or not 0 < c < 0x10000:
            return False
    at = [(n, q) for n, q, o in B.taken if o == c]
    if not at:
        return False
    P.dead.add((c,) + at[-1])
    return True


DEAD_FIRST = []                                            # a retry's setting: the rule below before a plain pairing


def dead_out_linked(x, y, P):
    """dead_out for our side read from a link, where a slot has no name: the two slots are paired with others already,
    but neither side reads its slot anywhere after this address was taken (checked at the end on both sides)."""
    A, B = getattr(P, "sides", (None, None))
    if A is None or A.lea_only or y[:2] != ("a", "fa"):
        return False
    for S, v, dead in ((B, y, P.dead), (A, x, P.dead_ours)):
        at = [(n, q) for n, q, o in S.taken if o == v[2]]
        if not at:
            return False
        dead.add((v[2],) + at[-1])
    return True


def dead_outs_ok(P):
    return side_dead_ok(P.sides[1], P.dead) and side_dead_ok(P.sides[0], P.dead_ours)


def side_dead_ok(B, dead):
    for off, node, seq in dead:
        seen, todo = set(), list(B.flow[node])
        while todo:
            n = todo.pop()
            if n not in seen:
                seen.add(n)
                todo += B.flow[n]
        for n, q, o, size in B.reads:
            if o < off + 4 and off < o + size and (n in seen or n == node and q > seq):
                return False
    return True


def eq_arg(x, y, P):
    """A call argument: a register whose low byte / word was written (`mov cl, 1`) passes only those bits, the rest
    being whatever the register held; both sides' low parts are compared (TupAlloc's byte opcode in cl or bl)."""
    lx = x[0] == "op" and x[1] == "merge" and x[3] == "lo"
    ly = y[0] == "op" and y[1] == "merge" and y[3] == "lo"
    if lx and ly and x[2] == y[2]:
        return eq(x[5], y[5], P)
    if lx != ly:
        m, other = (x, y) if lx else (y, x)
        if other[0] == "op" and other[1] in ("zext", "sext") and other[2] == m[2]:   # the same low bits, widened
            return eq(m[5], other[3], P) if lx else eq(other[3], m[5], P)
        wo = width(other)
        if wo is not None and wo <= m[2]:                  # a value no wider than the low part (`ld(16, ...)`)
            m_ = P.mark()
            if eq(m[5], other, P) if lx else eq(other, m[5], P):
                return True
            P.undo(m_)
        if is_c(other):
            lo = C(other[1] & ((1 << m[2]) - 1))
            return eq(m[5], lo, P) if lx else eq(lo, m[5], P)
        if m[4][:2] == ("a", "clob"):                      # above it is what a call left in the register: nothing
            lo = op("trunc", m[2], other)                  # is passed there, whatever the other side has
            m_ = P.mark()
            if eq(m[5], lo, P) if lx else eq(lo, m[5], P):
                return True
            P.undo(m_)
    return eq(x, y, P)


def leftover(v, P, side=1):
    """A value that is no argument (side 1 the original's, 0 ours): what an earlier call left in ecx / edx, or an entry
    ecx / edx that is not one of the function's own parameters."""
    if v[0] != "a" or not LINK or not getattr(P, "free", None):
        return False
    return v[1] in ("clob", "ret2") or v[1] == "init" and v[2] in ("ecx", "edx") and v[2] not in P.free[side]


UNDEF_HIGH_ASSUMED = []


def undefined_high(va, vb, P, own):
    """The original wrote only the low part of a register whose upper part is an entry value that is not one of its
    parameters (the caller's leftover ecx): those upper bits are undefined, so a correct original never depends on
    them, and only the low parts need be equal. Ours may hold anything above (a parameter, `mov cl, [ecx+8]`)."""
    if not (vb[0] == "op" and vb[1] == "merge" and vb[3] == "lo"):
        return False
    hi = vb[4]
    params = set(own["args"]) if own else set()
    if not (hi[0] == "a" and hi[1] == "init" and hi[2] in ("eax", "ecx", "edx") and hi[2] not in params):
        return False
    b = vb[2]
    if va[0] == "op" and va[1] == "merge" and va[3] == "lo" and va[2] == b:
        lo_a = va[5]
    elif va[0] == "op" and va[1] in ("zext", "sext") and va[2] == b:
        lo_a = va[3]
    else:
        return False
    m = P.mark()
    if eq(lo_a, vb[5], P):
        UNDEF_HIGH_ASSUMED.append(1)
        return True
    P.undo(m)
    return False


def eq_conv(x, y, P):
    """Our call's parameters (in declared order) against the original's under its custom convention: its stack
    arguments are some of ours in the same order, its register arguments some of the rest in any order (which
    register carries which parameter is not in the table), ours left over are parameters it dropped as dead."""
    ours, rv, sv = list(x[1:]), list(y[1][1:]), list(y[2][1:])
    if len(rv) + len(sv) > len(ours):
        return False
    fixed = {}                                             # register k -> our parameter, from the callee's proof
    c = RV_CALLEE.get(id(y[1]))
    if c is not None and c[0] is y[1]:
        am = argmap().get(c[1]) or {}
        fixed = {k: am[r] for k, r in enumerate(c[2]) if r in am and am[r] < len(ours)}
        if len(set(fixed.values())) != len(fixed):
            fixed = {}
    free_rv = [k for k in range(len(rv)) if k not in fixed]
    if len(free_rv) > 1:                                   # which parameter is in which register is not known:
        REGORDER_ASSUMED.append(1)                         # the pairing below may hide swapped arguments
    elif fixed:
        REGORDER_PROVEN.append(1)
    m0 = P.mark()
    if not all(eq_arg(ours[i], rv[k], P) for k, i in fixed.items()):
        P.undo(m0)
        return False
    rest = [i for i in range(len(ours)) if i not in fixed.values()]
    for S in itertools.combinations(rest, len(sv)):
        m = P.mark()
        if all(eq_arg(ours[i], sv[j], P) for j, i in enumerate(S)) and \
                eq_subbag([rv[k] for k in free_rv], [ours[i] for i in rest if i not in S], P):
            return True
        P.undo(m)
    P.undo(m0)
    return False


_ARGMAP = None


def argmap():
    """JUDGE_ARGMAP (a JSON file, tools/argmap.py): {callee address: {its register: our parameter index}}, taken
    from the pairing of the callee's own EQUIVALENT verdict. Any pairing that proves the callee equivalent is one
    under which calling the original with that register order does what our declared order does."""
    global _ARGMAP
    if _ARGMAP is None:
        _ARGMAP = {}
        p = os.environ.get("JUDGE_ARGMAP")
        if p and os.path.exists(p):
            _ARGMAP = {int(k, 16): v for k, v in json.load(open(p)).items()}
    return _ARGMAP


def eq_subbag(ys, xs, P):
    """Each of the original's ys paired with a different one of our xs (some xs left over)."""
    if not ys:
        return True
    y = ys[0]
    for k, x in enumerate(xs):
        if shape_compatible(x, y) or "op" in (x[0], y[0]):
            m = P.mark()
            if eq_arg(x, y, P) and eq_subbag(ys[1:], xs[:k] + xs[k + 1:], P):
                return True
            P.undo(m)
    return False


PURE_CALL = {}      # (side, node, n) of a call without effects (linked_call) -> the call
EFFECT_OF = {}      # effect atom -> its effect: two atoms not paired yet pair only if their effects are equal (a memory
#                     chain compared before compare_effects would otherwise pair independent stores by position)


def eq_operands(xs, ys, P):
    """The operands of a commutative operation, in some order. When more than one order would do and they pair
    different entry values (`v->type ^ leaf->type`), nothing is paired now: the bag is put off until the rest of the
    proof has settled the pairing, and is compared again then (settle). Nothing is taken as equal that is not."""
    m = P.mark()
    if not eq_bag(xs, ys, P):
        return False
    if len(P.trail) == m or len(xs) < 2 or len(xs) > 4:
        return True
    one = P.trail[m:]
    P.undo(m)
    two = eq_bag(xs, ys[::-1], P)
    other = P.trail[m:]
    P.undo(m)
    if P.defer and two and other != one:
        item = (tuple(xs), tuple(ys))
        if item not in P.deferred:
            P.deferred.append(item)
            P.trail.append(("defer", item, None))
        return True
    return eq_bag(xs, ys, P)


def settle(P, propagate):
    """Compare the bags put off again: first those with one way left; when every one still has two, the oldest takes
    the way that holds through the propagation over the edges."""
    for item in list(P.deferred):
        P.memo.clear()                                     # it was answered "equal" when it was put off
        n = len(P.deferred)
        P.deferred.remove(item)
        ok = eq_operands(list(item[0]), list(item[1]), P)
        P.memo.clear()
        if not ok:
            raise differ(item)
        if len(P.deferred) < n:
            return
    item = P.deferred.pop(0)
    why = None
    for ys in (item[1], item[1][::-1]):
        m = P.mark()
        P.memo.clear()
        if eq_bag(list(item[0]), list(ys), P):
            try:
                propagate(trial=True)
                P.memo.clear()
                return
            except Verdict as v:
                why = why or v
        P.undo(m)
    raise why or differ(item)


def differ(item):
    return Verdict(("MISMATCH", "operands ours %s; original %s" % (
        ", ".join(show(q) for q in item[0]), ", ".join(show(q) for q in item[1]))))


def eq_bag(xs, ys, P):
    if len(xs) != len(ys):
        return False
    if not xs:
        return True
    x = xs[0]
    for k, y in enumerate(ys):
        if shape_compatible(x, y):
            m = P.mark()
            if eq(x, y, P) and eq_bag(xs[1:], ys[:k] + ys[k + 1:], P):
                return True
            P.undo(m)
    return False


def shape_compatible(x, y):
    if x[0] != y[0]:
        return x[0] == "a" or y[0] == "a" or x[0] == "sum" or y[0] == "sum"
    if x[0] == "op":
        return x[1] == y[1] or {x[1], y[1]} == {"trunc", "and"}
    if x[0] == "c":
        return x == y
    return True


def eq_sum(x, y, P):
    """Linear forms: the constants equal, the terms paired with equal coefficients; one symbol term on each side
    pairs our symbol with the original's address (the constants then differ by the symbol's offset)."""
    cx, tx = lin(x)
    cy, ty = lin(y)
    sx = [t for t in tx if t[0] == "a" and t[1] == "sym"]
    sy = [t for t in ty if t[0] == "a" and t[1] == "sym"]
    m = P.mark()
    if not sx and len(sy) == 1 and isinstance(sy[0][2], int) and ty[sy[0]] == 1:
        ty = {t: c for t, c in ty.items() if t != sy[0]}       # our plain constant that is that address
        cy = (cy + sy[0][2]) & M32
        sy = []
    if sx or sy:
        if len(sx) != 1 or len(sy) != 1 or tx[sx[0]] != 1 or ty[sy[0]] != 1:
            return False
        a, b = sx[0][2], sy[0][2]
        if isinstance(a, int) and isinstance(b, int):          # both sides addresses (a self-check)
            if (a + cx - b - cy) & M32:
                return False
        else:
            base = (b + cy - cx) & M32 if isinstance(b, int) else None
            if a in P.symoff:
                if P.symoff[a] != base:
                    return False
            elif base is not None:
                if base in P.symoff.values() or (P.known and P.known.get(a, base) != base):
                    P.undo(m)
                    return False                           # one-to-one, and the project's own map where known
                P.symoff[a] = base
                P.trail.append(("sym", a, None))
            else:
                if a != b:
                    return False
        tx = {t: c for t, c in tx.items() if t != sx[0]}
        ty = {t: c for t, c in ty.items() if t != sy[0]}
    elif cx != cy:
        return False
    if len(tx) != len(ty):
        P.undo(m)
        return False
    if not tx:
        return True
    by_coef_x = sorted(tx.items(), key=lambda kv: (kv[1], shape(kv[0])))
    ok = _match_terms(by_coef_x, list(ty.items()), P)
    if not ok:
        P.undo(m)
    return ok


def _match_terms(xs, ys, P):
    if not xs:
        return not ys
    (t, c) = xs[0]
    for k, (u, d) in enumerate(ys):
        if c == d and shape_compatible(t, u):
            m = P.mark()
            if eq(t, u, P) and _match_terms(xs[1:], ys[:k] + ys[k + 1:], P):
                return True
            P.undo(m)
    return False


def _store_key(e):
    """A store's canonical order key: its address as a linear form, terms keyed by shape and (for a symbol atom) by the
    symbol as a string (13.00.9044's symbol atoms hold an address, an int: `shape(t), k` sorts unlike types),
    then the constant and the size."""
    c, ts = lin(e[1])
    return (repr(sorted((shape(t), t[2] if t[0] == "a" and t[1] == "sym" else 0, k) for t, k in ts.items())), c, e[3])


def _side_key(e):
    """_store_key without the symbol itself (ours a name, the original's an address: the two sides would sort two
    globals differently): the address's shape, its constant and the size."""
    c, ts = lin(e[1])
    if any(t[0] == "a" and t[1] == "sym" for t in ts):
        c = 0                                              # ours `_g+32`, the original's the address itself
    return (repr(sorted((shape(t), k) for t, k in ts.items())), c, e[3])


KNOWN_ADDR = {}   # our symbol -> its original address (the project's map, set per judge run)
KNOWN_VALS = set()


def public_of(v):
    """The original's public symbol at or before an address (an address inside a global)."""
    k = bisect.bisect_right(LINK["pubs"], v)
    return LINK["pubs"][k - 1] if k else None


def _known_addr(e):
    """A store's global by its original address where both sides know it (ours through the project's map, the
    original's directly): two stores of the same shape to different known globals sort the same way on both sides.
    Unknown: after the known ones, in position order."""
    c, ts = lin(e[1])
    for t in ts:
        if t[0] == "a" and t[1] == "sym":
            v = t[2] if isinstance(t[2], int) else KNOWN_ADDR.get(t[2])
            if isinstance(t[2], int) and v not in KNOWN_VALS and not (LINK and public_of(v) in KNOWN_VALS):
                v = None                                   # the original's address counts only where ours knows it too
            if v is not None:
                return (0, (v + c) & M32)
    return (1, 0)


def canon_effects(effs):
    """Indices of the effects, each run of stores (between calls and other effects) in a canonical order of its
    dependence order (the scheduler's freedom): repeatedly the store with the lowest key that no store still before
    it may alias, ties by position. Two orders of the same stores that differ only where no dependence is broken
    give the same list."""
    out, k = [], 0
    while k < len(effs):
        if effs[k][0] != "st":
            out.append(k)
            k += 1
            continue
        j = k
        while j < len(effs) and effs[j][0] == "st":
            j += 1
        rest = []
        for q in range(k, j):                              # what an earlier store of the run has put there already,
            e, again = effs[q], False                      # with nothing that may alias it stored since, stays
            for p in reversed(rest):
                if effs[p][1] == e[1] and effs[p][3] == e[3]:
                    again = effs[p][2] == e[2]
                    break
                if mem_alias(effs[p][1], effs[p][3], e[1], e[3]):
                    break
            if not again:
                rest.append(q)
        while rest:
            free = [q for n, q in enumerate(rest) if all(
                not mem_alias(effs[p][1], effs[p][3], effs[q][1], effs[q][3]) for p in rest[:n])]
            pick = min(free, key=lambda q: (_side_key(effs[q]), _known_addr(effs[q]), rest.index(q)))
            out.append(pick)
            rest.remove(pick)
        k = j
    return out


# --------------------------------------------------------------------------------------------------- the judge

class Verdict(Exception):
    pass


def judge_pair(ours, orig, func=None, image=None, show_pairs=False, budget=2000000, known=None, frame=None,
               frame_objects=False, listing=True):
    """Judge two instruction lists ([Ins]). With `listing` (the file paths: judge_files, judge_job), our side is read
    as a listing's text (`Side` in listing mode: a `DWORD PTR`/`_n$[esp]` frame form), its frame variables from `frame`
    (judge_files' frame_objects) or, without one, from the text's own `_n$[esp+N]` offsets (listing_frame). With
    `listing=False` (the synthetic tests) both sides are capstone texts. With `frame` and a local whose address
    escapes: pass 1 treats every local as memory (and pairs the escaped addresses), pass 2 only the escaped objects'
    bytes (ours from the listing; the original's: the paired address, our object's size). Pass 1's EQUIVALENT stands;
    otherwise pass 2's verdict."""
    fsyms = {name: v for name, v, n, esc in frame or ()}
    if not frame_objects:                                  # pass 2 is off by default: it used our object's size
        frame = None                                       # for the original's (docs/c2/judge.md section 4)
    if listing and not fsyms:                              # no map declared: the listing text's own offsets
        fsyms = listing_frame([str(i.text or "") for i in ours])
    r1 = _judge(ours, orig, func, image, show_pairs, budget, known, collect=True, listing=listing, fsyms=fsyms)
    keys = ("_fa", "_escaped", "_orig_escapes", "_our_escapes", "_F")
    if r1["verdict"] == "EQUIVALENT" or not frame or not r1.get("_escaped") or r1.get("_F") is None:
        for k in keys:
            r1.pop(k, None)
        return r1
    F = r1["_F"]
    only = lea_only(ours, frame)                           # an output we ignore is no memory: dead_out pairs it
    objs = [(v + F, n, k) for k, (name, v, n, esc) in enumerate(frame) if esc and k not in only]
    only = {frame[k][1] + F for k in only}
    pairs_fa = dict(r1["_fa"])                            # our escaped offset -> the original's
    lone = [e for e in r1["_our_escapes"] if e < 0 and e not in pairs_fa]
    lone_r = [e for e in r1["_orig_escapes"] if e < 0 and e not in pairs_fa.values()]
    if len(lone) == 1 and len(lone_r) == 1:               # pass 1 stopped before their use: one candidate on each
        pairs_fa[lone[0]] = lone_r[0]                      # side (pass 2 compares every use of the two as one object)
    ours_regions = objs
    orig_regions = []
    for o, n, k in objs:
        e = next((e for e in sorted(pairs_fa) if o <= e < o + n), None)   # any paired address inside it
        if o > 0 and e is None:                            # an incoming argument: the convention fixes it (an
            orig_regions.append((o, n, k))                 # /LTCG one may move it: then its paired address does)
            continue
        if e is not None:
            orig_regions.append((pairs_fa[e] - (e - o), n, k))
    inside = lambda e, rs: any(b <= e < b + n for b, n, _ in rs)
    used = {k for o, n, k in objs if any(o <= e < o + n for e in r1["_our_escapes"])}
    back = {v: k for k, v in pairs_fa.items()}
    if any(not inside(e, orig_regions) and back.get(e) not in only for e in r1["_orig_escapes"]) or \
            any(not inside(e, ours_regions) and e not in only for e in r1["_our_escapes"]) or \
            not used <= {k for _, _, k in orig_regions}:
        r1["reason"] += " (pass 2 not run: escaped frame objects that do not pair: ours %s, the original's %s, paired %s)" % (
            r1["_our_escapes"], r1["_orig_escapes"], pairs_fa)
        for k in keys:
            r1.pop(k, None)
        return r1
    r2 = _judge(ours, orig, func, image, show_pairs, budget, known, regions=(ours_regions, orig_regions),
                listing=listing, ignored=only)
    for k in keys:
        r2.pop(k, None)
    r2["hints"] = r2.get("hints") or r1.get("hints")
    r2["frame"] = "objects"
    return r2


def _merge(regions):
    out = []
    for b, n in sorted(regions):
        if out and b <= out[-1][0] + out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][0] + out[-1][1], b + n) - out[-1][0])
        else:
            out.append((b, n))
    return out


judge = judge_pair       # the old name (the synthetic tests' helper); judge_pair's `listing` names the listing mode


KEEP_APART = set()      # block pairs not to merge: a value there needs what its path knew


GPRS = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp")
RELAXED = [False]       # the second try: an entry value may be both paired and constant, or paired twice by way of any
                        # slot. Each such claim is proven on every edge; tried second because a needless one fails


def _judge(*args, **kw):
    RELAXED[0] = False
    res = _judge_apart(*args, **kw)
    if res["verdict"] == "EQUIVALENT":
        return res
    RELAXED[0] = True
    res2 = _judge_apart(*args, **kw)
    RELAXED[0] = False
    if os.environ.get("JUDGE_DEBUG"):
        print("relaxed try: %s: %s" % (res2["verdict"], res2["reason"]), file=sys.stderr)
    return res2 if res2["verdict"] == "EQUIVALENT" else res


def _judge_apart(*args, **kw):
    """_judge_once, again with a merge point kept apart while the failure rests on a value of one."""
    KEEP_APART.clear()
    while True:
        res = _judge_once(*args, **kw)
        if not res["reason"].startswith("after merging paths"):
            return res
        at = {(int(a), int(b)) for a, b in re.findall(r"\('merge', (\d+), (\d+)\)", res["reason"])}
        at |= {(int(a, 16), int(b, 16)) for a, b in re.findall(r"entering (0x[0-9a-f]+) / (0x[0-9a-f]+)", res["reason"])}
        at -= KEEP_APART
        if not at or len(KEEP_APART) >= 12:
            return res
        KEEP_APART.update(at)


def _judge_once(ours, orig, func=None, image=None, show_pairs=False, budget=2000000, known=None, regions=None,
            collect=False, fsyms=None, listing=True, ignored=()):
    try:
        A = Side("o", ours, listing=listing)
        B = Side("r", orig, image=image)
        if any(CUT_MODE.values()) and not A.shifted and not B.shifted:
            return dict(verdict="UNKNOWN", reason="no loop to cut elsewhere", blocks=0)
    except Unknown as e:
        return dict(verdict="UNKNOWN", reason=str(e))
    if LINK:
        A.reach, B.reach = frame_reach(ours[0].addr, "ext_ours"), frame_reach(orig[0].addr, "ext_orig")
        A.same = LINK["ext_ours"].get("%08x" % ours[0].addr, {}).get("same", {})
        B.same = LINK["ext_orig"].get("%08x" % orig[0].addr, {}).get("same", {})
        A.wild |= set(LINK["ext_ours"].get("%08x" % ours[0].addr, {}).get("wild", ()))
        B.wild |= set(LINK["ext_orig"].get("%08x" % orig[0].addr, {}).get("wild", ()))
        A.loads = LINK["ext_ours"].get("%08x" % ours[0].addr, {}).get("loads", {})
        B.loads = LINK["ext_orig"].get("%08x" % orig[0].addr, {}).get("loads", {})
    if regions is not None:
        A.regions, B.regions = regions
    A.fsyms = dict(fsyms or {})
    P = Pairing(budget)
    P.sides, P.dead, P.dead_ours = None, set(), set()
    P.known = dict(known or {})
    EDGE_FACTS.clear()
    REGORDER_ASSUMED.clear()
    EARLY_ASSUMED.clear()
    INDIRECT_ASSUMED.clear()
    REGORDER_PROVEN.clear()
    RV_CALLEE.clear()
    KNOWN_ADDR.clear()
    KNOWN_ADDR.update(P.known)
    KNOWN_VALS.clear()
    KNOWN_VALS.update(P.known.values())
    own = custom_conv(va=orig[0].addr) if orig and isinstance(orig[0].addr, int) else None
    d = declared_params(own["sym"]) if own else None
    if d:
        nreg = min(2, d[1]) if d[0] == "fastcall" else 0
        ours_p = {"ecx", "edx"} if nreg == 2 else {"ecx"} if nreg else set()
        ours_p |= {("s", 4 * k) for k in range(1, d[1] - nreg + 1)}
        P.free = (ours_p, set(own["args"]) | {("s", 4 * k) for k in range(1, own["pops"] // 4 + 1)})
    mine = LINK["conv"].get(ours[0].addr) if LINK and ours else None
    if LINK:
        own = LINK["orig"].get(orig[0].addr)
        if mine and own:                                   # both in their link's convention: the places pair one to one
            P.free = tuple(set(e["args"]) | {("s", 4 * k) for k in range(1, e["pops"] // 4 + 1)} |
                           ({("s", int(o)) for o in S.loads if int(o) > 0} if not e["pops"] else set())   # cdecl: read off
                           for e, S in ((mine, A), (own, B)))                                              # the code
            popped = {i.ops.strip() for b in A.blocks.values() for i in b if i.mn == "pop"}
            A.passes = {q for q in mine["args"] if q in CALLEE_SAVED and q not in popped}
    if own:
        popped = {i.ops.strip() for b in B.blocks.values() for i in b if i.mn == "pop"}
        B.passes = {q for q in own["args"] if q in CALLEE_SAVED and q not in popped}
    ret = returns(func) or os.environ.get("JUDGE_RETURNS") or None   # a C name says nothing: the caller may know
    if LINK and orig and isinstance(orig[0].addr, int):
        ret = LINK["ret"].get("%08x" % orig[0].addr) or ret
    nodes = {}                                             # (our block, the original's) -> entry depths
    ends = {}                                              # (side, node) -> that side's State at the node's end
    edges = set()                                          # (our predecessor node, the original's, node)
    work = [(A.entry, B.entry, None, None)]

    P.sides = (A, B)
    A.lea_only = set(ignored)

    owed = {}                                              # (side, node) -> [(store, atom)] made before the node's
    owed_why = {}                                          # branch by one side only; node -> the difference it was

    def new_state(side, blk, pred, node, held=False):
        if pred is not None:
            side.flow[pred].add(node)
        if held or pred is not None and blk not in side.cuts and blk != side.entry and node[0] != "merge":
            pe = ends[(side.name, pred)]
            st = State(side, blk, pe.depth, False, parent=pe, node=node)
            fact = None if held else EDGE_FACTS.get((side.name, pred, blk))
            if fact:                                       # x is the constant on this edge
                st.facts[fact[0]] = fact[1]
            ow = owed.get((side.name, pred))
            if ow:                                         # stores the other side makes only after this branch
                mine_ = {t for _, t in ow}
                st.inh = [(e, t) for e, t in st.inh if t not in mine_]
                st.effects, st.eff_atoms = [e for e, _ in ow], [t for _, t in ow]
            return st
        pe = ends[(side.name, pred)] if pred is not None else None
        return State(side, blk, pe.depth if pe else 0, pred is None, node=node)

    why_split = []
    hx = lambda x: "held" if isinstance(x, tuple) else "%#x" % x

    def past_hold(S_, x, y, T_):
        """A side that waits before a jump to a loop head, when the other side has come to one too: it goes there."""
        if isinstance(x, tuple) and x[2][0] == "jmp" and not isinstance(y, tuple) and (y in T_.cuts or y == T_.entry) \
                and not x[3]:
            return S_.succ(x[2][1])
        return x

    def one_side(a, b, sa, sb, ta, tb):
        """The side that should branch alone here: it did nothing yet and the other one did something."""
        ea, eb = len(canon_effects(sa.effects)), len(canon_effects(sb.effects))
        if not ea and eb and ta[0] in ("jcc", "switch"):
            return "o"
        if not eb and ea and tb[0] in ("jcc", "switch"):
            return "r"
        return None

    def branch_alone(side, a, b, sa, sb, ta, tb, node, pf, matched=False):
        """One side takes its branch, the other waits at the end of its block (with its effects, if they have not been
        compared). Outcomes the path's earlier branches exclude are dropped."""
        S_, t, st = (A, ta, sa) if side == "o" else (B, tb, sb)
        O_, u, so, x = (B, tb, sb, b) if side == "o" else (A, ta, sa, a)
        pending = not matched and bool(canon_effects(so.effects))
        if pending:
            owed[("r" if side == "o" else "o", node)] = list(zip(so.effects, so.eff_atoms))
            owed_why[node] = "block %s / %s: effects of one side only" % (hx(a), hx(b))
        if u[0] == "switch":                               # a block waiting is looked up by itself: no list in it
            u = (u[0], u[1], tuple(u[2])) + tuple(u[3:])
        hold = ("held", x, u, pending)
        if t[0] == "jcc":
            outs = [(S_.succ(t[2]), [pred_of(t[1], True)]), (S_.succ(t[3]), [pred_of(t[1], False)])]
            fact = edge_equality(t[1])
            if fact and outs[0][0] != outs[1][0]:
                EDGE_FACTS[(side, node, outs[0][0] if fact[0] else outs[1][0])] = fact[1:]
        else:
            by = collections.defaultdict(list)
            for k, x_ in enumerate(t[2]):
                if x_:
                    by[S_.succ(x_)].append(k)
            outs = [(x_, [pred_of(canon_cond("e", t[1], C(k)), True) for k in ks]) for x_, ks in by.items()]
        for to, ways in outs:
            if len(ways) == 1:
                qs = [pf + ((side, ways[0]),)]
            else:                                          # several cases to one place: one item each that is possible
                qs = [pf + ((side, w),) for w in ways]
            for q in qs:
                if joint_sat(q, P):
                    work.append((to, hold, node, node, q) if side == "o" else (hold, to, node, node, q))

    def only_tests(S_, blk):
        """Does the block reach a conditional jump with no call on the way (through blocks it alone falls into)?"""
        for _ in range(8):
            if blk is None or blk not in S_.blocks or any(i.mn == "call" for i in S_.blocks[blk]):
                return False
            last = S_.blocks[blk][-1]
            if is_jcc(last.mn):
                return True
            if last.mn.startswith("ret") or last.mn == "jmp" and target(last) is None:
                return False
            blk = S_.succ(target(last)) if last.mn == "jmp" else S_.next_addr(blk)
        return False

    def silent(side, S_, blk, pred, tag):
        """Follow blocks of one side that do nothing but test a value the path has already fixed (a null check made
        twice, which the other side's compiler threaded away): (block, predecessor) where the walk goes on."""
        for k in range(50):
            if pred is None or blk in S_.cuts or blk == S_.entry or not only_tests(S_, blk):
                break
            st = new_state(S_, blk, pred, ("fwd", blk, tag, k))
            if not st.facts and not any(v[0] == "c" or v[0] == "op" and v[1] == "merge" for v in map(st.get, GPRS)):
                break                                      # no constant held: nothing can be decided
            kept = ({b: set(v) for b, v in S_.slot_acc.items()}, len(S_.reads))   # a look ahead leaves no trace
            try:
                t = Exec(S_, st).run(S_.blocks[blk])
            except Unknown:
                S_.slot_acc = kept[0]
                del S_.reads[kept[1]:]
                break
            yes = decided(t[1]) if t[0] == "jcc" and not st.effects and not st.calls else None
            if yes is None:
                S_.slot_acc = kept[0]
                del S_.reads[kept[1]:]
                break
            ends[(side, st.node)] = st
            blk, pred = S_.succ(t[2] if yes else t[3]), st.node
        return blk, pred

    first_at = [0]
    first = []                                             # collect mode: the first mismatch, the walk goes on

    def fail(msg):
        if not collect:
            if os.environ.get("JUDGE_DBG"):
                print("FAIL", msg[:200], {show(k): show(v) for k, v in P.fw.items() if k[1] == "phi"})
            raise Verdict(("MISMATCH", msg))
        if not first:
            if os.environ.get("JUDGE_DBG"):
                print("FIRST", msg[:200], {show(k): show(v) for k, v in P.fw.items() if k[1] == "phi"})
            first.append(msg)
            first_at[0] = len(nodes)

    def put_off(ia, ib, sa, sb, node):
        """Pair what pairs; the stores left over on either side are compared in the successors, when nothing later in
        their own block depends on them (a common head hoisted above the branch, or a store scheduled across it)."""
        if os.environ.get("JUDGE_OWED") == "0" or not node:
            return False
        m = P.mark()
        left_b, free = [], list(ia)
        for ky in ib:
            y = sb.effects[ky]
            for kx in free:
                x = sa.effects[kx]
                if x[0] != y[0]:
                    continue
                m1 = P.mark()
                if eq(x, y, P) and P.bind(sa.eff_atoms[kx], sb.eff_atoms[ky]):
                    free.remove(kx)
                    break
                P.undo(m1)
            else:
                left_b.append(ky)
        for st, idx, left in ((sa, ia, sorted(free)), (sb, ib, sorted(left_b))):
            for k in left:
                e = st.effects[k]
                if e[0] != "st" or any(j > k and j not in left and (st.effects[j][0] != "st" or mem_alias(
                        e[1], e[3], st.effects[j][1], st.effects[j][3])) for j in idx):
                    P.undo(m)
                    return False
        owed[("o", node)] = [(sa.effects[k], sa.eff_atoms[k]) for k in sorted(free)]
        owed[("r", node)] = [(sb.effects[k], sb.eff_atoms[k]) for k in sorted(left_b)]
        return True

    def compare_effects(a, b, sa, sb, branch=None):
        ia, ib = canon_effects(sa.effects), canon_effects(sb.effects)
        if branch:
            m = P.mark()
            if len(ia) != len(ib) or not all(sa.effects[x][0] == sb.effects[y][0] and eq(sa.effects[x], sb.effects[y], P) and
                                             P.bind(sa.eff_atoms[x], sb.eff_atoms[y]) for x, y in zip(ia, ib)):
                P.undo(m)
                if os.environ.get("JUDGE_DBG"):
                    print("PUT", hex(a), hex(b), [show(e) for e in sa.effects], [show(e) for e in sb.effects])
                if put_off(ia, ib, sa, sb, branch):
                    owed_why[branch] = "block %#x / %#x: %d effects against %d: ours %s; original %s" % (
                        a, b, len(ia), len(ib), "; ".join(show(sa.effects[k]) for k in ia[:6]),
                        "; ".join(show(sb.effects[k]) for k in ib[:6]))
                    return
        if len(ia) != len(ib):
            if collect:                                    # still pair what lines up (the escaped addresses),
                import difflib                             # aligned by kind: calls with calls
                ka = [sa.effects[k][0] for k in ia]
                kb = [sb.effects[k][0] for k in ib]
                for blk_ in difflib.SequenceMatcher(None, ka, kb, autojunk=False).get_matching_blocks():
                    for q in range(blk_.size):
                        m = P.mark()
                        if not eq(sa.effects[ia[blk_.a + q]], sb.effects[ib[blk_.b + q]], P):
                            P.undo(m)
            fail("block %#x / %#x: %d effects against %d: ours %s; original %s" % (
                a, b, len(ia), len(ib), "; ".join(show(sa.effects[k]) for k in ia[:6]),
                "; ".join(show(sb.effects[k]) for k in ib[:6])))
            return                                         # collect: walk on, for the escaped addresses further down
        for kx, ky in zip(ia, ib):
            x, y = sa.effects[kx], sb.effects[ky]
            m = P.mark()
            if not eq(x, y, P) or not P.bind(sa.eff_atoms[kx], sb.eff_atoms[ky]):
                P.undo(m)
                P.bind(sa.eff_atoms[kx], sb.eff_atoms[ky])
                fail("block %#x / %#x: ours %s; original %s" % (a, b, show(x), show(y)))

    pairs = nodes
    visits = collections.Counter()
    try:
        steps = 0
        while work:
            steps += 1
            if steps > 5 * MAX_NODES or len(nodes) > MAX_NODES:
                raise Unknown("too many block pairings")
            if first and len(nodes) > first_at[0] + 600:   # collect: enough seen past the first mismatch
                break
            (a, b, po, pr), pf = work[0][:4], (work[0][4] if len(work[0]) > 4 else ())
            work.pop(0)
            if SPLIT:
                a = past_hold(A, a, b, B)
                b = past_hold(B, b, a, A)
            held_a, held_b = isinstance(a, tuple), isinstance(b, tuple)
            if not held_a:
                a, po = silent("o", A, a, po, (steps, "o"))
            if not held_b:
                b, pr = silent("r", B, b, pr, (steps, "r"))
            da = ends[("o", po)].depth if po is not None else 0
            db = ends[("r", pr)].depth if pr is not None else 0
            cut_a = a in A.cuts or a == A.entry
            cut_b = b in B.cuts or b == B.entry
            if cut_a != cut_b and (held_a or held_b):
                raise Verdict(("UNKNOWN", "loop structure differs at %s" % (hx(a) + " / " + hx(b))))
            if cut_a != cut_b:                             # one side reaches its loop head through a block that
                side, S_, blk, pred = (("o", A, a, po) if not cut_a else ("r", B, b, pr))   # only moves values
                st = new_state(S_, blk, pred, ("fwd", a, b, steps))
                t = Exec(S_, st).run(S_.blocks[blk])
                if st.effects or t[0] != "jmp" or S_.succ(t[1]) not in S_.cuts:
                    raise Verdict(("UNKNOWN", "loop structure differs at %#x / %#x" % (a, b)))
                ends[(side, st.node)] = st
                work.insert(0, (S_.succ(t[1]), b, st.node, pr, pf) if side == "o" else
                            (a, S_.succ(t[1]), po, st.node, pf))
                continue
            if cut_a:
                pf = ()
            visits[(a, b)] += 1
            node = (a, b) if cut_a else ("path", A.entry if held_a else a, B.entry if held_b else b, steps)
            if not cut_a and not held_a and not held_b and visits[(a, b)] > MERGE_AT and (a, b) not in KEEP_APART:    # many paths meet here: one node for the rest of them, its
                pf = ()
                node = ("merge", a, b)                     # entry values proven on every edge like a loop head's
            if (cut_a or node[0] == "merge") and (owed.get(("o", po)) or owed.get(("r", pr))):
                fail(owed_why[po if owed.get(("o", po)) else pr])
            if node in nodes:
                if nodes[node] != (da, db):
                    raise Verdict(("UNKNOWN", "stack depth differs at block %#x / %#x on two paths" % ab(node)))
                edges.add((po, pr, node))
                A.flow[po].add(node); B.flow[pr].add(node)
                continue
            sa = new_state(A, a[1] if held_a else a, po, node, held_a)
            sb = new_state(B, b[1] if held_b else b, pr, node, held_b)
            ta = a[2] if held_a else Exec(A, sa).run(A.blocks[a])
            tb = b[2] if held_b else Exec(B, sb, cleanups=sa.calls).run(B.blocks[b])
            a, b = (a[1] if held_a else a), (b[1] if held_b else b)
            nodes[node] = (da, db)
            edges.add((po, pr, node))
            ends[("o", node)], ends[("r", node)] = sa, sb
            if SPLIT:
                alone = one_side(a, b, sa, sb, ta, tb)
                if alone:
                    branch_alone(alone, a, b, sa, sb, ta, tb, node, pf)
                    continue
            compare_effects(a, b, sa, sb, node if ta[0] == tb[0] and ta[0] in ("jcc", "switch") else None)
            if ta[0] != tb[0] and SPLIT and not first and ("jcc" in (ta[0], tb[0]) or "switch" in (ta[0], tb[0])):
                branch_alone("o" if ta[0] in ("jcc", "switch") and tb[0] != "switch" else "r" if tb[0] in (
                    "jcc", "switch") else "o", a, b, sa, sb, ta, tb, node, pf, matched=True)
                continue
            if ta[0] != tb[0]:
                raise Verdict(("UNKNOWN", "block %#x ends in %s, the original's %#x in %s" % (a, ta[0], b, tb[0])))
            if node[0] != "path":
                pass
            if ta[0] == "noret":
                continue
            if ta[0] == "ret":
                if sa.depth != 0 or sb.depth != 0:
                    raise Verdict(("UNKNOWN", "stack depth at ret %d / %d" % (sa.depth, sb.depth)))
                if not LINK:
                    own = custom_conv(va=orig[0].addr) if orig and isinstance(orig[0].addr, int) else None
                if mine and own and (ta[1], tb[1]) == (mine["pops"], own["pops"]):
                    pass
                elif ta[1] != tb[1] and not (own and tb[1] == own["pops"]):   # its own /LTCG convention
                    raise Verdict(("MISMATCH", "ret %d against ret %d" % (ta[1], tb[1])))
                if ret in (None, "int", "int64", "int8", "int16"):
                    m = P.mark()
                    nb = {"int8": 8, "int16": 16}.get(ret)
                    ra, rb = sa.get("eax"), sb.get("eax")
                    if nb:                                 # a narrow return: its low bits only
                        ra, rb = op("trunc", nb, ra), op("trunc", nb, rb)
                    if not eq(ra, rb, P):
                        P.undo(m)
                        if SPLIT and os.environ.get("JUDGE_DBG"):
                            print("PATH", "; ".join("%s:%s" % (s, " ".join(show(x) if isinstance(x, tuple) and x and
                                  isinstance(x[0], str) and len(x) > 1 else str(x) for x in p[1:])) for s, p in pf))
                        why = "returns %s; original %s" % (show(sa.get("eax")), show(sb.get("eax")))
                        raise Verdict(("MISMATCH" if ret else "UNKNOWN",
                                       why + ("" if ret else " (the return type is unknown: void?)")))
                if ret == "int64" and not eq(sa.get("edx"), sb.get("edx"), P):
                    raise Verdict(("MISMATCH", "returns edx %s; original %s" % (show(sa.get("edx")), show(sb.get("edx")))))
                if ret == "float":
                    fa_ = sa.fst[-1] if sa.fst else None
                    fb_ = sb.fst[-1] if sb.fst else None
                    if fa_ is None or fb_ is None or not eq(fa_, fb_, P):
                        raise Verdict(("MISMATCH", "returns st(0) %s; original %s" % (
                            fa_ and show(fa_), fb_ and show(fb_))))
                continue
            if ta[0] == "jmp":
                work.append((A.succ(ta[1]), B.succ(tb[1]), node, node, pf))
                continue
            if ta[0] == "switch":
                m = P.mark()
                if not eq(ta[1], tb[1], P):
                    P.undo(m)
                    if SPLIT and not first:
                        branch_alone("o", a, b, sa, sb, ta, tb, node, pf, matched=True)
                        continue
                    fail("block %#x / %#x switch on ours %s; original %s" % (a, b, show(ta[1]), show(tb[1])))
                n = min(len(ta[2]), len(tb[2]))
                if n == 0:
                    raise Verdict(("UNKNOWN", "block %#x / %#x: a jump table that could not be read" % (a, b)))
                if abs(len(ta[2]) - len(tb[2])) > 0 and n == 0:
                    fail("block %#x / %#x: jump tables of %d and %d cases" % (a, b, len(ta[2]), len(tb[2])))
                seen_ = set()
                for x, y in zip(ta[2][:n], tb[2][:n]):        # case k against case k (a table's padding past the
                    if x and y and (x, y) not in seen_:                    # bound check is never reached)
                        seen_.add((x, y))
                        work.append((A.succ(x), B.succ(y), node, node, pf))
                continue
            ca, cb = ta[1], tb[1]
            sa_t, sa_f = A.succ(ta[2]), A.succ(ta[3])
            sb_t, sb_f = B.succ(tb[2]), B.succ(tb[3])
            for side_, c_, t_, f_ in (("o", ta[1], sa_t, sa_f), ("r", tb[1], sb_t, sb_f)):
                fact = edge_equality(c_)                   # `cmp x, 4; je` proves x == 4 on the taken edge
                if fact and t_ != f_:                      # both edges to one block: nothing is known there
                    EDGE_FACTS[(side_, node, t_ if fact[0] else f_)] = fact[1:]
            m = P.mark()
            if eq(ca, cb, P):
                nxt = [(sa_t, sb_t), (sa_f, sb_f)]
            else:
                P.undo(m)
                if eq(ca, negate(cb), P):
                    nxt = [(sa_t, sb_f), (sa_f, sb_t)]
                else:
                    P.undo(m)
                    if SPLIT and not first:
                        why_split.append("block %#x / %#x branch: ours %s; original %s" % (a, b, show(ca), show(cb)))
                        for ya, x in ((True, sa_t), (False, sa_f)):
                            for yb, y in ((True, sb_t), (False, sb_f)):
                                q = pf + (("o", pred_of(ca, ya)), ("r", pred_of(cb, yb)))
                                if joint_sat(q, P):
                                    work.append((x, y, node, node, q))
                        continue
                    fail("block %#x / %#x branch: ours %s; original %s" % (a, b, show(ca), show(cb)))
                    nxt = [(sa_t, sb_t), (sa_f, sb_f)]
            for k, (x, y) in enumerate(nxt):
                q = pf
                if SPLIT:                                  # (the original's outcome is ours: one of the two says it all)
                    q = pf + (("o", pred_of(ca, k == 0)),)
                    if not joint_sat(q, P):
                        continue
                work.append((x, y, node, node, q))
        if first:                                          # the walk's own first difference before the induction
            raise Verdict(("MISMATCH", first[0]))          # (its entry values then differ as a consequence)
        # every edge into a product node: the node's entry pairings hold on it (induction over the paths)
        into = collections.defaultdict(set)
        for po, pr, node in edges:
            into[node].add((po, pr))
        checked = set()
        def propagate(trial=False):
            """Check every pairing of entry values on every edge into its node, until no new one appears."""
            done = set(checked) if trial else checked      # a trial's checks go if it fails
            changed = True
            while changed:
                changed = False
                for x, c in list(P.consts.items()):
                    if ("const", x) in done:
                        continue
                    done.add(("const", x))
                    changed = True
                    side, node, key = x[2]
                    es = into[node]
                    for po, pr in es:
                        p = po if side == "o" else pr
                        if p is None:
                            raise Verdict(("MISMATCH", "an entry value of the function is not %s" % show(c)))
                        v = end_value(ends[(side, p)], key)
                        v = low_of_phi(v) or v
                        if v[0] == "a" and v[1] == "phi":
                            if not P.constphi(v, c):
                                raise Verdict(("MISMATCH", "entering %#x / %#x: %s is not %s" % (
                                    ab(node) + (name_of(key), show(c)))))
                        elif v != c:
                            raise Verdict(("MISMATCH" if v[0] == "c" else "UNKNOWN",
                                           "entering %#x / %#x: %s is %s, not the constant %s" % (
                                               ab(node) + (name_of(key), show(v), show(c)))))
                for x, y in list(P.fw.items()) + sorted(P.extra, key=repr):
                    bits = P.need.get(x, 32)
                    if x[1] != "phi" or (x, y, bits) in done:
                        continue
                    done.add((x, y, bits))
                    changed = True
                    _, node, key_a = x[2]
                    _, node_b, key_b = y[2]
                    if node != node_b:
                        raise Verdict(("MISMATCH", "an entry value of %#x / %#x paired with one of %#x / %#x" % (
                            ab(node) + ab(node_b))))
                    for po, pr in into[node]:
                        if po is None or pr is None:
                            raise Verdict(("UNKNOWN", "an entry value of the function's first block"))
                        va = end_value(ends[("o", po)], key_a)
                        vb = end_value(ends[("r", pr)], key_b)
                        if bits < 32:
                            va, vb = op("trunc", bits, va), op("trunc", bits, vb)
                        if not eq(va, vb, P) and not undefined_high(va, vb, P, own):
                            raise Verdict(("MISMATCH", "entering %#x / %#x: our %s is %s; the original's %s is %s" % (
                                ab(node) + (name_of(key_a), show(va), name_of(key_b), show(vb)))))
            checked.update(done)

        propagate()
        while P.deferred:
            settle(P, propagate)
            propagate()
        if first:
            raise Verdict(("MISMATCH", first[0]))
        if (P.dead or P.dead_ours) and not dead_outs_ok(P):
            raise Verdict(("UNKNOWN", "an ignored output's slot is read later by the original"))
        left = B.unreached()
        if left:
            raise Verdict(("UNKNOWN", "%d instructions of the original are reached by no branch (an exception handler, "
                           "an unread jump table): not compared, from %#x" % (sum(n for _, n in left), left[0][0])))
        left = B.not_run()
        if left:
            raise Verdict(("UNKNOWN", "%d blocks of the original were not compared with any of ours (the cases of a "
                           "switch that has fewer here?), from %#x" % (len(left), left[0])))
        res = dict(verdict="EQUIVALENT", reason="%d paths and loop heads paired" % len(pairs) + (
            "; assumed: an allocator's result (%s) is fresh memory" % ",".join(sorted(ALLOC)) if ALLOC_USED else "") + (
            "; assumed: %d global(s) not reached through a pointer" % len(GLOBALS_USED) if GLOBALS_USED else "") + (
            "; assumed: %d frame slot(s) hold no live value when their address is taken" % len(EARLY_ASSUMED)
            if EARLY_ASSUMED else "") + (
            "; argument order unproven at %d call(s)" % len(REGORDER_ASSUMED) if REGORDER_ASSUMED else "") + (
            "; ecx / edx differ at %d call(s) through a pointer" % len(INDIRECT_ASSUMED) if INDIRECT_ASSUMED else "") + (
            "; argument order from the callee's proof at %d call(s)" % len(REGORDER_PROVEN) if REGORDER_PROVEN
            else "") + (
            "; assumed: the original never reads the undefined upper bits of an entry register (%d)"
            % len(UNDEF_HIGH_ASSUMED) if UNDEF_HIGH_ASSUMED else ""),
                   blocks=len(pairs))
    except Verdict as v:
        res = dict(verdict=v.args[0][0], reason=v.args[0][1], blocks=len(pairs))
    except Unknown as e:
        res = dict(verdict="UNKNOWN", reason=str(e), blocks=len(pairs))
    except RecursionError:
        res = dict(verdict="UNKNOWN", reason="expression too deep", blocks=len(pairs))
    if any(n[0] == "merge" for n in nodes if isinstance(n, tuple)):
        if res["verdict"] == "MISMATCH" or res["reason"].startswith("entering "):   # what a path knew is lost at a merge: no proof of a
            res = dict(verdict="UNKNOWN", reason="after merging paths: " + res["reason"], blocks=len(pairs))
            first[:] = []                                  # difference
        elif res["verdict"] == "EQUIVALENT":
            res["reason"] += "; paths merged"
    if first and res["verdict"] != "MISMATCH":             # collect mode: the first mismatch is the verdict
        res = dict(verdict="MISMATCH", reason=first[0], blocks=len(pairs))
    res["symbols"] = {a: "%#x" % b for a, b in P.symoff.items() if b is not None} if show_pairs else len(P.symoff)
    res["unanchored"] = sum(1 for a in P.symoff if a not in P.known)   # pairings assumed, not from the project's map
    res["_escaped"] = A.escaped or B.escaped
    res["_fa"] = {x[2]: y[2] for x, y in P.fw.items() if x[1] == "fa"}
    res["_orig_escapes"] = sorted(B.escapes)
    res["_loops"] = bool(A.cuts or B.cuts)
    res["_home"] = any(o > 0 for _, _, o in B.taken)
    res["_our_escapes"] = sorted(A.escapes)
    res["_F"] = min(A.fcands) if A.fcands else (0 if A.listing and A.fsyms else None)   # a listing's `_n$ = -4`
                                                       # declarations are already entry-relative
    res["hints"] = hints(P, B)
    if res["verdict"] == "EQUIVALENT" and LINK and getattr(P, "free", None):
        place = lambda k: "s%d" % k[1] if isinstance(k, tuple) else k
        res["_argmap"] = {place(b[2]): place(a[2]) for a, b in P.fw.items()
                          if a[1] == b[1] == "init" and a[2] in P.free[0] and b[2] in P.free[1]}
    elif res["verdict"] == "EQUIVALENT" and own and getattr(P, "free", None):
        res["_argmap"] = own_argmap(P, d)
    return res


def own_argmap(P, d):
    """The function's own parameters as its proof paired them: {the original's register: our parameter index}
    (fastcall: ecx 0, edx 1, then the stack; stdcall: the stack)."""
    nreg = min(2, d[1]) if d[0] == "fastcall" else 0
    idx = {"ecx": 0, "edx": 1} if nreg == 2 else {"ecx": 0} if nreg else {}
    idx.update({("s", 4 * k): nreg + k - 1 for k in range(1, d[1] - nreg + 1)})
    out = {}
    for a, b in P.fw.items():
        if a[1] == b[1] == "init" and a[2] in idx and isinstance(b[2], str) and b[2] in P.free[1]:
            out[b[2]] = idx[a[2]]
    return out


def _hname(key):
    """A pairing key as a hint name: a register, or `esp+0x18` / `esp-0x1c` (offset from esp at entry)."""
    if isinstance(key, tuple) and key[0] == "s":
        return "esp%s%#x" % ("+" if key[1] >= 0 else "-", abs(key[1]))
    if isinstance(key, tuple) and key[0] == "a" and key[1] == "sym":   # a call target: ours a name, the original an
        return re.sub(r"[^\w?@$]", "_", str(key[2]))                  # address (`?f@@...` -> `_f___...`)
    return str(key)


def hints(P, B):
    """What the judge paired, for another prover: per loop head, our register / stack slot holding the same value as
    the original's (`at`); the pairings that hold at every loop head (`regs`, `slots`); escaped stack addresses;
    our symbols with the original's addresses (`globals`), those no project map anchored listed in `assumed`."""
    at = collections.defaultdict(lambda: dict(regs={}, slots={}))
    for x, y in P.fw.items():
        if x[1] != "phi" or y[1] != "phi" or not isinstance(x[2][1], tuple) or x[2][1][0] == "path":
            continue
        node, kx, ky = x[2][1], x[2][2], y[2][2]
        if kx == "mem" or (isinstance(kx, tuple) and kx[0] == "st"):
            continue
        kind = "slots" if isinstance(kx, tuple) else "regs"
        at["%#x" % B.blocks[node[1]][0].addr if node[1] in B.blocks else str(node)][kind]["ours:" + _hname(kx)] = \
            "orig:" + _hname(ky)
    flat = dict(regs={}, slots={})
    clash = set()
    for m in at.values():
        for kind in ("regs", "slots"):
            for a, b in m[kind].items():
                if flat[kind].get(a, b) != b:
                    clash.add((kind, a))
                flat[kind][a] = b
    for kind, a in clash:
        flat[kind].pop(a, None)
    for x, y in P.fw.items():                              # escaped stack addresses
        if x[1] == "fa" and y[1] == "fa":
            flat["slots"].setdefault("ours:" + _hname(("s", x[2])), "orig:" + _hname(("s", y[2])))
    glob = {"ours:" + a: "orig:%#x" % b for a, b in P.symoff.items() if b is not None}
    return dict(regs=flat["regs"], slots=flat["slots"], globals=glob,
                assumed=sorted("ours:" + a for a in P.symoff if a not in P.known),
                at={k: v for k, v in sorted(at.items())})


def end_value(st, key):
    if key == "mem":
        return ("memend", ("chain",) + tuple(t for _, t in st.inh) + tuple(st.eff_atoms), st.phi("mem"))
    if isinstance(key, tuple) and key[0] == "s":
        return st.slot_out(key[1])
    if isinstance(key, tuple) and key[0] == "lo":
        return op("trunc", key[1], st.get(key[2]))
    if isinstance(key, tuple) and key[0] == "and":
        return op("and", C(key[1]), st.get(key[2]))
    if isinstance(key, tuple) and key[0] == "g":           # what a global holds there (held_global)
        c, ts = lin(key[1])
        return Exec(st.side, st).load(add(C(c), *[scale(t if t[1] == "sym" else end_value(st, t[2][2]), k)
                                                  for t, k in ts.items()]), 32)
    if isinstance(key, tuple) and key[0] == "st":
        raise Unknown("x87 stack live across blocks")
    return st.get(key)


def ab(node):
    """(our block, the original's) of a product node: (a, b), ("merge", a, b) or ("path", a, b, n)."""
    return tuple(node[1:3]) if isinstance(node[0], str) else tuple(node)


def name_of(key):
    if isinstance(key, tuple) and key[0] == "s":
        return "slot %+d" % key[1]
    if isinstance(key, tuple) and key[0] == "lo":
        return "low %d bits of %s" % key[1:]
    if isinstance(key, tuple) and key[0] == "g":
        return "[%s]" % show(key[1])
    return str(key)


# --------------------------------------------------------------------------------------------------------- CLI

INDIRECT_ASSUMED = []   # calls through a pointer whose ecx / edx differ: taken as no arguments (not proven)
REGORDER_ASSUMED = []   # calls whose register arguments were paired in any order (not proven)
REGORDER_PROVEN = []    # calls whose register arguments were paired by the callee's own proof (JUDGE_ARGMAP)
RV_CALLEE = {}          # id(the original's rv tuple) -> (the tuple, callee address, its registers)
OUR_PROCS = set()   # JUDGE_LTCG: the functions our /LTCG listing defines (their calls use the original's convention)


def judge_files(asm, func, orig_s, show_pairs=False, frame_objects=False):
    import tsweep
    lst = tsweep.listing_instrs(asm, func)
    org = tsweep.orig_instrs(orig_s)
    TABLES["r"] = load_orig_tables(orig_s)
    OUR_PROCS.clear()
    if os.environ.get("JUDGE_LTCG"):                       # an /LTCG listing (c2fltcg): its own functions are called
        for l in open(asm, encoding="latin-1", errors="replace"):   # with their /LTCG convention, as the original's
            m = re.match(r"^(\S+)\tPROC", l)
            if m:
                OUR_PROCS.add(m.group(1))
    try:
        TABLES["o"] = load_our_tables(asm, func, lst.labels if lst.cold is not None else None)
    except Exception:
        TABLES["o"] = {"jt": {}, "bt": {}}
    try:
        ours = ours_instrs(lst)
    except Unknown as e:
        return dict(verdict="UNKNOWN", reason=str(e))
    lo, hi = tsweep._addr_range(org.va0)
    org_ins = orig_instrs(_trim_orig(org))
    known = None
    if os.environ.get("JUDGE_SYMBOLS"):                    # the project's map (`VA name` lines): our names with their
        syms = _symbols_cached(os.environ["JUDGE_SYMBOLS"])   # original addresses anchor pairings, not assumed
        names = {i.sym[0] for i in ours if i.sym} | {i.sym[3] for i in ours if i.sym and len(i.sym) > 3 and i.sym[3]}
        known = {n: syms[n] for n in names if n in syms}
    return judge_pair(ours, org_ins, func, image=(lo, max(hi, lo + 0x10000000)), show_pairs=show_pairs,
                 frame=globals()["frame_objects"](asm, func), frame_objects=frame_objects, known=known)


_SYMS = {}


def _symbols_cached(paths):
    if paths not in _SYMS:
        _SYMS[paths] = load_symbols([p for p in paths.split(os.pathsep) if p])
    return _SYMS[paths]


def _trim_orig(org):
    """The original without its jump / index tables after the code (tsweep.orig_instrs keeps addrs aligned)."""
    return org


def compile_listing(src, func, cl, work):
    import c2trace, c2regs
    os.makedirs(work, exist_ok=True)
    _, _, _, out, log = c2trace.run_trace(os.path.abspath(src), c2regs.HOOKS, list(cl) + ["/FAsc"], keep=work,
                                          quiet=True)
    asm = os.path.join(work, os.path.splitext(os.path.basename(src))[0] + ".asm")
    if not os.path.exists(asm):
        raise SystemExit("compile failed: " + out[-400:])
    return asm


def load_symbols(paths):
    """{decorated name: address} from a project's symbol files (lines `VA name ...`; a directory: its *.txt)."""
    import glob
    out = {}
    for p in paths:
        for f in sorted(glob.glob(os.path.join(p, "**", "*.txt"), recursive=True)) if os.path.isdir(p) else [p]:
            for ln in open(f, errors="replace"):
                m = re.match(r"\s*(?:0x)?([0-9a-fA-F]{6,8})\s+([?@_A-Za-z$][^\s#]*)", ln)
                if m:
                    out.setdefault(m.group(2), int(m.group(1), 16))
    return out


def export_row(r, symbols=None):
    """A job: both sides decoded to plain lists (no capstone, no listing parser needed to judge it)."""
    import tsweep
    job = dict(id=r["id"], func=r["func"])
    try:
        lst = tsweep.listing_instrs(r["asm"], r["func"])
        org = tsweep.orig_instrs(r["orig"])
        lo, hi = tsweep._addr_range(org.va0)
        job["image"] = [lo, max(hi, lo + 0x10000000)]      # .bss can lie far above the code (Mount & Blade 0x8ee....)
        job["ours"] = [[i.addr, i.mn, i.ops, list(i.sym) if i.sym else None, i.text] for i in ours_instrs(lst)]
        job["frame"] = frame_objects(r["asm"], r["func"])
        job["orig"] = [[i.addr, i.mn, i.ops] for i in orig_instrs(org)]
        if symbols:                                        # the project's addresses of the names our code uses
            names = {x[3][0] for x in job["ours"] if x[3]} | {x[3][3] for x in job["ours"] if x[3] and len(x[3]) > 3 and x[3][3]}
            job["known"] = {n: symbols[n] for n in names if n in symbols}
    except Unknown as e:
        job["verdict"], job["reason"] = "UNKNOWN", str(e)
    except Exception as e:
        job["verdict"], job["reason"] = "ERROR", "%s: %s" % (type(e).__name__, e)
    return job


def judge_job(job, budget=2000000, frame_objects=False):
    if "verdict" in job:
        return dict(id=job["id"], verdict=job["verdict"], reason=job["reason"])
    ours = [Ins(x[0], x[1], x[2], sym=tuple(x[3]) if x[3] else None, text=x[4] if len(x) > 4 else "%s %s" % (x[1], x[2]))
            for x in job["ours"]]
    orig = [Ins(a, mn, ops, text="%s %s" % (mn, ops)) for a, mn, ops in job["orig"]]
    sys.setrecursionlimit(20000)
    res = judge_pair(ours, orig, job["func"], image=tuple(job["image"]), budget=budget, known=job.get("known"),
                     frame=job.get("frame"), frame_objects=frame_objects or job.get("frame_objects", False))
    res["id"] = job["id"]
    return res


def run_jobs(path, out, jobs, timeout, budget):
    """One subprocess per job (a runaway comparison is killed at the timeout, its memory with it)."""
    import subprocess, threading
    lines = [l for l in open(path) if l.strip()]
    res, lock = [], threading.Lock()
    todo = list(enumerate(lines))

    def worker():
        while True:
            with lock:
                if not todo:
                    return
                k, line = todo.pop(0)
            jid = json.loads(line)["id"]
            try:
                p = subprocess.run([sys.executable, os.path.abspath(__file__), "one", "--budget", str(budget)],
                                   input=line, capture_output=True, text=True, timeout=timeout)
                r = json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else dict(
                    id=jid, verdict="ERROR", reason=(p.stderr or "no output")[-300:])
            except subprocess.TimeoutExpired:
                r = dict(id=jid, verdict="UNKNOWN", reason="timeout (%d s)" % timeout)
            with lock:
                res.append(r)
                with open(out, "a") as f:
                    f.write(json.dumps(r) + "\n")
    open(out, "w").close()
    ts = [threading.Thread(target=worker) for _ in range(jobs)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    c = collections.Counter(r["verdict"] for r in res)
    print(" ".join("%s %d" % kv for kv in sorted(c.items())))


INV = {"je": "jne", "jne": "je", "jl": "jge", "jge": "jl", "jle": "jg", "jg": "jle", "jb": "jae", "jae": "jb",
       "jbe": "ja", "ja": "jbe", "js": "jns", "jns": "js", "jp": "jnp", "jnp": "jp"}


def mutants(job, per_kind=3):
    """Single-instruction mutants of the original's side of a job: an immediate + 1, a displacement + 4, a branch
    inverted, an instruction dropped, the operands of a sub / cmp swapped. A judge that calls a mutant EQUIVALENT
    is unsound there (unless the mutated instruction is dead)."""
    out = []
    orig = job["orig"]
    by = collections.defaultdict(list)
    for k, (a, mn, ops) in enumerate(orig):
        o = split_ops(ops)
        if mn in INV:
            by["jcc"].append((k, [a, INV[mn], ops]))
        if mn not in ("call", "ret", "push", "pop") and not mn.startswith("j") and len(o) == 2 and o[0] != "esp" and re.fullmatch(
                r"(0x[0-9a-f]+|\d+)", o[1].strip()) and not (job["image"][0] <= _num(o[1]) < job["image"][1]):
            by["imm"].append((k, [a, mn, "%s, %#x" % (o[0], (_num(o[1]) + 1) & M32)]))
        m = re.search(r"\[([^\]]*?)([+-]\s*)(0x[0-9a-f]+|\d+)\]", ops)
        if m and "esp" not in m.group(1) and "ebp" not in m.group(1) and mn != "lea":
            d = _num(m.group(3)) + 4
            by["disp"].append((k, [a, mn, ops[:m.start(3)] + "%#x" % d + ops[m.end(3):]]))
        if mn in ("mov", "add", "sub", "and", "or", "xor", "inc", "dec", "shl", "sar", "shr", "imul") and \
                "esp" not in ops:
            by["drop"].append((k, None))
        nxt = orig[k + 1][1] if k + 1 < len(orig) else ""
        if mn in ("sub", "cmp") and len(o) == 2 and all(x.strip() in FAM for x in o) and o[0] != o[1] and \
                nxt not in ("je", "jne"):                  # an equality test does not see the order
            by["swap"].append((k, [a, mn, "%s, %s" % (o[1], o[0])]))
    for kind, cands in sorted(by.items()):
        step = max(1, len(cands) // per_kind)
        for n, (k, rep_) in enumerate(cands[::step][:per_kind]):
            m = dict(job, id="%s#%s%d" % (job["id"], kind, n), orig=list(orig))
            if rep_ is None:
                m["orig"] = orig[:k] + orig[k + 1:]
            else:
                m["orig"][k] = rep_
            m["mutant"] = dict(kind=kind, at=orig[k][0], was="%s %s" % (orig[k][1], orig[k][2]))
            out.append(m)
    return out


def main(argv):
    if argv and argv[0] == "mutants":
        ap = argparse.ArgumentParser(prog="judge.py mutants")
        ap.add_argument("jobs_file")
        ap.add_argument("--ids", help="file of job ids to mutate (default: all)")
        ap.add_argument("-o", required=True)
        a = ap.parse_args(argv[1:])
        ids = set(open(a.ids).read().split()) if a.ids else None
        n = 0
        with open(a.o, "w") as f:
            for l in open(a.jobs_file):
                j = json.loads(l)
                if "verdict" in j or (ids is not None and j["id"] not in ids):
                    continue
                for m in mutants(j):
                    f.write(json.dumps(m) + "\n")
                    n += 1
        print(n, "mutants")
        return 0
    if argv and argv[0] == "export":
        ap = argparse.ArgumentParser(prog="judge.py export")
        ap.add_argument("rows")
        ap.add_argument("-o", required=True)
        ap.add_argument("--symbols", action="append", default=[],
                        help="PROJECT=PATH: a project's symbol file or directory (`VA name` lines), for the rows of "
                             "that project (id prefix `PROJECT_` or the row's `game`): anchors the pairing of our "
                             "symbols with the original's addresses. A bare PATH applies to every row")
        a = ap.parse_args(argv[1:])
        maps = collections.defaultdict(list)
        for x in a.symbols:
            proj, _, path = x.rpartition("=") if "=" in x and not os.path.exists(x) else ("", "", x)
            maps[proj].append(path)
        syms = {proj: load_symbols(paths) for proj, paths in maps.items()}
        with open(a.o, "w") as f:
            for l in open(a.rows):
                if not l.strip():
                    continue
                r = json.loads(l)
                proj = r.get("game") or r["id"].split("_")[0]
                m = dict(syms.get("", {}), **syms.get(proj, {}))      # one project's map never anchors another's
                f.write(json.dumps(export_row(r, m or None)) + "\n")
        return 0
    if argv and argv[0] == "run":
        ap = argparse.ArgumentParser(prog="judge.py run")
        ap.add_argument("jobs_file")
        ap.add_argument("-o", required=True)
        ap.add_argument("--jobs", type=int, default=4)
        ap.add_argument("--timeout", type=int, default=300)
        ap.add_argument("--budget", type=int, default=2000000)
        a = ap.parse_args(argv[1:])
        run_jobs(a.jobs_file, a.o, a.jobs, a.timeout, a.budget)
        return 0
    if argv and argv[0] == "hints":
        ap = argparse.ArgumentParser(prog="judge.py hints")
        ap.add_argument("results", help="judge.py run output (each line carries `hints`)")
        ap.add_argument("--out", required=True, help="directory: one <va>.json per row")
        ap.add_argument("--project", help="only rows of this project (id prefix PROJECT_)")
        a = ap.parse_args(argv[1:])
        os.makedirs(a.out, exist_ok=True)
        n = 0
        for l in open(a.results):
            r = json.loads(l)
            proj, _, hexva = r["id"].partition("_")
            if not r.get("hints") or (a.project and proj != a.project):
                continue
            h = dict(va="0x" + (hexva.lstrip("0") or "0"), verdict=r["verdict"], **r["hints"])
            json.dump(h, open(os.path.join(a.out, "%s.json" % (hexva or r["id"])), "w"), indent=1)
            n += 1
        print(n, "hint files in", a.out)
        return 0
    if argv and argv[0] == "one":
        budget = int(argv[2]) if len(argv) > 2 and argv[1] == "--budget" else 2000000
        print(json.dumps(judge_job(json.loads(sys.stdin.read()), budget)))
        return 0
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    if "--c2" in argv:                   # --c2 BUILD as on every tool (c2build takes it from sys.argv, not argv)
        k = argv.index("--c2")
        os.environ["C2_BUILD"] = argv[k + 1] if k + 1 < len(argv) else ""
        del argv[k:k + 2]
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import c2build
    if c2build.get("arch") == "x64":
        sys.exit("judge: x86-only equivalence for now; %s is x64 (no judge on x64 yet: docs/c2/port-1700.md)"
                 % c2build.name())
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("src", nargs="?")
    ap.add_argument("--func", required=True)
    ap.add_argument("--linked", action="store_true",
                    help="our side from the whole-c2 link (tools/linkside.py's directory, JUDGE_LINK), not a listing")
    ap.add_argument("--asm-vs", required=True)
    ap.add_argument("--listing")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--frame-objects", action="store_true",
                    help="experimental pass 2: only escaped listing objects' bytes are memory (not sound: section 4)")
    a = ap.parse_args(argv)
    if a.linked:
        load_link(os.environ["JUDGE_LINK"])
        res = judge_linked(os.path.basename(a.asm_vs)[:-2], a.asm_vs, show_pairs=a.show)
    elif a.listing:
        asm = a.listing
    else:
        import tsweep
        asm = compile_listing(a.src, a.func, cl, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                                              "work", "judge", tsweep.out_name(a.src, a.func)))
    if not a.linked:
        res = judge_files(asm, a.func, a.asm_vs, show_pairs=a.show, frame_objects=a.frame_objects)
    print("%s: %s%s" % (res["verdict"], res["reason"], "; %d symbol pairings assumed (no project map entry: --show)"
                                                       % res["unanchored"] if res.get("unanchored") else ""))
    if a.show and isinstance(res.get("symbols"), dict):
        for k, v in sorted(res["symbols"].items()):
            print("  %s = %s" % (k, v))
    m = re.fullmatch(r"([0-9a-f]{8})\.s", os.path.basename(a.asm_vs))
    if os.environ.get("JUDGE_ARGMAP_OUT") and m and res.get("_argmap") is not None:
        with open(os.environ["JUDGE_ARGMAP_OUT"], "a") as f:          # one line, one write (parallel judges)
            f.write(json.dumps(dict(va=m.group(1), sym=a.func, regs=res["_argmap"],
                                    verdict="%s: %s" % (res["verdict"], res["reason"]))) + "\n")
    return 0 if res["verdict"] == "EQUIVALENT" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
