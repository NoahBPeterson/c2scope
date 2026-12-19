#!/usr/bin/env python3
"""Build c2's scheduler DAG (DagBuildGraph, dag.c) from the pre-schedule IL and score it against the traced edges.

usage: python3 tools/dagsim.py DIR/FUNC/c2trace.log ... [-v]     (kept `c2sched.py --keep` traces)

Doc: docs/c2/sched.md rule 4, docs/c2/model_status.md. The model follows the decompile of DagBuildGraph and its
helpers (14.00 c2.dll 0x10b1be00..0x10b1d4xx):
  - nodes in IL order; an entry node (tuple 0) is the first control point, an exit node closes the region;
  - per instruction: true deps (each source against the def list), then per destination output deps (against the def
    list) and anti deps (against the use list); then the instruction's sources join the use list, its destinations
    the def list (newest first);
  - a def-list walk adds an edge to every interfering def, newest first, and stops at one this operand fully covers
    (ItfSymsTotalInterf); the use list is never pruned except at control points;
  - a control point (call, branch, return, ...) gets an edge from every node since the last control point that has
    no successor, then becomes the control point and empties the lists; a node left with no predecessor gets a
    control edge from the current control point;
  - edge types: 1 true, 2 anti, 4 output, 0x20 store -> load, 0x40 load -> store, 0x80 store -> store, 0x80000
    control (an edge between the same pair ORs the bits).
Registers are symbols with byte ranges (al/ax/eax, cc and its parts); named stack variables are symbols; indirect
memory goes through the memory lists, with the PAS rule approximated (same base register and disjoint offsets:
independent; otherwise dependent).
"""
import os, re, sys
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2sched

REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
REGS = {r: (r, 0, 4) for r in REG32}
for i, r in enumerate(["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]):
    REGS[r] = (REG32[i], 0, 2)
for i, r in enumerate(["al", "cl", "dl", "bl"]):
    REGS[r] = (REG32[i], 0, 1)
    REGS[r[0] + "h"] = (REG32[i], 1, 1)
CC_PARTS = {"cc": (0, 8)}
BRANCH_OPS = {"_jcc", "jmp", "_eret", "ret", "_jmp", "_ret"}          # control point before the deps (kind switch)
FLAG_OPS = {"cmp", "test", "comiss", "ucomiss", "bt", "fcomi", "fucomi", "fcom", "fcomp", "ftst"}   # cc is the point
CALL_OPS = {"call", "OPHARDINTRIN", "int", "pushf", "fwait"} | ({"OPPUSHSTATE"} if os.environ.get("DAG_PUSHSTATE_CP", "1") == "1" else set())           # deps first, then control point (kind 0xf ...)


class Opnd:
    __slots__ = ("kind", "sym", "lo", "hi", "base", "text", "pseudo", "nomem", "pas", "home", "antionly", "tup")

    def __init__(self, kind, sym=None, lo=0, hi=0, base=None, text=""):
        self.kind, self.sym, self.lo, self.hi, self.base, self.text = kind, sym, lo, hi, base, text
        self.pseudo = self.nomem = False
        self.pas = self.home = None
        self.antionly = False
        self.tup = None


def opnd(t):
    o = _opnd(t)
    if o is not None and HOME_RE.search(t):
        k, f, lk, loc, size, *base = (int(v, 16) for v in HOME_RE.search(t).group(1).split("."))
        if lk in (3, 4):
            return Opnd("addr", sym=o.sym, text=o.text)       # an address constant: no memory
        if lk == 2 and o.kind == "addr":                       # a memory symbol whatever its type word says
            o = Opnd("named", sym=o.sym, lo=0, hi=4, text=o.text)
        if o.kind in ("named", "slot"):
            o.home = (k, f, loc - (1 << 32) if loc & 0x80000000 else loc, size, base[0] if base else None)
    return o


HOME_RE = re.compile(r"~([0-9a-f]+(?:\.[0-9a-f]+){4,5})")


def _opnd(t):
    t = HOME_RE.sub("", t)
    """-> Opnd or None (immediates, labels, arrows)"""
    body, _, ty = t.rpartition(":")
    if t == "->" or not body:
        return None
    if body.startswith("["):                                   # [base=sym:ty+off]  memory through a register
        inner = body[1:body.rindex("]")] if "]" in body else body[1:]
        m = re.match(r"([a-z]+)(?:=[^:+]*)?(?::[0-9a-f]+)?(?:\+(-?\d+))?", inner)
        base = m.group(1) if m else inner
        off = int(m.group(2)) if m and m.group(2) else 0
        size = {"1": 4, "2": 2, "4": 1, "e": 4}.get(ty[-1:], 4)
        o = Opnd("mem", base=base, lo=off, hi=off + size, text=body)
        m = re.search(r"\]@([0-9a-f]+)$", body)
        if m and not IL_ALIAS:
            o.pas = int(m.group(1), 16)                        # C2TRACE_ILPAS: the INDIR's points-at-set index
        m = re.match(r"\[[a-z]+=([^:+\]]+)", body)
        o.sym = m.group(1) if m else base                      # the base register's symbol (IL_ALIAS: its key)
        return o
    name = body.split("=")[0]
    if name in REGS:
        r, lo, n = REGS[name]
        return Opnd("reg", r, lo, lo + n, text=body.split(":")[0])       # text: "eax=t87" names the symbol
    if name.startswith("cc"):
        return Opnd("reg", "cc", 0, 8, text=body.split(":")[0])      # text "cc" alone: the plain flags symbol
    if name.startswith("xmm") or name.startswith("ST(") or name in ("fcc", "fcw"):
        rn = name.split("=")[0]
        hi = 16
        if XMM_VIEW and re.fullmatch(r"xmm\d[sd]", rn):
            hi = 4 if rn[-1] == "s" else 8                     # a scalar view: the low 4 / 8 bytes
        return Opnd("reg", re.sub(r"[sd]$", "", rn), 0, hi, text=body.split(":")[0])
    if re.fullmatch(r"-?\d+", name):
        return None
    if name.startswith("pas"):
        o = Opnd("pas", sym=name, text=name)
        o.pas = int(name[3:]) if name[3:].isdigit() else None
        return o
    if name.startswith("regset"):
        return Opnd("regset", text=name)                       # expanded to eax, ecx, edx in parse_instr
    if re.fullmatch(r"s\d+", name):
        if ty in ("0", ""):
            return None                                        # branch target / label
        size = {"1": 4, "2": 2, "4": 1}.get(ty[-1:], 4) if ty.startswith("1") or ty.startswith("2") else 4
        return Opnd("slot", sym=name, lo=0, hi=size, text=name)    # a stack slot (spill / outgoing)
    if name.startswith("__real@") or name.startswith("__xmm@"):
        return None                                            # a read-only literal: no memory dependences
    if name.startswith("_") or name.startswith("?"):
        if ty.startswith("2"):
            return Opnd("addr", sym=name, text=name)           # its address (push offset, lea): not a memory read
        return Opnd("named", sym=name, lo=0, hi=4, text=name)
    return None


def parse_instr(line):
    """'I tup op ... | dsts <- srcs' -> (tup, op, dsts, srcs)"""
    head, _, ops = line.partition("|")
    w = head.split()
    dst_t, _, src_t = ops.partition("<-")
    ds = [o for o in map(opnd, dst_t.split()) if o]
    ss = [o for o in map(opnd, src_t.split()) if o]
    if any(o.kind == "regset" for o in ds):
        rs = [Opnd("reg", r, 0, 4 if r[0] == "e" else 16, text=r) for r in ["eax", "ecx", "edx"] +
              ["xmm%d" % k for k in range(8)] if not any(o.kind == "reg" and o.sym == r for o in ds)]
        for o in rs:
            o.pseudo = "regset"                                # DagChkRegsetDefs: its walk does not stop
        ds = [o for o in ds if o.kind != "regset"] + rs
    ss = [o for o in ss if o.kind != "regset"]
    if w[2] in ("xor", "sub", "pxor", "xorps") and len(ss) == 2 and ss[0].kind == "reg" and ss[0].text == ss[1].text:
        if XOR_ANTI:                                           # zeroing idiom: no true edge into it, but its
            for o in ss:                                       # sources stay on the use list (anti edges)
                o.antionly = True
        else:
            ss = []                                            # zeroing idiom: reads nothing
    if w[2] == "lea":
        ss = [o for o in ss if o.kind not in ("mem", "named", "slot")]     # an address, not a load
    for o in ds + ss:
        o.tup = int(w[1], 16)
    return int(w[1], 16), w[2], ds, ss


def interf(a, b):
    """(partial, total-a-covers-b)"""
    if a.nomem or b.nomem or "addr" in (a.kind, b.kind):
        return False, False
    if IL_ALIAS and ILA and {a.kind, b.kind} & {"mem", "pas"}:
        return il_interf(a, b)
    if (ILA.get("psp") if IL_ALIAS else PAS.get("psp")) and a.home and b.home and a.sym != b.sym:     # ItfSymsPartialInterf after stack packing
        if a.home[0] in STACK_KINDS and b.home[0] in STACK_KINDS:
            la, sa, lb, sb = a.home[2], a.home[3], b.home[2], b.home[3]
            p = la < lb + sb and lb < la + sa
            return p, p and la <= lb and lb + sb <= la + sa
        return False, False
    if a.kind == b.kind and a.kind in ("reg", "named", "slot"):
        if a.sym != b.sym:
            return False, False
        p = a.lo < b.hi and b.lo < a.hi
        return p, p and a.lo <= b.lo and b.hi <= a.hi
    if PAS and a.kind in ("mem", "pas") and b.kind in ("mem", "pas") and a.pas is not None and b.pas is not None:
        tot = a.kind == b.kind == "mem" and a.base == b.base and a.lo <= b.lo and b.hi <= a.hi and a.pas == b.pas
        p = pas_interf(a.pas, b.pas)
        return p, p and tot
    if PAS and {a.kind, b.kind} & {"mem", "pas"} and {a.kind, b.kind} & {"named", "slot"}:
        m, o = (a, b) if a.kind in ("mem", "pas") else (b, a)
        return m.pas is not None and stackloc_member(o, m.pas), False
    if a.kind in ("mem", "pas") and b.kind in ("mem", "pas") and a.pas is not None and b.pas is not None:
        x, y = a.pas, b.pas                                    # ItfPasInterf
        if 2 in (x, y):
            return False, False
        if 1 in (x, y) or x == y:
            tot = a.kind == b.kind == "mem" and a.base == b.base and a.lo <= b.lo and b.hi <= a.hi
            return True, tot
        if a.kind == b.kind == "mem" and a.base == b.base:
            p = a.lo < b.hi and b.lo < a.hi
            return p, p and a.lo <= b.lo and b.hi <= a.hi
        return PAS_DEFAULT, False                              # the points-at sets decide: not in the dump
    if a.kind == "mem" and b.kind == "mem":
        if a.base == b.base and a.base not in ("esp",):
            p = a.lo < b.hi and b.lo < a.hi
            return p, p and a.lo <= b.lo and b.hi <= a.hi
        return True, False
    k = {a.kind, b.kind}
    if "pas" in k:
        o = b if a.kind == "pas" else a
        if o.kind == "pas" or o.kind == "mem":
            return True, False
        if o.kind == "slot":
            return o.sym not in SPILL_SLOTS, False
        if o.kind == "named":
            return o.sym in ADDR_TAKEN, False
        return False, False
    if k == {"mem", "named"}:
        o = a if a.kind == "named" else b
        return (o.sym in ADDR_TAKEN or not LOCAL_RE.match(o.sym)), False
    return False, False


PAS = {}                        # the function's alias data (tracer `pasdump`): ItfPasInterf / ItfIsMemberOfPas


def pas_parent(x):
    return PAS["map"][x][0] if x >= PAS["next"] and x in PAS["map"] else x


def pas_interf(x, y):
    """ItfPasInterf (14.00 10b72990): PASMap rows of one pointer value number compare byte ranges, otherwise the
    parents' points-at bit vectors intersect (the FP / pointer type exception and the stack-pack overlay: not modelled)"""
    if 2 in (x, y):
        return False
    if x == y or 1 in (x, y):
        return True
    nx = PAS["next"]
    if x >= nx and y >= nx and PAS["sens"] and x in PAS["map"] and y in PAS["map"]:
        _, vx, sx, ox = PAS["map"][x]
        _, vy, sy, oy = PAS["map"][y]
        if vx == vy:
            return ox < oy + sy and oy < ox + sx
    x, y = pas_parent(x), pas_parent(y)
    return bool(PAS["bv"].get(x, 0) & PAS["bv"].get(y, 0))


STACK_KINDS = (3, 4, 5, 6)
FUNC_IL, FUNC_POS = [], {}       # the function's whole pre-schedule IL (None at labels / blocks): SchmdPseudoCCDef


def stackloc_member(o, p):
    """ItfStackLocIsMemberOfPas (14.00 10b72930): the symbol itself, or (a stack symbol) any address-taken symbol
    packed into the same stack location (StkGetOverlayedSyms, _OverlayList)"""
    kf = (o.home[0], o.home[1]) if o.home else None
    base = o.home[4] if o.home else None
    if base is not None and base in PAS["byptr"]:              # ItfIsMemberOfPas tests the view's base symbol
        bname, bk, bf = PAS["byptr"][base]
        if pas_member(bname, p, (bk, bf)):
            return True
    elif pas_member(o.sym, p, kf):
        return True
    if not PAS.get("psp") or not o.home or o.home[0] not in STACK_KINDS:
        return False
    me = PAS["byptr"][base][0] if base in PAS["byptr"] else o.sym     # StkGetOverlayedSyms looks up the base
    for off, size, members in PAS.get("ovl", ()):
        if me in [n for n, k, f in members]:
            return any(f & 2 and pas_member(n, p, (k, f)) for n, k, f in members if n != me)
    return False


def pas_member(name, p, kf=None):
    """ItfIsMemberOfPas (14.00 10b72660): is the named symbol in set p's member list"""
    if p == 1 and not PAS1_TAKEN:
        return True
    info = kf or PAS["sym"].get(name)
    if p == 1:                                                 # PAS 1 (anything): every symbol but a local or
        return not (info and info[0] in (4, 5) and not info[1] & 2)   # parameter whose address is never taken
    p = pas_parent(p)
    if info is None:
        return False
    kind, fl = info
    lst = PAS["list"].get(p, [])
    names = [n for n, k, f in lst]
    if kind in (4, 5):
        if not fl & 2 or (not fl & 4 and p < PAS["ndummy"]):
            return False
        return name in names or any(name in sub for n, k, f, sub in PAS["sub"].get(p, []))
    if kind in (7, 8):
        glob = PAS["kgm"] if fl & 4 and not fl & 2 else PAS["ugm"]
        return name in names or glob in PAS["ptrs"].get(p, ())
    return False


IL_ALIAS = os.environ.get("DAG_IL_ALIAS", "0") == "1"   # alias answers from the IL alone (no dump, no @N indices):
                                                        # the points-at model il_alias_prepare / il_interf
NO_PAS = os.environ.get("DAG_NO_PAS", "0") == "1" or IL_ALIAS      # measure: ignore the traced alias dump


def load_pas(pre):
    PAS.clear()
    for l in pre if not NO_PAS else ():
        if not l.startswith("P "):
            continue
        w = l.split()
        if w[1] == "next" and "next" not in PAS:
            PAS.update(next=int(w[2], 16), sens=int(w[3], 16), ndummy=int(w[4], 16), ugm=int(w[5], 16),
                       kgm=int(w[6], 16), map={}, bv={}, list={}, sub={}, ptrs={}, sym={}, byptr={})
        elif "next" not in PAS:
            continue
        elif w[1] == "psp":
            PAS.setdefault("psp", int(w[2], 16))
        elif w[1] == "ovl":
            if PAS.get("ovl_done"):
                continue
            mem = []
            for tok in w[4:]:
                head, _, name = HOME_RE.sub("", tok).partition(":")
                ptr, k, f = (int(v, 16) for v in head.split("/"))
                mem.append((name, k, f))
                PAS["byptr"].setdefault(ptr, (name, k, f))
            PAS.setdefault("ovl", []).append((int(w[2], 16), int(w[3], 16), mem))
        elif w[1] == "map":
            PAS["map"].setdefault(int(w[2], 16), tuple(int(v, 16) for v in w[3:7]))
        elif w[1] == "bv":
            PAS["ovl_done"] = True
            i = int(w[2], 16)
            if i not in PAS["bv"]:
                PAS["bv"][i] = sum(int(v, 16) << (32 * k) for k, v in enumerate(w[3:]))
        elif w[1] == "set":
            i = int(w[2], 16)
            if i in PAS["list"]:
                continue
            lst, sub, ptrs, cur = [], [], set(), None
            for tok in w[3:]:
                if tok == "{":
                    cur = []
                    continue
                if tok == "}":
                    sub.append(lst[-1] + (cur,))
                    cur = None
                    continue
                head, _, name = tok.partition(":")
                ptr, k, f = (int(v, 16) for v in head.split("/"))
                if cur is not None:
                    cur.append(name)
                    continue
                lst.append((name, k, f))
                ptrs.add(ptr)
                PAS["byptr"].setdefault(ptr, (name, k, f))
                PAS["sym"].setdefault(name, (k, f))
            PAS["list"][i], PAS["sub"][i], PAS["ptrs"][i] = lst, sub, ptrs


ILA = {}                        # DAG_IL_ALIAS: the function's alias model, built from its IL (il_alias_prepare)
IL_SCOPE_SETS = (6, 9, 12, 15)  # a call's pasN is a scope set (three per scope from 6: ComputeAddressTaken)
ILA_PSP = os.environ.get("DAG_ILA_PSP", "ovl")   # _PostStackPack: ovl = an object has +5 & 0x20 (230 of 231), 1, 0


def _ila_sym(tok):
    """the symbol a token names: "eax=t76:1004" -> t76, "_x4~..:1004" -> _x4; None for memory, constants"""
    if tok.startswith("[") or tok == "->":
        return None
    body = HOME_RE.sub("", tok).rpartition(":")[0]
    name = body.split("=", 1)[1] if "=" in body else body
    return None if not name or re.fullmatch(r"-?\d+", name) else name


def _ila_home(tok):
    m = HOME_RE.search(tok)
    if not m or tok.startswith("["):
        return None
    k, f, lk, loc, size, *b = (int(v, 16) for v in m.group(1).split("."))
    return k, f, lk, loc - (1 << 32) if loc & 0x80000000 else loc, size, b[0] if b else None


def il_alias_prepare(pre):
    """The points-at model of ComputePointsAtSets / MapPointsAtSets (sched.md "Points-at sets") rebuilt
    from the pre-schedule IL: which stack objects escape, which scope each belongs to, and per memory leaf its class
    (PTR through an unknown pointer, CONST a virtual-call slot, ESP an outgoing argument, RET the hidden return
    buffer), its key (the base register's symbol, standing for the pointer's value number) and its scope set."""
    ILA.clear()
    ins = []
    for l in pre:
        if l.startswith("I "):
            head, _, ops = l.partition("|")
            w = head.split()
            d, _, s = ops.partition("<-")
            ins.append((int(w[1], 16), w[2], int(w[3]) if w[3].isdigit() else 0, d.split(), s.split()))
    objs = {}                   # stack object (base pointer) -> [kind, flags OR, frame lo, frame hi, first address use]
    for i, (t, op, ln, ds, ss) in enumerate(ins):
        for tok in ds + ss:
            h = _ila_home(tok)
            if not h or h[0] not in STACK_KINDS or h[5] is None or h[2] == 4:   # (leaf kind 4: a code address,
                continue                                                         # its "kind" byte is not one)
            k, f, lk, loc, size, b = h
            o = objs.setdefault(b, [k, 0, loc, loc + size, None])
            o[1] |= f
            o[2], o[3] = min(o[2], loc), max(o[3], loc + size)
            if o[4] is None and lk in (3, 4):
                o[4] = i
    calls = []
    for i, (t, op, ln, ds, ss) in enumerate(ins):
        if op == "call":
            n = [int(x[3:].split(":")[0]) for x in ds if x.startswith("pas")]
            if n:
                calls.append((i, ln, n[0]))
    rng = {}
    for i, ln, n in calls:
        if n in IL_SCOPE_SETS:
            lo, hi = rng.get(n, (ln, ln))
            rng[n] = (min(lo, ln), max(hi, ln))

    def scope_at(i):
        """the innermost scope set whose calls' source lines span instruction i's line; else the nearest call's"""
        ln = ins[i][2]
        inside = [n for n, (lo, hi) in rng.items() if lo <= ln <= hi]
        if inside:
            return max(inside)
        near = [(abs(cl - ln), n) for _, cl, n in calls if n in IL_SCOPE_SETS]
        return min(near)[1] if near else 6

    def scope_after(i):
        """the scope set of the first call after instruction i (else of the last one before it)"""
        nxt = [n for j, _, n in calls if j >= i and n in IL_SCOPE_SETS]
        prv = [n for j, _, n in calls if j < i and n in IL_SCOPE_SETS]
        return nxt[0] if nxt else prv[-1] if prv else 6

    escaped = {}                # ItfIsMemberOfPas: a local / parameter whose address is taken (+5 & 2) ...
    for b, (k, f, lo, hi, first) in objs.items():
        if k in (4, 5) and f & 2:                               # ... in its scope's set (& 4): a parameter in
            escaped[b] = (6 if k == 5 else scope_after(first or 0)) if f & 4 else None   # the function's, a local
                                                                # in the one of the call after its address is taken
    ILA.update(objs=objs, escaped=escaped, ins=ins, pos={t: i for i, (t, *_r) in enumerate(ins)}, leaf={})
    if ILA_PSP == "ovl":
        ILA["psp"] = any(k in (4, 5) and f & 0x20 for k, f, *_r in objs.values())
    else:
        ILA["psp"] = ILA_PSP == "1"

    def objkey(tok):
        """the object an address constant names: a stack object's base pointer, or a global's name"""
        h = _ila_home(tok)
        if h and h[0] in STACK_KINDS and h[5] is not None:
            return h[5]
        return _ila_sym(tok)

    def regdef(i, reg):
        """the symbol the latest definition of a register before instruction i names"""
        for j in range(i - 1, -1, -1):
            for d in ins[j][3]:
                if d.split("=", 1)[0] == reg and "=" in d:     # (a bare register def, an epilog's pop: skipped)
                    return j, _ila_sym(d)
        return None, None

    def origin(i, sym, depth=0, reg=None):
        """where a pointer symbol's value comes from: ("param",) an incoming value, ("ret",) the hidden return
        buffer, ("addr", object) an address constant (lea), ("local",) anything else (a load, a call's result)"""
        if sym == "___$ReturnUdt":
            return ("ret",)
        if depth > 8:
            return ("local",)
        for j in range(i - 1, -1, -1):
            t, op, ln, ds, ss = ins[j]
            if not any(_ila_sym(d) == sym for d in ds):
                continue
            if op in ("mov", "lea") and ss and not ss[0].startswith("["):
                h = _ila_home(ss[0])
                if op == "lea" or (h and h[2] in (3, 4)) or (not h and re.search(r":2[0-9a-f]{3}$", ss[0])
                                                              and _ila_sym(ss[0]).startswith(("_", "?"))):
                    return ("addr", objkey(ss[0]))
                if h and h[0] == 5:
                    return ("ret",) if _ila_sym(ss[0]) == "___$ReturnUdt" else ("param",)
                ns = _ila_sym(ss[0])
                if h is None and ns and ns != sym:
                    return origin(j, ns, depth + 1)
            if op == "lea" and ss and ss[0].startswith("["):
                m = re.match(r"\[[a-z]+=([^:+\]]+)", HOME_RE.sub("", ss[0]))
                if m:
                    o = origin(j, m.group(1), depth + 1)
                    return o if o[0] == "addr" else ("local",) if o[0] == "local" else o
            return ("local",)
        if re.fullmatch(r"t\d+|_self|_this|_p?a\d+", sym):       # no definition: an incoming register (a temp
            return ("param",)                                   # copied to a parameter's variable)
        if reg:                                                 # a variable whose definition was folded away:
            j, rs = regdef(i, reg)                              # what its register held
            if rs and rs != sym:
                return origin(j + 1, rs, depth + 1)
        return ("local",)

    ILA["pasop"] = pasop = {}
    for i, (t, op, ln, ds, ss) in enumerate(ins):
        if op in ("call", "jmp", "OPHARDINTRIN"):
            continue
        for side, toks in ((0, ds), (1, ss)):
            for tok in toks:
                if not tok.startswith("pas"):
                    continue
                n = int(tok[3:].split(":")[0])
                org = None
                if op.startswith("rep."):                       # a block move: the destination / source pointer
                    reg = "edi" if side == 0 else "esi"
                    src = [x for x in ss if x.startswith(reg + "=")]
                    org = origin(i, _ila_sym(src[0])) if src else None
                else:                                           # a stored / copied address constant
                    for x in ss:
                        h = _ila_home(x)
                        if (h and h[2] in (3, 4)) or (not h and re.search(r":2[0-9a-f]{3}$", x)
                                                      and (_ila_sym(x) or "").startswith(("_", "?"))):
                            org = ("addr", objkey(x))
                if org and org[0] == "addr":
                    pasop[(t, "pas%d" % n)] = ("SET", org[1])
                else:
                    pasop[(t, "pas%d" % n)] = ("PTR", scope_at(i))

    firstdef = {}                                               # an object's first store
    for i, (t, op, ln, ds, ss) in enumerate(ins):
        for tok in ds:
            h = _ila_home(tok)
            if h and h[5] is not None:
                firstdef.setdefault(h[5], i)
    ehobj = [b for b, o in objs.items() if o[1] & 0x20 and o[0] in (4, 5)]
    top = max((objs[b][3] for b in ehobj), default=None)
    for i, (t, op, ln, ds, ss) in enumerate(ins):               # a call inside a try state also reads what the
        if op not in ("call", "jmp"):                           # unwind action reads: __$EHRec and the objects
            continue                                            # it destroys, once stored (pas27 = 1b: EHRec;
        dn = [x.split(":")[0] for x in ds if x.startswith("pas")]   # pas23 = 17: EHRec + s2 after s2 = new)
        sc = int(dn[0][3:]) if dn and int(dn[0][3:]) in IL_SCOPE_SETS else 6
        for tok in ss:
            n = tok.split(":")[0]
            if tok.startswith("pas") and n not in dn:
                eh = {b for b in ehobj if firstdef.get(b, len(ins)) < i or objs[b][3] == top}
                pasop[(t, n)] = ("EHC", sc, frozenset(eh))

    vtstore, ncall = {}, 0                                      # pointer -> calls seen at its first vtable store
    for i, (t, op, ln, ds, ss) in enumerate(ins):
        ncall += op == "call"
        for side, toks in ((0, ds), (1, ss)):
            for tok in toks:
                if not tok.startswith("["):
                    continue
                body = HOME_RE.sub("", tok)
                m = re.match(r"\[([a-z]+)(?:=([^:+\]]+))?", body)
                reg, sym = (m.group(1), m.group(2) or m.group(1)) if m else ("", "")
                ty = body.rpartition(":")[2]
                if not reg:
                    cls = ("PTR", 1)                            # an absolute address: set 1, everything
                elif reg == "esp":
                    cls = ("ESP",)
                elif side and op == "mov" and ty == "1004" and _ila_calltarget(ins, i, _ila_sym(ds[0]) if ds else None):
                    cls = ("CONST",)
                else:
                    org = origin(i, sym, reg=reg)
                    cls = ("RET",) if org[0] == "ret" else ("PTR", 6 if org[0] == "param" else scope_at(i))
                    if side and op != "lea" and cls[0] == "PTR" and vtstore.get(sym) == ncall and \
                            _ila_vptr_base(ins, i):
                        cls = ("PLN", cls[1])                   # a load through an object whose vtable pointer
                                                                # was just stored (inlined constructor), no call
                                                                # between, of an object pointer whose vptr is
                                                                # read next: plain set, no derived row (4 of 4)
                sz = int(ty[1:], 16) & 0xfff if re.fullmatch(r"[0-9a-f]{4}", ty) else 4
                ILA["leaf"][(t, body.rpartition(":")[0])] = cls + (sz,)
        if op == "mov" and ds and ds[0].startswith("[") and ss and re.match(r"_g_\w+(~[0-9a-f.]+)?:1004$", ss[0]):
            m = re.match(r"\[[a-z]+=([^:+\]]+)", HOME_RE.sub("", ds[0]))
            if m:
                vtstore.setdefault(m.group(1), ncall)

    def deffing(i, sym):
        for j in range(i - 1, -1, -1):
            if any(_ila_sym(d) == sym for d in ins[j][3]):
                return j
        return None

    for i, (t, op, ln, ds, ss) in enumerate(ins):          # a tracked object's virtual call: GetDerefIndex gave the
        if op not in ("call", "jmp") or not ss or "=" not in ss[0]:      # vptr load its own #k set, and the call a
            continue                                            # set of its own that adds the #k (pas44 = 9 + #24 #25)
        ns = [int(x[3:].split(":")[0]) for x in ds if x.startswith("pas")]
        if not ns or ns[0] in IL_SCOPE_SETS or ns[0] in (1, 2, 4, 5):
            continue
        j = deffing(i, _ila_sym(ss[0]))                         # the slot load (constant-deref set) ...
        if j is None or not ins[j][4] or not ins[j][4][0].startswith("["):
            continue
        m = re.match(r"\[[a-z]+=([^:+\]]+)", HOME_RE.sub("", ins[j][4][0]))
        k = deffing(j, m.group(1)) if m else None               # ... through the vptr loaded from [P+0]
        if k is None:
            continue
        for tok in ins[k][4][:1]:
            key = (ins[k][0], HOME_RE.sub("", tok).rpartition(":")[0])
            c = ILA["leaf"].get(key)
            if c and c[0] == "PTR" and re.search(r"\+0\]", key[1]):
                ILA["leaf"][key] = ("TRK", ns[0], c[-1])


def _ila_vptr_base(ins, i):
    """the value instruction i loads is later the base of a [d+0] load (a vptr read)"""
    d = _ila_sym(ins[i][3][0]) if ins[i][3] else None
    if not d:
        return False
    pat = re.compile(r"\[[a-z]+=" + re.escape(d) + r":[0-9a-f]+\+0\]")
    for t, op, ln, ds, ss in ins[i + 1:]:
        if any(_ila_sym(x) == d for x in ds):
            return False
        if op != "lea" and any(pat.match(HOME_RE.sub("", x)) for x in ss):
            return True
    return False


def _ila_calltarget(ins, i, d):
    """is the value loaded by instruction i (into symbol d) the target of an indirect call before d is redefined"""
    if not d:
        return False
    for t, op, ln, ds, ss in ins[i + 1:]:
        if op in ("call", "jmp") and ss and _ila_sym(ss[0]) == d and "=" in ss[0]:
            return True
        if any(_ila_sym(x) == d for x in ds):
            return False
    return False


def ila_class(o, tup):
    """("PTR", scope set) / ("CALL", set) / ("SET", object) / ("CONST",) / ("ESP",) / ("RET",) for a memory or
    alias-set operand"""
    if o.kind == "pas":
        return ILA["pasop"].get((tup, o.text)) or ("CALL", o.pas)
    c = ILA["leaf"].get((tup, o.text))
    return c[:-1] if c else ("PTR", 6)


def ila_contents(c):
    """(holds global memory, escaped stack objects, other objects) of a class"""
    esc = ILA["escaped"]
    if c[0] in ("PTR", "CALL", "PLN"):
        n = c[1]
        if n == 1 or (c[0] == "CALL" and n not in IL_SCOPE_SETS):
            return True, set(esc), {"RET", ("TRK", n)}      # set 1, or a call set made for a tracked pointee
        return True, {b for b, sc in esc.items() if sc is not None and sc <= n}, set()
    if c[0] == "SET":
        return (False, {c[1]}, set()) if isinstance(c[1], int) else (False, set(), {c[1]})
    if c[0] == "RET":
        return False, set(), {"RET"}
    if c[0] == "EHC":
        g, locs, other = ila_contents(("PTR", c[1]))
        return g, locs | set(c[2]), other
    if c[0] == "TRK":
        return False, set(), {("TRK", c[1])}
    return False, set(), set()


def ila_member(o, cls):
    """ItfStackLocIsMemberOfPas from the IL: a global is in every set that holds global memory; a stack symbol
    when its object (the home's base) is, or (after stack packing) an escaped object sharing its frame bytes is"""
    g, locs, other = ila_contents(cls)
    if cls == ("PTR", 1) and o.home and o.home[0] in STACK_KINDS:     # set 1: every stack symbol but a local or
        return not (o.home[0] in (4, 5) and not o.home[1] & 2)        # parameter never addressed (pas_member)
    if not o.home:
        if o.kind == "named":
            return o.sym in other or (g and not LOCAL_RE.match(o.sym))
        return False
    if o.home[0] not in STACK_KINDS:                            # a global: through UnknownGlobMemSym, except a
        f = o.home[1]                                           # known one (+5 & 4 without & 2): never
        return o.sym in other or (g and (not f & 4 or f & 2))
    b = o.home[4]
    if b in locs:
        return True
    if ILA.get("psp"):
        lo, hi = o.home[2], o.home[2] + o.home[3]
        objs = ILA["objs"]
        return any(objs[x][2] < hi and lo < objs[x][3] for x in locs if x != b and x in objs)
    return False


def il_interf(a, b):
    """ItfPartialInterf with the IL's points-at model in place of the alias dump"""
    if a.kind in ("mem", "pas") and b.kind in ("mem", "pas"):
        ca, cb = ila_class(a, a.tup), ila_class(b, b.tup)
        ka, kb = ca[0], cb[0]
        if "CONST" in (ka, kb):                                 # a vtable slot: its own empty set
            return False, False
        if "ESP" in (ka, kb) or (ka in ("PTR", "CALL") and ca[1] in (2, 4, 5)) or \
                (kb in ("PTR", "CALL") and cb[1] in (2, 4, 5)):    # sets 2, 4, 5: equal ones only
            p = ca == cb and ca[-1] != 2
            return p, p and a.kind == b.kind == "mem" and a.lo <= b.lo and b.hi <= a.hi
        if ka == kb == "RET" or (ka == kb == "PTR" and a.kind == b.kind == "mem" and a.sym == b.sym):
            return il_ranges(a, b)                              # one pointer value: PASMap ranges
        ga, la, oa = ila_contents(ca)
        gb, lb, ob = ila_contents(cb)
        p = (ga and gb) or bool(la & lb) or bool(oa & ob) or (ga and any(isinstance(x, str) and x != "RET"
                                                                         for x in ob)) or \
            (gb and any(isinstance(x, str) and x != "RET" for x in oa)) or \
            ("TRK" in (ka, kb) and 1 in (ca[1], cb[1]) and {ka, kb} & {"PTR", "CALL"})
        return p, False
    m, o = (a, b) if a.kind in ("mem", "pas") else (b, a)
    if o.kind in ("named", "slot"):
        return ila_member(o, ila_class(m, m.tup)), False
    return False, False


def il_ranges(a, b):
    sa = ILA["leaf"].get((a.tup, a.text), (0, 4))[-1]
    sb = ILA["leaf"].get((b.tup, b.text), (0, 4))[-1]
    p = a.lo < b.lo + sb and b.lo < a.lo + sa
    return p, p and a.lo <= b.lo and b.lo + sb <= a.lo + sa


LOCAL_RE = re.compile(r"_(a|t|v_l|x|rq|l)\d+$")
ADDR_TAKEN = set()
SPILL_SLOTS = set()


PAS_DEFAULT = os.environ.get("DAG_PAS_DEFAULT", "1") == "1"
SAMESYM = os.environ.get("DAG_SAMESYM", "")
SAMESYM_MODE = os.environ.get("DAG_SAMESYM_MODE", "plain")
PSEUDO_FUNC = os.environ.get("DAG_PSEUDO_FUNC", "0") == "1"   # walk the function's IL (worse: 506 vs 514 held-out)
PSEUDO_NOLIST = os.environ.get("DAG_PSEUDO_NOLIST", "0") == "1"
PSEUDO_SKIP = os.environ.get("DAG_PSEUDO_SKIP", "0") == "1"     # output walks pass over pseudo flags defs
PSEUDO_CC = os.environ.get("DAG_PSEUDO_CC", "1") == "1"
PAS_ONLY_CALLS = os.environ.get("DAG_PAS_ONLY_CALLS", "0") == "1"   # 1: much worse (102 vs 111 unseen)
JCC_LEAF = os.environ.get("DAG_JCC_LEAF", "1") == "1"
JCC_ADJ_ONLY = os.environ.get("DAG_JCC_ADJ_ONLY", "0") == "1"
X87_SYM = os.environ.get("DAG_X87_SYM", "1") == "1"
X87_FIRST = os.environ.get("DAG_X87_FIRST", "1") == "1"
PAS1_TAKEN = os.environ.get("DAG_PAS1_TAKEN", "1") == "1"
XMM_VIEW = os.environ.get("DAG_XMM_VIEW", "1") == "1"
REGSET_NOSTOP = os.environ.get("DAG_REGSET_NOSTOP", "0") == "1"
CC_STOP = os.environ.get("DAG_CC_STOP", "1") == "1"
CC_STOP_ANY = os.environ.get("DAG_CC_STOP_ANY", "0") == "1"
CALLTGT = os.environ.get("DAG_CALLTGT", "0") == "1"     # off: with the alias dump c2 does give these edges
NAMED_VS_MEM = os.environ.get("DAG_NAMED_VS_MEM", "0") == "1"


def samesym(a, b, walk):
    """ItfSymsTotalInterf compares symbols: a temp bound to a register (eax=t87) and the register itself (a call's
    regset) are different symbols. DAG_SAMESYM: walks where that applies (t = true, o = output)"""
    if a.kind != "reg" or walk not in SAMESYM:
        return True
    ka, kb = a.text.partition("=")[2], b.text.partition("=")[2]
    return ka == kb if SAMESYM_MODE == "all" else bool(ka) == bool(kb)


ALU_OPS = {"push", "pop", "add", "adc", "and", "cmp", "or", "sbb", "sub", "test", "xor", "inc", "dec", "neg"}


def node_latency(op, opnum, ds, ss, table):
    """OpSchedInfoP5[op].latency + SchmdAdjustDagLatency: an ALU op with a memory destination +2, else with a
    memory source +1; fstp to memory +1 (sched.md rule 4). table: c2sched.op_cost"""
    lat = table(opnum)[0]
    mem = lambda xs: any(o.kind in ("mem", "named", "slot") for o in xs)
    if op in ALU_OPS:
        lat += 2 if mem(ds) else 1 if mem(ss) else 0
    elif op == "fstp" and mem(ds):
        lat += 1
    elif op in ("div", "idiv"):                                # +0 / 8 / 24 for an 8 / 16 / 32-bit operand
        w = max((o.hi - o.lo for o in ss if o.kind == "reg"), default=4)
        lat += {1: 0, 2: 8}.get(w, 24)
    return lat


STOP_OUT = os.environ.get("DAG_STOP_OUT", "e")


def stop_out(d, e):
    """the output walk stops at an older def e: d covers e ("d"), e covers d ("e"), either ("de")"""
    return ("d" in STOP_OUT and interf(d, e)[1]) or ("e" in STOP_OUT and interf(e, d)[1])


SKIP_ESPCC = os.environ.get("DAG_SKIP_ESPCC", "0") == "1"   # 1: worse (375 vs 531)
INTRIN_NOMEM = os.environ.get("DAG_INTRIN_NOMEM", "1") == "1"
CC_ADJ = os.environ.get("DAG_CC_ADJ", "1") == "1"
INTRIN_BARRIER = os.environ.get("DAG_INTRIN_BARRIER", "1") == "1"
OUT_KINDS = tuple(os.environ.get("DAG_OUT_KINDS", "reg").split(","))
ANTI_KINDS = tuple(os.environ.get("DAG_ANTI_KINDS", "reg").split(","))
NN_TRUE = os.environ.get("DAG_NN_TRUE", "0") == "1"
XOR_ANTI = os.environ.get("DAG_XOR_ANTI", "1") == "1"
RET_CC = os.environ.get("DAG_RET_CC", "1") == "1"


def pseudo_cc(instrs, i):
    """SchmdPseudoCCDef: the flags of instruction i are overwritten by a later instruction of the region before any
    instruction reads them (a branch or the region's end first: not pseudo)"""
    seq = instrs[i + 1:]
    if PSEUDO_FUNC and FUNC_IL and instrs[i][0] in FUNC_POS:                  # c2 walks the IL list, not the region: up to a label /
        seq = FUNC_IL[FUNC_POS[instrs[i][0]] + 1:]             # block start (a None entry)
    for x in seq:
        if x is None:
            return False
        tup, op, ds, ss = x
        if RET_CC and op in BRANCH_OPS and any(o.kind == "reg" and o.sym == "cc" for o in ds):
            return True                                        # a return that defines the flags overwrites them
        if op in BRANCH_OPS:
            return False
        if any(o.kind == "reg" and o.sym == "cc" for o in ss):
            return False
        if any(o.kind == "reg" and o.sym == "cc" for o in ds):
            return True
    return False


def build(instrs):
    """instrs: [(tup, op, dsts, srcs)] of one region -> {(from, to): type} with 0 = entry, -1 = exit"""
    edges = {}
    succ = Counter()
    preds = Counter()

    def dep(a, b, typ):
        if (a, b) not in edges:
            succ[a] += 1
            preds[b] += 1
        edges[(a, b)] = edges.get((a, b), 0) | typ

    if CALLTGT:                     # a load whose value is an indirect call's target: no memory edges (PAS 2?)
        for i, (tup, op, ds, ss) in enumerate(instrs):
            if op == "call" and ss and ss[0].kind == "reg":
                for tup2, op2, ds2, ss2 in reversed(instrs[:i]):
                    if any(d.kind == "reg" and d.sym == ss[0].sym for d in ds2):
                        for o in ss2:
                            if o.kind == "mem":
                                o.nomem = True
                        break
    espcc = {t for t, o, ds, ss in instrs if o in CALL_OPS or any(d.kind == "reg" and d.sym == "esp" for d in ds)}
    order = [0]
    cp = 0
    defs, uses = [], []            # newest first: (opnd, node)
    x87_read = set()

    def control(n):
        nonlocal cp, defs, uses
        k = order.index(cp)
        for m in order[k:]:
            if m != n and succ[m] == 0:
                dep(m, n, 0x80000)
        cp = n
        defs, uses = [], []

    opof = {t: o for t, o, *_ in instrs}
    defs_cc = {t for t, o, ds, ss in instrs if any(d.kind == "reg" and d.sym == "cc" for d in ds)}
    if INTRIN_NOMEM:                # an intrinsic's alias-set operands make no memory edges (20 of 20 traced)
        instrs = [(t, o, [x for x in ds if x.kind != "pas"], [x for x in ss if x.kind != "pas"])
                  if o == "OPHARDINTRIN" else (t, o, ds, ss) for t, o, ds, ss in instrs]
    if INTRIN_BARRIER:              # variant: an intrinsic takes no operand edges at all, only control edges
        instrs = [(t, o, [], []) if o == "OPHARDINTRIN" else (t, o, ds, ss) for t, o, ds, ss in instrs]
    if PAS_ONLY_CALLS:              # a plain instruction's alias-set operand (a store of an address) makes no edges
        instrs = [(t, o, [x for x in ds if x.kind != "pas"], [x for x in ss if x.kind != "pas"])
                  if o not in CALL_OPS and o != "OPHARDINTRIN" else (t, o, ds, ss) for t, o, ds, ss in instrs]
    for i, (tup, op, ds, ss) in enumerate(instrs):
        order.append(tup)
        if op in BRANCH_OPS:
            if op == "_jcc":                                   # SchmdFindCBranchDep: the compare feeding it
                cc_prod = None
                if CC_ADJ and i and instrs[i - 1][0] in defs_cc:
                    cc_prod = instrs[i - 1][0]
                for d, m in defs if cc_prod is None and not JCC_ADJ_ONLY else ():
                    if d.kind == "reg" and d.sym == "cc":
                        cc_prod = m if opof.get(m) in FLAG_OPS or (CC_ADJ and i and m == instrs[i - 1][0]) else None
                        break                          # any flags def right before the branch (6 of 6), else a compare
            if JCC_LEAF and op == "_jcc":                      # SchmdFindCBranchDep (17.00 notes 1.5): only a node
                leafs = {m for m in order[order.index(cp):] if m != tup and succ[m] == 0}    # whose only edge into
                cc_prod = next((m for m in reversed(order[order.index(cp):]) if m != tup and m in defs_cc), None)
                cc_prod = cc_prod if cc_prod in leafs else None   # and that writes the flags it reads gets type 1
            control(tup)
            if op == "_jcc" and cc_prod is not None:
                dep(cc_prod, tup, 1)
            continue
        srcs = [o for o in ss]
        if X87_SYM:                                            # an x87 value read from another stack slot than the
            for s in srcs:                                     # one it was made in (a push in between): true edge
                mx = re.fullmatch(r"ST\((\d)\)=(\w+)", s.text)  # from its maker, by its symbol
                if not mx:
                    continue
                for d, m in defs:
                    md = re.fullmatch(r"ST\((\d)\)=(\w+)", d.text)
                    if md and md.group(2) == mx.group(2):
                        if md.group(1) != mx.group(1) and (m, mx.group(2)) not in x87_read:
                            dep(m, tup, 1)
                            if X87_FIRST:
                                x87_read.add((m, mx.group(2)))
                        break
        for s in [o for o in srcs if not getattr(o, "antionly", False)]:     # true deps
            for d, m in defs:
                p, _ = interf(d, s)
                if p:
                    t = 1 if s.kind == "reg" or (NN_TRUE and s.kind == "named" and d.kind == "named") else 0x20
                    dep(m, tup, t)
                    if interf(d, s)[1] and d.kind != "mem" and not (d.kind == "reg" and d.sym == "cc") and \
                            samesym(d, s, "t"):
                        break
                    if CC_STOP and d.kind == "reg" and d.sym == "cc" and not d.pseudo and (CC_STOP_ANY or opof.get(m) in FLAG_OPS):
                        break                          # a compare's flags def ends the flags reader's walk
        for d in ds:                                           # output, anti
            pseudo = PSEUDO_CC and d.kind == "reg" and d.text == "cc" and pseudo_cc(instrs, i)
            for e, m in defs if not pseudo else ():           # SchmdPseudoCCDef: no output deps
                if PSEUDO_SKIP and e.pseudo == "cc":
                    continue
                if SKIP_ESPCC and e.pseudo == "cc" and m in espcc:     # a call's / esp adjust's dead flags
                    continue
                p, tot = interf(e, d)
                if p:
                    dep(m, tup, 4 if d.kind in OUT_KINDS and e.kind in OUT_KINDS else 0x80)
                    if stop_out(d, e) and not (e.kind == "reg" and e.sym == "cc") and samesym(d, e, "o") and \
                            not (REGSET_NOSTOP and d.pseudo == "regset"):
                        break
            for u, m in uses:
                if m != tup and interf(u, d)[0]:
                    dep(m, tup, 2 if d.kind in ANTI_KINDS and u.kind in ANTI_KINDS else 0x40)
        if op in CALL_OPS:
            control(tup)
        for s in srcs:
            uses.insert(0, (s, tup))
        for d in ds:
            if PSEUDO_CC and d.kind == "reg" and d.text == "cc" and pseudo_cc(instrs, i):
                if PSEUDO_NOLIST:
                    continue                                   # a pseudo flags def never joins the def list
                d.pseudo = d.pseudo or "cc"
            defs.insert(0, (d, tup))
        if preds[tup] == 0:
            dep(cp, tup, 0x80000)
    order.append(-1)
    control(-1)
    return edges


def regions_of(log):
    for name, pre, post, regs in c2sched.parse(log, ""):
        ADDR_TAKEN.clear()
        SPILL_SLOTS.clear()
        load_pas(pre)
        if IL_ALIAS:
            il_alias_prepare(pre)
        for l in pre:
            for m in re.finditer(r"[a-z0-9]+=(s\d+):", l):
                SPILL_SLOTS.add(m.group(1))
            for m in re.finditer(r"(?:^|[ |])(_[A-Za-z0-9_]+):2[0-9a-f]{3}", l):
                ADDR_TAKEN.add(m.group(1))
        FUNC_IL.clear()
        FUNC_POS.clear()
        for l in pre:
            if l.startswith("I "):
                FUNC_POS[int(l.split()[1], 16)] = len(FUNC_IL)
                FUNC_IL.append(parse_instr(l))
            elif l[:2] in ("B ", "L "):
                FUNC_IL.append(None)
        lines = {int(l.split()[1], 16): l for l in pre if l.startswith("I ")}
        seq = [int(l.split()[1], 16) for l in pre if l.startswith("I ")]
        for r in regs:
            nodes = sorted((n["lex"], t) for t, n in r["nodes"].items() if t)
            tups = [t for _, t in nodes]
            if not tups or any(t not in lines for t in tups):
                continue
            exitt = {0}
            yield name, [parse_instr(lines[t]) for t in tups], r, exitt


def main(argv):
    verbose = "-v" in argv
    tot = Counter()
    shown = 0
    for path in [a for a in argv if not a.startswith("-")]:
        for name, instrs, r, exitt in regions_of(open(path, errors="replace").read()):
            want = {}
            for a, b, lat, typ, plat, eb in r["edges"]:
                b = -1 if b == 0 else b
                want[(a, b)] = want.get((a, b), 0) | typ
            got = build(instrs)
            tot["regions"] += 1
            tot["edges"] += len(want)
            tot["edge pairs right"] += len(set(want) & set(got))
            tot["edge types right"] += sum(1 for k in want if got.get(k) == want[k])
            tot["extra edges"] += len(set(got) - set(want))
            ok = got == want
            tot["regions exact"] += ok
            if not ok and verbose and shown < 12:
                shown += 1
                lex = {t: i + 1 for i, (t, *_rest) in enumerate(instrs)}
                lex[0], lex[-1] = 0, "x"
                txt = {t: c2sched_line(t, path) for t, *_ in instrs}
                print("%s region (%d instrs)" % (name, len(instrs)))
                for (t, op, *_x) in instrs:
                    print("   %2s %s" % (lex[t], op))
                for k in sorted(set(want) | set(got), key=lambda k: (str(lex.get(k[0])), str(lex.get(k[1])))):
                    if want.get(k) != got.get(k):
                        print("   %s -> %s  c2 %s  model %s" % (lex.get(k[0]), lex.get(k[1]),
                              hex(want[k]) if k in want else "-", hex(got[k]) if k in got else "-"))
    print("regions %d, exact %d; edges %d: pair right %d, type right %d; extra %d" % (
        tot["regions"], tot["regions exact"], tot["edges"], tot["edge pairs right"], tot["edge types right"],
        tot["extra edges"]))


def c2sched_line(t, path):
    return ""


if __name__ == "__main__":
    main(sys.argv[1:])
