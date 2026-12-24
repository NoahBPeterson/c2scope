#!/usr/bin/env python3
"""ehtables.py: what the image's exception tables say, and how far a function really goes.

  ehtables.py extents CORPUS VA..     each function's real extent, its handlers and funclets, and the listed rows it covers
  ehtables.py extents CORPUS --cut    every listed row whose extent is not the listed one, and every row that is a part of
                                      another function (with that function)
  ehtables.py show CORPUS VA          the tables of one function: states, try blocks, handlers

C++ (`__CxxFrameHandler`): the function pushes the address of a stub `mov eax, FuncInfo; jmp __CxxFrameHandler`. FuncInfo
gives, for each state, the state it unwinds to and the funclet that runs then, and for each try block its states and its
handlers. Funclets and handlers run in the function's frame (ebp = the registration record + 12); a handler ends with
`mov eax, L; ret`: the function goes on at L. cl puts handlers inside the function's bytes, funclets in a section of
their own. SEH (`_except_handler3`, `__SEH_prolog`): a table of (enclosing level, filter, handler) for each __try.

A function list made from symbols or call targets ends a function where its first handler starts, since only the tables
point there. extent() reads on: the entry, every jump that stays in the frame, jump tables, the handlers and the places
they go on at."""
import argparse, bisect, collections, json, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from capstone import x86 as X

MAGIC = (0x19930520, 0x19930521, 0x19930522)
REACH = 0x20000                                           # no function is longer than this


def s32(v):
    return v - (1 << 32) if v is not None and v >> 31 else v


def dword(img, va):
    o = img.off(va) if va else None
    return int.from_bytes(img.data[o:o + 4], "little") if o is not None and o + 4 <= len(img.data) else None


def imm(i, n=0):
    o = i.operands[n] if len(i.operands) > n else None
    return o.imm & 0xFFFFFFFF if o is not None and o.type == X.X86_OP_IMM else None


# ---- the tables -------------------------------------------------------------------------------------------------------
def type_name(img, a):
    """the decorated name in a TypeDescriptor (`.?AVcError@ArgScript@EA@@`, `.H`), None for catch (...)"""
    o = img.off(a + 8) if a else None
    return img.data[o:img.data.index(b"\0", o)].decode("latin-1") if o is not None else None


def type_size(img, name):
    """the bytes of an object of the thrown type `name`: from the image's CatchableTypes, else a built-in type's"""
    basic = {".D": 1, ".C": 1, ".E": 1, "._N": 1, ".F": 2, ".G": 2, "._W": 2, ".N": 8, ".O": 8, "._J": 8, "._K": 8}
    c = img.__dict__.setdefault("_eh_sizes", {})
    if name in c or name in basic or not name.startswith(".?A"):
        return c.get(name) or basic.get(name, 4)
    c[name] = 4
    at = img.data.find(name.encode("latin-1") + b"\0")          # the type descriptor's name; a CatchableType points at it
    va = next((b + at - raw for b, sz, raw in img.secs if raw <= at < raw + sz), None) if at >= 0 else None
    for q in re.finditer(re.escape(struct.pack("<I", va - 8)), img.data) if va else ():
        o = q.start()                                         # {properties, type, mdisp, pdisp, vdisp, size, copy}
        pr, md, pd, vd, sz = struct.unpack_from("<IiiiI", img.data[o - 4:o] + img.data[o + 4:o + 20].ljust(16, b"\0"))
        if pr < 32 and pd >= -1 and 0 < sz < 0x10000 and 0 <= md < 0x10000 and 0 <= vd < 0x10000:
            c[name] = sz
    return c[name]


def funcinfo(img, f):
    """a FuncInfo as {states: [(to, funclet)], tries: [{low, high, catch_high, catches: [{adj, type, disp, handler}]}]}"""
    if dword(img, f) not in MAGIC:
        return None
    n, um, nt, tm = (dword(img, f + 4 * k) for k in range(1, 5))
    if n > 0x4000 or nt > 0x1000:
        return None
    states = [(s32(dword(img, um + 8 * k)), dword(img, um + 8 * k + 4)) for k in range(n)]
    tries = []
    for t in range(nt):
        low, high, ch, nc, pc = (dword(img, tm + 20 * t + 4 * k) for k in range(5))
        if nc > 0x100:
            return None
        cs = []
        for c in range(nc):
            adj, ty, disp, h = (dword(img, pc + 16 * c + 4 * k) for k in range(4))
            cs.append(dict(adj=adj, type=type_name(img, ty), disp=s32(disp), handler=h))
        tries.append(dict(low=low, high=high, catch_high=ch, catches=cs))
    return dict(kind="c++", at=f, states=states, tries=tries)


def stub(img, h):
    """the FuncInfo of the handler stub at h: `[cookie checks;] mov eax, FuncInfo; jmp __CxxFrameHandler`"""
    if not h or not img.is_code(h):
        return None
    prev = None
    for i in img.insns(h, 80):
        if i.mnemonic == "jmp":
            a = imm(prev, 1) if prev is not None and prev.mnemonic == "mov" and prev.op_str.startswith("eax, 0x") else None
            return a if a and dword(img, a) in MAGIC else None
        if i.mnemonic in ("ret", "int3") or i.mnemonic[0] == "j":
            return None
        prev = i
    return None


def scopetable(img, t, limit=64):
    """_except_handler3's table as [(enclosing level, filter or None, handler)]; _except_handler4's has the places of two
    cookies before it and -2 for no level"""
    out = []
    index(img)                                            # (the table has no length: another function's follows it)
    k = bisect.bisect_right(img._eh_tabs, t)
    nxt = img._eh_tabs[k] if k < len(img._eh_tabs) else 1 << 32
    if s32(dword(img, t)) in (-2,) or (s32(dword(img, t)) or 0) < -1:
        t += 16
    while len(out) < limit and t + 12 * len(out) < nxt:
        e, f, h = (dword(img, t + 12 * len(out) + 4 * k) for k in range(3))
        if e is None or not h or not img.is_code(h) or f and not img.is_code(f):
            break
        e = -1 if s32(e) == -2 else s32(e)
        if e != -1 and not 0 <= e < len(out):
            break
        out.append((e, f or None, h))
    return out


def runtime_prolog(img, va):
    """Which of the C runtime's prologs the function at va is, by its code, or None. They make the frame of the function
    that calls them (ebp = its entry esp - 4) and its registration (ebp - 0xc: fs:[0]'s old value, handler, state):
      eh1    __EH_prolog      mov eax, stub; call                  13.10 at /O1
      eh3    __EH_prolog3*    push N; mov eax, stub; call          14.00 and 15.00 at /O1 (_catch, _GS, _catch_GS too)
      seh    __SEH_prolog     push N; push scope table; call       13.10
      seh4   __SEH_prolog4*   push N; push scope table; call       14.00 and 15.00 (_GS too)"""
    c = img.__dict__.setdefault("_eh_prologs", {})
    if va in c:
        return c[va]
    c[va] = None
    t = ["%s %s" % (i.mnemonic, i.op_str) for i in img.insns(va, 80)[:16]] if img.is_code(va) else []
    if len(t) > 9:
        if t[:2] == ["push -1", "push eax"] and "lea ebp, [esp + 0xc]" in t[:10]:
            c[va] = "eh1"
        elif t[:3] == ["push eax", "push dword ptr fs:[0]", "lea eax, [esp + 0xc]"]:
            c[va] = "eh3"
        elif t[0].startswith("push 0x") and t[1] == "mov eax, dword ptr fs:[0]" and "lea ebp, [esp + 0x10]" in t and "sub esp, eax" in t:
            c[va] = "seh"
        elif t[0].startswith("push 0x") and t[1] == "push dword ptr fs:[0]" and "lea ebp, [esp + 0x10]" in t and "sub esp, eax" in t:
            c[va] = "seh4"
    return c[va]


def runtime_epilog(img, va):
    """Is the function at va one of the runtime's epilogs (`mov ecx, [ebp-0xc]; mov fs:[0], ecx; pop ecx; ..; push ecx;
    ret`; the _GS ones check the cookies and jump there)?"""
    c = img.__dict__.setdefault("_eh_epilogs", {})
    if va not in c:
        c[va] = False
        ii = img.insns(va, 0x28) if img.is_code(va) else []
        t = ["%s %s" % (i.mnemonic, i.op_str) for i in ii]
        if len(t) > 6 and t[0] in ("mov ecx, dword ptr [ebp - 0xc]", "mov ecx, dword ptr [ebp - 0x10]") and \
                t[1] == "mov dword ptr fs:[0], ecx" and t[2] == "pop ecx" and "push ecx" in t:
            c[va] = True
        elif len(t) > 3 and re.match(r"mov ecx, dword ptr \[ebp - 0x1[04c]\]", t[0]) and t[1] == "xor ecx, ebp" and ii[2].mnemonic == "call":
            c[va] = ii[3].mnemonic == "jmp" and imm(ii[3]) is not None and runtime_epilog(img, imm(ii[3])) or \
                ii[3].mnemonic == "call" and imm(ii[3]) is not None and runtime_epilog(img, imm(ii[3]))
    return c[va]


def runtime_unwind(img, va):
    """Is the function at va the C runtime's _local_unwind2 / 3 (registration, level) or _local_unwind4 (cookie, registration,
    level): what `return` inside a __try calls to run the __finally blocks it leaves? -> which argument the level is, or None"""
    c = img.__dict__.setdefault("_eh_unwinds", {})
    if va not in c:
        t = ["%s %s" % (i.mnemonic, i.op_str) for i in img.insns(va, 0x60)] if img.is_code(va) else []
        ok = t[:3] == ["push ebx", "push esi", "push edi"] and "push dword ptr fs:[0]" in t and "mov ebx, dword ptr [eax + 8]" in t
        c[va] = None if not ok else 1 if t[3] == "mov eax, dword ptr [esp + 0x10]" else 2 if t[3] == "mov edx, dword ptr [esp + 0x10]" else None
    return c[va]


def abnormal(img, va):
    """Is the function at va the C runtime's _abnormal_termination?"""
    t = ["%s %s" % (i.mnemonic, i.op_str) for i in img.insns(va, 0x14)[:3]] if img.is_code(va) else []
    return t[:2] == ["xor eax, eax", "mov ecx, dword ptr fs:[0]"] and t[2:] and t[2].startswith("cmp dword ptr [ecx + 4], 0x")


def tables(img, code):
    """What the instructions `code` (the entry's first ones suffice) register: a funcinfo or {kind: "seh", scopes}, or None"""
    code = code[:40]
    fs = any("fs:[0]" in i.op_str for i in code)
    for n, i in enumerate(code):
        if i.mnemonic == "push" and imm(i) and fs or i.mnemonic == "mov" and i.op_str.startswith("eax, 0x"):
            f = stub(img, imm(i) if i.mnemonic == "push" else imm(i, 1))
            if f:
                r = funcinfo(img, f)
                if r:
                    return dict(r, push=i.address)
        if i.mnemonic == "call" and imm(i) and n and code[n - 1].mnemonic == "push" and imm(code[n - 1]) and \
                (runtime_prolog(img, imm(i)) or "").startswith("seh"):
            return dict(kind="seh", scopes=scopetable(img, imm(code[n - 1])), push=code[n - 1].address, table=imm(code[n - 1]))
        if fs and i.mnemonic == "push" and s32(imm(i) or 0) in (-1, -2) and n + 2 < len(code):     # push -1; push table; push handler
            a, b = code[n + 1], code[n + 2]
            if a.mnemonic == b.mnemonic == "push" and imm(a) and imm(b) and img.is_code(imm(b)) and not stub(img, imm(a)):
                sc = scopetable(img, imm(a))
                if sc:
                    return dict(kind="seh", scopes=sc, push=a.address, table=imm(a))
    return None


def index(img):
    """{address of a handler, funclet or stub: [the places that register it]}, over the whole image: found from the tables"""
    if getattr(img, "_eh_index", None) is not None:
        return img._eh_index
    out, stubs = collections.defaultdict(set), {}
    code = [(b, raw, sz) for b, sz, raw in img.secs if img.is_code(b)]
    d = img.data
    for b, raw, sz in code:
        for m in re.finditer(rb"(?=\xb8(....)\xe9)", d[raw:raw + sz], re.S):
            if dword(img, struct.unpack("<I", m.group(1))[0]) in MAGIC:
                stubs[b + m.start()] = struct.unpack("<I", m.group(1))[0]
    tabs = set()                                          # the scope tables: `push T; push handler`, `push T; call __SEH_prolog`
    near = {s - k: s for s in stubs for k in range(48, -1, -1)}              # (a stub's cookie checks stand before it)
    for b, raw, sz in code:
        for m in re.finditer(rb"(?=\x68(....))", d[raw:raw + sz], re.S):
            h = struct.unpack("<I", m.group(1))[0]
            q = raw + m.start() + 5
            if d[q] in (0x68, 0xe8) and not img.is_code(h) and img.off(h) is not None:
                t = struct.unpack("<I", d[q + 1:q + 5])[0]
                if d[q] == 0x68 and img.is_code(t) or d[q] == 0xe8 and (runtime_prolog(
                        img, b + m.start() + 10 + t & 0xFFFFFFFF) or "").startswith("seh"):
                    tabs.add(h)
            if h in near and stub(img, h) == stubs[near[h]]:
                fi = funcinfo(img, stubs[near[h]])
                for a in [h] + [f for _t, f in fi["states"] if f] + [c["handler"] for t in fi["tries"] for c in t["catches"]]:
                    out[a].add(b + m.start())
    img._eh_tabs = sorted(tabs)
    img._eh_index = {a: sorted(s) for a, s in out.items()}
    return img._eh_index


# ---- extents ----------------------------------------------------------------------------------------------------------
class Extent:
    """va, end; heads: {address: kind} of the handlers inside; resumes: {handler: [where the function goes on]};
    funclets: {state: address}; code: {address: instruction}; tab: the tables or None; why: what stopped it"""


def _tools(img):
    if getattr(img, "_eh_lift", None) is None:
        import lift2il
        L = lift2il.Lifter.__new__(lift2il.Lifter)
        L.img, L.md = img, img.md
        img._eh_lift = L
    return img._eh_lift


def starts(img):
    """the addresses the image's code calls, sorted: where functions start for certain"""
    if getattr(img, "_eh_starts", None) is None:
        import callers
        t = getattr(img, "_callers", None)
        img._eh_starts = sorted(k for k in (t if t is not None else callers.table(img)) if isinstance(k, int))
    return img._eh_starts


def listed(img, a):
    r = getattr(img, "_eh_rows", None) or []
    k = bisect.bisect_left(r, (a, 0))
    return k < len(r) and r[k][0] == a


def called(img, a):
    s = starts(img)
    k = bisect.bisect_left(s, a)
    return k < len(s) and s[k] == a


def in_frame(img, t):
    """Does the code at t run in a frame that code before it set up (lift2il's needs_frame), or give back stack it never
    took (`add esp, N; ret`)?"""
    if _tools(img).needs_frame(t):
        return True
    depth = 0
    for i in img.insns(t, 0x60):
        if i.mnemonic == "push":
            depth += 4
        elif i.mnemonic == "pop":
            depth -= 4
        elif i.mnemonic in ("add", "sub") and i.op_str.startswith("esp, ") and imm(i, 1) is not None:
            depth += imm(i, 1) if i.mnemonic == "sub" else -imm(i, 1)
        elif i.mnemonic in ("call", "ret", "int3", "leave") or i.mnemonic[0] == "j" or i.op_str.startswith("esp"):
            return False
        if depth < 0:
            return True
    return False


def extent(img, va, size=0):
    """The Extent of the function that starts at va (size: what a list says, to tell a jump inside it from one out)."""
    cache = img.__dict__.setdefault("_eh_extents", {})
    if (va, size) in cache:
        return cache[(va, size)]
    import callregs
    L, x = _tools(img), Extent()
    x.va, x.code, x.heads, x.resumes, x.funclets, x.tab, x.why = va, {}, {}, {}, {}, None, None
    x.filters, x.out = [], set()
    rel = lambda a: va <= a < va + REACH
    owner = {}                                            # address -> the head whose code it is

    def walk(head, todo):
        todo = list(todo)
        while todo:
            a = todo.pop()
            stop = False
            while not stop:
                part = img.insns(a, 0x60)
                if not part:
                    x.why = x.why or "code that does not decode at %x" % a
                    break
                for i in part:
                    if i.address in x.code or i.address in x.heads and i.address != head:
                        stop = True
                        break
                    m, nxt = i.mnemonic, i.address + i.size
                    if m == "int3" and i.address != va:
                        stop = True
                        break
                    x.code[i.address], owner[i.address] = i, head
                    if m == "ret":
                        stop = True
                    elif m == "jmp" and i.operands[0].type == X.X86_OP_MEM:
                        if i.operands[0].mem.index:
                            todo.extend(t for t in callregs.table(img, i, va, REACH))
                        stop = True
                    elif m[0] == "j" and imm(i) is not None:
                        t = imm(i)
                        if va <= t < max(va + size, nxt) or rel(t) and (in_frame(img, t) or m != "jmp" and not called(img, t)) or \
                                rel(t) and head != va:
                            todo.append(t)
                        else:
                            x.out.add((i.address, t))
                        stop = m == "jmp"
                    elif m == "jmp":
                        stop = True
                    elif m == "call" and imm(i) is not None and (L.throws(imm(i)) or nxt in x.heads or
                                                                (called(img, nxt) or nxt == va + size and listed(img, nxt) and
                                                                 not in_frame(img, nxt)) and not va <= nxt < va + size):
                        stop = True                       # (it does not come back: cl puts nothing behind the call)
                    elif m == "pop" and nxt == va + size and head == va and listed(img, nxt) and nxt not in x.heads and \
                            not in_frame(img, nxt) and _after_call(x.code, i.address):
                        stop = True                       # (nor does this one: an epilog with no ret, `call [longjmp]; pop esi`)
                    if stop:
                        break
                    a = nxt
        return x

    # the registration is among the entry's first instructions, before any branch; what it names comes first, so that no
    # walk runs into a handler
    first = []
    for i in img.insns(va, 0x90):
        if i.address != va and called(img, i.address):
            break
        first.append(i)
        if i.mnemonic in ("ret", "int3") or i.mnemonic[0] == "j" or i.mnemonic == "call" and imm(i) and L.throws(imm(i)):
            break
    x.tab = tables(img, first)
    if x.tab and x.tab["kind"] == "c++":
        x.funclets = {n: f for n, (_t, f) in enumerate(x.tab["states"]) if f}
        for n, t in enumerate(x.tab["tries"]):
            for c in t["catches"]:
                x.heads[c["handler"]] = "catch"
    elif x.tab:                                          # (the table has no length: the next function's follows it)
        sc = x.tab["scopes"]
        own, s = {a for _e, f, h in sc for a in (f, h)}, starts(img)
        far = max([h for _e, _f, h in sc if va < h < va + REACH] + [va])      # (a finally block is entered past its loads)
        own |= {imm(i) for i in img.insns(va, far + 0x40 - va) if i.mnemonic == "call" and imm(i) is not None and
                any(0 < imm(i) - h < 0x20 for _e, f, h in sc if not f)}
        for n, (_e, f, h) in enumerate(sc):
            if h < va or any(q not in own for q in s[bisect.bisect_right(s, va):bisect.bisect_right(s, max(f or 0, h))]):
                del sc[n:]
                break
        for _e, f, h in sc:
            x.heads[h] = "except" if f else "finally"
            if f:
                x.heads[f] = "filter"
    walk(va, [va])
    for h in sorted(x.heads):
        walk(h, [h])
        x.resumes[h] = []
    more = True
    while more:                                           # where handlers go on, and the handlers of what runs there
        more = False
        for a, i in sorted(x.code.items()):
            if i.mnemonic == "ret" and x.heads.get(owner[a]) == "catch":
                for t in _returned(x.code, a):
                    if t not in x.resumes[owner[a]]:
                        x.resumes[owner[a]].append(t)
                        more = True
                        if t not in x.code:
                            walk(va, [t])
    x.owner = owner
    # one stretch of code: what lies behind another function (one that something calls, and that is none of this one's
    # blocks) is not cl's work but a tail that hand-written routines of the runtime share
    x.shared = []
    s, order = starts(img), sorted(x.code)
    for a, b in zip(order, order[1:]):
        e = a + x.code[a].size
        if b > e:
            k = bisect.bisect_left(s, e)
            if k < len(s) and s[k] < b and not va <= s[k] < va + size and s[k] not in x.heads:
                x.shared = [q for q in order if q >= b]
                for q in x.shared:
                    del x.code[q]
                break
    x.end = max(a + i.size for a, i in x.code.items())
    for h, k in x.heads.items():
        if k == "catch" and h not in x.code:
            x.why = "a handler at %x that does not decode" % h
    callregs.bounded(img, "_eh_extents", 400)[(va, size)] = x
    return x


def _after_call(code, a):
    """Is there a call before a, with nothing between the two but the stack and saved registers given back?"""
    at = sorted(q for q in code if q <= a)
    while at and (code[at[-1]].mnemonic == "pop" or code[at[-1]].mnemonic == "add" and code[at[-1]].op_str.startswith("esp, ")):
        at.pop()
    return bool(at) and code[at[-1]].mnemonic == "call"


def _returned(code, a):
    """the code addresses eax can hold at the `ret` at a: a handler's `mov eax, L; [jmp X; .. X:] ret`"""
    order = sorted(code)
    preds = collections.defaultdict(list)
    for q, i in code.items():
        if i.mnemonic[0] == "j" and imm(i) is not None:
            preds[imm(i)].append(q)
    for q, n in zip(order, order[1:]):
        if code[q].address + code[q].size == n and code[q].mnemonic not in ("jmp", "ret"):
            preds[n].append(q)
    out, seen, todo = [], set(), [a]
    while todo:
        q = todo.pop()
        for p in preds[q]:
            if p in seen:
                continue
            seen.add(p)
            i = code[p]
            if i.mnemonic == "mov" and i.op_str.startswith("eax, 0x"):
                out.append(imm(i, 1))
            elif i.mnemonic != "call" and not i.op_str.startswith("eax"):
                todo.append(p)
    return sorted(set(out))


def no_return(img, t, deep=4):
    """Does the function at t never come back: every way through it ends in a throw (std::vector's _Xlen)? Calls are
    followed `deep` levels down; an answer is kept with its level, so that it is not the answer to another question
    (a function first met four calls down was taken to return, and so for every function lifted after that one)."""
    c = img.__dict__.setdefault("_eh_noret", {})
    if (t, deep) in c:
        return c[t, deep]
    c[t, deep] = False
    if not img.is_code(t):
        return False
    L = _tools(img)
    if L.throws(t):
        c[t, deep] = True
        return True
    seen, todo = set(), [t]
    while todo:
        a = todo.pop()
        going = a not in seen
        while going:
            part = img.insns(a, 0x40)
            if not part or len(seen) > 400:
                return False
            for i in part:
                a = i.address + i.size
                if i.address in seen:
                    going = False
                    break
                seen.add(i.address)
                m, to = i.mnemonic, imm(i)
                if m in ("ret", "int3", "iretd", "hlt") or m == "jmp" and to is None:
                    return False
                if m[0] == "j":
                    todo.append(to)
                    going = m != "jmp"
                elif m == "call" and to is not None and deep and no_return(img, to, deep - 1):
                    going = False
                if not going:
                    break
    c[t, deep] = True                                     # (no way out at all: throws, and loops without an end)
    return True


# ---- the function list ------------------------------------------------------------------------------------------------
def attach(img, rows):
    """tell the image the listed functions: rows of (va, size)"""
    img._eh_rows = sorted(set(rows))
    return img


def part_of(img, va):
    """The function the code at va is a part of, or None: the one whose tables name it, or the one before it whose extent
    has it."""
    rows = getattr(img, "_eh_rows", None) or [(a, 0) for a in starts(img)]
    at = [r[0] for r in rows]
    who = index(img).get(va)
    if who:
        k = bisect.bisect_right(at, who[0]) - 1
        if k >= 0 and at[k] != va and who[0] - at[k] < 0x90:
            return at[k]
    k = bisect.bisect_left(at, va)
    for n in range(k - 1, max(-1, k - 60), -1):
        if va - at[n] > REACH:
            break
        x = extent(img, at[n], rows[n][1])
        if va in x.code and x.owner is not None:
            p = part_of_start(img, at[n], n, rows, at)
            return p
    return None


def part_of_start(img, a, n, rows, at):
    """a, or the function a itself is a part of (a row in the middle of a function with several cuts)"""
    for q in range(n - 1, max(-1, n - 40), -1):
        if a - at[q] > REACH:
            break
        if a in extent(img, at[q], rows[q][1]).code:
            return part_of_start(img, at[q], q, rows, at)
    return a


def whole(img, va, size):
    """(size of the real function at va, its Extent): the listed size, or more where the code goes on past it"""
    x = extent(img, va, size)
    return max(size, x.end - va), x


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("cmd", choices=("extents", "show"))
    ap.add_argument("corpus")
    ap.add_argument("va", nargs="*")
    ap.add_argument("--cut", action="store_true")
    a = ap.parse_args()
    import corpus, w8_emit
    c = corpus.Corpus(a.corpus)
    img = attach(w8_emit.Image(c.head["image"]), [(int(r["va"], 16), r["size"]) for r in c.rows])
    size = dict(img._eh_rows)
    if a.cmd == "show":
        for v in a.va:
            x = extent(img, int(v, 16), size.get(int(v, 16), 0))
            print("%08x..%08x  %s" % (x.va, x.end, "no tables" if not x.tab else x.tab["kind"]))
            for n, (t, f) in enumerate((x.tab or {}).get("states", ())):
                print("  state %d -> %d%s" % (n, t, "  funclet %08x" % f if f else ""))
            for t in (x.tab or {}).get("tries", ()):
                print("  try: states %d..%d, handlers up to %d" % (t["low"], t["high"], t["catch_high"]))
                for h in t["catches"]:
                    print("    catch %s adj %x at frame %+d: %08x -> %s" % (h["type"] or "(...)", h["adj"], h["disp"], h["handler"],
                                                                     " ".join("%08x" % r for r in x.resumes[h["handler"]]) or "no resume"))
            for n, (e, f, h) in enumerate((x.tab or {}).get("scopes", ())):
                print("  __try %d (in %d): %s" % (n, e, "filter %08x, __except %08x" % (f, h) if f else "__finally %08x" % h))
        return 0
    todo = [int(v, 16) for v in a.va] or [r[0] for r in img._eh_rows]
    n = collections.Counter()
    for v in todo:
        p = part_of(img, v)
        if p is not None and p != v:
            n["part"] += 1
            print("%08x %5d  part of %08x" % (v, size.get(v, 0), p))
            continue
        x = extent(img, v, size.get(v, 0))
        more = x.end - v - size.get(v, 0)
        if a.cut and more <= 0:
            n["as listed"] += 1
            continue
        n["longer" if more > 0 else "as listed"] += 1
        cov = [r[0] for r in img._eh_rows if v < r[0] < x.end]
        print("%08x %5d  %08x..%08x (%d bytes)%s%s%s" % (v, size.get(v, 0), v, x.end, x.end - v,
              "; handlers " + " ".join("%08x" % h for h in sorted(x.heads)) if x.heads else "",
              "; covers " + " ".join("%08x" % r for r in cov) if cov else "", "; " + x.why if x.why else ""))
    print(", ".join("%d %s" % (c, k) for k, c in n.most_common()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
