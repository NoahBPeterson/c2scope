"""callers: what the callers in an image do with a function's eax: the width it returns, or that nobody reads it.

A function's own code seldom says whether the eax at its ret is a value or a leftover (`mov eax, [esp+4]; mov [eax], ecx;
ret` is `*p = x; return p;` and `*p = x;` alike). A caller does: one that reads eax after the call, before anything writes
it, calls a function that returns a value. The image's code is swept once and for each direct call target and each global
pointer called through (`call [import]`) the sites are counted:

  d, w, b  eax, ax, al (or ah) is the first thing read of it on some path after the call
  none     every path followed to its end (a write, another call) without a read
  open     a path left the straight reading: a ret (the caller may pass the value on), a jump out, a long stretch

usage: callers.py CORPUS.jsonl VA..        the counts of those functions
"""
import collections, hashlib, os, pickle, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
REG = re.compile(r"\b(eax|ax|al|ah)\b")
W = {"eax": "d", "ax": "w", "al": "b", "ah": "b"}
SETS = ("mov", "lea", "pop", "movzx", "movsx", "movd", "movmskps", "cvttss2si", "cvtss2si", "cvttsd2si", "cvtsd2si")
LIMIT = 48                                             # instructions followed after one call


def access(m, o):
    """("r", width) when the instruction reads eax, "w" when it only writes it, None when it leaves it alone"""
    if m == "cdq" or m.startswith(("rep stos", "stos", "scas", "repne scas")):
        return ("r", "b" if m.endswith("b") else "d")
    if m == "cwde":
        return ("r", "w")
    if m == "sahf":
        return ("r", "b")
    if m in ("lahf", "rdtsc", "cpuid"):
        return "w"
    if m in ("mul", "div", "idiv") or (m == "imul" and "," not in o):
        return ("r", "d")
    if m.startswith("lods"):
        return "w"
    if not REG.search(o):
        return None
    a = o.split(", ", 1)
    dst = REG.fullmatch(a[0])
    rest = REG.search(a[1]) if len(a) > 1 else None
    if m == "fnstsw":
        return "w"
    if dst and (m in SETS or m.startswith(("set", "cvt"))) or (m == "imul" and o.count(",") == 2 and dst):
        return ("r", W[rest.group(1)]) if rest else "w"
    if dst and len(a) > 1 and m in ("xor", "sub") and a[0] == a[1]:
        return "w"
    if dst and len(a) > 1 and (m, a[1]) in (("or", "0xffffffff"), ("or", "0xff"), ("and", "0")):
        return "w"
    return ("r", W[(dst or REG.search(o)).group(1)])


def after(ins, at, n):
    """What the code after the call at ins[n] does with eax: the set of "d" / "w" / "b" / "none" / "open" """
    got, seen, todo, left = set(), set(), [n + 1], LIMIT
    while todo:
        k = todo.pop()
        while True:
            if k >= len(ins) or left <= 0:
                got.add("open")
                break
            if k in seen:
                break
            seen.add(k)
            left -= 1
            m, o = ins[k][2], ins[k][3]
            if m in (".byte", "int3"):
                got.add("none" if k == n + 1 else "open")   # (nothing follows a call that does not come back)
                break
            x = access(m, o)
            if isinstance(x, tuple):
                got.add(x[1])
                break
            if x == "w" or m == "call":
                got.add("none")
                break
            if m.startswith("ret"):
                got.add("open")
                break
            if m[0] == "j":
                q = at.get(int(o, 16)) if o.startswith("0x") else None
                if m == "jmp":
                    if q is None:
                        got.add("open")
                        break
                    k = q
                    continue
                if q is None:
                    got.add("open")
                else:
                    todo.append(q)
            k += 1
    return got


def sweep(img):
    """{target: Counter} over the image's code; a target is a call's immediate, or ('m', address) for `call [address]`"""
    import capstone, callees
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.skipdata = True                                 # (jump tables: the sweep finds its feet after one)
    out = collections.defaultdict(collections.Counter)
    for va, code in callees.code_sections(img):
        ins = list(md.disasm_lite(code, va))
        at = {i[0]: n for n, i in enumerate(ins)}
        for n, (_a, _s, m, o) in enumerate(ins):
            if m != "call":
                continue
            if o.startswith("0x"):
                key = int(o, 16)
            else:
                q = re.match(r"dword ptr \[(0x[0-9a-f]+)\]$", o)
                if not q:
                    continue
                key = ("m", int(q.group(1), 16))
            g = after(ins, at, n)
            r = [w for w in "dwb" if w in g]
            out[key][r[0] if r else "open" if "open" in g else "none"] += 1
    return out


def table(img):
    """The sweep of an image, cached in work/corpus/: {target: {"d" / "w" / "b" / "none" / "open": sites}}"""
    got = getattr(img, "_callers", None)
    if got is not None:
        return got
    if getattr(img, "pe", None) is None:
        return {}
    h = hashlib.md5(open(os.path.abspath(__file__), "rb").read() + hashlib.md5(img.data).digest()).hexdigest()[:12]
    p = os.path.join(os.path.dirname(HERE), "work", "corpus", "callers.%s.pickle" % h)
    try:
        got = pickle.load(open(p, "rb"))
    except Exception:
        got = {k: dict(s) for k, s in sweep(img).items()}
        try:
            tmp = p + ".%d" % os.getpid()
            with open(tmp, "wb") as f:
                pickle.dump(got, f)
            os.replace(tmp, p)
        except OSError:
            pass
    img._callers = got
    return got


def owner(img, a):
    """The start of the function the code at a belongs to: the call target before it whose jumps reach a, else an aligned
    address (at last any) behind another function's end from which they do. None: not seen"""
    import bisect, callregs
    starts = img.__dict__.get("_starts")
    if starts is None:
        starts = img._starts = sorted(k for k in table(img) if isinstance(k, int))
    n = bisect.bisect_right(starts, a)
    for va in reversed(starts[max(0, n - 3):n]):
        try:
            if a in callregs.body(img, va)[0]:
                return va
        except Exception:
            pass
    # no call reaches it (a virtual function, a callback): from the padding or the ret in front of an aligned address
    lo = max(a - 0x4000, starts[n - 1] if n else 0)
    for va in [*range(a & ~15, lo, -16), *range(a, max(lo, a - 0x800), -1)]:       # (/O1 aligns no function)
        o = img.off(va - 3)
        b = img.data[o:o + 3] if o else b""
        if len(b) == 3 and (b[2] in (0xCC, 0xC3) or b[0] == 0xC2 and b[2] == 0 or b[1] == 0xFF and b[2] & 0xF8 == 0xE0):   # (ret, jmp reg)
            try:
                if a in callregs.body(img, va)[0]:
                    return va
            except Exception:
                pass
    return None


def given(img, va, most=24):
    """(dwords of stack arguments the calls of the function at va pass, whether it pops them itself), by the pushes before
    each call and what comes after it: `add esp, N` (`pop ecx`) is the caller's own cleanup, a saved register's pop or a ret
    without one says the callee popped them; None where no call tells either. None: no call of it is seen."""
    memo = img.__dict__.setdefault("_given", {})
    if va in memo:
        return memo[va]
    import callregs
    exact, popped, rough = set(), set(), set()
    for a in callregs.sites(img, va)[:most]:
        f = owner(img, a)
        code = callregs.body(img, f)[0] if f is not None else {}
        n, at = 0, a
        back = sorted((x for x in code if x < a), reverse=True)
        for x in back:
            i = code[x][0]
            if x + i.size != at or i.mnemonic in ("call", "ret") or i.mnemonic[0] == "j":
                break
            at = x
            if i.mnemonic == "push" and not (i.op_str in ("ebx", "esi", "edi", "ebp") and not any(
                    y < x and code[y][0].mnemonic in ("mov", "lea", "pop") and code[y][0].op_str.startswith(i.op_str + ",") for y in back)):
                n += 1                                  # (a register the function has not set yet is only saved)
            elif i.op_str.startswith("esp, "):
                n += int(i.op_str[5:], 0) // 4 if i.mnemonic == "sub" and re.match(r"(0x)?[0-9a-f]+$", i.op_str[5:]) else 0
                break
        rough.add(n)
        at, seen = a + 5, 0
        while at in code and seen < 24:
            i, nx, _far = code[at]
            m, o, seen = i.mnemonic, i.op_str, seen + 1
            if m == "add" and o.startswith("esp, "):
                k = int(o[5:], 0) // 4
                if n and k <= n:
                    exact.add(k)
                break
            if m == "pop" and o == "ecx" and n:
                k = 1
                while k < n and nx and nx[0] in code and code[nx[0]][0].op_str == "ecx" and code[nx[0]][0].mnemonic == "pop":
                    k, nx = k + 1, code[nx[0]][1]
                exact.add(k)
                break
            if m in ("ret", "pop"):
                popped.add(n)
                break
            if m in ("call", "push", "sub") and (m != "sub" or o.startswith("esp")) or m[0] == "j" and m != "jmp" or not nx:
                break
            at = nx[0]
    memo[va] = (min(exact), False) if exact else (min(popped), True) if popped and min(popped) else \
        (min(rough), None) if rough else None
    return memo[va]


def passed_on(img, va, deep=4, most=12):
    """Does a function that calls the one at va return with the eax it came back with, and do its own callers read that?
    -> their answer ("value" / "byte") or None"""
    import callregs
    for a in callregs.sites(img, va)[:most] if deep else ():
        p, n = a + 5, 0
        while p is not None and n < 24:
            nx = None
            for i in img.insns(p, 0x40) or ():
                n += 1
                m, o = i.mnemonic, i.op_str
                if m == "ret":
                    f = owner(img, a)
                    got = returns(img, f, deep - 1) if f is not None and f != va else None
                    if got in ("value", "byte"):
                        return got
                    break
                if m == "jmp" and o.startswith("0x"):
                    nx = int(o, 16)
                    break
                if m in ("call", "int3") or m[0] == "j" or access(m, o) is not None:
                    break
            p = nx
    return None


def returns(img, va, deep=4):
    """What the callers of the function at va say it returns: "value" (one of them reads eax, or returns it to a caller
    that does), "byte" (they read only al), "void" (three or more sites, none of which reads it or passes it on), or None
    (cannot tell)"""
    s = table(img).get(va)
    if not s:
        return None
    if s.get("d") or s.get("w"):
        return "value"
    if s.get("b"):
        return "byte"
    if s.get("open") and hasattr(img, "insns"):
        memo = img.__dict__.setdefault("_passed_on", {})
        if va not in memo:
            memo[va] = None                            # (functions that call each other)
            memo[va] = passed_on(img, va, deep)
        return memo[va]
    return "void" if s.get("none", 0) >= 3 and not s.get("open") else None


if __name__ == "__main__":
    os.environ.setdefault("C2_BUILD", "15.00.30729.1")
    import corpus, w8_emit
    co = corpus.Corpus(sys.argv[1])
    t = table(w8_emit.Image(co.head["image"]))
    print(len(t), "targets")
    for v in sys.argv[2:]:
        print(v, t.get(int(v, 16)) or t.get(("m", int(v, 16))))
