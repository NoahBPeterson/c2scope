"""leafbody.py: a small function that only reads gets its body in the unit of the function that calls it.

cl compiles callees first and remembers what they do to memory (docs/c2/callee.md). Where it saw that a comparison writes
nothing, the caller keeps members in registers across the call, or loads them again where it likes, and no declaration says
the same (`__declspec(noalias)` without a body changes nothing). The body is the lifter's own C++ of the callee: it does
what the callee does. reader(img, va) gives it for a cdecl function of up to MOST instructions without a call that writes
only its own frame and names no global; None for any other.
"""
import textre as re
import textmemo

MOST = 120
_GOT = {}


def only_reads(img, va):
    """The function's size when it writes nothing but its frame, calls nothing and names no address; else None."""
    import callregs
    code, whole = callregs.body(img, va)
    if not whole or len(code) > MOST:
        return None
    ebp = any(i.mnemonic == "mov" and i.op_str == "ebp, esp" for i, _n, _f in code.values())
    for i, _n, far in code.values():
        m, to = i.mnemonic, i.op_str.split(", ")[0]
        if m == "call" or far is not None or m == "ret" and i.op_str or m.startswith(("stos", "movs", "rep stos", "rep movs", "xchg", "xadd", "lock")) and "[" in to or \
                re.search(r"\[0x|\bfs:|\bgs:|st\(|xmm", i.op_str) or m[0] == "f":
            return None
        if "[" in to and m not in ("cmp", "test", "push", "lea", "repe cmpsb", "repe cmpsd", "cmpsb", "cmpsd", "div", "idiv", "mul") and \
                not re.search(r"\[esp" + (r"|\[ebp" if ebp else ""), to):
            return None
    return max(a + i.size for a, (i, _n, _f) in code.items()) - va


def reader(img, va):
    """(C++ of the function with bool as its type, declarations before it) when it only reads and returns a byte or int."""
    if (id(img), va) in _GOT:
        return _GOT[id(img), va]
    _GOT[id(img), va] = None
    size = only_reads(img, va)
    if not size:
        return None
    import il2c_lift
    keep = il2c_lift._LAST_EM, list(il2c_lift._T0)
    try:
        with textmemo.apart():
            text, _lf = il2c_lift.unit0(img, va, size, None, None)
    except Exception:
        return None
    finally:
        il2c_lift._LAST_EM, il2c_lift._T0[:] = keep[0], keep[1]
    text = re.sub(r"(?m)^#pragma .*\n", "", text)                         # (the callee's own frame is not the caller's)
    m = re.search(r"(?m)^extern \"C\" (?:int|unsigned char) __cdecl FUN_%08x\((int a\d+(?:, int a\d+)*)\)$" % va, text)
    if not m or re.search(r"\bFUN_(?!%08x)|\bg_[0-9a-f]{8}" % va, text):
        return None
    body = re.sub(r"\breturn \(int\)\(", "return (unsigned char)(", text[m.end():])
    names = sorted(set(re.findall(r"\bil2c_\w+", text)))
    head = text[:m.start()].strip("\n")
    got = 'extern "C" __declspec(noinline) bool __cdecl FUN_%08x(%s)%s' % (va, m.group(1), body.rstrip("\n") + "\n")
    head = head + "\n" if head else ""
    for n in names:                                                      # (the caller's unit may have helpers of that name)
        head, got = (re.sub(r"\b%s\b" % n, "%s_%08x" % (n, va), x) for x in (head, got))
    _GOT[id(img), va] = head + got
    return _GOT[id(img), va]
