"""relcheck: do a byte-exact function's relocations point where the original's do?

    uv run python tools/relcheck.py OBJ --func SYMBOL --image EXE --va VA [--size N]

A comparison with relocations masked cannot see that a call reaches another function or that a load reads another
global: `if (c) f(a); else f(b);` with the two arms swapped has the original's bytes everywhere but in two addresses.
For each relocation of the function, the address the original has at that place is compared with what ours names:

  a name that ends in an address    FUN_00abcdef, g_01582df8, ?f@C@@.. as FUN_00abcdef: that address (and the addend)
  data the object defines           a float constant (__real@..), a string, a table, a static with a value: the bytes
                                    at the original's address (what ours relocates in it is left out)
  a place in the function itself    a jump table, its entries, a byte table: the same place in the original's function

Two operands of one commutative operation in the other order (`a * b` for `b * a`: a load of one, then the operation
with the other, the same register) compute the same value and are not counted as wrong.

Any other name (an import, a runtime function, data with no value) says nothing of its address and is listed as not checked. For
code that is byte-exact with relocations masked; for other code the offsets do not correspond. Used by lbench's
scorer, so a lifted function is a MATCH only when its addresses are right too. x86.
"""
import argparse, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

HEX = re.compile(r"_([0-9a-fA-F]{8})(?:_icf\d+)?$")       # (_icf2: a second name for code the linker folded)
DIR32, REL32 = 6, 0x14


def ident(name):
    """?g_01582df8@@3PADA -> g_01582df8, @FUN_00abcdef@8 -> FUN_00abcdef; a special member (??1C_00abcdef..) -> ''"""
    if name.startswith("??"):
        return ""
    if name.startswith("?"):
        return name[1:].split("@", 1)[0]
    return re.sub(r"@\d+$", "", name.lstrip("_@"))


def symbols(path):
    """[(name, section or None, value)] by symbol index (None for an auxiliary record)."""
    b = open(path, "rb").read()
    symoff, nsym = struct.unpack_from("<II", b, 8)
    strtab, out, i = symoff + nsym * 18, [], 0
    while i < nsym:
        o = symoff + i * 18
        raw = b[o:o + 8]
        if raw[:4] == b"\0\0\0\0":
            s = strtab + struct.unpack_from("<I", raw, 4)[0]
            nm = b[s:b.index(b"\0", s)].decode("latin-1")
        else:
            nm = raw.rstrip(b"\0").decode("latin-1")
        val, sec, _t, _c, naux = struct.unpack_from("<IhHBB", b, o + 8)
        out += [(nm, sec - 1 if sec > 0 else None, val)] + [None] * naux
        i += 1 + naux
    return out


def _bytes(img, va, n):
    try:
        b = bytes(img.bytes_at(va, n))
    except Exception:
        return None
    return b if len(b) == n else None


def _data(sec, si, off, syms):
    """The object's data at off up to the next symbol, without the zeros at its end (padding), and which of its bytes
    are relocated."""
    ends = [s[2] for s in syms if s and s[1] == si and s[2] > off]
    d = sec["data"][off:min(ends) if ends else len(sec["data"])]
    n = len(d.rstrip(b"\0"))
    d = d[:min(len(d), n + 1)]                      # one zero kept: a string's end
    return d, {v - off + k for v, _s, _t in sec["relocs"] for k in range(4)}


COMMUTE = {"mulss", "mulsd", "addss", "addsd", "mulps", "mulpd", "addps", "addpd", "fmul", "fadd", "add", "or", "and", "xor",
           "imul", "andps", "orps", "xorps", "pand", "por", "pxor", "paddd"}
LOADS = {"mov", "movss", "movsd", "movaps", "movapd", "movups", "movd", "movq", "movdqa", "fld"}


def commuted(wrong, theirs, va):
    """wrong without the pairs that are the two operands of one commutative operation in the other order."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    ins = list(md.disasm(theirs, va))
    at = {}
    for n, i in enumerate(ins):
        for r, *_x in wrong:
            if i.address - va <= r < i.address - va + i.size:
                at[r] = n
    out, left = [], list(wrong)
    while left:
        a = left.pop(0)
        b = next((x for x in left if a[2] is not None and x[2] is not None and (a[2], a[3]) == (x[3], x[2]) and
                  a[0] in at and x[0] in at and _commute(ins, at[a[0]], at[x[0]])), None)
        if b:
            left.remove(b)
        else:
            out.append(a)
    return out


def _commute(ins, m, n):
    """ins[m] loads a memory operand and ins[n] is a commutative operation on what it loaded with another one."""
    a, b = ins[m], ins[n]
    if a.mnemonic not in LOADS or b.mnemonic not in COMMUTE or not a.operands or not b.operands or \
            a.operands[-1].type != 3 or b.operands[-1].type != 3 or a.operands[-1].size != b.operands[-1].size:
        return False
    if a.mnemonic == "fld":                         # nothing between them on the x87 stack, no call, no jump
        return b.mnemonic[0] == "f" and not any(i.mnemonic[0] == "f" or i.group(1) or i.group(2) for i in ins[m + 1:n])
    if len(b.operands) != 2 or a.operands[0].type != 1 or b.operands[0].type != 1 or a.operands[0].reg != b.operands[0].reg:
        return False
    reg, name = a.operands[0].reg, a.reg_name(a.operands[0].reg)
    return not any(i.op_str and re.search(r"\b%s\b" % name, i.op_str) or reg in i.regs_access()[1] or i.group(1) or
                   i.group(2) for i in ins[m + 1:n])


def check(obj, func, va, size, img):
    """-> (wrong [(offset, our name, our address or None, the original's address)], names not checked, how many agree)"""
    from coff import parse_coff
    secs, fsyms, _ = parse_coff(obj, sizes=True)
    syms = symbols(obj)
    si, off = fsyms[func][:2]
    sec, theirs = secs[si], bytes(img.bytes_at(va, size))
    wrong, skipped, good = [], [], 0
    for v, k, typ in sorted(sec["relocs"]):
        r = v - off
        if not 0 <= r <= size - 4 or typ not in (DIR32, REL32):
            continue
        name, ssec, val = syms[k]
        add, = struct.unpack_from("<i", sec["data"], v)
        want, = struct.unpack_from("<i", theirs, r)
        want = want + (va + r + 4 if typ == REL32 else 0) & 0xFFFFFFFF
        m = HEX.search(ident(name))
        if ssec == si and off <= val + add < off + size:
            have = va + val + add - off
        elif m:
            have = int(m[1], 16) + add & 0xFFFFFFFF
        elif ssec is not None and typ == DIR32 and not secs[ssec]["code"] and secs[ssec]["data"] and \
                0 <= val + add < len(secs[ssec]["data"]):
            d, rel = _data(secs[ssec], ssec, val + add, syms)
            t = _bytes(img, want, len(d))
            if t is not None and all(x == y or i in rel for i, (x, y) in enumerate(zip(d, t))):
                good += 1
            else:
                wrong.append((r, name, None, want))
            continue
        else:
            skipped.append(name)
            continue
        if have == want:
            good += 1
        else:
            wrong.append((r, name, have, want))
    return commuted(wrong, theirs, va) if wrong else wrong, skipped, good


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("obj"); ap.add_argument("--func", required=True); ap.add_argument("--image", required=True)
    ap.add_argument("--va", required=True); ap.add_argument("--size", help="default: our function's length")
    a = ap.parse_args()
    import corpus
    from coff import parse_coff
    secs, syms, _ = parse_coff(a.obj, sizes=True)
    names = [a.func] if a.func in syms else [n for n in syms if a.func in n and not n.startswith(("__", "$"))]
    if len(names) != 1:
        sys.exit("%d functions of %s have %r in their name" % (len(names), a.obj, a.func))
    si, off, n = syms[names[0]]
    size = int(a.size, 0) if a.size else n or min([o for s, o, _z in syms.values() if s == si and o > off] or [len(secs[si]["data"])]) - off
    wrong, skipped, good = check(a.obj, names[0], int(a.va, 16), size, corpus.Image(a.image))
    for r, name, have, want in wrong:
        print("+%#x: ours %s%s, the original %08x" % (r, name, " (%08x)" % have if have is not None else " (other bytes)", want))
    print("%d agree, %d wrong, not checked: %s" % (good, len(wrong), ", ".join(sorted(set(skipped))) or "none"))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
