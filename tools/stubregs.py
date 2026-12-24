"""stubregs.py: does a callee's body in our unit change every register that the original's callee changes?

c2 compiles a function of the unit before its callers and knows which of eax, ecx and edx its code leaves alone. A caller
then keeps a value in such a register over the call. Where the original's callee does change it, the program linked from
our pieces computes with garbage, and a unit whose body is right for the callee's memory (calleebody.py) is wrong.

    lost(obj, mods) -> {callee's address: [registers]}: of each FUN_xxxxxxxx with a body in the object, what the
                       original's changes (mods: {address: registers}, calleefacts' "mod") and the body here does not

liftrun.py puts it into its rows as `stub`, next to a verdict the runs reach by themselves (there the callee is the
original's: what it leaves in the three registers is made up)."""
import re

VOLATILE = ("eax", "ecx", "edx")
FAMILY = {n: r for r in VOLATILE for n in (r, r[1:], r[1] + "l", r[1] + "h")}


def changed(obj, k, a, b, seen=()):
    """the registers of VOLATILE that the code [a, b) of section k writes; those a function of the same object writes for
    it included, all three for a call of any other"""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    sec, out = obj.sections[k], set()
    at = {off: i for off, i, typ in sec["relocs"] if typ == 0x14}
    for i in md.disasm(bytes(sec["data"][a:b]), a):
        if i.mnemonic in ("int3", "nop") or i.mnemonic == "lea" and re.match(r"(\w+), \[\1( \+ (eiz|0))?\]$", i.op_str):
            continue
        if i.mnemonic == "call" or i.mnemonic == "jmp" and i.address + 1 in at:      # (a tail call)
            n = obj.names[at[i.address + 1]] if i.address + 1 in at else None
            t = next((x for x in spans(obj) if x[3] == n), None)
            out |= set(VOLATILE) if t is None else changed(obj, *t[:3], seen + (n,)) if n not in seen else set()
            continue
        out |= {FAMILY[r] for r in map(md.reg_name, i.regs_access()[1]) if r in FAMILY}
    return out


def spans(obj):
    """(section, begin, end, name) of each function of the object"""
    s = sorted(obj.starts)
    for j, (k, a, n) in enumerate(s):
        same = j + 1 < len(s) and s[j + 1][0] == k
        yield k, a, s[j + 1][1] if same else len(obj.sections[k]["data"] or b""), n


def lost(obj, mods, own=None):
    out = {}
    for k, a, b, n in spans(obj):
        m = re.search(r"FUN_([0-9a-f]{8})", n)
        if m and m[1] != own and not n.startswith(("__", "$")) and m[1] in mods:
            q = sorted(set(mods[m[1]]) & set(VOLATILE) - changed(obj, k, a, b))
            if q:
                out[m[1]] = q
    return out
