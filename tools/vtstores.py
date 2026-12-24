"""The vtable pointers a destructor or constructor of a class with several bases stores one after the other.

    mov [esi], vt1 / mov [esi + 8], vt2 / mov ecx, [esi + 0x60]        each base's own code: a pointer per base
    pop edi / mov [esi], vt3 / mov [esi + 8], vt4 / pop esi            plain stores of one statement after the other

cl's scheduler puts the first store of a run ahead of a `push` / `pop` / `lea` beside it when the next one goes through
another pointer, because the two wait for nothing then. So a run that stands right behind one was written as plain stores,
and the pointers il2c_lift.vt_ptrs and unsched.member_pointers gave it are taken back. L2C_VTRUN=0 turns it off."""
import os
import textre as re

ON = os.environ.get("L2C_VTRUN", "1") == "1"
_ST = re.compile(r"^dword ptr \[(e\w\w)[^\]]*\], (0x[0-9a-f]+)$")
_VP = re.compile(r"(?m)^( +)int\* (vp\d+) = \(int\*\)(\(.*\));\n\1\*\2 = (\(int\)\(\(int\)g_([0-9a-f]{8})\);)$")
_OP = re.compile(r"(?m)^( +)char\* (op\d+) = \(char\*\)\((\w+)\) \+ (\d+);\n\1\*\(int\*\)\(\2\) = (\(int\)\(\(int\)g_([0-9a-f]{8})\);)$")


def runs(lf):
    """The vtables of the stores that stand in such a run, and of those in any other."""
    ins, plain, other, k = getattr(lf, "ins", None) or [], set(), set(), 0

    def store(i):
        m = _ST.match(i.op_str) if i.mnemonic == "mov" else None
        return m and int(m.group(2), 16) >= 0x10000 and (m.group(1), int(m.group(2), 16))
    while k < len(ins):
        if not store(ins[k]):
            k += 1
            continue
        j = k
        while j + 1 < len(ins) and store(ins[j + 1]) and store(ins[j + 1])[0] == store(ins[k])[0]:
            j += 1
        before = ins[k - 1] if k else None
        moved = j > k and before is not None and (before.mnemonic in ("push", "pop") or before.mnemonic == "lea")
        (plain if moved else other).update(store(i)[1] for i in ins[k:j + 1])
        k = j + 1
    return plain, other


def plain(text, lf):
    if not ON or " vp" not in text and " op" not in text:
        return text
    a, b = runs(lf)
    a = a - b
    if not a:
        return text

    def one(m):
        return "%s*(int*)%s = %s" % (m.group(1), m.group(3), m.group(4)) if int(m.group(5), 16) in a else m.group(0)

    def two(m):
        if int(m.group(6), 16) not in a or len(re.findall(r"\b%s\b" % m.group(2), text)) != 2:
            return m.group(0)
        return "%s*(int*)((char*)(%s) + %s) = %s" % (m.group(1), m.group(3), m.group(4), m.group(5))
    return _OP.sub(two, _VP.sub(one, text))
