"""basearg.py: an object handed to a function as one of its base classes, read off where the call loads its address.

`window->AddProc(this)` where `this` is a class with a second base at offset 4 passes this + 4. So does `&this->member`, and
the code has the same instructions either way, but in another order: c2 is given the conversion as an expression of its own,
evaluated with the arguments, while an address written as `p + 4` is scheduled after the load of the function's address
(cl 15.00, /O2):

    a base class                      p + 4 (or a member's address)
      mov edx, [ecx]                    mov eax, [ecx]
      lea eax, [esi + 4]                mov eax, [eax + 0x108]
      push eax                          lea edx, [esi + 4]
      mov eax, [edx + 0x108]            push edx
      call eax                          call eax

rewrite(text, lf): an argument `p + K` of a virtual call whose lea stands before the load of the slot is written as the
conversion of a stand-in class (a reference, so that cl does not test p for null). Calls are paired by slot and K, in order.
"""
import textre as re

_VCALL = re.compile(r"\(\(il2c_vc(\d+)\*\)\((?:[^()]|\([^()]*\)|\((?:[^()]|\([^()]*\))*\))*\)\)->s(\d+)\(")
_ARG = re.compile(r"^\(int\)\(+(?:\(int\)\(+)?(\w+) \+ \(int\)(\d+)\)+$")
_LEA = re.compile(r"^(e\w\w), \[(e\w\w) \+ (0x[0-9a-f]+|\d+)\]$")
_SLOT = re.compile(r"^(e\w\w), dword ptr \[(e\w\w)(?: \+ (0x[0-9a-f]+|\d+))?\]$")


def sites(ins):
    """[(slot's number, K, lea before the slot's load?)] of the virtual calls with one argument `reg + K`, in code order"""
    out = []
    for q, i in enumerate(ins):
        m, reg = i.mnemonic, i.op_str
        if m != "call" or not re.match(r"^e\w\w$", reg):
            continue
        slot, leas, pushed = None, {}, []
        for k in range(q - 1, max(-1, q - 30), -1):
            j = ins[k]
            if j.mnemonic in ("call", "ret") or j.mnemonic[0] == "j":
                break
            if j.mnemonic == "push" and re.match(r"^e\w\w$", j.op_str):
                pushed.append((j.op_str, k))
            elif j.mnemonic == "lea":
                x = _LEA.match(j.op_str)
                for p in list(pushed):
                    if x and p[0] == x.group(1):
                        leas[k] = (x.group(2), int(x.group(3), 0))
                    if j.op_str.startswith(p[0] + ","):
                        pushed.remove(p)
            elif j.mnemonic == "mov":
                x = _SLOT.match(j.op_str)
                if slot is None and x and x.group(1) == reg:
                    slot = (int(x.group(3) or "0", 0), k)
                for p in list(pushed):
                    if j.op_str.startswith(p[0] + ","):
                        pushed.remove(p)
        if slot and slot[0] % 4 == 0:
            for k in sorted(leas):
                if leas[k][0] != "esp":
                    out.append((slot[0] // 4, leas[k][1], k < slot[1]))
    return out


def _end(s, i):
    d = 0
    for k in range(i, len(s)):
        d += (s[k] == "(") - (s[k] == ")")
        if not d:
            return k
    return -1


def _split(a):
    out, d, at = [], 0, 0
    for k, c in enumerate(a):
        d += (c in "([") - (c in ")]")
        if c == "," and not d:
            out.append(a[at:k].strip())
            at = k + 1
    return out + [a[at:].strip()] if a.strip() else []


def rewrite(text, lf):
    if "il2c_vc" not in text or "/Od" in (getattr(lf, "flags", "") or ""):
        return text
    seen = sites(lf.ins)
    if not any(f for _s, _k, f in seen):
        return text
    calls = []
    for m in _VCALL.finditer(text):
        e = _end(text, m.end() - 1)
        for n, a in enumerate(_split(text[m.end():e])):
            x = _ARG.match(a)
            if x and a.count("(") == a.count(")"):
                calls.append((int(m.group(2)), int(x.group(2)), x.group(1), m.group(1), n, m.end(), e))
    edits = []
    for key in {c[:2] for c in calls}:
        code = [f for s, k, f in seen if (s, k) == key]
        mine = [c for c in calls if c[:2] == key]
        if not code or len(code) != len(mine) and len(set(code)) > 1:
            continue
        for n, c in enumerate(mine):
            if code[n] if len(code) == len(mine) else code[0]:
                edits.append(c)
    sizes = set()
    for slot, k, name, vc, n, a, e in sorted(edits, key=lambda c: (-c[5], -c[4])):
        if k % 4 or k > 0x1000:
            continue
        e = _end(text, a - 1)
        args = _split(text[a:e])
        args[n] = base(name, k)
        text = text[:a] + ", ".join(args) + text[e:]
        sizes.add(k)
    return declare(text, sizes)


def base(name, k):
    """The second base, at offset k, of the object `name` points at. By reference: a pointer's conversion tests it for null."""
    return "(int)&(il2c_B&)*(il2c_D%d*)(%s)" % (k, name)


def declare(text, sizes):
    if not sizes:
        return text
    head = "" if "struct il2c_B " in text else "struct il2c_B { virtual void b(); };\n"
    for k in sorted(sizes):
        if "struct il2c_D%d " % k not in text:
            head += "struct il2c_A%d { virtual void a();%s };\nstruct il2c_D%d : il2c_A%d, il2c_B { };\n" % (
                k, " int pad[%d];" % (k // 4 - 1) if k > 4 else "", k, k)
    at = re.search(r"(?m)^(?!#)", text).start()
    return text[:at] + head + text[at:]
