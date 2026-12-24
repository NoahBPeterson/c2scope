# rettype.py (neartriage's `return type:` note) on hand-written bytes: what a caller does with eax after the call, and
# the write of eax only a return can be for.
import capstone as _cs, struct as _st, sys as _sys
_sys.path.insert(0, os.path.join(HERE, "tools"))
import rettype as _rt

check("rettype: void or a value, from the decorated name; constructors, floats and classes by value are not judged",
      [_rt.declared(n) for n in ("?walk@NavData@@QAEPAHPAH0H@Z", "?walk@NavData@@QAEXPAH0H@Z", "?f@@YAXXZ", "?f@@YAHH@Z",
                                 "??0A@@QAE@XZ", "?f@@YAMXZ", "?f@A@@SGHXZ", "?f@A@@QBE?AUB@@XZ", "_f", None)],
      ["value", "void", "void", "value", None, None, "value", None, None, None])


def _image(callee, *callers):
    """An Image over bytes: the callee at 0x1000, each caller (hex, CC CC CC CC CC = `call callee`) 0x40 further on."""
    im = _rt.Image.__new__(_rt.Image)
    im.base, im.md = 0x1000, _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    im.md.detail = True
    mem = bytearray(b"\xcc" * 0x400)
    b = bytes.fromhex(callee)
    mem[:len(b)] = b
    for k, c in enumerate(callers):
        at, c = 0x40 * (k + 1), bytes.fromhex(c)
        q = c.index(b"\xcc" * 5)
        mem[at:at + len(c)] = c[:q] + b"\xe8" + _st.pack("<i", -(at + q + 5)) + c[q + 5:]
    im.mem, im.code = bytes(mem), [(0, len(mem))]
    return im, len(b)


_CALL, _INT, _VOID = "cc cc cc cc cc", "?f@@YAHH@Z", "?f@@YAXH@Z"
_DROP, _READ, _HAND = _CALL + "33 c0 c3", _CALL + "85 c0 74 01 90 c3", _CALL + "5e c3"
_LEFT = "8b 54 18 48 03 c3 89 51 50 c3"       # mov edx, [eax+ebx+48h]; add eax, ebx; mov [ecx+50h], edx; ret
_SET = "8b c6 5e c3"                          # mov eax, esi; pop esi; ret


def _h(callee, callers, name):
    im, n = _image(callee, *callers)
    return (_rt.hint(im, 0x1000, n, name) or "-")[13:35].strip()


check("rettype: no caller reads eax: perhaps void; not when one reads it, when all hand it on, or without a caller",
      [_h(_LEFT, c, _INT) for c in ([_DROP], [_DROP, _HAND], [_DROP, _READ], [_HAND], [])],
      ["the draft returns a va", "the draft returns a va", "", "", ""])
check("rettype: a write of eax nothing reads is a returned value, whoever drops it; a folded address's leftover add is not",
      (_h(_SET, [_DROP], _INT), _h("33 c0 c3", [_DROP], _INT), _h(_SET, [], _VOID), _h(_LEFT, [], _VOID)),
      ("", "", "the draft is void, but", ""))
check("rettype: a void draft whose caller reads eax", _h(_LEFT, [_READ, _DROP], _VOID), "the draft is void, but")
