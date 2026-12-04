# w8_emit.base_relocs: a PE base relocation directory is read block by block (page RVA, block size, 16-bit entries),
# so `il2c_lift lift BINARY` spells a relocated operand as a named global. Until 2026-12-04 the table was read as
# flat (rva, type) dword pairs and found no fixup at all in a real image (Spore's SporeApp: 0 of 379,090).
import struct as _st
import types as _ty
import w8_emit as _w8


def _block(page, offs, typ=3, pad=False):
    ents = [(typ << 12) | o for o in offs] + ([0] if pad else [])
    return _st.pack("<II", page, 8 + 2 * len(ents)) + _st.pack("<%dH" % len(ents), *ents)


_raw = _block(0x1000, [0x017, 0x01D], pad=True) + _block(0x3000, [0xFFC, 0x004, 0x123]) \
    + _block(0x5000, [0x010], typ=0, pad=True)
_pe = _ty.SimpleNamespace(get_data=lambda rva, n: _raw[:n])
check("w8_emit.base_relocs: HIGHLOW fixups from every block, sorted; padding (type 0) and other types skipped",
      [hex(x) for x in _w8.base_relocs(_pe, 0, len(_raw), 0x400000)],
      ["0x401017", "0x40101d", "0x403004", "0x403123", "0x403ffc"])
check("w8_emit.base_relocs: a truncated block stops the walk instead of reading past the table",
      [hex(x) for x in _w8.base_relocs(_pe, 0, 20, 0x400000)], ["0x401017", "0x40101d"])
