# il2c_lift.rdata_floats: a float / double read from a read-only data section is the compiler's pooled constant
# of a literal (Scarface xb 000d84c0 `return m_Field1D8 * 1000.0f;`, `fmul dword [0x39e148]`), spelled as it.
import struct as _st
import types as _ty
import il2c_lift as _il

_sec = lambda va, n, ch: _ty.SimpleNamespace(VirtualAddress=va, Misc_VirtualSize=n, SizeOfRawData=n, Characteristics=ch)
_data = _st.pack("<f", 1000.0) + _st.pack("<d", 0.1) + _st.pack("<f", 2.0)
_img = _ty.SimpleNamespace(base=0x10000, data=_data, off=lambda va: va - 0x12000 if va < 0x13000 else va - 0x13000 + 12,
                           pe=_ty.SimpleNamespace(sections=[_sec(0x2000, 12, 0x40000040), _sec(0x3000, 4, 0xC0000040)]))
_src = ('extern "C" unsigned char g_00012000[];\nextern "C" unsigned char g_00012004[];\nextern "C" unsigned char g_00013000[];\n\n'
        'float f(float x) { return x * (float)(*(float*)g_00012000) + (float)(*(double*)g_00012004) + *(float*)g_00013000; }\n')
_out = _il.rdata_floats(_src, _img)
check("il2c_lift rdata_floats: read-only float / double become literals and lose their declarations; writable stays",
      ("(1000.0f)" in _out, "(0.1)" in _out, "*(float*)g_00013000" in _out, "g_00012000" in _out, "g_00013000[]" in _out),
      (True, True, True, False, True))
