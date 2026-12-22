"""A PE image as it lies in memory, without paying for its empty parts.

pefile's get_memory_mapped_image() writes out every section at its full size and pads in steps: a 2.4 MB game with 144 MB of
uninitialised data took 565 MB on the way to a 146 MB string of zeros. mapped(pe) has the same bytes at the same offsets in an
anonymous memory mapping: pages nobody wrote to or reads take no memory. It can be sliced (-> bytes), indexed (-> int),
searched, unpacked from and pickled as the old value could; it is not hashable and has no str methods (use bytes(x[a:b])).
"""
import mmap


class Mapped(mmap.mmap):
    parts = ()

    def __reduce__(self):
        return _build, (len(self), self.parts)


def _build(size, parts):
    m = Mapped(-1, max(size, 1))
    for at, raw in parts:
        m[at:at + len(raw)] = raw
    m.parts = parts
    return m


def mapped(pe, limit=0x10000000):
    """What pe.get_memory_mapped_image() returns (the same sections left out, a later section over an earlier one), as a
    Mapped."""
    parts, end, size = [(0, bytes(pe.header))], len(pe.header), len(pe.__data__)
    for s in pe.sections:
        if s.Misc_VirtualSize == 0 and s.SizeOfRawData == 0:
            continue
        raw, off = s.SizeOfRawData, pe.adjust_PointerToRawData(s.PointerToRawData)
        at = pe.adjust_SectionAlignment(s.VirtualAddress, pe.OPTIONAL_HEADER.SectionAlignment, pe.OPTIONAL_HEADER.FileAlignment)
        if raw + off > size or at >= limit:
            continue
        if at < end:
            parts = [(a, b[:max(at - a, 0)]) for a, b in parts]
        d = bytes(s.get_data())
        parts.append((at, d))
        end = at + len(d)
    return _build(end, tuple(x for x in parts if x[1]))
