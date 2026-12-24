"""fpool.py: which floating-point constants of an image are cl's own copies of a literal, and which a variable of the source.

cl puts a literal (`x * 0.5f`) in a section of its own named after the value (__real@3f000000), and the linker keeps one of
them for the whole program: every function that uses 0.5f reads the same address. A second address with the same value is
a variable: `static const float kHalf = 0.5f` in a class, a member of a constant table, a constant bound to a reference.
The difference shows in the code around it. cl computes with literals (`x * 86400.0f * 1000.0f` is one multiplication under
/fp:fast) and moves their loads freely; it does neither with a variable's value.

named(img) -> the addresses of read-only floats and doubles that instructions read and that are not the literal's copy. For a
value read at several addresses the literal's is the one read far more often than any other (4 times the next); where none is
(FLT_MAX in Spore: 228 addresses, 29 reads at most) none is taken for it. An address read MANY times is a literal's copy in any case. The counts come from a scan of the image's code for
scalar SSE and x87 instructions with an absolute address, kept in memory for the process.
"""
import collections, re, struct

_F4 = re.compile(rb"(?:\xf3\x0f[\x10\x51\x58-\x5f]|(?<!\x66)\x0f[\x2e\x2f])[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....)|"
                 rb"(?:\xd9\x05|\xd8[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(....)", re.S)
_F8 = re.compile(rb"(?:\xf2\x0f[\x10\x51\x58-\x5f]|\x66\x0f[\x2e\x2f])[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....)|"
                 rb"(?:\xdd\x05|\xdc[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(....)", re.S)
_KEPT = {}
MORE = 4                                       # how many times the next address's reads make an address the literal's
MANY = 32                                      # read this often, it is a literal's copy too: one of a library linked in with its own


def pick(counts, value):
    """counts: {address: reads}; value(address) -> its bytes, or None where it is not read-only data. -> the addresses of
    variables."""
    by = collections.defaultdict(list)
    for a, k in counts.items():
        v = value(a)
        if v is not None:
            by[v].append((k, a))
    out = set()
    for v, at in by.items():
        at.sort(reverse=True)
        lit = len(at) == 1 or at[0][0] >= MORE * at[1][0]
        out.update(a for k, a in at[1 if lit else 0:] if k < MANY)
    return frozenset(out)


def named(img):
    pe = getattr(img, "pe", None)
    if pe is None:
        return frozenset()
    if id(pe) not in _KEPT:
        base = pe.OPTIONAL_HEADER.ImageBase
        secs = [(base + s.VirtualAddress, s.get_data(), s.Characteristics) for s in pe.sections]
        ro = [(lo, d) for lo, d, c in secs if not c & 0xA0000020]
        out = frozenset()
        for pat, n in ((_F4, 4), (_F8, 8)):
            counts = collections.Counter()
            for _lo, d, c in secs:
                if c & 0x20:
                    counts.update(struct.unpack("<I", m.group(1) or m.group(2))[0] for m in pat.finditer(d))

            def value(a):
                return next((d[a - lo:a - lo + n] for lo, d in ro if lo <= a <= lo + len(d) - n), None)
            out |= pick(counts, value)
        _KEPT[id(pe)] = (pe, out)                # (the image itself, so that its id is not another's later)
    return _KEPT[id(pe)][1]
