"""COFF object reader: sections with their relocations, function symbols (used by chk.py and tsweep.bdiff); `Object`
also reads AMD64 objects and says where a relocation points (neartriage)."""
import struct

REL_SIZES = {0x06: 4, 0x07: 4, 0x14: 4, 0x0A: 2, 0x0B: 4}


def parse_coff(path, sizes=False):
    """sections [{name, data, relocs[(off, symidx, type)], comdat}], symbols {name: (secidx0, value)}.

    sizes=True: symbols are (secidx0, value, length), the length read from the function aux record
    (0 when the object has none; cl writes it under /Z7)."""
    b = open(path, "rb").read()
    mach, nsec, _ts, symoff, nsym, opt, _ch = struct.unpack_from("<HHIIIHH", b, 0)
    strtab = symoff + nsym * 18

    def name8(raw):
        if raw[:4] == b"\0\0\0\0":
            o = strtab + struct.unpack_from("<I", raw, 4)[0]
            return b[o:b.index(b"\0", o)].decode("latin-1")
        return raw.rstrip(b"\0").decode("latin-1")

    secs = []
    for i in range(nsec):
        h = 20 + opt + i * 40
        nm = b[h:h + 8]
        _vs, _va, size, rawp, relp, _lp, nrel, _nl, ch = struct.unpack_from("<IIIIIIHHI", b, h + 8)
        if nm.startswith(b"/"):
            o = strtab + int(nm[1:].rstrip(b"\0"))
            nm_s = b[o:b.index(b"\0", o)].decode("latin-1")
        else:
            nm_s = nm.rstrip(b"\0").decode("latin-1")
        data = b[rawp:rawp + size] if rawp else b""
        rel = [struct.unpack_from("<IIH", b, relp + k * 10) for k in range(nrel)]
        secs.append(dict(name=nm_s, data=data, relocs=rel, code=bool(ch & 0x20)))
    syms, idx2name, i = {}, {}, 0
    while i < nsym:
        o = symoff + i * 18
        raw = b[o:o + 8]
        val, sec, typ, cls, naux = struct.unpack_from("<IhHBB", b, o + 8)
        nm = name8(raw)
        idx2name[i] = nm
        if sec > 0 and cls in (2, 3) and (typ & 0x20) and secs[sec - 1]["code"]:   # function symbols
            if sizes:
                sz = struct.unpack_from("<I", b, o + 18 + 4)[0] if naux >= 1 else 0   # aux: TagIndex, TotalSize
                syms.setdefault(nm, (sec - 1, val, sz))
            else:
                syms.setdefault(nm, (sec - 1, val))
        i += 1 + naux
    return secs, syms, idx2name


# relocation field sizes and the types that are relative to the next instruction, per machine
MACHINES = {0x14c: "x86", 0x8664: "x64"}
_SIZES = {0x14c: REL_SIZES, 0x8664: {1: 8, 0xA: 2, 0xB: 4, 0xC: 1, **{t: 4 for t in range(2, 10)}}}
FUNCLET = ("$", "__ehhandler$", "__unwindfunclet$", "__catch$", "__tryend$", "?dtor$", "?catch$", "?fin$", "?filt$",
           "?unwind$", "?catchall$")


def is_object(path):
    """An x86 or AMD64 COFF object, or one of cl's anonymous objects (/GL, /bigobj), by its first bytes."""
    with open(path, "rb") as f:
        h = f.read(20)
    if len(h) < 20:
        return False
    mach, nsec, _ts, symoff, nsym, opt, _ch = struct.unpack("<HHIIIHH", h)
    return mach in MACHINES and opt == 0 and nsec > 0 or (mach, nsec) == (0, 0xffff)


class Object:
    """An x86 or AMD64 object: `arch`, `sections` (parse_coff's), `functions` [(name, section index, offset, size)]
    without EH funclets, `target(section, relocation)`, `cold(name)` (a function's cold parts)."""

    def __init__(self, path):
        with open(path, "rb") as f:
            b = f.read()
        mach, nsec, _ts, symoff, nsym, _opt, _ch = struct.unpack_from("<HHIIIHH", b, 0)
        if (mach, nsec) == (0, 0xffff):
            raise ValueError("%s: a /GL or /bigobj object is not supported (compile without them)" % path)
        if mach not in MACHINES:
            raise ValueError("%s: machine 0x%x is neither x86 nor x64" % (path, mach))
        self.arch, self.sizes = MACHINES[mach], _SIZES[mach]
        self.sections, _syms, self.names = parse_coff(path)
        self.where = {}                         # symbol index -> (section index or None, value)
        self.owner = {}                         # COMDAT section -> the section it is associated with
        starts, i = [], 0
        while i < nsym:
            val, sec, typ, cls, naux = struct.unpack_from("<IhHBB", b, symoff + i * 18 + 8)
            self.where[i] = (sec - 1 if sec > 0 else None, val)
            if sec > 0 and cls in (2, 3) and typ & 0x20 and self.sections[sec - 1]["code"]:
                starts.append((sec - 1, val, self.names[i]))
            if sec > 0 and cls == 3 and naux and val == 0 and not typ and b[symoff + (i + 1) * 18 + 14] == 5:
                self.owner[sec - 1] = struct.unpack_from("<H", b, symoff + (i + 1) * 18 + 12)[0] - 1
            i += 1 + naux
        self.starts = starts
        self.functions = []
        for si, off, name in starts:
            end = min([o for s, o, _n in starts if s == si and o > off] or [len(self.sections[si]["data"])])
            if not name.startswith(FUNCLET):
                self.functions.append((name, si, off, end - off))

    def target(self, si, reloc):
        """(section index or None, offset) the relocation (offset, symbol index, type) of section si refers to."""
        off, sym, typ = reloc
        n = self.sizes.get(typ, 4)
        add = int.from_bytes(self.sections[si]["data"][off:off + n], "little", signed=True)
        sec, val = self.where.get(sym, (None, 0))
        return sec, val + add

    def refs(self, si, lo, hi):
        """[(section index, offset)] of the code in other sections that sections[si][lo:hi] refers to without naming a
        function: jumps and jump table entries across a split function's parts."""
        fn = {(s, o) for s, o, _n in self.starts}
        out = []
        for r in self.sections[si]["relocs"]:
            if lo <= r[0] < hi:
                s, o = self.target(si, r)
                if s is not None and s != si and self.sections[s]["code"] and (s, o) not in fn:
                    out.append((s, o))
        return out

    def cold(self, name):
        """([(section index, start, end)], [warning]) of the function's code outside its own section: the cold part of
        a profile-split function. cl puts it into a section `.text$zy`, a COMDAT associated with the function's own
        (/Gy), without a symbol: only the jumps (and jump table entries) between the parts lead there. Without /Gy the
        functions of an object share one: a part then goes from the first place its function reaches to the next
        function's, and is left out with a warning when the functions' places are mixed."""
        def of(fsec, off, size):
            """{section: offsets reached} from one function, through its cold parts"""
            got, todo = {}, self.refs(fsec, off, off + size)
            while todo:
                s, o = todo.pop()
                if s == fsec or self.sections[s]["name"].startswith(".text$x") or any(fs == s for fs, _o, _n in self.starts):
                    continue                    # a funclet, or another function's own code
                new = s not in got
                got.setdefault(s, set()).add(o)
                if new and self.owner.get(s) == fsec:       # all of it is this function's
                    todo += self.refs(s, 0, len(self.sections[s]["data"]))
            return got
        _n, si, off, size = next(f for f in self.functions if f[0] == name)
        out, warn, others = [], [], None
        for s, at in sorted(of(si, off, size).items()):
            end = len(self.sections[s]["data"])
            if self.owner.get(s) == si:
                out.append((s, 0, end))
                continue
            if others is None:
                others = [of(*f[1:]) for f in self.functions if f[0] != name]
            rest = [g[s] for g in others if s in g]
            lo, hi = min(at), min([min(g) for g in rest if min(g) > min(at)] or [end])
            if any(max(g) > lo and min(g) < lo for g in rest) or max(at) >= hi:
                warn.append("the cold part of %s in section %d (%s) is mixed with other functions' and not read"
                            % (name, s + 1, self.sections[s]["name"]))
            else:
                out.append((s, 0 if not any(min(g) < lo for g in rest) else lo, hi))
        for s, o in self.owner.items():
            if o == si and self.sections[s]["code"] and s not in [x[0] for x in out] and self.sections[s]["data"] and \
                    not self.sections[s]["name"].startswith(".text$x"):
                warn.append("section %d (%s, %d bytes) belongs to %s and nothing jumps there: not read"
                            % (s + 1, self.sections[s]["name"], len(self.sections[s]["data"]), name))
        return out, warn
