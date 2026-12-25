#!/usr/bin/env python3
"""Compile one source and score every function in it against the original, matched by exact mangled name.

usage: chk.py <bin> <src.cpp> [--flags "/O2 /MD /Gy"] [--show] [--keep]
  <bin>  the original in Bin/ (cl, c1, c1xx, c2, link, ...); its PDB index work/index/<file>.csv names every
         public function, so a function in our object scores against the original's function of the same decorated
         name. File-local statics have no public name: put `// @ 0x<va>` on the line above the definition. Functions
         bound neither way are listed as "unbound" (inline helpers, CRT overloads: fine).
Per function: "diff" is positional (byte i vs byte i, relocations masked on both sides, plus the size difference;
0 = MATCH) and "aligned" counts the bytes of instructions that differ once the two instruction lists are aligned
(difflib; branch targets compared by mnemonic only). Judge progress by "aligned". --show prints the aligned diff.
Exit 0 iff every bound function matches.
"""
import argparse, hashlib, os, re, shutil, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seqmatch
import capstone
from image import Image, ROOT
import ccache, msvc

DEFAULT_FLAGS = "/O1 /MD /Gy /TP /Zc:wchar_t-"   # cl.exe: util.obj matches under these (docs/codegen.md 1.1)
from coff import REL_SIZES, parse_coff   # the object reader lives in coff.py (shared with tsweep.bdiff)


def compile_obj(src, flags):
    tag = hashlib.md5((os.path.abspath(src) + flags).encode()).hexdigest()[:10]
    out = os.path.join(ROOT, "work", "chk", "%s_%s" % (os.path.basename(src).rsplit(".", 1)[0], tag))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    obj = out + ".obj"
    if os.path.exists(obj):
        os.remove(obj)
    args = ["/nologo", "/c", *flags.split(), "/Fo" + obj, "/FAsc", "/Fa" + out + ".asm", os.path.abspath(src)]
    k = ccache.key(src, args, [ccache.file_sha(str(msvc.tc("VC/Bin/c2.dll"))), "chk"])
    hit = ccache.get(k)
    if hit:
        for name, dst in (("obj", obj), ("asm", out + ".asm")):
            shutil.copy(os.path.join(hit, name), dst)
        rc, text = ccache.meta(hit)["rc"], ccache.meta(hit)["out"]
    else:
        rc, text = msvc.run("cl", args, capture=True)
        if not rc and os.path.exists(obj):
            ccache.put(k, {"obj": obj, "asm": out + ".asm"}, {"rc": rc, "out": text})
    if rc or not os.path.exists(obj):
        sys.exit("COMPILE FAIL\n" + text[-3000:])
    return obj, text


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)


def tokens(data, mask):
    out, pos = [], 0
    mdata = bytes(0 if k in mask else x for k, x in enumerate(data))
    while pos < len(data):
        # instruction lengths come from the masked bytes: masking an operand never changes a real instruction's
        # length, and a masked jump table then splits the same way on both sides (it is data, decoded as zeros)
        i = next(MD.disasm(mdata[pos:pos + 16], pos, 1), None)
        n = i.size if i is not None else 1
        u = next(MD.disasm(bytes(data[pos:pos + 16]), pos, 1), None)
        if u is not None and u.size == n:
            i = u                      # the listing text shows the real operands
        masked = mdata[pos:pos + n]
        if i is not None and (i.mnemonic.startswith("j") or i.mnemonic in ("call", "loop")) and (
                i.bytes[0] in (0xe8, 0xe9, 0xeb, 0x0f) or 0x70 <= i.bytes[0] <= 0x7f or i.bytes[0] in (0xe0, 0xe1, 0xe2, 0xe3)):
            key = i.mnemonic           # relative targets move with any shift (and ours are relocations); indirect
                                       # calls/jmps through memory keep their (masked) bytes
        else:
            key = masked.hex()
        txt = ("%s %s" % (i.mnemonic, i.op_str)) if i is not None else "db %02x" % data[pos]
        out.append((key, n, txt))
        pos += n
    return out


def align(theirs, omask, mine, rmask):
    a, b = tokens(theirs, omask), tokens(mine, rmask)
    sm = seqmatch.SequenceMatcher(None, [t[0] for t in a], [t[0] for t in b], autojunk=False)
    d, ops = 0, []
    for t, i1, i2, j1, j2 in sm.get_opcodes():
        if t != "equal":
            d += max(sum(x[1] for x in a[i1:i2]), sum(x[1] for x in b[j1:j2]))
            ops.append((t, a[i1:i2], b[j1:j2]))
    return d, ops, len(a), len(b)


def markers(src):
    """{identifier: va} from `// @ 0x<va>` comments: the marker binds the next function definition after it
    (the identifier before the first '(' of the following code). Needed for file-local statics, which have no
    public name in the PDB; also overrides name binding where two modules define the same name."""
    out, pending = {}, None
    for line in open(src, encoding="latin-1"):
        m = re.match(r"\s*//\s*@\s*0x([0-9a-fA-F]+)(?:\s+([A-Za-z_?@$][^\s]*))?", line)
        if m:
            if m.group(2):            # explicit: `// @ 0x<va> name` binds a function by identifier or by its full
                out[m.group(2)] = int(m.group(1), 16)   # decorated name (??__E dynamic initializers, CRT inlines)
            else:
                pending = int(m.group(1), 16)
            continue
        if pending is not None:
            code = re.sub(r"__declspec\s*\([^)]*\)", " ", line.split("//", 1)[0])   # not an identifier
            m = re.search(r"([A-Za-z_~][\w:~]*)\s*\(", code)
            if m and not code.strip().startswith(("#", "if", "while", "for", "return")):
                out[m.group(1).split("::")[-1]] = pending
                pending = None
    return out


def base_ident(name):
    """Undecorated identifier of a COFF symbol: ?name@... (C++), @name@N (fastcall), _name@N / _name (C)."""
    if name.startswith("??"):
        return None
    if name.startswith("?"):
        return name[1:].split("@", 1)[0]
    if name.startswith("@"):
        return name[1:].rsplit("@", 1)[0]
    if name.startswith("_"):
        return name[1:].split("@", 1)[0]
    return name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bin"); ap.add_argument("src")
    ap.add_argument("--flags", default=DEFAULT_FLAGS)
    ap.add_argument("--show", action="store_true")
    a = ap.parse_args()
    img = Image(a.bin)
    obj, _ = compile_obj(a.src, a.flags)
    secs, syms, idx2name = parse_coff(obj)
    starts = {}
    for si, off in syms.values():
        starts.setdefault(si, set()).add(off)
    marks = markers(a.src)
    bound = matched = 0
    for name, (si, off) in sorted(syms.items(), key=lambda x: x[1]):
        sec = secs[si]
        nxt = sorted(o for o in starts[si] if o > off)
        mine = sec["data"][off:nxt[0] if nxt else len(sec["data"])]
        rmask = {r[0] + k - off for r in sec["relocs"] for k in range(REL_SIZES.get(r[2], 4)) if off <= r[0] + k < off + len(mine)}
        va = marks.get(name, marks.get(base_ident(name) or ""))
        row = img.func(va) if va is not None else img.func(name)
        if va is not None and not row:
            print("%08x        no index row at the marker's address  %s" % (va, name))
            continue
        if not row:
            print("%-9s %5d  unbound  %s" % ("-", len(mine), name))
            continue
        bound += 1
        n0 = row["size"]
        theirs = img.read(row["va"], max(n0, len(mine)))[:n0]
        omask = img.paired_mask(row["va"], n0, mine, rmask)   # not reloc_mask alone: the checker trap
        n = min(n0, len(mine))
        pos = sum(1 for i in range(n) if i not in rmask and i not in omask and theirs[i] != mine[i]) + abs(len(mine) - n0)
        if pos == 0:
            matched += 1
            print("%08x %5d  MATCH  %s" % (row["va"], n0, name))
            continue
        d, ops, na, nb = align(theirs, omask, mine, rmask)
        print("%08x %5d  %4d diff  aligned %d  (ours %d bytes, %d vs %d insns)  %s"
              % (row["va"], n0, pos, d, len(mine), na, nb, name))
        if a.show:
            for t, x, y in ops:
                print("    %-7s orig: %s" % (t, " ; ".join(z[2] for z in x)))
                print("            ours: %s" % " ; ".join(z[2] for z in y))
    print("%d / %d bound functions MATCH  (flags %s)" % (matched, bound, a.flags))
    return 0 if bound and matched == bound else 1


if __name__ == "__main__":
    sys.exit(main())
