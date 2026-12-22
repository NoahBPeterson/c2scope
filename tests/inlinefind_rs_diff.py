#!/usr/bin/env python3
"""The Rust engine of tools/inlinefind.py (tools/c2rs/crates/inlinefind) against the Python: the same expressions.
usage: inlinefind_rs_diff.py algebra [--seeds N] [--first N]     random constructor calls: judge.py's normal forms
       inlinefind_rs_diff.py image IMAGE LIST [--every N] [--jobs N]   the functions of an image: instructions, values
       inlinefind_rs_diff.py object OBJ ..                              the functions of objects, alone and spliced
       inlinefind_rs_diff.py fixtures OBJ ..                            both, on an image made of each object, and its index
       inlinefind_rs_diff.py cases                                      code once read wrongly: right now, and the same
       inlinefind_rs_diff.py opcodes x86|x64                            the decoders, on every common opcode
       inlinefind_rs_diff.py index IMAGE LIST                           the index: what is popped, counts, features"""
import argparse, json, os, random, struct, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import judge as J
BIN = os.path.join(ROOT, "tools", "c2rs", "target", "release", "c2scope")
KS = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 24, 31, 32, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0xff00, 0xffffff,
      0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff, 0xfffffff8, 0x12345678)
CCS = ("e", "ne", "l", "ge", "g", "le", "b", "ae", "a", "be", "s", "ns", "p", "np", "o", "no")


def program(r, n):
    """n random constructor calls; a call's operands are earlier results, the last ones preferred."""
    st = [["c", 0], ["c", 1], ["a", "init", "esp"], ["a", "init", "eax"], ["a", "init", "ecx"], ["a", "phi", "eax"], ["k", "0.5"]]
    e = lambda: r.randrange(len(st)) if r.random() < .4 else r.randrange(max(0, len(st) - 12), len(st))
    while len(st) < n:
        k, w = r.random(), r.choice((8, 8, 16))
        if k < .12:
            st.append(["c", r.choice(KS) if r.random() < .8 else r.getrandbits(32)])
        elif k < .16:
            st.append(r.choice((["a", "init", "e%sx" % r.choice("abcd")], ["slot", "init", 4 * r.randrange(-3, 6)], ["a", "ret", "x"],
                                ["a", "sym", "?f@@Y'\\\"A\u00e9"], ["k", "1.5"])))
        elif k < .24:
            st.append(["ld", r.choice((8, 16, 32, 32, 64)), e()])
        elif k < .36:
            st.append(["add", e(), e()])
        elif k < .40:
            st.append(["scale", e(), r.choice(KS)])
        elif k < .43:
            st.append(r.choice((["neg", e()], ["low", e(), r.randrange(1, 33)], ["narrow", e(), w])))
        elif k < .53:
            st.append(["cond", r.choice(CCS), e(), e()])
            if r.random() < .6:
                st.append(["op", "bool", [[len(st) - 1]]])
            elif r.random() < .5:
                st.append(["negate", len(st) - 1])
        elif k < .68:
            st.append(["op", r.choice(("zext", "sext", "trunc", "trunc")), [w, [e()]]])
        elif k < .74:
            st.append(["op", "merge", [w, r.choice(("lo", "lo", "lo", "hi")), [e()], [e()]]])
        elif k < .92:
            st.append(["op", r.choice(("and", "and", "or", "xor", "xor", "mul", "fadd", "fmul", "fsub")), [[e()] for _ in range(r.choice((2, 2, 2, 3)))]])
        else:
            st.append(["op", r.choice(("shl", "shr", "sar")), [[e()], [e()]]])
    return st


def python(steps):
    """The lines `c2scope inlinefind-dump algebra` prints, and the number of steps done (sizes are kept bounded)."""
    es, out = [], []
    size = lambda e: sum(size(x) for x in e if isinstance(x, tuple)) + 1
    for s in steps:
        k = s[0]
        x = lambda n: es[s[n]]
        e = (J.C(s[1]) if k == "c" else ("k", s[1]) if k == "k" else ("a", s[1], s[2]) if k == "a" else ("a", s[1], ("s", s[2])) if k == "slot"
             else ("ld", s[1], x(2)) if k == "ld" else J.add(x(1), x(2)) if k == "add" else J.scale(x(1), s[2]) if k == "scale"
             else J.neg(x(1)) if k == "neg" else J.low(x(1), s[2]) if k == "low" else J.narrow(x(1), s[2]) if k == "narrow"
             else J.canon_cond(s[1], x(2), x(3)) if k == "cond" else (J.negate(x(1)) if x(1)[0] == "cond" else x(1)) if k == "negate"
             else J.op(s[1], *(es[a[0]] if isinstance(a, list) else a for a in s[2])))
        if size(e) > 400:                                  # too large to go on with: the step becomes a constant
            s[:] = ["c", len(es)]
            e = J.C(len(es))
        p, q = J.shape(e), J.shape(es[-1] if es else e)
        try:
            o = (p > q) - (p < q)
        except TypeError:                                  # (no such pair of operands in real code)
            o = None
        out.append((json.dumps(e, separators=(",", ":")), repr(e), J.width(e), o))
        es.append(e)
    return out


def rust(*args):
    return subprocess.run([BIN, "inlinefind-dump"] + list(args), capture_output=True, text=True)


def algebra(first, seeds, n=400):
    """(expressions compared, [difference])"""
    done, bad = 0, []
    for seed in range(first, first + seeds):
        steps = program(random.Random(seed), n)
        want = python(steps)
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(steps, f)
            f.flush()
            r = rust("algebra", f.name)
        got = [x.split("\t") for x in r.stdout.splitlines()]
        if len(got) != len(want):
            bad.append("seed %d: %d lines, not %d %s" % (seed, len(got), len(want), r.stderr[:300]))
            continue
        for k, (w, g) in enumerate(zip(want, got)):
            done += 1
            if (w[0], w[1], str(w[2])) != tuple(g[:3]) or w[3] is not None and str(w[3]) != g[3]:
                bad.append("seed %d step %d %s:\n  python %s\n  rust   %s" % (seed, k, steps[k], w, g))
                break
    return done, bad


def floats(seed, n=20000):
    """[difference] of the texts of n random floats and n / 2 doubles, many with few digits."""
    r = random.Random(seed)
    b = b"".join(struct.pack("<f", r.choice((r.randrange(-4000, 4000) / 8, r.random(), 10.0 ** r.randrange(-30, 30) * r.random()))) if r.random() < .7
                 else r.getrandbits(32).to_bytes(4, "little") for _ in range(n))
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(b)
        f.flush()
        got = rust("floats", f.name).stdout.split()
    want = [repr(x) for x in struct.unpack("<%df" % n, b) + struct.unpack("<%dd" % (n // 2), b)]
    return ["float %s, not %s" % (g, w) for w, g in zip(want, got) if w != g] + ["%d texts of %d" % (len(got), len(want))] * (len(got) != len(want))


# --------------------------------------------------------------------------------------------- functions

def js(x):
    return json.dumps(x, separators=(",", ":"))


MODRM = (0x00, 0x05, 0x08, 0x18, 0x28, 0x38, 0x44, 0x4c, 0x64, 0x6c, 0x74, 0x7c, 0xc0, 0xc1, 0xc8, 0xd9, 0xe1, 0xe8, 0xf0, 0xf9)
TAILS = (bytes([0x64, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde]), b"\x24" + b"\xfe" + b"\xff" * 7)
# left out: prefixes, VEX / EVEX, arpl / movsxd without REX, and two-byte opcodes no compiler of ours writes
SKIP1 = {0x0f, 0x26, 0x2e, 0x36, 0x3e, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0xc4, 0xc5, 0xf0, 0xf2, 0xf3}
TWO = [*range(0x10, 0x18), 0x1f, *range(0x28, 0x30), *range(0x40, 0x77), 0x7e, 0x7f, *range(0x80, 0xa0), 0xa2, 0xa3, 0xa4, 0xa5, 0xab,
       0xac, 0xad, 0xaf, 0xb0, 0xb1, 0xb3, 0xb6, 0xb7, 0xba, 0xbb, 0xbe, 0xbf, *range(0xc0, 0xc7), *range(0xc8, 0xd0), 0xd4, 0xd6,
       0xdb, 0xe6, 0xeb, 0xef, 0xfa, 0xfe]


def opcodes(arch, quick=False):
    """(encodings compared, [difference]): the two decoders on every common opcode with some operands."""
    import codeflow as CF
    prefixes = (b"", b"\x66", b"\xf2", b"\xf3") + ((b"\x48", b"\x41", b"\x4c") if arch == "x64" else ())
    code, slot = bytearray(), 32
    for p in prefixes:
        for esc, ops in ((b"", [o for o in range(256) if o not in SKIP1 and not (arch == "x64" and 0x40 <= o < 0x50)]), (b"\x0f", TWO)):
            for o in ops:
                if p[:1] in (b"\xf2", b"\xf3", b"\x66") and (not esc and (0x70 <= o < 0x80 or 0xc2 <= o < 0xcc or o in (0x86, 0x87) or o >= 0xe0) or
                                                             esc and 0x80 <= o < 0x90):
                    continue                               # (prefixed branches, HLE: only in data read as code)
                for m in MODRM[len(p)::4] if quick else MODRM:
                    for t in TAILS[o & 1:][:1] if quick else TAILS:
                        code += (p + esc + bytes([o, m]) + t)[:16].ljust(slot, b"\x90")
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(code)
        f.flush()
        got = {x[0]: x for x in json.loads(rust("bytes", f.name, arch).stdout)}
    md, make = CF._capstone(arch), CF._capstone
    CF._capstone = lambda a: md
    bad = []
    try:
        for at in range(0, len(code), slot):
            i = CF.decode(bytes(code[at:at + slot]), at, arch).get(at)
            want = json.loads(js([at, i.size, i.mn, i.ops, None])) if i else None
            if want != got.get(at):
                bad.append("%s: python %s, rust %s" % (code[at:at + 12].hex(), want and want[1:4], got.get(at) and got[at][1:4]))
    finally:
        CF._capstone = make
    return len(code) // slot, bad


def ins_json(ins):
    """The instructions as the Rust prints them (a table that was not found or is empty: null)."""
    return js([[a, i.size, i.mn, i.ops, i.table or None] for a, i in sorted(ins.items())])


def slim_json(f):
    return js(dict(entry=f.entry, arch=f.arch, size=f.size, balanced=f.balanced, big=list(f.big.values()),
                   blocks=[[b, ev, v, t, p, x, f.last[b]] for b, (ev, v, t, p, x) in f.blocks.items()]))


def features_json(f):
    fs = [x for ev, v, t, _p, _s in f.blocks.values() for x in I.features(ev, v, t)]
    return "[" + ",".join(sorted(js(x) for x in fs)) + "]"


def analysed(CF, *args):
    """(Slim, None), (None, None) when it is not analysed, or (None, the exception's text)."""
    ins, entry, arch, img, pops, data, size = args
    try:
        a = CF.analyse(ins, entry, arch, img, pops, data)
    except Exception as e:                                 # the Python stops there: a difference to report
        return None, "%s: %s" % (type(e).__name__, e)
    return (CF.Slim(a, size) if a is not None else None), None


_W = {}


def _start(image, rows, path):
    import codeflow as CF
    global I
    import inlinefind as I
    _W.update(img=CF.Img(image), rows=rows, path=path, CF=CF)


def _pops(part):
    CF, out = _W["CF"], {}
    for va, size in part:
        r = {i.ops[0][1][1] if i.ops else 0 for i in CF.image_insns(_W["img"], va, size).values() if i.mn.startswith("ret")}
        if len(r) == 1:
            out[va] = r.pop()
    return out


def _compare(job):
    """[(va, what differs, Python's, Rust's)] of some lines of the Rust's output."""
    CF, (jobs, pop) = _W["CF"], job
    out = []
    with open(_W["path"], "rb") as f:
        for va, size, at in jobs:
            f.seek(at)
            got = f.readline().decode().rstrip("\n").split("\t")
            ins = CF.image_insns(_W["img"], va, size)
            s, err = analysed(CF, ins, va & 0xffffffff, _W["img"].arch, _W["img"], pop.get, None, size)
            want = [str(va), slim_json(s) if s else "-", features_json(s) if s else "-", ins_json(ins)]
            if err:
                out.append((va, "python stops", err, got[1][:200]))
                if want[3] != got[3]:
                    out.append((va, "instructions", want[3], got[3]))
                continue
            for name, w, g in zip(("instructions", "slim", "features"), (want[3], want[1], want[2]), (got[3], got[1], got[2])):
                if w != g:
                    out.append((va, name, w, g))
                    break
    return out


def image(path, functions, every, jobs):
    """(functions compared, [(va, what, Python's, Rust's)]) of each N-th function of the list."""
    import concurrent.futures as F
    import inlinefind as I
    import codeflow as CF
    img = CF.Img(path)
    rows = [(va & 0xffffffff, size) for va, size, _n in I.read_list(functions) if img.is_code(va & 0xffffffff)]
    with tempfile.NamedTemporaryFile(suffix=".txt") as f:
        r = subprocess.run([BIN, "inlinefind-dump", "image", path, functions, "--every", str(every), "--ins"], stdout=f, stderr=subprocess.PIPE)
        if r.returncode:
            raise SystemExit("inlinefind-dump: " + r.stderr.decode()[-500:])
        at, pos = [], 0
        with open(f.name, "rb") as g:
            for ln in g:
                at.append(pos)
                pos += len(ln)
        few = [(va, size, p) for (va, size), p in zip(rows[::every], at)]
        if len(at) != len(rows[::every]):
            raise SystemExit("%d lines for %d functions" % (len(at), len(rows[::every])))
        cut = lambda xs, n: [xs[k:k + n] for k in range(0, len(xs), n)]
        with F.ProcessPoolExecutor(jobs, initializer=_start, initargs=(path, rows, f.name)) as ex:
            pop = {}
            for p in ex.map(_pops, cut(rows, 400)):
                pop.update(p)
            bad = [x for b in ex.map(_compare, [(c, pop) for c in cut(few, 60)]) for x in b]
    return len(few), bad


def objects(paths):
    """(functions compared, [(name, what, Python's, Rust's)]) of the functions of some objects, alone and with the calls
    of the others' small functions replaced by their code (as inlinefind.make_lib does)."""
    import codeflow as CF
    global I
    import inlinefind as I
    done, bad = 0, []
    for path in paths:
        r = rust("object", path)
        if r.returncode:
            bad.append((path, "rust stops", "", r.stderr[-300:]))
            continue
        lines = [x.split("\t") for x in r.stdout.split("\n") if x]
        o = CF.Obj(path)
        code = {n: o.insns(n) for n in o.fns}
        pops = {}
        for n, ins in code.items():
            x = {i.ops[0][1][1] if i.ops else 0 for i in ins.values() if i.mn.startswith("ret")}
            if len(x) == 1:
                pops[n] = x.pop()
        if [json.loads(x[0]) for x in lines] != list(o.fns):
            bad.append((path, "functions", str(list(o.fns))[:300], str([x[0] for x in lines])[:300]))
            continue
        small = lambda n: n in code and o.fns[n][2] <= 300
        for (n, (_si, _off, size)), got in zip(o.fns.items(), lines):
            done += 1
            s, err = analysed(CF, code[n], 0, o.arch, None, pops.get, o.data, size)
            ins2, used = CF.splice(code.get, n, small)
            w, err2 = analysed(CF, ins2, 0, o.arch, None, pops.get, o.data, size)
            want = [js(n), ins_json(code[n]), slim_json(s) if s else "-", features_json(s) if s else "-",
                    slim_json(w) if w else "-", js(used)]
            if err or err2:
                bad.append((n, "python stops", err or err2, ""))
                continue
            for what, a, b in zip(("name", "instructions", "slim", "features", "spliced", "names"), want, got):
                if a != b:
                    bad.append((n, what, a, b))
                    break
    return done, bad


def index(path, functions):
    """The tables of the two indexes: [difference]."""
    import inlinefind as I
    with tempfile.TemporaryDirectory() as d:
        r = rust("index", path, functions, d)
        r2 = rust("index", path, functions, d)             # and read back from the file
        if r.returncode or r.stdout != r2.stdout:
            return ["the Rust index: " + (r.stderr[-300:] or "another one from its file")]
        got, work = json.loads(r.stdout), I.WORK
        I.WORK = d                                         # (not into work/inlinefind)
        try:
            ix = I.Index(path, functions, True)
        except Exception as e:
            return ["the Python index stops: %s: %s" % (type(e).__name__, e)]
        finally:
            I.WORK = work
    want = dict(pop=sorted([a, b] for a, b in ix.pop.items()), count=sorted(([x, n] for x, n in ix.count.items()), key=lambda x: js(x)))
    key = lambda x: js(x)
    bits = {js(x): ix.bits(*x) for x in ix.count}
    order = sorted(js(x) for x in ix.count)
    bad = []
    for name, a, b in (("pop", want["pop"], got["pop"]), ("count", js(want["count"]), js(sorted(got["count"], key=key))),
                       ("feat", js([[va, sorted(js(x) for x in fs)] for va, fs in sorted(ix.feat.items())]),
                        js([[va, sorted(js(x) for x in fs)] for va, fs in got["feat"]])),
                       ("bits", [bits[x] for x in order], got["bits"])):
        if a != b:
            bad.append("%s differ" % name)
    return bad


def make_image(path, out):
    """A PE image of an object's sections, linked by hand (no import library, no compile): .text, .rdata with an import
    table, 16 MB of .bss without bytes in the file. Writes OUT.exe and OUT.csv, the list of its functions."""
    import codeflow as CF
    o = CF.Obj(path)
    x64 = o.arch == "x64"
    base, secs = 0x140000000 if x64 else 0x400000, o.o.sections
    text, ro, at = bytearray(), bytearray(), {}
    for n, sc in enumerate(secs):
        if sc["code"] or sc["name"].startswith((".rdata", ".data", ".xdata")):
            b = text if sc["code"] else ro
            b.extend(b"\xcc" * (-len(b) % 16) if sc["code"] else bytes(-len(b) % 16))
            at[n] = (0x1000 if sc["code"] else None, len(b))
            b.extend(sc["data"])
    text.extend(b"\xcc" * (-len(text) % 16) + b"\xc2\x04\x00" + b"\xcc" * 13)   # where calls of undefined functions go
    stub, up = 0x1000 + len(text) - 16, lambda n: n + 0xfff & ~0xfff
    rdata = 0x1000 + up(len(text))
    at = {n: (r or rdata) + p for n, (r, p) in at.items()}
    word, imps = 8 if x64 else 4, sorted({n for n in o.o.names.values() if n.startswith("__imp_")}) + ["__imp_#ws2_32", "__imp__puts"]
    ro.extend(bytes(-len(ro) % 16))
    slots, names, hints = rdata + len(ro) + 64, bytearray(b"WS2_32.dll\0"), []
    text_at = slots + (len(imps) + 1) * word * 2
    for n in imps:
        hints.append((1 << (word * 8 - 1)) + 115 if n == "__imp_#ws2_32" else text_at + len(names))
        names += b"\0\0" + CF.import_name(n).encode() + b"\0"
    table = b"".join(h.to_bytes(word, "little") for h in hints) + bytes(word)
    ro.extend(struct.pack("<IIIII", slots + len(table), 0, 0, text_at, slots).ljust(64, b"\0") + table + table + names)
    imp = slots - 64
    bss = rdata + up(len(ro))
    undefined = {}

    def where(k):
        sec, val = o.o.where.get(k, (None, 0))
        n = o.o.names.get(k, "?")
        if sec in at:
            return at[sec] + val
        if n in imps:
            return slots + imps.index(n) * word
        return stub if ("@@Y" in n or "@@Q" in n) else undefined.setdefault(n, bss + 64 * len(undefined))
    for n, sc in enumerate(secs):
        b, first = (text, 0x1000) if sc["code"] else (ro, rdata)
        for off, k, typ in sc["relocs"] if n in at else ():
            p, s = at[n] + off, where(k)
            if typ == (1 if x64 else 6):
                size, v = word, base + s
            elif typ == (3 if x64 else 7):
                size, v = 4, s
            elif typ == 0x14 and not x64 or x64 and 4 <= typ <= 9:
                size, v = 4, s - p - 4 - (typ - 4 if x64 else 0)
            else:
                continue
            q = p - first
            b[q:q + size] = (int.from_bytes(b[q:q + size], "little") + v & (1 << size * 8) - 1).to_bytes(size, "little")
    write_image(out, x64, base, text, ro, bss, imp)
    with open(out + ".csv", "w") as f:
        f.write("address,size_bytes,name\n")
        for n, (si, off, size) in o.fns.items():
            if size:
                f.write('0x%x,%d,"%s"\n' % (base + at[si] + off, size, n.replace('"', '""')))
    return out + ".exe", out + ".csv"


def write_image(out, x64, base, text, ro, bss, imp):
    """OUT.exe: .text at 0x1000, .rdata behind it, .bss at RVA bss, the import table at RVA imp (0: none)."""
    rdata, file = 0x1000 + (len(text) + 0xfff & ~0xfff), lambda n: n + 0x1ff & ~0x1ff
    opt = struct.pack("<HBBIIIII", 0x20b if x64 else 0x10b, 8, 0, len(text), len(ro), 1 << 24, 0x1000, 0x1000)
    opt += (struct.pack("<Q", base) if x64 else struct.pack("<II", rdata, base)) + struct.pack("<II", 0x1000, 0x200)
    opt += struct.pack("<HHHHHHIIIIHH", 4, 0, 0, 0, 5, 2 if x64 else 0, 0, bss + (1 << 24), 0x400, 0, 3, 0)
    opt += struct.pack("<QQQQ" if x64 else "<IIII", 1 << 20, 4096, 1 << 20, 4096) + struct.pack("<II", 0, 16)
    opt += struct.pack("<IIII", 0, 0, imp, 40 if imp else 0) + bytes(14 * 8)
    head = b"MZ".ljust(0x3c, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    head += struct.pack("<HHIIIHH", 0x8664 if x64 else 0x14c, 3, 0, 0, 0, len(opt), 0x22 if x64 else 0x102) + opt
    row = lambda n, size, va, raw, p, ch: n.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", size, va, raw, p, 0, 0, 0, 0, ch)
    head += row(b".text", len(text), 0x1000, file(len(text)), 0x400, 0x60000020)
    head += row(b".rdata", len(ro), rdata, file(len(ro)), 0x400 + file(len(text)), 0x40000040)
    head += row(b".bss", 1 << 24, bss, 0, 0, 0xc0000080)
    with open(out + ".exe", "wb") as f:
        f.write(head.ljust(0x400, b"\0") + bytes(text).ljust(file(len(text)), b"\0") + bytes(ro).ljust(file(len(ro)), b"\0"))


# Code that an earlier version read wrongly, written by hand: {name: (machine, bytes, what must hold of its Slim)}.
S = lambda f: ("a", "init", ("s", f))
OUT0 = "b801000000c3" "33c0c3"                             # return 1; return 0
conds = lambda f: [b[2][1] for b in f.blocks.values() if b[2][0] == "cond"]
stores = lambda f: [(e[1], e[2]) for b in f.blocks.values() for e in b[0] if e[0] == "st"]
returned = lambda f: [b[2][1] for b in f.blocks.values() if b[2][0] == "ret"]
CASES = {
    # mov eax, [esp+4]; neg eax; je: the flags of 0 - eax
    "neg_jump": ("x86", "8b442404" "f7d8" "7406" + OUT0, lambda f: conds(f) == [J.canon_cond("e", J.C(0), S(4))]),
    # neg eax; setl al: 0 < eax
    "neg_set": ("x86", "8b442404" "f7d8" "0f9cc0" "c3", lambda f: returned(f)[0][5] == ("op", "bool", J.canon_cond("l", J.C(0), S(4)))),
    # mov eax, 7; repz ret
    "repz_ret": ("x64", "b807000000" "f3c3", lambda f: returned(f) == [J.C(7)]),
    # test ecx, ecx; fld [esp+4]; fld [esp+8]; fcomip st, st(1); fstp st(0); ja: of the floats, and the stack is empty
    "fcomip": ("x86", "85c9" "d9442404" "d9442408" "dff1" "ddd8" "7706" + OUT0,
               lambda f: conds(f) == [("cond", "g", "fcmp", S(8), S(4))] and all(b[2][2] is None for b in f.blocks.values() if b[2][0] == "ret")),
    "fucomip": ("x86", "85c9" "d9442404" "d9442408" "dfe9" "ddd8" "7706" + OUT0, lambda f: conds(f) == [("cond", "g", "fcmp", S(8), S(4))]),
    # mov esi, [esp+4]; mov edi, [esp+8]; movsd; movsd; lodsd; stosd; movsw; movsb: each a store of its own
    "elements": ("x86", "8b742404" "8b7c2408" "a5" "a5" "ad" "ab" "66a5" "a4" "c3",
                 lambda f: stores(f) == [(b, J.add(S(8), J.C(k))) for b, k in ((32, 0), (32, 4), (32, 8), (16, 12), (8, 14))]),
    # .. cmpsd; scasd; sete al: eax with the second dword of edi
    "compares": ("x86", "8b742404" "8b7c2408" "8b44240c" "a7" "af" "0f94c0" "c3",
                 lambda f: returned(f)[0][5] == ("op", "bool", J.canon_cond("e", S(12), ("ld", 32, J.add(S(8), J.C(4)))))),
    # comisd xmm0, [2.5]; seta al, and comiss with 0.75: the constants are read
    "comisd": ("x64", "660f2f05{2.5}" "0f97c0" "c3", lambda f: ("k", "2.5") in returned(f)[0][5][2]),
    "comiss": ("x64", "0f2f05{0.75}" "0f97c0" "c3", lambda f: ("k", "0.75") in returned(f)[0][5][2]),
    # xor eax, ecx; add eax, 5, sixty times: a chain through sums of one term has names ("big") for its parts
    "deep_sum": ("x86", "31c883c005" * 60 + "c3", lambda f: len(f.big) >= 2 and depth(returned(f)[0]) < 60),
}


def depth(e):
    return 1 + max([depth(x) for x in e if isinstance(x, tuple)] or [0])


def cases():
    """(functions compared, [difference]) of CASES: what the Python makes of each, and the Rust the same."""
    import codeflow as CF
    done, bad = 0, []
    with tempfile.TemporaryDirectory() as d:
        for arch, base in (("x86", 0x400000), ("x64", 0x140000000)):
            text, ro, rows = bytearray(), struct.pack("<df", 2.5, 0.75).ljust(16, b"\0"), []
            for n, (a, code, _ok) in CASES.items():
                if a == arch:
                    at = 0x1000 + len(text)
                    for k, off in (("{2.5}", 0), ("{0.75}", 8)):
                        p = code.find(k)
                        if p >= 0:
                            code = code.replace(k, struct.pack("<i", 0x2000 + off - (at + p // 2 + 4)).hex())
                    b = bytes.fromhex(code)
                    rows.append((n, base + at, len(b)))
                    text += b.ljust(-(-len(b) // 16) * 16 + 16, b"\xcc")
            out = os.path.join(d, arch)
            write_image(out, arch == "x64", base, text, ro, 0x3000, 0)
            with open(out + ".txt", "w") as f:
                f.write("".join("0x%x %d %s\n" % (va, size, n) for n, va, size in rows))
            k, b = image(out + ".exe", out + ".txt", 1, 1)
            done, bad = done + k, bad + b
            img = CF.Img(out + ".exe")
            for n, va, size in rows:
                s, err = analysed(CF, CF.image_insns(img, va, size), va & 0xffffffff, img.arch, img, None, None, size)
                try:
                    ok = s is not None and CASES[n][2](s)
                except Exception as e:
                    ok, err = False, repr(e)
                if not ok:
                    bad.append((n, "wrong", "%s %s" % (err or "", slim_json(s) if s else "not analysed"), ""))
    return done, bad


def fixtures(paths):
    """Everything on some objects of our own: their functions, and those of an image made of each."""
    done, bad = objects(paths)
    with tempfile.TemporaryDirectory() as d:
        for n, p in enumerate(paths):
            exe, lst = make_image(p, os.path.join(d, "f%d" % n))
            k, b = image(exe, lst, 1, 1)
            done, bad = done + k, bad + b + [("index", x, "", "") for x in index(exe, lst)]
    return done, bad


def first_difference(a, b, around=110):
    n = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    lo = max(0, n - around)
    return "    python ..%s\n    rust   ..%s" % (a[lo:n + around], b[lo:n + around])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="what", required=True)
    p = sub.add_parser("algebra")
    p.add_argument("--seeds", type=int, default=50)
    p.add_argument("--first", type=int, default=1)
    p = sub.add_parser("image")
    p.add_argument("image")
    p.add_argument("functions")
    p.add_argument("--every", type=int, default=1)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--show", type=int, default=8)
    p = sub.add_parser("object")
    p.add_argument("objects", nargs="+")
    p.add_argument("--show", type=int, default=8)
    p = sub.add_parser("fixtures")
    p.add_argument("objects", nargs="+")
    p.add_argument("--show", type=int, default=8)
    p = sub.add_parser("cases")
    p.add_argument("--show", type=int, default=20)
    p = sub.add_parser("opcodes")
    p.add_argument("arch", choices=("x86", "x64"))
    p.add_argument("--quick", action="store_true", help="an eighth of them")
    p.add_argument("--show", type=int, default=30)
    p = sub.add_parser("index")
    p.add_argument("image")
    p.add_argument("functions")
    a = ap.parse_args()
    if a.what == "algebra":
        done, bad = algebra(a.first, a.seeds)
        bad += [x for k in range(a.first, a.first + min(a.seeds, 20)) for x in floats(k)]
        print("%d expressions compared, %d differences" % (done, len(bad)))
        for b in bad[:5]:
            print(b[:3000])
        return 1 if bad else 0
    if a.what == "opcodes":
        done, bad = opcodes(a.arch, a.quick)
        print("%d encodings compared, %d differ" % (done, len(bad)))
        print("\n".join(bad[:a.show]), end="\n" if bad else "")
        return 1 if bad else 0
    if a.what == "index":
        bad = index(a.image, a.functions)
        print("; ".join(bad) or "the index tables are the same")
        return 1 if bad else 0
    done, bad = image(a.image, a.functions, a.every, a.jobs) if a.what == "image" else \
        cases() if a.what == "cases" else fixtures(a.objects) if a.what == "fixtures" else objects(a.objects)
    kinds = {}
    for x in bad:
        kinds[x[1]] = kinds.get(x[1], 0) + 1
    print("%d functions compared, %d the same%s" % (done, done - len({x[0] for x in bad}), "; " + str(kinds) if bad else ""))
    for va, what, w, g in bad[:a.show]:
        print("  %s %s\n%s" % ("%x" % va if isinstance(va, int) else va, what, first_difference(w, g)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
