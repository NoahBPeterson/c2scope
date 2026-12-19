#!/usr/bin/env python3
"""Feed IL into c2's back end: replace functions' tuple streams at Lower's entry (docs/c2/c2feed.md).

usage: c2feed.py dump SRC [--func NAME] [-o FIL] [-- cl args]       the streams at Lower's entry as FIL text
       c2feed.py feed SRC --fil FIL [--func NAME] [--copy ext,region] [--keep DIR] [-- cl args]
                                                                  compile SRC, the IL of FIL's functions replaced
       c2feed.py roundtrip SRC [--func NAME] [--copy ..] [--keep DIR] [-- cl args]
                                                                  dump, feed the dump back, compare the listings

A FIL file has one section per function: `func <decorated name>` and then its lines (tools/c2trace.py, feed.c
comment). SRC supplies everything a section refers to by symbol number: the function's own symbols, labels and
pragmas as SRC compiles them. Fed code is never a match: it is c2's output for IL no source was shown to produce.
"""
import argparse, collections, difflib, os, re, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace


def compile_with(src, cl, feed_text=None, keep=None):
    """-> (rc, listing, log, dir, cl output) for one traced compile, IL replaced when feed_text is given."""
    d = keep or tempfile.mkdtemp(prefix="c2feed_")
    os.makedirs(d, exist_ok=True)
    old = os.environ.pop("C2FEED", None)
    try:
        if feed_text is not None:
            ff = os.path.join(d, "feed.txt")
            open(ff, "w").write(feed_text)
            os.environ["C2FEED"] = ff
        _img, _hooks, rc, out, log = c2trace.run_trace(src, [], cl, keep=d, quiet=True, func=False)
    finally:
        os.environ.pop("C2FEED", None)
        if old is not None:
            os.environ["C2FEED"] = old
    stem = os.path.splitext(os.path.basename(src))[0]
    asm = os.path.join(d, stem + ".asm")
    return rc, (open(asm, errors="replace").read() if os.path.exists(asm) else ""), log, d, out


def listings(asm):
    """{decorated name: listing lines PROC .. ENDP}."""
    return {m.group(1): m.group(0) for m in re.finditer(r"(?ms)^(\S+)\s+PROC\b.*?^\1\s+ENDP", asm)}


def parse_dump(log):
    """{name: [FIL lines]} from a dump compile's log."""
    out, cur = {}, None
    for l in log.splitlines():
        if not l.startswith("# F "):
            continue
        l = l[4:]
        if l.startswith("func "):
            cur = l[5:].strip()
            out[cur] = []
        elif cur is not None:
            out[cur].append(l)
    return out


def dump(src, cl, func="*", keep=None):
    rc, asm, log, d, out = compile_with(src, cl, "mode dump\nfunc %s\n" % func, keep)
    fils = parse_dump(log)
    if not fils:
        sys.exit("c2feed: no dump (rc %s): %s" % (rc, (out or "")[-400:]))
    return fils, asm


def body(lines):
    return [l for l in lines if l.split() and l.split()[0] in ("L", "P", "I", "R", "C", "D", "N", "W", "V")]


LEAF = re.compile(r"(?<![\w.])(\d+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)")


def strip_leaf_fields(text, what):
    """Zero hidden leaf fields: w0c, w10 (words +0xc / +0x10), fl (lflags 0x40 0x80 and every byte above +0x14)."""
    def one(m):
        k, op, ty, w0c, w10, f14 = m.groups()
        if "w0c" in what: w0c = "0"
        if "w10" in what: w10 = "0"
        if "fl" in what: f14 = "%x" % (int(f14, 16) & 0x3f)
        return ".".join((k, op, ty, w0c, w10, f14))
    return LEAF.sub(one, text)


def strip(lines, what):
    """FIL lines with the hidden fields in `what` dropped (round-trip ablation)."""
    out, refs, brs = [], {}, []
    import collections
    sets = collections.Counter(re.findall(r"\b12\.[0-9a-f]+\.8000\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([0-9a-f]+)", "\n".join(lines)))
    mems = collections.Counter(re.findall(r"\b6\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([0-9a-f]+)\.", "\n".join(lines)))
    univ = int((sets or mems or collections.Counter({"1": 1})).most_common(1)[0][0], 16)   # pasall: the calls' set, else the commonest
    for l in lines:
        t = l.split()
        if t[0] == "I":
            head, _, ops = l.partition(" |")
            h = head.split()
            if "iw" in what:                    # instruction words +0xc, +0x1c, +0x20
                h[7] = h[9] = h[10] = "0"
            if "ifl" in what:
                h[5] = "%x" % (int(h[5], 16) & 0x09)
            if {"mem", "pas", "align", "pasall"} & set(what):   # memory leaves: PAS index and alignment
                def mem(m):
                    pas, al = m.group(2), m.group(3)
                    if {"mem", "pas"} & set(what): pas = "0"
                    if "pasall" in what: pas = "%x" % univ
                    if {"mem", "align"} & set(what): al = "0"
                    return m.group(1) + pas + "." + al + "."
                ops = re.sub(r"(\b6\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.)([0-9a-f]+)\.([0-9a-f]+)\.",
                             mem, ops)
            l = " ".join(h) + " |" + strip_leaf_fields(ops, what)
            if int(h[2]) == 18:
                brs.append(int(h[1]))
        elif t[0] == "R" and "refs" in what:
            refs[t[1]] = t[2:]
            continue
        elif t[0] == "D" and "def" in what:
            continue
        out.append(l)
    if "refs" in what:                          # each label's refs in stream order
        out += ["R %s %s" % (n, " ".join(sorted(v, key=lambda x: brs.index(int(x)) if int(x) in brs else 0)))
                for n, v in refs.items()]
    return out


def code_bytes(listing):
    """The code bytes of a listing (names and offsets dropped): what SAME means."""
    return re.findall(r"(?m)^\s+[0-9a-f]{5}\t([0-9a-f ]+?)\t|^\t([0-9a-f ]+?)\t\t", listing or "")


def unsupported(lines):
    return next((l for l in lines if l.startswith("unsupported")), None)


def feed_text(fils, copy=()):
    t = "mode feed\n" + "".join(("copy %s\n" % c) if c != "nofg" else "nofg\n" for c in copy)
    for name, lines in fils.items():
        t += "func %s\n" % name + "".join(l + "\n" for l in body(lines))
    return t


def feed(src, cl, fils, copy=(), keep=None):
    rc, asm, log, d, out = compile_with(src, cl, feed_text(fils, copy), keep)
    notes, cur = {}, None
    for l in log.splitlines():
        if l.startswith("# c2feed func "):
            cur = l[len("# c2feed func "):].strip()
        elif l.startswith("# c2feed ") and cur:
            notes.setdefault(cur, []).append(l[len("# c2feed "):])
    return rc, asm, notes, out


def read_fil(path):
    fils, cur = {}, None
    for l in open(path):
        l = l.rstrip("\n")
        if l.startswith("func "):
            cur = l[5:].strip()
            fils[cur] = []
        elif cur is not None:
            fils[cur].append(l)
    return fils


def text_dump(src, cl, func="?"):
    """c2il's text dump at Lower's entry of every function (the dialect il2fil reads)."""
    import subprocess, c2build
    lower = os.environ.get("C2FEED_AT") or {"15.00": "?Lower@@YIXPAUtagFUNC@@@Z"}.get(c2build.name()[:5], "@Lower@4")
    env = dict(os.environ, C2_BUILD=c2build.name(), C2TRACE_ILVIEW="1")
    env.pop("C2FEED", None)
    r = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2trace.py"), "il", src,
                        "--func", func, "--at", lower, "--"] + cl, capture_output=True, text=True, env=env)
    return r.stdout


def textrt(a, cl, copy):
    """MSVC's own IL text at Lower -> il2fil -> fed: what the text dialect loses (skeleton: the same source)."""
    import il2fil, c2build
    build = c2build.name()[:5]
    k0 = os.path.join(a.keep, "dump") if a.keep else None
    k1 = os.path.join(a.keep, "feed") if a.keep else None
    fils, asm0 = dump(a.src, cl, a.func, k0)
    fns = il2fil.functions(text_dump(a.src, cl, "?" if a.func == "*" else a.func))
    ops = il2fil.opnames(build)
    fed, why = {}, {}
    for n, v in fils.items():
        if unsupported(v) or n not in fns:
            why[n] = "UNSUPPORTED" if unsupported(v) else "NO TEXT"; continue
        sk = il2fil.Skel(v)
        dd = None
        if "skeldefs" in copy:
            inv = {"h%d" % h: nm for nm, h in sk.syms.items()}
            dd = {inv["h%d" % h]: d >= 0 for h, d in sk.defs.items() if "h%d" % h in inv}
        try:
            gen, _c = il2fil.convert(fns[n], sk, build, ops, None, dd)
            fed[n] = gen
        except Exception as e:
            why[n] = "CONVERT (%s)" % e
    rc, asm1, notes, out = feed(a.src, cl, fed, sorted(set([c for c in copy if c != "skeldefs"] + ["ext"])), k1)
    l0, l1 = listings(asm0), listings(asm1)
    tally = collections.Counter()
    for n in fils:
        if n in why:
            res = why[n]
        elif not any(x.startswith("fed ") for x in notes.get(n, [])):
            res = "NOT FED (%s)" % "; ".join(notes.get(n, ["not reached"]))
        elif n not in l1:
            res = "NO LISTING"
        else:
            res = "SAME" if l0.get(n) == l1[n] else "BYTES" if code_bytes(l0.get(n)) == code_bytes(l1[n]) else "DIFFERENT"
        tally[res.split()[0]] += 1
        print("%-12s %s" % (res.split()[0], n) + ("" if res.split()[0] in ("SAME", "BYTES", "DIFFERENT") else "  " + res))
        if res == "DIFFERENT" and a.diff:
            sys.stdout.writelines(difflib.unified_diff(l0[n].splitlines(True), l1[n].splitlines(True), "plain", "fed", n=1))
    print("textrt %s: %s of %d functions" % (os.path.basename(a.src), ", ".join("%s %d" % kv for kv in sorted(tally.items())), len(fils)))
    return 0


def main(argv):
    if "--" in argv:
        i = argv.index("--")
        argv, cl = argv[:i], argv[i + 1:]
    else:
        cl = []
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["dump", "feed", "roundtrip", "textrt"])
    ap.add_argument("src")
    ap.add_argument("--func", default="*")
    ap.add_argument("--fil")
    ap.add_argument("-o")
    ap.add_argument("--copy", default="")
    ap.add_argument("--keep")
    ap.add_argument("--strip", default="", help="roundtrip: drop hidden fields (w0c,w10,fl,iw,ifl,mem,refs,def)")
    ap.add_argument("--diff", action="store_true", help="roundtrip: print the listing diff of each DIFFERENT function")
    a = ap.parse_args(argv)
    cl = cl or ["/O2", "/TP"]
    copy = [c for c in a.copy.split(",") if c]
    if a.cmd == "dump":
        fils, _asm = dump(a.src, cl, a.func, a.keep)
        text = "".join("func %s\n" % n + "".join(l + "\n" for l in ls) for n, ls in fils.items())
        (open(a.o, "w").write(text) if a.o else sys.stdout.write(text))
        return 0
    if a.cmd == "feed":
        fils = read_fil(a.fil)
        if a.func != "*":
            fils = {n: v for n, v in fils.items() if n == a.func}
        rc, asm, notes, out = feed(a.src, cl, fils, copy, a.keep)
        ls = listings(asm)
        for n in fils:
            print("== %s: %s" % (n, "; ".join(notes.get(n, ["not reached"]))))
            print(ls.get(n, "(no listing)"))
        return 0
    if a.cmd == "textrt":
        return textrt(a, cl, copy)
    k0 = os.path.join(a.keep, "dump") if a.keep else None
    k1 = os.path.join(a.keep, "feed") if a.keep else None
    fils, asm0 = dump(a.src, cl, a.func, k0)
    what = [w for w in a.strip.split(",") if w]
    ok = {n: (strip(body(v), what) if what else v) for n, v in fils.items() if not unsupported(v)}
    rc, asm1, notes, out = feed(a.src, cl, ok, copy, k1)
    l0, l1 = listings(asm0), listings(asm1)
    tally = {}
    for n, v in fils.items():
        u = unsupported(v)
        if u:
            res = "UNSUPPORTED (%s)" % u[len("unsupported "):]
        elif not any(x.startswith("fed ") for x in notes.get(n, [])):
            res = "NOT FED (%s)" % "; ".join(notes.get(n, ["not reached"]))
        elif n not in l1:
            res = "NO LISTING"
        else:
            res = "SAME" if l0.get(n) == l1[n] else "BYTES" if code_bytes(l0.get(n)) == code_bytes(l1[n]) else "DIFFERENT"
        tally[res.split()[0]] = tally.get(res.split()[0], 0) + 1
        print("%-12s %s" % (res.split()[0], n) + ("" if res.split()[0] in ("SAME", "BYTES", "DIFFERENT") else "  " + res))
        if res == "DIFFERENT" and a.diff:
            sys.stdout.writelines(difflib.unified_diff(l0[n].splitlines(True), l1[n].splitlines(True), "plain", "fed", n=1))
    print("roundtrip %s: %s of %d functions" % (os.path.basename(a.src), ", ".join(
        "%s %d" % kv for kv in sorted(tally.items())), len(fils)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
