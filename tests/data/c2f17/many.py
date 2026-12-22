"""Several files in one cl process against one by one (tests/probes/c2force17.py runs it with C2_BUILD=17.00-x86; argument:
the JSON file with the probe's rows): prints one JSON object of results."""
import collections
import json
import os
import random
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "tools"))
import c2force17 as c  # noqa: E402
import c2trace  # noqa: E402
import re  # noqa: E402


def parts(obj):
    """What a COFF object holds, without its time stamp and .debug$S (the object's own path): every section's name, bytes and
    relocations (symbols by name), and every symbol."""
    b = open(obj, "rb").read()
    nsec, _, st, ns, oh = struct.unpack_from("<HIIIH", b, 2)
    strs = st + 18 * ns

    def text(o):
        if b[o:o + 4] != b"\0\0\0\0":
            return b[o:o + 8].rstrip(b"\0")
        p = strs + struct.unpack_from("<I", b, o + 4)[0]
        return b[p:b.index(b"\0", p)]
    names = [text(20 + oh + 40 * k) for k in range(nsec)]
    syms, i = {}, 0
    while i < ns:
        o = st + 18 * i
        aux = b[o + 17]
        sec, = struct.unpack_from("<h", b, o + 12)
        skip = sec > 0 and names[sec - 1] == b".debug$S"
        syms[i] = (text(o), b[o + 8:o + 18]) + ((b[o + 18:o + 18 + 18 * aux],) if not skip else ())
        i += 1 + aux
    secs = []
    for k in range(nsec):
        h = 20 + oh + 40 * k
        size, ptr, rp = struct.unpack_from("<III", b, h + 16)
        nr, = struct.unpack_from("<H", b, h + 32)
        if names[k] != b".debug$S":
            rel = [struct.unpack_from("<IIH", b, rp + 10 * r) for r in range(nr)]
            secs.append((names[k], b[h + 36:h + 40], b[ptr:ptr + size] if ptr else size, [(a, syms[s][0], t) for a, s, t in rel]))
    return secs, list(syms.values())


def rows(log):
    """The log without its head (the hooks differ: a batch has those of all its files), heap addresses in order of appearance."""
    m = {}
    return [re.sub(r"(?<=\bl)[0-9a-f]{6,8}\b|\b[0-9a-f]{6,8}\b", lambda x: m.setdefault(x[0], "A%d" % len(m)), x)
            for x in log.splitlines() if x.strip() and not re.match(r"# c2trace base|# c2force (\w*point) ", x)]


def same(a, b):
    return bool(a[1] and b[1]) and parts(a[1]) == parts(b[1]) and rows(a[0]) == rows(b[0])


def main():
    tmp = tempfile.mkdtemp(prefix="c2f17m_")
    groups, names, out = collections.defaultdict(list), {}, {}
    for n, (src, fn, force, fl) in enumerate(json.load(open(sys.argv[1]))):
        cl, path = ["/nologo", "/GS-"] + (fl or "/O2").split(), os.path.join(HERE, src)
        if (src, fl) not in names:
            names[src, fl] = list(c.functions(c.compile17(path, cl, os.path.join(tmp, "n%d" % n), [])[1]))
        f = ([x for x in names[src, fl] if x == fn or x.lstrip("_") == fn] or [x for x in names[src, fl] if fn in x])[0]
        lines = [c.line_of(x, f) for x in force] + ["blocks " + f]
        if any(x.startswith("sswap ") for x in lines):
            lines = c.expand_sswaps(lines, path, cl, os.path.join(tmp, "e%d" % n), f)
        groups[tuple(cl)].append((path, lines))
    kinds, differ, runs, processes = set(), [], 0, 0
    for g, (cl, js) in enumerate(groups.items()):
        js += [(p, []) for p in sorted({p for p, _ in js})]                       # no line, a bad one, refused ones
        js.append((js[0][0], ["reg nofunc x esi", "reg", "order nofunc 0 1 < 2"]))
        one = [c.compile17(p, list(cl), os.path.join(tmp, "s%d_%d" % (g, k)), ls) for k, (p, ls) in enumerate(js)]
        for seed in (1, 2):                                                       # two orders
            order = list(range(len(js)))
            random.Random(seed).shuffle(order)
            took = [k for k in order if not c.BATCH_NOT & {x.split()[0] for x in js[k][1]}]
            n0 = c2trace.STATS["compiles"] + c2trace.STATS["cached"]
            res = c.compile_many([js[k] + (os.path.join(tmp, "b%d_%d_%d" % (g, seed, k)),) for k in order], list(cl), 2)
            processes += c2trace.STATS["compiles"] + c2trace.STATS["cached"] - n0 - (len(js) - len(took))
            for k, r in zip(order, res):
                runs += 1
                if k in took:
                    kinds |= {x.split()[0] for x in js[k][1]}
                if not same(one[k], r):
                    differ.append([os.path.basename(js[k][0]), js[k][1]])
    out.update(differ=differ, runs=runs, processes=processes, kinds=sorted(kinds))
    # a file that does not compile, in the middle: the others come back, it does not
    cl, js = list(next(iter(groups))), list(groups[next(iter(groups))])[:6]
    bad = os.path.join(tmp, "bad.cpp")
    open(bad, "w").write("int f( {\n")
    want = [c.compile17(p, cl, os.path.join(tmp, "w%d" % k), ls) for k, (p, ls) in enumerate(js)]
    r = c.compile_many([x + (os.path.join(tmp, "x%d" % k),) for k, x in enumerate(js[:3] + [(bad, js[0][1])] + js[3:])], cl)
    out["middle"] = [same(a, b) for a, b in zip(want, r[:3] + r[4:])] + [r[3][1], "error C" in r[3][0]]
    # the process killed before c2 ran (as when it dies): each file on its own
    r = c.compile_many([x + (os.path.join(tmp, "t%d" % k),) for k, x in enumerate(js)], cl, timeout=0.05)
    out["killed"] = [same(a, b) for a, b in zip(want, r)]
    try:
        c.compile_many([js[0] + (tmp,), js[1] + (tmp,)], cl)
        out["dirs"] = "taken"
    except ValueError:
        out["dirs"] = "refused"
    # c2trace.dll: a variable outside the sections that are reset is found
    db, root = c2trace.dll_builder()
    got = []
    for add in ("", "\n#pragma bss_seg()\nstatic int forgotten; int *c2t_f(void) { return &forgotten; }\n"
                "#pragma data_seg()\nint c2t_g(void) { static int late = 3; return late++; }\n"):
        src, obj = os.path.join(tmp, "d.c"), os.path.join(tmp, "d.obj")
        open(src, "w").write(c2trace.DLL_SRC + add)
        rc, said = c2trace.run_tool(["/nologo", "/O2", "/MT", "/c", "/W0", "/DC2T_NOSDK", src, "/Fo" + obj], trace=False,
                                    extra_env={"C2_BUILD": db} if db else None)
        got.append(said[-300:] if rc else sorted(re.sub(r"^[_?]+|@.*", "", n) for _, n in c2trace.check_statics(obj)))
    out["statics"] = got
    print("MANY " + json.dumps(out))


if __name__ == "__main__":
    main()
