#!/usr/bin/env python3
"""Round trip through c1xx: C++ -> IL at MscRVO -> writer -> C++ -> IL at MscRVO; are the two ILs the same?

    uv run tools/c1rt.py SRC [SRC..] [--func SUB] [--writer c1|il2c|identity] [--keep DIR]
                                   [--jobs 2] [--json OUT.jsonl] [-v] [-- <cl args>]

For each source file: one traced compile dumps the IL of every function at the first c2 hook after the reader
(15.00: ?MscRVOProcessFunc@@YIXPAUtagFUNC@@@Z). The writer turns each function's IL into a new body; all new
bodies go into one unit (each function keeps its signature and the rest of the file stays), which is compiled and
dumped the same way. A function whose new body does not compile is put back and reported `cl-error` (the unit is
recompiled without it, at most 3 times).

Writers:
  identity  the original body (a control: must give `same` for every function)
  il2c      tools/il2c.py's Emitter (one statement per tuple, every temp a local), as is
  c1        tools/c1w.py: c1xx's lowering run backwards (expressions folded by E1+E4, statements parsed by the
            exact inverse of c1xx's statement grammar); see docs/c2/c1_inverse.md.

Comparison (per function), after normalising only numbering: tuple addresses and line numbers dropped; temps tN,
symbols sN, user variables _x and labels renumbered by first appearance (separately per kind); OPENTRY/OPEXIT
operands and B lines dropped; an OPBLKSTART/OPBLKEND word (a scope address) is kept as 0 / nonzero.
  same          every I, L, C and scope-marker line equal
  same-tuples   I, L and C lines equal; scope markers differ
  diff          otherwise (the first differing line and difflib's ratio over the I lines are shown)
  unsupported   the writer refused (reason)
  cl-error      the written C++ did not compile

Wraps tools/c2trace.py il. Build 15.00 by default (C2_BUILD), local wine.
"""
import collections, concurrent.futures as cf, json, os, re, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import seqmatch
for _k, _v in (("C2_BUILD", "15.00"), ("MSVC_REMOTE", "0"), ("MSVC_ENSURE_WINE", "0")):
    os.environ.setdefault(_k, _v)
HOOK = "?MscRVOProcessFunc@@YIXPAUtagFUNC@@@Z"
FLAGS = ["/O2", "/MD", "/Gy", "/EHsc", "/TP"]


# ------------------------------------------------------------------------------------------------ dump and parse

def dump(src, cl, func="?"):
    """(raw text of c2trace il, cl output) for every function of src whose decorated name contains func."""
    env = dict(os.environ)
    env.setdefault("C2_BUILD", "15.00")
    env.setdefault("C2TRACE_ILVIEW", "1")       # narrow views as tA~tB (c1w reads them as tB)
    env.setdefault("MSVC_REMOTE", "0")
    env.setdefault("MSVC_ENSURE_WINE", "0")
    r = subprocess.run(["uv", "run", "tools/c2trace.py", "il", os.path.abspath(src), "--func", func, "--at", HOOK, "--"]
                       + cl, cwd=ROOT, env=env, capture_output=True, text=True)
    return r.stdout, r.stderr


def split_funcs(text):
    """{decorated name: [lines, stripped]} from a c2trace il dump at one hook (first dump of each name wins)."""
    out, cur = collections.OrderedDict(), None
    for line in text.splitlines():
        if line.startswith("== "):
            name = line.split()[-1]
            cur = None if name in out else out.setdefault(name, [])
            continue
        if cur is not None and re.match(r"^\s+[ILPBC] ", line):
            cur.append(line.strip())
    return out


def normalise(lines):
    """(all lines, tuple lines) of one function's IL with numbering factored out."""
    maps = collections.defaultdict(dict)

    def ren(kind, key):
        m = maps[kind]
        return m.setdefault(key, "%s%d" % (kind, len(m) + 1))

    def operands(s):
        s = re.sub(r"\bt(\d+)\b", lambda m: ren("T", m.group(0)), s)
        s = re.sub(r"(?<![\w?@$])s(\d+)(?=:)", lambda m: ren("S", m.group(0)), s)
        s = re.sub(r"(?<![\w?@$])_(\w+?)(?=[:+\]\s~]|$)", lambda m: ren("V", m.group(0)), s)
        return s

    full, tup = [], []
    for l in lines:
        f = l.split()
        if f[0] == "B":
            continue
        if f[0] == "L":
            x = "L " + ren("L", f[1])
            full.append(x); tup.append(x)
        elif f[0] == "C":
            x = "C %s %s %s" % (f[2], f[3], ren("L", f[4].lstrip("L")) if len(f) > 4 else "")
            full.append(x); tup.append(x)
        elif f[0] == "P":
            op = f[2]
            if op in ("OPBLKSTART", "OPBLKEND"):
                full.append("P %s %s" % (op, "0" if f[3] == "0" else "decl"))
            elif op in ("OPENTRY", "OPEXIT"):
                full.append("P " + op)
            else:
                full.append("P " + " ".join(f[2:]))
        elif f[0] == "I":
            op, flag = f[2], f[4] if len(f) > 4 else ""
            rest = l.split("|", 1)[1].strip() if "|" in l else ""
            body, _, notes = rest.partition(" ; ")
            notes = re.sub(r"=L([0-9a-f]+)\b", lambda m: "=" + ren("L", m.group(1)), notes)
            notes = re.sub(r"=(t\d+)\b", lambda m: "=" + ren("T", m.group(1)), notes)
            x = "I %s %s | %s%s" % (op, flag, operands(body), (" ; " + notes) if notes else "")
            full.append(x); tup.append(x)
    return full, tup


# ------------------------------------------------------------------------------------------------------ writers

def _il2c():
    import il2c
    return il2c


def find_def_ns(text, func):
    """A definition il2c.find_def misses: a function in a `namespace` block or a class defined inline, found by
    its undecorated name's last component(s) and its parameter count."""
    import helpersweep
    il2c = _il2c()
    f = il2c.parse_func(il2c.undname([func])[func]) if func.startswith("?") else None
    if not f:
        return None
    parts = f["name"].split("::")
    want = len(f["params"])

    def count(p):
        p = p.strip()
        return 0 if p in ("", "void") else len(il2c.split_top(p))
    cands = []
    for g in helpersweep.functions(text):
        gp = g[0].split("::")
        if gp[-1] != parts[-1] or count(g[1]) != want:
            continue
        if len(gp) > 1 and gp != parts[-len(gp):]:
            continue
        cands.append(g)
    return cands[0] if len(cands) == 1 else None


def write_body(writer, il_lines, text, func):
    """(prelude text, new body text incl. braces, (b, e, start)) for func, or raises il2c.Unsupported."""
    il2c = _il2c()
    try:
        fn = il2c.find_def(text, func)
    except SystemExit as e:
        fn = find_def_ns(text, func)
        if fn is None:
            raise il2c.Unsupported("definition not found (%s)" % str(e)[:60])
    name, params, b, e, d = fn
    start = il2c.line_start(text, d)
    if writer == "identity":
        return "", text[b:e], (b, e, start)
    ps, ret, member = il2c.signature_info(text, fn, func)
    if writer == "c1":
        import c1w
        cls = c1w.Writer
    else:
        cls = il2c.Emitter
    em = cls(il_lines, ps, ret, member)
    em.func_name = func
    if func.startswith("??0"):
        # a constructor: the written body holds every member store, so the member-initialiser list goes
        ms = list(re.finditer(r"\)\s*:(?!:)", text[start:b]))
        if ms:
            b = start + ms[-1].start() + 1
    try:
        body = em.body()
    except (KeyError, IndexError, AttributeError, TypeError, ValueError) as ex:
        raise il2c.Unsupported("writer crash: %s %s" % (type(ex).__name__, str(ex)[:60]))
    return "".join(em.prelude), body, (b, e, start)


def build_unit(text, parts):
    """parts: {func: (prelude, body, (b, e, start))}. Returns (unit text, {func: (first line, last line)})."""
    edits = []
    for f, (pre, body, (b, e, start)) in parts.items():
        edits.append((start, start, pre, f, "pre"))
        edits.append((b, e, body, f, "body"))   # e: one past the closing brace (helpersweep)
    edits.sort(key=lambda x: (x[0], x[4] == "body"))
    out, pos, spans = [], 0, {}
    for s, e, rep, f, kind in edits:
        out.append(text[pos:s])
        pos = e
        lo = "".join(out).count("\n") + 1
        out.append(rep)
        hi = "".join(out).count("\n") + 1
        a, z = spans.get(f, (lo, hi))
        spans[f] = (min(a, lo), max(z, hi))
    out.append(text[pos:])
    return "".join(out), spans


# ------------------------------------------------------------------------------------------------------- driver

def preprocess(src, cl, keep):
    """src run through cl /EP with its /I and /D flags (a macro- or template-built definition becomes plain text the
    writer can find and replace). The path of the preprocessed copy, or src when cl /EP fails."""
    import msvc
    os.environ.setdefault("MSVC_REMOTE", "0")
    d = keep or tempfile.mkdtemp(prefix="c1rt-pp-")
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, os.path.splitext(os.path.basename(src))[0] + "_pp.cpp")
    pp = [a for a in cl if a[:2] in ("/I", "/D", "/U") or a in ("/TC", "/TP")]
    rc, text = msvc.run("cl", ["/nologo", "/EP", "/I" + os.path.dirname(os.path.abspath(src))] + pp + [os.path.abspath(src)],
                        capture=True)
    if rc != 0 or "#pragma" not in text and len(text) < 100:
        return src
    lines = [l for l in text.splitlines() if l.strip()]
    if lines and lines[0].strip() == os.path.basename(src):     # cl names the file first
        lines = lines[1:]
    text = "\n".join(lines) + "\n"
    open(out, "w").write(text)
    return out


def run_file(src, writer, cl, func_sub, keep, verbose, pp=False):
    shown = src
    if pp:
        src = preprocess(src, cl, keep)
    text = open(src, errors="replace").read()
    raw, err = dump(src, cl)
    orig = split_funcs(raw)
    if not orig:
        return [dict(src=src, func=None, result="no-dump", error=(err or raw)[-300:])]
    res = collections.OrderedDict()
    parts = {}
    il2c = _il2c()
    for f, lines in orig.items():
        if func_sub and func_sub not in f:
            continue
        r = res[f] = dict(src=os.path.relpath(shown, ROOT), func=f, pp=pp, writer=writer,
                          tuples=sum(1 for l in lines if l.startswith("I ")))
        try:
            parts[f] = write_body(writer, lines, text, f)
        except il2c.Unsupported as ex:
            r["result"] = "unsupported: %s" % str(ex)[:80]
    tmp = keep or tempfile.mkdtemp(prefix="c1rt-")
    os.makedirs(tmp, exist_ok=True)
    unit_path = os.path.join(tmp, os.path.splitext(os.path.basename(src))[0] + "_%s.cpp" % writer)
    new = {}
    for attempt in range(4):
        unit, spans = build_unit(text, parts)
        open(unit_path, "w").write(unit)
        if not parts:
            break
        raw2, err2 = dump(unit_path, cl + ["/I" + os.path.dirname(os.path.abspath(src))])
        new = split_funcs(raw2)
        bad = set()
        for m in re.finditer(r"\((\d+)\)\s*:\s*(?:fatal )?error (C\d+)", raw2 + err2):
            ln = int(m.group(1))
            hit = [f for f, (lo, hi) in spans.items() if lo <= ln <= hi]
            bad.update(hit)
            for f in hit:
                res[f].setdefault("error", m.group(0) + " " + (raw2 + err2)[m.end():m.end() + 80].split("\n")[0])
        if not bad and not new:
            bad = set(parts)              # nothing compiled and no error to blame: give up on the unit
            for f in bad:
                res[f]["error"] = (raw2 + err2)[-200:]
        if not bad:
            break
        for f in bad:
            res[f]["result"] = "cl-error"
            parts.pop(f)
        new = {}
    for f, r in res.items():
        if "result" in r:
            continue
        if f not in new:
            r["result"] = "no-redump"
            continue
        a_full, a_tup = normalise(orig[f])
        b_full, b_tup = normalise(new[f])
        r["tuples2"] = sum(1 for l in new[f] if l.startswith("I "))
        if a_full == b_full:
            r["result"] = "same"
        elif a_tup == b_tup:
            r["result"] = "same-tuples"
        else:
            r["result"] = "diff"
            sm = seqmatch.SequenceMatcher(None, a_tup, b_tup, autojunk=False)
            r["ratio"] = round(sm.ratio(), 3)
            k = next((i for i, (x, y) in enumerate(zip(a_tup, b_tup)) if x != y), min(len(a_tup), len(b_tup)))
            r["first"] = [a_tup[k] if k < len(a_tup) else "<end>", b_tup[k] if k < len(b_tup) else "<end>"]
        if verbose and r["result"] != "same":
            r["orig"], r["new"] = a_full, b_full
    return list(res.values())


def main(argv):
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    else:
        cl = list(FLAGS)
    opt = dict(writer="il2c", func=None, keep=None, jobs="2", json=None)
    srcs, verbose, pp = [], False, False
    it = iter(argv)
    for a in it:
        if a in ("--writer", "--func", "--keep", "--jobs", "--json"):
            opt[a[2:]] = next(it)
        elif a == "-v":
            verbose = True
        elif a == "--pp":
            pp = True
        else:
            srcs.append(a)
    if not srcs:
        sys.exit(__doc__)
    jobs = max(1, min(2, int(opt["jobs"])))        # at most 2 concurrent compiles (each file compiles serially)
    rows = []
    with cf.ThreadPoolExecutor(jobs) as ex:
        futs = [ex.submit(run_file, s, opt["writer"], cl, opt["func"],
                          os.path.join(opt["keep"], "%s_%s" % (os.path.basename(os.path.dirname(os.path.abspath(s))),
                                                               os.path.basename(s))) if opt["keep"] else None, verbose, pp)
                for s in srcs]
        for fu in futs:
            rows += fu.result()
    tally = collections.Counter(r["result"].split(":")[0] for r in rows)
    for r in rows:
        line = "%-10s %-42s %-12s %s" % (os.path.basename(r.get("src") or "?"), (r.get("func") or "")[:42],
                                         r["result"][:60], "ratio %.3f" % r["ratio"] if "ratio" in r else "")
        print(line.rstrip())
        if r.get("first"):
            print("     orig: %s\n     new:  %s" % (r["first"][0][:150], r["first"][1][:150]))
        if r.get("error"):
            print("     %s" % r["error"][:160])
    print("total %d: %s" % (len(rows), ", ".join("%s %d" % kv for kv in tally.most_common())))
    if opt["json"]:
        with open(opt["json"], "a") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
