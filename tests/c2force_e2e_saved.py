#!/usr/bin/env python3
"""tools/c2force.py from the command line to its files, against saved answers: compiles (traced) on every build.

usage: uv run python tests/c2force_e2e_saved.py [--only TEXT] [--build BUILD] [-j N] [-v] [--record]

tests/data/c2force/e2e.json.gz: one case per run, {name, build, src, func, args, orig, dirs, rc, verdict, file, json, rows, out}.
`orig` is the "original": the same function compiled with other choices forced (tests/data/c2force/*, our own code); `args`
name the case's files as {orig}, {dirs}, {out} and {json}. Compared: the exit status, the verdict line, the directive file
written, the --json record (without times and counts of compiles) and the report's rows (kind, words, what became of
it). `out`, the whole report, is only shown (-v): its wording may change. A build that is not set up is left out.
--record writes the present answers: only after reading what changed."""
import gzip, json, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
SAVED = os.path.join(HERE, "tests", "data", "c2force", "e2e.json.gz")
D = "tests/data/c2force/"
X86 = ("13.10", "13.10.3052", "14.00", "15.00")
FULL = ["--write-directives", "{out}", "--minimize", "--json", "{json}"]
# (source, function, flags, what makes the original, the builds); F=G: F derived against G's code
DERIVES = [
    ("force.c", "sum", [], ["reg:s=esi", "reg:a=ebx"], X86),
    ("force.c", "sum", [], ["reg:i=edx"], ("15.00",)),
    ("force.c", "twowebs", [], ["reg:a#1=esi"], X86),
    ("slots.c", "live", [], ["sswap:x,y"], X86),
    ("slots.c", "swap", [], ["sswap:a,b"], X86),
    ("colours.c", "three", ["/Oy-"], ["corder:b<c<a"], X86),
    ("colours.c", "three2", [], ["cjoin:b,a", "csplit:d"], X86),
    ("sched.c", "args", [], ["order:0:4<2"], X86),
    ("sched.c", "args", [], ["hold:0:5<6"], ("14.00",)),
    ("x87.c", "nest3", [], ["fpreg:c=st"], X86),
    ("x87color.c", "press", [], ["fpreg:a=mem"], X86),
    ("spill.c", "walk", [], ["spill:p"], X86),
    ("force.c", "kzero", [], ["unspill:k0"], X86),
    ("inline.c", "two", ["/O2", "/MT", "/Gy"], ["inline:add1#2=no"], X86),
    ("dest.c", "ds_dies", [], ["dest:0:2"], ("13.10.3052",)),
    ("prio.c", "f", ["/arch:SSE2"], ["prio:v=before:w"], X86),
    ("retval.c", "sum=sum_r", [], ["reg:s=eax"], X86),
    ("regarg.c", "acc=acc_r", [], ["reg:s=ecx"], X86),
    ("pairs.c", "trade", [], ["reg:x=edi", "reg:y=esi"], X86),
    ("riscify.c", "rsp", [], ["riscify:1=none"], ("13.10", "13.10.3052")),
    ("flow.c", "tlong", [], ["flow"], X86),
    ("driver64.cpp", "sum64", ["/EHsc"], ["reg:s=rbx"], ("17.00",)),
    ("slots64.cpp", "many64", ["/GS-"], ["slot:e$=4", "slot:a$=0"], ("17.00",)),
    ("colours64.cpp", "three64", ["/GS-"], ["corder:x$<z$<y$"], ("17.00",)),
    ("inline64.c", "two", [], ["inline:add1#2=no"], ("17.00",)),
    ("pairs64.cpp", "trade64", [], ["reg:c$1=rbp", "reg:z$1=rsi"], ("17.00",)),
]
# (source, function, arguments, flags, builds): nothing to derive
PLAIN = [
    ("flow.c", "tshort", ["--force", "flowlog:"], [], X86),
    ("inline.c", "two", ["--force", "inlinelog:"], ["/O2", "/MT", "/Gy"], X86),
    ("dest.c", "ds_live", ["--force", "dest:list"], [], ("13.10.3052",)),
    ("force.c", "sum", ["--force", "reg:i=esi", "--force", "reg:t=esp", "--force", "reg:zz=ebx"], [], X86),
    ("slots.c", "apart", ["--force", "slot:x=-12", "--force", "slot:n=-16", "--force", "slot:zz=-16"], [], X86),
    ("colours.c", "three", ["--force", "pad:-8=4"], ["/Oy-"], X86),
    ("sched.c", "args", ["--force", "order:0:4<2", "--force", "order:0:6<2"], [], X86),
    ("force.c", "sum", ["--force", "reg:i=nope"], [], ("14.00",)),
    ("force.c", "nosuch", ["--force", "reg:i=esi"], [], ("14.00",)),
    ("force.c", "sum", ["--derive", "scrach", "--asm-vs", "{orig}"], [], ("14.00",)),
]
ROW = re.compile(r"^  (reg|slot|sswap|scratch|spill|unspill|prio|riscify|dest|order|hold|swap|fpreg|corder|cwidth|csplit|cjoin|pad|tailmerge|"
                 r"codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse|inline|frame)\s+(.*?)\s+(applied|same|REFUSED|PARTLY|not reached|BAD|TEST ONLY)\b")


def run(build, args, cwd=HERE):
    return subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2force.py")] + args, capture_output=True, text=True, cwd=cwd,
                          env=dict(os.environ, C2_BUILD=build, C2TRACE_REMOTE="0", C2SCOPE_NO_UPDATE_CHECK="1"))


def ready(build):
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--hookchk"], capture_output=True, text=True, cwd=HERE,
                       env=dict(os.environ, C2_BUILD=build))
    return r.returncode == 0


def rows(out):
    return [" ".join((m.group(1) + " " + m.group(2) + " " + m.group(3)).split()) for m in map(ROW.match, out.splitlines()) if m]


def record_of(path, clean):
    if not os.path.exists(path):
        return None
    with open(path) as f:
        r = json.load(f)
    for k in ("seconds", "compiles", "cached"):
        r.pop(k, None)
    for x in r.get("rounds") or []:
        if isinstance(x, dict):
            for k in ("seconds", "compiles", "cached"):
                x.pop(k, None)

    def walk(x):
        return clean(x) if isinstance(x, str) else [walk(y) for y in x] if isinstance(x, list) else \
            {clean(k): walk(y) for k, y in x.items()} if isinstance(x, dict) else x
    return walk(r)


def answer(c):
    with tempfile.TemporaryDirectory(prefix="c2force_e2e_") as d:
        p = {k: os.path.join(d, k + x) for k, x in (("orig", ".s"), ("dirs", ".c2force"), ("out", ".out"), ("json", ".json"))}
        for k in ("orig", "dirs"):
            if c.get(k):
                with open(p[k], "w") as f:
                    f.write(c[k])

        slash = (lambda t: t.replace("\\", "/")) if os.name == "nt" else (lambda t: t)      # (the answers were saved on a Mac)
        home = slash(HERE)

        def clean(t):
            t = slash(t)
            for k, x in p.items():
                t = t.replace(slash(os.path.realpath(x)), "{%s}" % k).replace(slash(x), "{%s}" % k)
            return re.sub(r"[^\s\"',;()]*/c2force_[a-z0-9_]{8,}(/[^\s\"',;()]*)?", "{tmp}", t.replace(home + "/", "").replace(home, "."))
        r = run(c["build"], [a.format(**p) if a.startswith("{") else a for a in c["args"]])
        out = clean(r.stdout + r.stderr)
        text = None
        if os.path.exists(p["out"]):
            with open(p["out"]) as f:
                text = clean(f.read())
        v = [x for x in out.splitlines() if x.startswith("# verdict:")]
        return {"rc": r.returncode, "verdict": v[-1] if v else None, "file": text, "json": record_of(p["json"], clean), "rows": rows(out), "out": out}


KEYS = ("rc", "verdict", "file", "json", "rows")


def heap(x):
    """An answer without the address c2 had for a callee with no name (`L168b558`), which no two machines share."""
    return json.loads(re.sub(r'("callee": ")L[0-9a-f]{5,8}"', r'\1L*"', json.dumps(x)))


def listing(obj, func, x64):
    """The function's code as `VA mnemonic operands`, up to the alignment padding behind it."""
    import capstone
    import coff
    secs, syms, _ = coff.parse_coff(obj)
    head = "?%s@@" % func
    name = next(n for n in syms if n in (func, "_" + func) or n.startswith(head))
    si, off = syms[name]
    ends = [o for n, (s, o) in syms.items() if s == si and o > off and not n.startswith("$")]
    data = secs[si]["data"][off:min(ends) if ends else None]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if x64 else capstone.CS_MODE_32)
    ins = [("%08x" % i.address, i.mnemonic, i.op_str) for i in md.disasm(data, off)]
    while ins and (ins[-1][1] in ("int3", "nop") or (ins[-1][1], ins[-1][2]) == ("lea", "ecx, [ecx]")):
        ins.pop()
    return "".join("%s %s %s\n" % i for i in ins)


def cases_of(job):
    """The cases of one row of DERIVES on one build: the original made, the derive, the replay of its file."""
    src, func, flags, force, build = job
    func, _, retail = func.partition("=")
    retail = retail or func
    x64 = build == "17.00"
    path, out = D + src, []
    with tempfile.TemporaryDirectory(prefix="c2force_e2e_") as d:
        if force == ["flow"]:
            r = run(build, [path, "--func", func, "--force", "flowlog:", "--"] + flags)
            m = re.search(r"\btailmerge (L\d+,L\d+(?:#\d+)?)\b", r.stdout)
            if not m:
                return []
            force = ["tailmerge:%s=off" % m.group(1)]
        run(build, [path, "--func", retail, "--keep", d] + [y for x in force for y in ("--force", x)] + ["--"] + flags)
        obj = os.path.join(d, "forced", os.path.splitext(src)[0] + ".obj")
        if not os.path.exists(obj):
            print("  no original: %s %s %s" % (build, src, func))
            return []
        orig = listing(obj, retail, x64)
    base = {"build": build, "src": src, "func": func, "orig": orig}
    name = "%s %s %s" % (build, src, func)
    head, tail = [path, "--func", func], ["--"] + flags
    full = [x for x in FULL if not (x64 and x == "--minimize")]
    kinds = ["--derive", "inline,swap,reg,prio,slot,colour,scratch,order,flow"] if "tailmerge" in force[0] else ["--derive", "riscify"] if "riscify" in force[0] else []
    c = dict(base, name=name + " derive " + force[0].split(":")[0], args=head + ["--asm-vs", "{orig}"] + kinds + full + tail)
    c.update(answer(c))
    out.append(c)
    if c["file"]:
        c = dict(base, name=name + " replay " + force[0].split(":")[0], dirs=c["file"], args=head + ["--asm-vs", "{orig}", "--directives", "{dirs}", "--json", "{json}"] + tail)
        c.update(answer(c))
        out.append(c)
    if (src, func) in (("sched.c", "args"), ("pairs.c", "trade")) and force[0][:4] != "hold":
        c = dict(base, name=name + " rounds", args=head + ["--asm-vs", "{orig}", "--rounds", "2"] + FULL + tail)
        c.update(answer(c))
        out.append(c)
    if (src, func) == ("slots.c", "swap"):
        c = dict(base, name=name + " stable-names", dirs="slot swap a -4\nslot swap b -8\n", args=head + ["--directives", "{dirs}", "--stable-names", "{out}"] + tail)
        c.update(answer(c))
        out.append(c)
    return out


def plain_of(job):
    src, func, args, flags, build = job
    c = {"name": "%s %s %s %s" % (build, src, func, " ".join(args)), "build": build, "src": src, "func": func, "orig": "00000000 ret \n" if "{orig}" in args else None,
         "args": [D + src, "--func", func] + args + ["--"] + flags}
    c.update(answer(c))
    return [c]


def main():
    opt = lambda o, d=None: sys.argv[sys.argv.index(o) + 1] if o in sys.argv else d  # noqa: E731
    only, build, jobs = opt("--only", ""), opt("--build"), int(opt("-j", "3"))
    old = []
    if os.path.exists(SAVED):
        with gzip.open(SAVED, "rt") as f:
            old = json.load(f)
    builds = [b for b in X86 + ("17.00",) if (build is None or b == build) and ready(b)]
    with ThreadPoolExecutor(jobs) as ex:
        if "--make" in sys.argv:            # the table's cases again, their originals too
            todo = [(cases_of, j[:4] + (b,)) for j in DERIVES for b in j[4] if b in builds and only in "%s %s" % (j[0], j[1])]
            todo += [(plain_of, j[:4] + (b,)) for j in PLAIN for b in j[4] if b in builds and only in "%s %s" % (j[0], j[1])]
            new = []
            for f in [ex.submit(fn, j) for fn, j in todo]:
                for c in f.result():
                    print("%-60s %s %s" % (c["name"], c["rc"], c["verdict"]), flush=True)
                    new.append(c)
            names = {c["name"] for c in new}
            save([c for c in old if c["name"] not in names] + new)
            return 0
        mine = [c for c in old if c["build"] in builds and only in c["name"]]
        got = list(ex.map(answer, mine))
    ok = 0
    for c, g in zip(mine, got):
        bad = [k for k in KEYS if heap(c[k]) != heap(g[k])]
        ok += not bad
        for k in bad:
            if k == "json" and c[k] and g[k]:           # the fields that differ
                x, y = ({q: v for q, v in a[k].items() if q not in b[k] or b[k][q] != v} for a, b in ((c, g), (g, c)))
                print("DIFF %s: json\n  saved %s\n  now   %s" % (c["name"], json.dumps(x)[:1500], json.dumps(y)[:1500]))
                continue
            print("DIFF %s: %s\n  saved %s\n  now   %s" % (c["name"], k, json.dumps(c[k])[:1500], json.dumps(g[k])[:1500]))
        if bad and "-v" in sys.argv:
            print("--- the saved report\n%s\n--- the present one\n%s" % (c["out"], g["out"]))
        if "--record" in sys.argv:
            c.update(g)
    print("c2force_e2e_saved: %d of %d the same" % (ok, len(mine)))
    if "--record" in sys.argv:
        save(old)
        return 0
    return 0 if ok == len(mine) else 1


def save(cases):
    with open(SAVED, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as f:
        f.write(json.dumps(cases, separators=(",", ":")).encode())


if __name__ == "__main__":
    sys.exit(main())
