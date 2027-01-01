#!/usr/bin/env python3
"""The scheduler tools (c2sched.py, c2sched_x64.py, schedwant.py, schedil.py: tools/c2rs/crates/sched) against saved
answers, no compile.

usage: uv run python tests/sched_saved.py [--record] [-v] [--only SUBSTR]

The inputs are kept traces of our own test sources on seven compiler builds (tests/data/sched_rs/BUILD: c2trace.log,
listing, object; our code as `VA mnemonic operands` in *.s) and the x64 region exports of tests/data/sched17.
tests/data/sched_rs/saved.json.gz holds each command's exit code and output. --record writes it anew: only after
looking at what changed. A build whose c2.dll is not set up here is left out, and the last line says so.
Prints `sched_saved: N of N the same`; exit 1 on a difference."""
import glob, gzip, json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, TOOLS)
DATA = os.path.join(HERE, "tests", "data")
INPUTS = os.path.join(DATA, "sched_rs")
SAVED = os.path.join(INPUTS, "saved.json.gz")
SOURCES = {"break": ("schedbreak.cpp", "?take2@Table@"), "kcopy": ("schedwant.cpp", "?kcopy@")}
SOURCES64 = {"break": ("sched17/schedwant17b.c", "swmove"), "move": ("sched17/schedwant17.c", "swmove"),
             "kcopy": ("schedwant.cpp", "?kcopy@")}


def swaps(rows, how):
    """rows with adjacent instructions exchanged (the instruction texts, the addresses stay)."""
    out = list(rows)
    for k in how:
        if 0 <= k < len(out) - 1:
            a, b = out[k].split(None, 1), out[k + 1].split(None, 1)
            out[k], out[k + 1] = a[0] + " " + b[1], b[0] + " " + a[1]
    return out


def originals(d, stem):
    """The .s originals a case is compared with: our code, and our code with instructions exchanged."""
    p = os.path.join(d, stem + ".s")
    if not os.path.exists(p):
        return {}
    rows = open(p).read().splitlines()
    out = {"same": p}
    for name, how in (("sw2", [2]), ("sw5", [5]), ("sw9", [9]), ("many", [1, 6, 11, 14])):
        q = os.path.join(d, "%s_%s.s" % (stem, name))
        with open(q, "w") as f:
            f.write("\n".join(swaps(rows, how)) + "\n")
        out[name] = q
    if stem == "schedbreak":
        try:
            i = next(k for k, l in enumerate(rows) if l.split(None, 1)[1] == "push eax")
            j = next(k for k, l in enumerate(rows) if l.split(None, 1)[1] == "mov dword ptr [ecx + edx*8], edi")
        except StopIteration:
            return out
        r = list(rows)
        r[i], r[j] = r[i].split()[0] + " " + r[j].split(None, 1)[1], r[j].split()[0] + " " + r[i].split(None, 1)[1]
        out["moved"] = os.path.join(d, "moved.s")
        with open(out["moved"], "w") as f:
            f.write("\n".join(r) + "\n")
    return out


def ppc_original(d, stem, name, how):
    """An Xbox 360 listing with two adjacent code words exchanged."""
    lines = open(os.path.join(d, stem + ".asm"), errors="replace").read().split("\n")
    at = [k for k, l in enumerate(lines) if re.match(r"^\s+[0-9a-f]{5}\t[0-9a-f]{8}\t", l)]
    for h in how:
        if h + 1 < len(at):
            a, b = lines[at[h]].split("\t", 2), lines[at[h + 1]].split("\t", 2)
            lines[at[h]], lines[at[h + 1]] = "\t".join(a[:1] + b[1:2] + b[2:]), "\t".join(b[:1] + a[1:2] + a[2:])
    q = os.path.join(d, name + ".asm")
    with open(q, "w") as f:
        f.write("\n".join(lines))
    return q


def cases(build, tmp):
    """[(name, tool, args)] of one build; unpacks its inputs into tmp."""
    x64, ppc = build.startswith("17"), "xbox" in build
    for p in glob.glob(os.path.join(INPUTS, build, "*.gz")):
        tag, ext = os.path.basename(p)[:-3].split(".", 1)
        stem = "schedcut" if tag == "cut" else None
        if tag in ("break", "kcopy", "move"):
            stem = os.path.splitext(os.path.basename((SOURCES64 if x64 else SOURCES)[tag][0]))[0]
        d = os.path.join(tmp, tag)
        os.makedirs(d, exist_ok=True)
        name = {"log": "c2trace.log", "asm": "%s.asm" % stem, "obj": "%s.obj" % stem}[ext]
        with open(os.path.join(d, name), "wb") as f, gzip.open(p) as g:
            f.write(g.read())
    for p in glob.glob(os.path.join(INPUTS, build, "*.s")):
        tag = os.path.basename(p)[:-2]
        stem = os.path.splitext(os.path.basename((SOURCES64 if x64 else SOURCES)[tag][0]))[0]
        shutil.copy(p, os.path.join(tmp, tag, stem + ".s"))
    out = []
    if not x64:
        for tag in ("all", "break", "kcopy"):
            log = os.path.join(tmp, tag, "c2trace.log")
            if not os.path.exists(log):
                continue
            for opt in ([], ["--all"], ["--verify"], ["--verify", "-v"]):
                if tag != "all" and opt in ([], ["--verify", "-v"]):
                    continue
                out.append(("%s c2sched %s %s" % (build, tag, " ".join(opt)), "c2sched.py",
                            ["--log", log, "--func", ""] + opt))
        if os.path.exists(os.path.join(tmp, "cut", "c2trace.log")):
            out.append(("%s cuts" % build, "schedwant.py",
                        [os.path.join(DATA, "schedcut.cpp"), "--cuts", "--from-keep", os.path.join(tmp, "cut")]))
    for tag, (src, func) in (SOURCES64 if x64 else SOURCES).items():
        d = os.path.join(tmp, tag)
        if not os.path.exists(os.path.join(d, "c2trace.log")):
            continue
        src = os.path.join(DATA, src)
        stem = os.path.splitext(os.path.basename(src))[0]
        base = [src, "--func", func, "--from-keep", d]
        key = "%s schedwant %s" % (build, tag)
        for name, extra in (("lex", ["--region", "0", "--want-lex", "2,1"]),
                            ("lexr", ["--want-lex", "3,1,2,5,4", "--edges", "--top", "30"])):
            out.append(("%s %s" % (key, name), "schedwant.py", base + extra))
        if ppc:
            orig = {"same": os.path.join(d, stem + ".asm")}
            for name, how in (("sw2", [2]), ("sw6", [6]), ("many", [1, 8, 12])):
                orig[name] = ppc_original(d, stem, stem + "_" + name, how)
        else:
            orig = originals(d, stem)
        for name, o in orig.items():
            out.append(("%s asm %s" % (key, name), "schedwant.py", base + ["--asm-vs", o]))
            if name in ("moved", "sw2", "many"):
                out.append(("%s dagdiff %s" % (key, name), "schedwant.py", base + ["--asm-vs", o, "--dagdiff"]))
                out.append(("%s depth1 %s" % (key, name), "schedwant.py", base + ["--asm-vs", o, "--depth", "1", "--edges"]))
            if x64 and name in ("same", "sw2", "sw5", "many"):
                out.append(("%s schedil %s %s" % (build, tag, name), "schedil.py",
                            base + ["--asm-vs", o, "--json", os.path.join(d, "il_%s.json" % name), "--budget", "150",
                                    "--selftest", "2"]))
        if x64:
            log = os.path.join(d, "c2trace.log")
            for opt in ([], ["--ready"], ["--check"], ["--predict"], ["--raw"]):
                out.append(("%s c2sched_x64 %s %s" % (build, tag, " ".join(opt)), "c2sched_x64.py",
                            [src, "--func", func, "--log", log] + opt))
            out.append(("%s c2sched_x64 %s export" % (build, tag), "c2sched_x64.py",
                        [src, "--func", func, "--log", log, "--il", "--export", os.path.join(d, "export.json")]))
    return out


def export_cases(tmp):
    out = []
    for p in sorted(glob.glob(os.path.join(DATA, "sched17", "**", "*.json*"), recursive=True)):
        rel = os.path.relpath(p, os.path.join(DATA, "sched17"))
        q = os.path.join(tmp, rel.replace(os.sep, "_").replace(".gz", ""))
        with open(q, "wb") as f:
            f.write(gzip.open(p).read() if p.endswith(".gz") else open(p, "rb").read())
        for opt in ([], ["--predict"]):
            out.append(("export %s %s" % (rel.replace(os.sep, "/"), " ".join(opt)), "c2sched_x64.py", [q] + opt))
    return out


def one(case, build, tmp):
    name, tool, args = case
    env = dict(os.environ, C2_BUILD=build)
    r = subprocess.run([sys.executable, os.path.join(TOOLS, tool)] + args, capture_output=True, text=True, env=env,
                       cwd=HERE, timeout=900)
    text = r.stdout
    for p in (os.path.realpath(tmp), tmp):
        text = text.replace(p, "D")
    text = re.sub(r"D\\[^ \n]*", lambda m: m[0].replace("\\", "/"), text)
    ans = dict(rc=r.returncode, out=text)
    if r.returncode and not text:
        ans["err"] = (r.stderr.strip().splitlines() or [""])[-1].replace(tmp, "D").replace(HERE, "R")[:300]
    if "--json" in args or "--export" in args:
        p = args[args.index("--json" if "--json" in args else "--export") + 1]
        if os.path.exists(p):
            with open(p) as f:
                ans["json"] = json.load(f)
    return name, ans


def answers(only):
    import c2build
    got, left = {}, []
    builds = sorted(os.path.basename(d) for d in glob.glob(os.path.join(INPUTS, "*")) if os.path.isdir(d))
    with tempfile.TemporaryDirectory(prefix="sched_saved_") as tmp:
        jobs = []
        for b in builds:
            if not os.path.isdir(c2build.toolchain(build=b)) and not b.startswith("14.00.5"):
                left.append(b)
                continue
            d = os.path.join(tmp, b)
            os.makedirs(d)
            jobs += [(c, b, d) for c in cases(b, d)]
        d = os.path.join(tmp, "exports")
        os.makedirs(d)
        jobs += [(c, "14.00.50727.762", d) for c in export_cases(d)]
        jobs = [j for j in jobs if not only or only in j[0][0]]
        with ThreadPoolExecutor(3) as ex:
            for name, ans in ex.map(lambda j: one(*j), jobs):
                got[name] = ans
    return got, left


def main():
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
    got, left = answers(only)
    if "--record" in sys.argv:
        if left or only:
            sys.exit("not recorded: " + ", ".join(left or ["--only"]))
        with open(SAVED, "wb") as fp, gzip.GzipFile(fileobj=fp, mode="wb", mtime=0, filename="") as g:
            g.write(json.dumps(got, indent=0, sort_keys=True).encode())
        print("recorded %d answers" % len(got))
        return 0
    with gzip.open(SAVED) as fp:
        want = json.load(fp)
    out_of = lambda k: k.split()[0] in left or (only and only not in k)      # noqa: E731
    keys = sorted(k for k in set(want) | set(got) if not out_of(k))
    bad = [k for k in keys if want.get(k) != got.get(k)]
    for k in bad:
        print("  DIFF %s" % k)
        if "-v" in sys.argv:
            import difflib
            a, b = (json.dumps(x, indent=1, sort_keys=True).replace("\\n", "\n").splitlines() for x in (want.get(k), got.get(k)))
            print("\n".join(list(difflib.unified_diff(a, b, "saved", "now", lineterm="", n=2))[:40]))
    for b in left:
        print("  left out: c2 %s is not set up here" % b)
    print("sched_saved: %d of %d the same" % (len(keys) - len(bad), len(keys)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
