#!/usr/bin/env python3
"""prove_layout.py's answers, saved: what the Python version printed, its --json records, the markers it wrote and its exit
status, on functions of MSVC-2012-Decomp (given markers, the order search on the same functions without their marker, --with,
--force, --names, --numbers, --record, a `// build: ltcg` file, wrong markers and command lines).

usage: uv run python tests/prove_layout_saved.py [--record] [-v] [SUBSTRING ..]

Needs that project beside this checkout (or at MSVC2012), set up (its work/ has the compiler and the original); else it says
so and ends with 0. Only a copy of the project at the commit the answers were made with is used, in a temporary directory: the
checkout is read, never written. (MSVC2012 may also be that commit's files without a repository.) The answers (tests/data/prove_layout_saved.json.gz) hold block numbers, addresses, c2force lines and the
public names; no bytes or listings of the original (what --force prints of the two listings is kept as a digest).
--record writes them anew (PROVE_LAYOUT=PATH: from that program). Exit 1 on a difference."""
import concurrent.futures as cf
import gzip, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVED = os.path.join(HERE, "tests", "data", "prove_layout_saved.json.gz")
REPO = os.environ.get("MSVC2012", os.path.join(os.path.dirname(HERE.split(os.sep + ".claude")[0]), "MSVC-2012-Decomp"))
TOOL = os.environ.get("PROVE_LAYOUT", os.path.join(HERE, "tools", "prove_layout.py"))

# functions whose marker gives an order: checked as it stands, and searched for without it (marker state `layout`)
GIVEN = ["100f7820", "101af0e0", "1009b0b0", "10179f00", "101b3ef0", "101ae190", "10135040", "1019d130", "10176650", "101cf3f0", "101fd4c0"]
SEARCH = ["100f7820", "101af0e0", "1009b0b0", "10179f00", "101b3ef0", "101ae190", "10135040", "1019d130", "10186af0", "100ff240", "100f7350",
          "10100610", "10148220", "1005bb60", "10090550", "1016a340"]
# name -> (arguments, the function, its marker in the copy or None: as it is)
RUNS = {"given " + v: ([v], v, None) for v in GIVEN}
RUNS.update({"search " + v: ([v], v, "layout") for v in SEARCH})
RUNS.update({
    "record": (["100f7820", "--record"], "100f7820", "layout"),
    "with": (["10191180", "--with", "frame:align=pad", "--record"], "10191180", "layout"),
    "with alone": (["101ddd50", "--with", "frame:align=pad"], "101ddd50", "layout"),
    "ltcg given": (["10137590"], "10137590", None),
    "ltcg search": (["10137590", "--with", "frame:align=pad"], "10137590", "layout"),
    "not true": (["101af0e0"], "101af0e0", "forced 0,3,1,2"),
    "no order found": (["10053c40", "--tries", "3"], "10053c40", "layout"),
    "unreadable": (["101af0e0"], "101af0e0", "forced zork 1"),
    "force": (["10179f00", "--force", "layout:0,1,2,3,4,5,6,8,9,7"], "10179f00", None),
    "force record": (["1008b350", "--force", "layout:0,2,3,5,6,8,11,12,13,14,1,4,7,9,10", "--force", "reg:sym=esi", "--force", "reg:loop=edx",
                      "--force", "reg:lur=edi", "--force", "reg:e=edx", "--force", "reg:stride=edx", "--force", "order:5:2<1", "--record"], "1008b350", "layout"),
    "force differs": (["100f7820", "--force", "reg:*=ecx", "--force", "blocks:", "--record"], "100f7820", None),
    "force nothing": (["100f7820", "--force", "layout:0,1,2", "--record"], "100f7820", None),
    "names": (["1009b0b0", "--names", "--numbers"], "1009b0b0", None),
    "names force": (["10139870", "--names", "--force", "reg:_dst$1=eax", "--with", "frame:align=pad"], "10139870", None),
    "names ltcg": (["10137590", "--names"], "10137590", None),
    "numbers search": (["101af0e0", "--numbers"], "101af0e0", "layout"),
    "names no va": (["--names"], None, None),
    "force two": (["100f7820", "101af0e0", "--force", "speed:on"], None, None),
    "bad force": (["100f7820", "--force", "zork:1"], None, None),
    "bad option": (["--zork"], None, None),
})
RUNS["two jobs"] = (["100f7820", "101af0e0", "1009b0b0", "--jobs", "2"], None, None)


def git(*a):
    return subprocess.run(["git"] + list(a), cwd=REPO, capture_output=True, check=True).stdout


def copy(commit, d):
    """The project at a commit, with the checkout's compiler and original, and a build directory of its own."""
    if os.path.exists(os.path.join(REPO, ".git")):
        tarfile.open(fileobj=io.BytesIO(git("archive", commit, "tools", "data", "docs", "src"))).extractall(d, filter="data")
    else:
        for x in ("tools", "data", "docs", "src"):
            shutil.copytree(os.path.join(REPO, x), os.path.join(d, x))
    os.makedirs(os.path.join(d, "work"))
    for x in ("vc11", "target"):
        link(os.path.join(REPO, "work", x), os.path.join(d, "work", x), shutil.copyfile)


def link(a, b, how=os.link):
    """A directory under another name. Windows lets few users make symbolic links: there its files, each a hard link (or a copy)."""
    if os.name == "nt":
        shutil.copytree(a, b, copy_function=how)
    else:
        os.symlink(a, b)


def tree_of(tree, d):
    """A tree of its own for one run, at d: links to the copy."""
    os.makedirs(os.path.join(d, "work"))
    for x in ("tools", "data", "docs"):
        shutil.copytree(os.path.join(tree, x), os.path.join(d, x))
    for x in ("vc11", "target"):
        link(os.path.join(tree, "work", x), os.path.join(d, "work", x))
    shutil.copytree(os.path.join(tree, "src"), os.path.join(d, "src"), copy_function=os.link)


def marker(d, va):
    """(file, its text, the marker line) of a function."""
    if va not in marker.at:
        pat = re.compile(r"(?m)^\s*// @ 0x%s (exact|forced|layout|open)" % va)
        files = (os.path.join(at, f) for at, _ds, fs in os.walk(os.path.join(d, "src")) for f in fs if f.endswith((".cpp", ".c")))
        marker.at[va] = next(os.path.relpath(f, d) for f in files if pat.search(open(f, encoding="utf-8", newline="").read()))
    p = os.path.join(d, marker.at[va])
    t = open(p, encoding="utf-8", newline="").read()
    return p, t, re.search(r"(?m)^\s*// @ 0x%s .*$" % va, t).group(0).strip()


marker.at = {}


def clean(t, d):
    if os.name == "nt":                     # the same paths, with / and without a drive
        d = d.replace("\\", "/")
        t = re.sub(r"[\\/]+(?=\w)", "/", t) if d.lower() in re.sub(r"[\\/]+", "/", t).lower() else t
        t = re.sub(re.escape(d), "D", t, flags=re.I)
    for a in (os.path.realpath(d), d):
        for x in ("Z:" + a, a, ("Z:" + a).replace("/", "\\"), a.replace("/", "\\")):
            t = t.replace(x, "D")
    return re.sub(r"\S*prove_layout_\w+", "TMP", t).replace(HERE, "ROOT")


def heap(x):
    """An answer without the heap addresses of the DLL's records (`gr 33e98c`), which no two machines share."""
    return re.sub(r"(?<=\bgr )[0-9a-f]{5,8}\b", "*", json.dumps(x, sort_keys=True))


def answer(tree, run):
    name, (args, va, state) = run
    with tempfile.TemporaryDirectory(prefix="provesaved_") as t:
        # a tree of its own, and in it the function's file as this run needs it
        d = os.path.join(t, "p")
        tree_of(tree, d)
        if va:
            p, text, line = marker(d, va)
            os.remove(p)
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(text.replace(line, "// @ 0x%s %s" % (va, state)) if state else text)
        js = os.path.join(t, "j.json")
        env = {k: v for k, v in os.environ.items() if k not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
        env.setdefault("C2TRACE_REMOTE", "0")
        env["WINEPREFIX"] = env.get("WINEPREFIX", "")
        if not env["WINEPREFIX"]:
            del env["WINEPREFIX"]
        r = subprocess.run([sys.executable, TOOL, "--repo", d, "--json", js, "--keep", os.path.join(t, "k")] + args, capture_output=True, text=True, env=env, cwd=HERE)
        out = clean(r.stdout, t)
        m = re.search(r"(?m)^forced    \S+.*\n", out)
        if m and "--force" in args and name.startswith("force"):       # the listings after the verdict
            rest = out[m.end():]
            k = [x for x in rest.splitlines(True) if x.startswith("recorded")]
            out = out[:m.end()] + "listings %s\n" % hashlib.sha256("".join(x for x in rest.splitlines(True) if x not in k).encode()).hexdigest()[:16] + "".join(k)
        got = {"rc": r.returncode, "out": out, "json": json.loads(clean(open(js).read(), t)) if os.path.exists(js) else None}
        if va:
            got["marker"] = marker(d, va)[2]
        if r.returncode:
            got["err"] = clean((r.stderr.strip().splitlines() or [""])[-1], t)[-300:]
        return name, got


def main():
    record, verbose = "--record" in sys.argv, "-v" in sys.argv
    words = [x for x in sys.argv[1:] if not x.startswith("-")]
    if not os.path.exists(os.path.join(REPO, "work", "target", "c2.dll")):
        print("prove_layout_saved: skipped: no MSVC-2012-Decomp, set up, at %s" % REPO)
        return 0
    old = json.loads(gzip.open(SAVED).read()) if os.path.exists(SAVED) else {}
    commit = old.get("commit") if not record or words else None
    commit = commit or git("rev-parse", "HEAD").decode().strip()
    runs = [(n, r) for n, r in RUNS.items() if not words or any(w in n for w in words)]
    with tempfile.TemporaryDirectory(prefix="provesaved_") as tree:
        copy(commit, tree)
        with cf.ThreadPoolExecutor(int(os.environ.get("PROVE_JOBS", "3"))) as ex:
            got = dict(ex.map(lambda r: answer(tree, r), runs))
    if record:
        runs = dict(old.get("runs", {}), **got) if words else got
        with open(SAVED, "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as z:
            z.write(json.dumps({"commit": commit, "runs": runs}, sort_keys=True).encode())
        print("prove_layout_saved: %d answers recorded" % len(got))
        return 0
    bad = 0
    for n, g in got.items():
        w = old["runs"].get(n)
        for x in (g, w or {}):
            x.pop("err", None)               # (message wording is not compared)
        if heap(g) != heap(w):
            bad += 1
            print("DIFFERENT " + n)
            if verbose:
                print("  saved " + json.dumps(w)[:3000] + "\n  now   " + json.dumps(g)[:3000])
    print("prove_layout_saved: %d of %d the same" % (len(got) - bad, len(got)))
    return int(bool(bad))


if __name__ == "__main__":
    sys.exit(main())
