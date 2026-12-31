"""c2ncol's answers on kept trace logs, against the saved ones: the Python c2ncol.py gave them before its port to Rust
(tools/c2rs/crates/ncol). tests/data/ncol_saved: CASE.log.gz, the trace log of one command line on a source of tests/data,
and answers.json: what the command prints, and for an export a digest per function and field.

usage: ncol_saved.py [CASE ..]        compare; the run's exit status is 1 when something differs
       ncol_saved.py --record [CASE]  write the answers anew (say in the commit which fields changed and why)
"""
import gzip, hashlib, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data", "ncol_saved")
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))

CASES = {        # name: (build, source, options; @ is the export's file)
    "c1_all": ("17.00", "ncol/c1.c", "--export @ --il --cov --dpa"),
    "c2_plain": ("17.00", "ncol/c2.cpp", "--func f2"),
    "c2_absent": ("17.00", "ncol/c2.cpp", "--func f2 --absent"),
    "give_why": ("17.00", "ncol_why/giveback.cpp", "--func giveback_fn --why"),
    "rbp_why": ("17.00", "ncol_why/rbp_fp.cpp", "--func rbp_frame_fn --why"),
    "lev_absent": ("17.00", "ncol_levers/levers.cpp", "--export @ --absent"),
    "x86_c1_why": ("17.00-x86", "ncol/c1.c", "--func f --why"),
    "x86_c2_plain": ("17.00-x86", "ncol/c2.cpp", "--func f2"),
    "38_c1_why": ("19.38", "ncol/c1.c", "--func f --why"),
    "38_c1_all": ("19.38", "ncol/c1.c", "--export @ --il --cov --dpa"),
    "38_give_absent": ("19.38", "ncol_why/giveback.cpp", "--func giveback_fn --absent"),
}


def digest(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()[:16]


def answer(name):
    """{what: text or digest} of one case."""
    import c2ncol
    build, src, opts = CASES[name]
    os.environ["C2_BUILD"] = build
    log = gzip.open(os.path.join(DATA, name + ".log.gz"), "rt").read()
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "x.json")
        r = c2ncol._call("answer", log, argv=[src] + [f if a == "@" else a for a in opts.split()])
        out = {"status": r["status"], "stderr": r["stderr"], "stdout": r["stdout"].replace(f, "@")}
        if os.path.exists(f):
            e = json.load(open(f))
            out["c2"], out["src"] = e["c2"], e["src"]
            for k, fn in enumerate(e["functions"]):
                for key, v in fn.items():
                    if key == "cands":                      # per field: a difference says where to look
                        for field in sorted({x for c in v for x in c}):
                            out["%d %s cands.%s" % (k, fn["func"], field)] = digest([c.get(field, "-") for c in v])
                    else:
                        out["%d %s %s" % (k, fn["func"], key)] = digest(v)
    return out


def compare(names=None):
    """[(what, ok)]"""
    saved = json.load(open(os.path.join(DATA, "answers.json")))
    rows = []
    for n in names or CASES:
        got = answer(n)
        for k in sorted(set(got) | set(saved[n])):
            rows.append(("%s: %s" % (n, k), got.get(k) == saved[n].get(k)))
    return rows


def main(argv):
    if argv[:1] == ["--record"]:
        p = os.path.join(DATA, "answers.json")
        saved = json.load(open(p)) if os.path.exists(p) else {}
        saved.update({n: answer(n) for n in argv[1:] or CASES})
        json.dump(saved, open(p, "w"), indent=1, sort_keys=True)
        return 0
    rows = compare(argv)
    for what, ok in rows:
        if not ok:
            print("DIFFERS " + what)
    print("ncol_saved: %d of %d the same" % (sum(ok for _, ok in rows), len(rows)))
    return 0 if all(ok for _, ok in rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
