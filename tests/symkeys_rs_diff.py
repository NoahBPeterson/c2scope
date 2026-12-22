#!/usr/bin/env python3
"""Differential test: tools/symkeys.py (pure Python, C2SCOPE_PY=1) against the Rust engine (`c2scope symkeys`) on
symkeys exports, command by command; the outputs must be equal (timings masked).

usage: uv run python tests/symkeys_rs_diff.py [--quick] [--export FILE.json --c2 BUILD [--func F] [--levers N]
                                              [--match REF.json] [--no-sites]] [-v]

Default (and --quick): the fixtures tests/data/symkeys17/symkeys.json (cl 17.00 x64) with
tests/data/symkeys17_levers/*.json (compare, levers --match), tests/data/symkeys17_intrin (SSE intrinsic sorts) and
tests/data/symkeys17_subtree (weight trees, the --match shape check). --export: any `symkeys.py export` file (a work/ export:
pass its build); --levers N caps the levers --var / --site runs per function (each is a whole Python search).

Cases, per function: keys (default, --all, --brief, --phase opt --all); whatif --batch (non-compact and --compact)
over generated edit sets (add/sub of every class at named symbols, del, swap, `#E` anchors, `|` joins, optimiser
`$o` symbols, bad edits); whatif with --show; levers --var (--above / --below / --mod8 / --hash-below / --to);
levers --site from the function's own pass-2 sorts (both directions); levers --match REF; compare --vs.
Prints one line per case and a summary `N/N cases agree`; exit 1 on any difference."""
import json, os, re, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SK = os.path.join(HERE, "tools", "symkeys.py")
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
TIME = re.compile(r"\b\d+\.\d s\b|^# \d+\.\d s$", re.M)
VERBOSE = "-v" in sys.argv


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def run(cmd, env, stdin=None):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, input=stdin, cwd=HERE)
    return TIME.sub("T", r.stdout), TIME.sub("T", r.stderr), r.returncode, time.time() - t


class Diff:
    def __init__(self, build):
        self.env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD=build)
        self.env_rs = dict(os.environ, C2_BUILD=build)
        self.n = self.ok = 0
        self.tpy = self.trs = 0.0
        self.bad = []

    def case(self, name, args, stdin=None):
        py = run([sys.executable, SK] + args, self.env_py, stdin)
        rs = run([RS, "symkeys"] + args, self.env_rs, stdin)
        self.n += 1
        self.tpy += py[3]
        self.trs += rs[3]
        same = py[:3] == rs[:3]
        self.ok += same
        if not same:
            self.bad.append(name)
        print("  %-6s %-70s py %6.2f s  rs %6.2f s  (%d lines)" % ("ok" if same else "DIFF", name[:70], py[3], rs[3],
                                                                    py[0].count("\n")), flush=True)
        if not same and VERBOSE:
            import difflib
            for i, (a, b) in enumerate(((py[0], rs[0]), (py[1], rs[1]))):
                d = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))
                if d:
                    print("\n".join(("stdout" if i == 0 else "stderr",) + tuple(d[:40])))
            if py[2] != rs[2]:
                print("    exit codes: python %d, rust %d" % (py[2], rs[2]))
        return py[0]


def load(path):
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import symkeys
    return symkeys, symkeys.from_json(json.load(open(path)))


def edit_sets(S, f, cap=40):
    """Edit sets for whatif --batch: every class at named symbols, del, swap, #E anchors, | joins, $o, bad ones."""
    named = [s for s in f.syms if S.visible(f, s, False) and s.name and not s.name.startswith("$")]
    opt = [s for s in f.syms if s.phase == "opt" and id(s) in S.sort_syms(f)]
    step = max(1, len(named) // cap)
    sets = []
    for k, s in enumerate(named[::step][:cap]):
        an = S.anchor_of(f, s)
        sets += ["add:frame@%s:1" % an, "add:frame@%s:%d" % (an, 3 + k % 30), "add:tmp@%s:%d" % (an, 1 + k % 7),
                 "add:glob@%s:2" % an, "add:other@%s:1" % an, "add:hash@%s:2" % an, "sub:frame@%s:1" % an,
                 "sub:tmp@%s:2" % an, "del:%s" % an]
        x = S.expand_inline(f, "add:frame@%s:2" % an)
        if "|" in x:
            sets.append(x)
    for a, b in zip(named[::step], named[1::step]):
        sets.append("swap:%s,%s" % (S.anchor_of(f, b), S.anchor_of(f, a)))
    for s in opt[:: max(1, len(opt) // 10)][:10]:
        sets += ["add:hash@%s:3" % S.label(s), "sub:hash@%s:1" % S.label(s)]
    ev = [i for i, e in enumerate(f.events) if e[0] in ("inl+", "pool")]
    for i in ev[:: max(1, len(ev) // 6)][:6]:
        sets.append("add:frame@#%d:4 add:tmp@#%d:1" % (i, i))
    if len(named) >= 2:
        sets.append("add:frame@%s:2 sub:frame@%s:1" % (S.anchor_of(f, named[0]), S.anchor_of(f, named[-1])))
    locs = [s for s in named if s.cls == "frame" and s.kind == 4 and not s.inl]
    sets += ["move:%s,%s" % (S.anchor_of(f, b), S.anchor_of(f, a)) for a, b in list(zip(locs, locs[1:]))[:6]]
    sets += ["move:no_such,also_none", "bogus:x", "add:frame@no_such_symbol_xyz:1"]
    return sets


def sites_for(S, f, cap):
    """--site specs from the function's pass-2 sorts: the wanted order reversed (and the current one)."""
    keyed, rest = [], []
    for e in f.events:
        if e[0] != "sort" or e[1] != 2 or len(e[4]) < 2:
            continue
        a, b = S.opname(e[4][0]), S.opname(e[4][1])
        if not a or not b or a == b or ">" in a + b or ":" in a + b:
            continue
        # sorts whose two operands both follow a symbol key first (a search runs), then any (blocked verdicts)
        (keyed if "key " in a and "key " in b else rest).append("%d:%s>%s" % (e[3], b, a))
    step = max(1, len(keyed) // max(1, cap))
    return (keyed[::step] + rest)[:cap]


def func_cases(D, S, path, f, nlev, match=None, sites=True):
    fn = f.name
    sel = ["--from", path, "--func", fn]
    D.case("keys %s" % fn, ["keys"] + sel)
    D.case("keys --all %s" % fn, ["keys"] + sel + ["--all"])
    D.case("keys --phase opt --all %s" % fn, ["keys"] + sel + ["--phase", "opt", "--all"])
    sets = edit_sets(S, f)
    tf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    tf.write("\n".join(sets) + "\n# a comment\n\n")
    tf.close()
    D.case("whatif --batch (%d sets) %s" % (len(sets), fn), ["whatif"] + sel + ["--batch", tf.name])
    D.case("whatif --batch --compact %s" % fn, ["whatif"] + sel + ["--batch", tf.name, "--compact"])
    D.case("whatif --batch - (stdin) %s" % fn, ["whatif"] + sel + ["--batch", "-"], stdin="\n".join(sets[:10]) + "\n")
    if sets:
        D.case("whatif --show %s" % fn, ["whatif"] + sel + [sets[0], "--show", r"\$o|_"])
        D.case("whatif --pass 1 %s" % fn, ["whatif"] + sel + [sets[min(1, len(sets) - 1)], "--pass", "1"])
    users = [s for s in f.syms if s.user and s.cls == "frame" and s.name and not s.name.startswith("$")]
    for k, s in enumerate(users[:nlev]):
        v = S.anchor_of(f, s)
        tgt = (["--above", str(s.key + 3 + k)], ["--below", str(max(1, s.key - 1))], ["--mod8", str((s.key + 3) % 8)],
               ["--hash-below", "0x%x" % max(1, S.h16(s.key) - 1)], ["--to", "%d-%d" % (s.key + 30, s.key + 200)])[k % 5]
        D.case("levers --var %s %s %s" % (v, " ".join(tgt), fn), ["levers"] + sel + ["--var", v, "--max", "6"] + tgt)
    if users and nlev:
        s = users[0]
        D.case("levers --var --no-inline --line --keep %s" % fn, ["levers"] + sel + ["--var", S.anchor_of(f, s), "--above",
               str(s.key), "--no-inline", "--line", "0-100", "--keep", "^_?[a-m]"])
        if match:
            D.case("levers --match %s" % fn, ["levers"] + sel + ["--var", S.anchor_of(f, s), "--above", "0", "--match", match,
                                                               "--n", "1,2,16", "--classes", "frame,tmp,hash"])
    if sites:
        # a sort named by its K, the rest kept (whole, listed, some free), declarations moved
        ks = [k for k, i in enumerate(i for i, e in enumerate(f.events) if S.is_sort(e)) if f.events[i][1] == 2 and
              len(f.events[i][4]) > 1 and any(S.key_dependent(o) for o in f.events[i][4])]
        for k in (ks[len(ks) // 2:][:1] if ks else []):
            K = ["levers"] + sel + ["--site", "K%d:2nd>1st" % k, "--max", "3", "--top", "6", "--classes", "frame,tmp,move"]
            D.case("levers --keep-rest K%d %s" % (k, fn), K + ["--keep-rest", "--note", "a note"])
            D.case("levers --keep-sorts --free-sorts K%d %s" % (k, fn), K + ["--keep-sorts", ",".join(map(str, ks[::2])),
                                                                            "--free-sorts", ",".join(map(str, ks[1::3]))])
        for st in sites_for(S, f, nlev):
            D.case("levers --site %s %s" % (st, fn), ["levers"] + sel + ["--site", st, "--max", "3", "--top", "5"])
        ss = sites_for(S, f, 3)
        if len(ss) >= 2:
            D.case("levers --site x%d --depth 3 %s" % (len(ss), fn), ["levers"] + sel + sum((["--site", x] for x in ss), []) +
                   ["--max", "2", "--depth", "3", "--pool", "12", "--classes", "frame,tmp,glob,hash", "--per-expansion"])


def main():
    if "--export" in sys.argv:
        path, build = os.path.abspath(arg("--export")), arg("--c2", "14.00")
        os.environ["C2_BUILD"] = build
        S, funcs = load(path)
        D = Diff(build)
        sel = [f for f in funcs if f.name and S.c2trace.func_match(arg("--func", ""), f.name)]
        D.case("keys (all functions)", ["keys", "--from", path, "--func", arg("--func", "")])
        for f in sel:
            func_cases(D, S, path, f, int(arg("--levers", "2")), arg("--match"), "--no-sites" not in sys.argv)
    else:
        os.environ["C2_BUILD"] = "17.00"
        base = os.path.join(HERE, "tests", "data", "symkeys17", "symkeys.json")
        L = os.path.join(HERE, "tests", "data", "symkeys17_levers")
        S, funcs = load(base)
        D = Diff("17.00")
        D.case("keys (all 10 functions)", ["keys", "--from", base, "--func", ""])
        D.case("keys --brief (all)", ["keys", "--from", base, "--func", "", "--brief"])
        D.case("keys --grep", ["keys", "--from", base, "--func", "", "--grep", "frame"])
        for f in funcs:
            fn = re.sub(r"^\?([^@]+)@.*$", r"\1", f.name)
            ref = os.path.join(L, fn + ".json")
            func_cases(D, S, base, f, 1 if "--quick" in sys.argv else 4, ref if os.path.exists(ref) else None)
        for fn, edits in (("kparams", ["add:frame@r:28"]), ("kx87", ["add:frame@s:1", "add:frame@q:4"]),
                          ("kdead", ["sub:frame@r:1"]), ("kdead", [])):
            D.case("compare %s %s" % (fn, " ".join(edits)), ["compare", "--from", base, "--func", fn] + edits +
                   ["--vs", os.path.join(L, fn + ".json")])
        # x64 intrinsic sorts (operands that are OPARG temps, nested intrinsics: def trees, symkeys.md 10.1)
        I = os.path.join(HERE, "tests", "data", "symkeys17_intrin")
        for ex, ref, edits in (("base.json", "flip.json", ["swap:b,a", "swap:y,x"]),
                               ("order.json", "order_mfirst.json", ["swap:m,a"])):
            _, fi = load(os.path.join(I, ex))
            for f in fi:
                func_cases(D, S, os.path.join(I, ex), f, 1 if "--quick" in sys.argv else 4, os.path.join(I, ref))
                D.case("compare %s %s" % (ex, " ".join(edits)), ["compare", "--from", os.path.join(I, ex), "--func",
                                                                 f.name] + edits + ["--vs", os.path.join(I, ref)])
        # weights through subtrees (weight trees, symkeys.md 10.5) and the --match shape check
        T = os.path.join(HERE, "tests", "data", "symkeys17_subtree")
        _, ft = load(os.path.join(T, "base.json"))
        for f in ft:
            func_cases(D, S, os.path.join(T, "base.json"), f, 1 if "--quick" in sys.argv else 4, os.path.join(T, "pad.json"))
            D.case("compare sub %s add:frame@v:30" % f.name, ["compare", "--from", os.path.join(T, "base.json"), "--func",
                                                              f.name, "add:frame@v:30", "--vs", os.path.join(T, "pad.json")])
        D.case("compare pair.cpp swap:c,a swap:b,a", ["compare", "--from", os.path.join(T, "pair.json"), "--func", "f",
                                                     "swap:c,a", "swap:b,a", "--vs", os.path.join(T, "pair_var.json")])
        D.case("levers --match pair_var", ["levers", "--from", os.path.join(T, "pair.json"), "--func", "f", "--var", "a",
                                           "--above", "40", "--max", "2", "--match", os.path.join(T, "pair_var.json")])
        D.case("levers --match shape mismatch", ["levers", "--from", base, "--func", "kthis", "--var", "b", "--above", "40",
                                                 "--max", "2", "--match", os.path.join(T, "shape_ref.json")])
        D.case("levers --var r --above 40 (run_tests)",["levers", "--from", base, "--func", "kparams", "--var", "r", "--above",
                                                        "40", "--max", "30"])
        D.case("levers --site 1:s>[p (run_tests)", ["levers", "--from", base, "--func", "kx87", "--site", "1:s>[p", "--max", "4",
                                                    "--top", "3"])
        D.case("error: no function", ["keys", "--from", base, "--func", "nosuchfunction"])
        D.case("error: no symbol", ["levers", "--from", base, "--func", "kparams", "--var", "nosuch", "--above", "1"])
    print("%d/%d cases agree; python %.1f s, rust %.1f s (wall clock, per-process)" % (D.ok, D.n, D.tpy, D.trs))
    if D.bad:
        print("differ: " + "; ".join(D.bad))
    return 0 if D.ok == D.n else 1


if __name__ == "__main__":
    sys.exit(main())
