# tools/icount.py's interprocedural hint (docs/c2/ipa.md). Run by run_tests.py's probe_modules() in its namespace
# (check, skip, lacking, BUILD, X64, HERE, VERBOSE). tests/data/icount_ipa.cpp: the same caller (a store to an
# address-taken local struct before a call) with the callee in the unit (c2's callee summary says it does not read
# the struct: the stores go) against the callee declared only (they stay), plus callees that do read.
import json, os, subprocess, sys, tempfile


def icount_ipa_tests():
    why = lacking("gopt") or ("x64 builds: not probed" if X64 else None) or \
        ("VC6's cl has no __declspec(noinline), which the probe's callees need" if BUILD == "13.00.9044" else None)
    if why:
        skip("icount ipa: callee-summary hint (5 checks)", why)
        return
    src = os.path.join(HERE, "tests", "data", "icount_ipa.cpp")
    d = tempfile.mkdtemp()

    def run(p):
        js = os.path.join(d, p + ".json")
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "icount.py"), src, "--func", "::%s_ours" % p,
                            "--vs-func", "::%s_orig" % p, "--json", js, "--", "/O2", "/MT", "/Gy", "/TP"],
                           capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        j = json.load(open(js)) if os.path.exists(js) else {}
        whys = [it.get("why", "") for r_ in j.get("runs", []) for it in r_["items"]]
        return j.get("ours", 0) - j.get("orig", 0), sorted(j.get("classes", {})), any("interprocedural" in w for w in whys)

    # in-unit noinline callee that writes *out and never reads it: all four stores of the extern variant are gone
    check("icount ipa: callee body in the unit (noinline), never reads *out: 4 stores + xor gone, hint",
          run("ipa"), (-5, ["removed-by:DeadStores:callee-summary"], True))
    # the callee reads *out: same code as the extern call, nothing to explain
    check("icount ipa: callee body reads *out: same count, no hint", run("ipa_read"), (0, [], False))
    # the callee hands the pointer to another unit: counts as read
    check("icount ipa: callee passes the pointer to an extern: same count, no hint", run("ipa_pass"), (0, [], False))


icount_ipa_tests()


# --suggest (tools/icount_suggest.py, docs/c2/icount.md section 7): the candidate generators offline on a snippet, the
# verdict arithmetic, and one compiled run on tests/data/icount_suggest.cpp (the original names a subexpression ours
# writes twice; the edit that names it removes the run)
def icount_suggest_tests():
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import icount_suggest as G
    snip = "\n".join([
        "struct V { float x, y, z; };",                                    # 1
        "struct A { float scale; V* subs; V* cur; };",                     # 2
        "float f(A* r, V* a, V* b, float t, float* out) {",                # 3
        "    float d = a->x - b->x;",                                      # 4
        "    float s = (a->y - b->y) + d * t + r->subs->z;",               # 5
        "    *out = s * d + r->cur->x * r->cur->y;",                       # 6
        "    float q = r->subs[0].x + r->subs[0].y;",                      # 7
        "    return s * (a->x - b->x) - q;",                               # 8
        "}", ""])
    S = G.Src(snip)
    T = G.Types([snip])

    def gen(verdict, ln, only=None):
        eds, why = G.generate(S, T, verdict, ln, only)
        return eds, why

    def lines(ed):
        return [x.strip() for x in ed.apply(snip).split("\n")]
    swaps, _ = gen("x87:Schedule", 5, ["swap"])
    got = sorted(lines(e)[4] for e in swaps if e.line == 5)
    check("icount suggest: swap is exact: the two operands of ONE + or * (a moved sum is parenthesised, never a re-association) (offline)",
          got, sorted(["float s = r->subs->z + ((a->y - b->y) + d * t);", "float s = d * t + (a->y - b->y) + r->subs->z;",
                       "float s = (a->y - b->y) + t * d + r->subs->z;"]))
    check("icount suggest: no edit adds or removes a line (offline)",
          all(e.apply(snip).count("\n") == snip.count("\n") for ln in (4, 5, 6, 7, 8)
              for e in gen("x87:Schedule", ln)[0] + gen("removed-by:GlobalOptimize/CSE", ln)[0]), True)
    inl, _ = gen("x87:Schedule", 6, ["inline"])
    check("icount suggest: inline un-names a local: the declaration blanked, both uses spelled with its expression (offline)",
          [lines(e)[3:7] for e in inl if e.name == "inline:d"],
          [["", "float s = (a->y - b->y) + (a->x - b->x) * t + r->subs->z;",
            "*out = s * (a->x - b->x) + r->cur->x * r->cur->y;", "float q = r->subs[0].x + r->subs[0].y;"]])
    nm2, _ = gen("removed-by:GlobalOptimize/LocalCopyProp", 7, ["name2", "alias2", "ptrlocal", "index"])
    check("icount suggest: alias2 / ptrlocal take the member's declared type from the source (offline)",
          sorted({e.name + ":" + e.what.split("`")[1] for e in nm2 if e.gen in ("alias2", "ptrlocal")}),
          sorted({"alias2:V& ic_r = r->subs[0];", "alias2:V*& ic_r = r->subs;", "alias2:V*& ic_r = r->cur;",
                  "ptrlocal:V* ic_q = r->subs;", "ptrlocal:V* ic_q = r->cur;"}))
    check("icount suggest: a class with no mechanical edit says why instead of inventing one (offline)",
          [bool(gen(v, 5)[1]) and not gen(v, 5)[0] for v in ("regalloc:callee-saved", "regalloc:enterload", "merged:FgDoLateFlowOpts",
                                                          "removed-by:GlobalOptimize/DeadStores")], [True] * 4)
    # the verdict arithmetic
    base = dict(counts={("extra", 5): 2, ("missing", 6): 1, ("extra", 9): 1}, items=4)
    mk = lambda c: dict(counts=collections.Counter(c), items=sum(c.values()))
    import collections
    J = G.judge
    check("icount suggest: judge: yes / better / partly / worse / no (offline)",
          [J(base, mk({("extra", 9): 1}), [("extra", 5), ("missing", 6)])[0],
           J(base, mk({("extra", 5): 2, ("missing", 6): 1}), [("extra", 5)])[0],
           J(base, mk({("extra", 5): 1, ("missing", 6): 1, ("extra", 9): 1}), [("extra", 5)])[0],
           J(base, mk({("extra", 5): 2, ("missing", 6): 1, ("extra", 9): 1, ("extra", 3): 2}), [("extra", 5)])[0],
           J(base, mk({("extra", 5): 2, ("missing", 6): 1, ("extra", 9): 1}), [("extra", 5)])[0]],
          ["yes", "better", "partly", "worse", "no"])
    if lacking("gopt") or X64:
        skip("icount suggest: compiled run on tests/data/icount_suggest.cpp", lacking("gopt") or "x64 builds: not probed")
        return
    d = tempfile.mkdtemp()
    js = os.path.join(d, "s.json")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "icount.py"), os.path.join(HERE, "tests", "data", "icount_suggest.cpp"),
                        "--func", "::sg_ours", "--vs-func", "::sg_orig", "--suggest", "--suggest-cap", "3", "--suggest-compiles", "8",
                        "--allow-local", "--json", js, "--", "/O2", "/MT", "/Gy", "/TP"], capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-4000:], r.stderr[-2000:])
    j = json.load(open(js)) if os.path.exists(js) else {}
    cands = [c for e in j.get("suggest", {}).get("runs", []) for c in e["candidates"]]
    best = [c for c in cands if c.get("verdict") == "yes"]
    check("icount suggest: compiled: naming the repeated subexpression (name2) removes the run and adds none",
          sorted({c["name"] for c in best}) and "name2" in {c["name"] for c in best}, True)
    check("icount suggest: compiled: the judged edit's instruction count and bdiff are reported",
          bool(best) and all(isinstance(c.get("ours"), int) and c.get("bdiff") is not None for c in best if "ours" in c), True)


icount_suggest_tests()
