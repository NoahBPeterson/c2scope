#!/usr/bin/env python3
"""derive17: c2force's register derive on cl 17.00 x86 (Visual C++ 2012), for MSVC-2012-Decomp's functions.

usage: derive17.py --repo REPO VA [--max-compiles N] [--write FILE] [--keep DIR] [--record] [--no-why]

c2force.py's x64 derive (search64: docs/c2/c2force.md "x64: cl 17.00 NColor") on the x86 compiler: the same NColor
hooks and decision point (the build table 17.00.61030-x86 has both), read against the project's original (c2.dll at
VA) instead of an x64 image. Each trial is a traced compile of the function's source file with `reg FUNC VAR[#k] REG`
lines; the moves are read off x64metrics' register map between our listing and the original's (both spelled with
64-bit register names, so its slot masking and register families apply unchanged; the lines go to the DLL with the
32-bit names). The project's own compare judges byte-exactness. With --record a byte-exact set is written into the
marker (`forced reg ...`), as prove_layout.py --record does for a block order. After the lines, `# why VAR:` comments
say what NColor's model (ncolsim, docs/c2/ncolor.md 15) found decided each variable's register in the unforced compile:
who held the wanted register, a preference window, or ebx / ebp being the x86 walk's last resort; and the levers.

Forced compiles are an oracle: they say what the allocator would have to decide; a `forced` marker counts as done in
that project (its docs/acceptance.md)."""
import argparse
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
E2R = {"e" + x: "r" + x for x in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp")}
R2E = {v: k for k, v in E2R.items()}
BRANCH = re.compile(r"^(j\w+|loop\w*) (?:0x[0-9a-f]+|\d+)$")
WIDE = re.compile(r"\be(ax|bx|cx|dx|si|di|bp|sp)\b")


def load(repo):
    global build, check, coff, compare, markers, target, c2force, c2trace, x64metrics
    sys.path[:0] = [os.path.join(repo, "tools", "lib"), os.path.join(repo, "tools")]
    import build, check, coff, compare, markers, target  # noqa: E401
    sys.path.insert(0, HERE)
    os.environ["C2_BUILD"] = "17.00.61030-x86"
    import c2force, c2trace, x64metrics  # noqa: E401


def cl_flags(repo, path):
    _ltcg, opts = build.settings(open(os.path.join(repo, path)).read())
    return [x for x in build.BASE if x != "/c" and not x.startswith("/I")] + opts + [
        "/I" + ("" if os.name == "nt" else "Z:") + os.path.join(repo, *d) for d in (("src", "include"), ("work", "vc11", "include"))]


def rows_of(lines):
    """check.lines' text -> x64metrics rows, 32-bit registers spelled as their 64-bit masters."""
    out = []
    for k, t in enumerate(lines):
        t = re.sub(r"\s+", " ", t.strip())
        t = re.sub(r"\s*;.*$", "", t)
        t = BRANCH.sub(lambda m: m.group(1) + " L", t)             # block order is the layout's, not the registers'
        t = t.replace("fs:[tls_array]", "fs:[0x2c]")
        t = re.sub(r"\[_+tls_index\]", "[tls_index]", t)           # an object that is not linked keeps its underscores
        out.append(("+0x%04x" % k, WIDE.sub(lambda m: "r" + m.group(1), t)))
    return out


def ours_lines(image, code):
    """Our function's listing with relocated operands named as check.lines names the original's."""
    out = []
    for i in compare.MD.disasm(bytes(code.bytes), 0):
        ops = i.op_str
        s = [code.rel[k][1].name for k in range(i.address, i.address + i.size) if k in code.rel]
        if s and i.bytes[0] in (0xE8, 0xE9):
            ops = check.short(s[0])
        elif s:
            k0 = next(k for k in range(i.address, i.address + i.size) if k in code.rel)
            v = int.from_bytes(bytes(code.bytes[k0:k0 + 4]), "little")
            nm = check.short(s[0])
            ops = ops.replace(hex(v), nm) if v else re.sub(r"\[0\]|(?<=, )0$|^0$", lambda m: "[%s]" % nm if m.group(0) == "[0]" else nm, ops)
        out.append("%-6s %s" % (i.mnemonic, ops))
    return out


def why_lines(src, cl, keep, fname, dirs):
    """For each derived `reg FUNC VAR REG` line, what NColor's model says decided VAR's register in the unforced compile
    (ncolsim.explain on one traced compile with c2ncol --export's hooks: docs/c2/ncolor.md 15): VAR's own line and the
    wanted register's. -> ['#   why ...'] (empty when the compile or the record is missing)."""
    import c2ncol
    import ncolsim
    try:
        _, _, rc, _out, text = c2trace.run_trace(src, ncolsim.trace_hooks(), cl, keep=os.path.join(keep, "why"),
                                                 quiet=True, func=fname)
    except SystemExit:
        return []
    recs = [r for r in c2ncol.parse_all(text) if r["cands"] and r.get("func") == fname] if not rc else []
    if not recs:
        return []
    ncolsim.set_arch("x86")
    ncolsim.WALK = ncolsim.WALK_FULL
    rec = ncolsim.x86_record(recs[-1])
    out = []
    for _fn, v, r in dirs:
        name = v.split("#")[0]
        name = name[1:] if name.startswith("_") and "$" in name else name
        want = E2R.get(r, r)
        try:
            ex = ncolsim.explain(rec, name, want)
        except Exception as e:                      # the model is a reading aid here, never a gate
            ex = ["%s: the model failed (%s)" % (name, e)]
        rows = [ex[0]] + [x for x in ex[1:] if x.strip().split(" ")[0] in (want, "lever:")]
        out += ["#   why %s: %s" % (v, ncolsim.x86_names(rows[0]))] + \
            ["#     " + ncolsim.x86_names(x.strip()) for x in rows[1:]]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1])
    ap.add_argument("--repo", required=True)
    ap.add_argument("va")
    ap.add_argument("--max-compiles", type=int, default=30)
    ap.add_argument("--write")
    ap.add_argument("--keep")
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--no-why", action="store_true", help="skip the `# why` lines (one more traced compile: what "
                    "NColor's model says decided each derived register, ncolsim.explain)")
    a = ap.parse_args(argv)
    repo = os.path.abspath(a.repo)
    load(repo)
    image = target.Image(os.path.join(repo, "work", "target", "c2.dll"))
    va = int(a.va, 16)
    f = image.by_va[va]
    marks, _ = markers.read(repo)
    if va not in marks:
        sys.exit("derive17: no marker for 0x%08x in %s/src" % (va, repo))
    path = marks[va][2]
    path = path if path.startswith("src") else os.path.join("src", path)
    keep = os.path.abspath(a.keep) if a.keep else tempfile.mkdtemp(prefix="derive17_")
    src = os.path.join(repo, path)
    cl = cl_flags(repo, path)
    orig = rows_of(check.lines(image, image.bytes(va, f.size), va))

    # c2force's x64 pieces on this build: the listing of our function and the reg lines' register names
    def obj_func(obj, fname):
        code = coff.Object(obj).functions.get(fname)
        if code is None:
            return None
        return code, None, rows_of(ours_lines(image, code)), len(code.bytes)
    c2force.obj_func64 = obj_func
    w64 = c2force.write_force64

    def write_force(p, directives, slots=(), colours=(), more=()):
        w64(p, [(fn, v, R2E.get(r, r)) for fn, v, r in directives], slots, colours, more)
    c2force.write_force64 = write_force
    d64 = c2force.derive64

    def derive_x86(rec, pairs, fn, have=None):       # esp and ebp are the stack and frame registers on x86
        out = d64(rec, pairs, fn, have)
        return {k: v for k, v in out.items() if v not in ("rsp", "rbp") or (have or {}).get(k) == v}
    c2force.derive64 = derive_x86

    def score(fx):
        if fx is None:
            return None
        code, _sym, rows, _ext = fx
        m = x64metrics.metrics(orig, rows)
        state, why = check.judge(image, f, code)
        m["errors"] = [] if state == "exact" else (why[:1] or ["differs"])
        m["state"] = state
        return m

    log0, obj0 = c2force.compile64(src, cl, os.path.join(keep, "base"))
    code0 = check.pick(image, coff.Object(obj0), f)
    if code0 is None:
        sys.exit("derive17: %s compiles no function that stands for 0x%08x" % (path, va))
    fname = code0.name
    rec0 = c2force.ncol_rec(log0, fname)
    if rec0 is None:
        sys.exit("derive17: no NColor run for %s" % fname)
    m0 = score(obj_func(obj0, fname))
    print("# %s (%s): %d NColor candidates; unforced: edits %d shape %d mapcost %d, %s" % (
        fname, path, len(rec0["cands"]), m0["edits"], m0["edits_noreg"], m0["mapcost"], m0["state"]))
    say = lambda t: print(t if not isinstance(t, dict) else "#   edits %d shape %d mapcost %d %s" % (
        t["edits"], t["edits_noreg"], t["mapcost"], t.get("state", "")))      # noqa: E731
    d, ms, n = c2force.search64(src, cl, keep, fname, rec0, m0, score, a.max_compiles, say=say)
    lines = ["reg %s %s %s" % (fn, v, R2E.get(r, r)) for fn, v, r in c2force.dirs_of(fname, d)]
    print("# derived in %d compile(s): edits %d shape %d mapcost %d, %s" % (n, ms["edits"], ms["edits_noreg"],
                                                                          ms["mapcost"], ms.get("state")))
    for x in lines:
        print(x)
    if lines and not a.no_why:
        for x in why_lines(src, cl, keep, fname, c2force.dirs_of(fname, d)):
            print(x)
    if a.write:
        with open(a.write, "w") as fh:
            fh.writelines(x + "\n" for x in lines)
    if a.record:
        if ms.get("state") != "exact":
            sys.exit("--record: not byte-exact with the derived lines; the marker is unchanged")
        note = "; ".join("reg %s %s" % tuple(x.split()[2:4]) for x in lines)
        markers.set_state(src, va, "forced", note)
        print("recorded: // @ 0x%08x forced %s" % (va, note))
    return 0 if ms.get("state") == "exact" else 5


if __name__ == "__main__":
    sys.exit(main())
