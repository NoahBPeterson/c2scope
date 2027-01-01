#!/usr/bin/env python3
"""derive17: c2force's register derive on cl 17.00 x86 (Visual C++ 2012), for MSVC-2012-Decomp's functions.

usage: derive17.py --repo REPO VA [--max-compiles N] [--write FILE] [--keep DIR] [--record] [--no-why]

The search of c2force.py's x64 derive (docs/c2/c2force.md "x64: cl 17.00 NColor") on the x86 compiler, read against the
project's original (c2.dll at VA) instead of an x64 image. Each trial is a traced compile of the function's source file with
`reg FUNC VAR[#k] REG` lines; the moves are read off the register map between our listing and the original's. The project's
own compare judges byte-exactness. With --record a byte-exact set is written into the marker (`forced reg ...`), as
prove_layout.py --record does for a block order. After the lines, `# why VAR:` comments say what NColor's model (ncolsim,
docs/c2/ncolor.md 15) found decided each variable's register in the unforced compile: who held the wanted register, a
preference window, or ebx / ebp being the x86 walk's last resort; and the levers. Exit status 0: byte-exact, 5: not.

Forced compiles are an oracle: they say what the allocator would have to decide; a `forced` marker counts as done in
that project (its docs/acceptance.md).

The tool is Rust (tools/c2rs/crates/force17 derive: `c2scope derive17`), which this program starts. Here are the `# why`
lines (ncolsim is Python), which it asks for through prove_layout.py's host, and what derive_prio.py takes of the project."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
R2E = {"r" + x: "e" + x for x in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp")}


def load(repo):
    """The project's modules and this checkout's, as names of this module."""
    global build, check, coff, compare, markers, target, c2force, c2trace, x64metrics
    sys.path.insert(0, HERE)
    import prove_layout
    prove_layout.load(repo)
    import build, check, coff, compare, markers, target, c2force, c2trace, x64metrics  # noqa: E401


def cl_flags(repo, path):
    import prove_layout
    return prove_layout.cl_flags(repo, path)


def rows_of(lines):
    """check.lines' text -> x64metrics rows, 32-bit registers spelled as their 64-bit masters."""
    import c2force17
    return [("+0x%04x" % k, t) for k, t in enumerate(c2force17._call("wide_rows", lines=list(lines)))]


def ours_lines(_image, code):
    """Our function's listing with relocated operands named as check.lines names the original's."""
    import prove_layout
    return prove_layout.ours_lines(code)


def why_lines(src, cl, keep, fname, wants):
    """For each derived register [VAR[#k], REG], what NColor's model says decided VAR's register in the unforced compile
    (ncolsim.explain on one traced compile with c2ncol --export's hooks: docs/c2/ncolor.md 15): VAR's own line and the
    wanted register's. -> ['#   why ...'] (empty when the compile or the record is missing)."""
    import c2ncol
    import c2trace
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
    for v, r in wants:
        name = v.split("#")[0]
        name = name[1:] if name.startswith("_") and "$" in name else name
        try:
            ex = ncolsim.explain(rec, name, r)
        except Exception as e:                      # the model is a reading aid here, never a gate
            ex = ["%s: the model failed (%s)" % (name, e)]
        rows = [ex[0]] + [x for x in ex[1:] if x.strip().split(" ")[0] in (r, "lever:")]
        out += ["#   why %s: %s" % (v, ncolsim.x86_names(rows[0]))] + \
            ["#     " + ncolsim.x86_names(x.strip()) for x in rows[1:]]
    return out


if __name__ == "__main__":
    import subprocess
    sys.path.insert(0, HERE)
    import c2trace
    cmd, env = [c2trace.engine_exe(), "derive17"] + sys.argv[1:], dict(os.environ, C2SCOPE_PYTHON=sys.executable)
    if os.name == "nt":
        sys.exit(subprocess.run(cmd, env=env).returncode)
    os.execve(cmd[0], cmd, env)              # (a caller that ends this process on its time limit ends the tool)
