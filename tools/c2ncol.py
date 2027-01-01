#!/usr/bin/env python3
"""Which register NColor (cl 17.00 x64 and x86, 19.29, 19.38) gave every candidate, in which order, and why, traced.
Doc: docs/c2/ncolor.md; `c2ncol.py --help` has the options.

usage: c2ncol.py SRC --func F [--why] [--absent] [--raw] [--keep DIR] [-- <cl args>]   (--c2 17.00, 17.00-x86, 19.38)
       c2ncol.py SRC --export OUT.json [--func F] [--il [--cov] [--dpa]] [-- <cl args>]
       c2ncol.py diff LEFT.json RIGHT.json --func F [--watch var other@last] [--fail-on-change]   (ncoldiff.py)

The tool is Rust (tools/c2rs/crates/ncol: `c2scope ncol`). This program starts it, and gives the Python tools that trace
NColor with hooks of their own (ncolsim, derive_prio, c2force, realize) the hook texts and the reader through it.
"""
import json, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ncoldiff
if __name__ == "__main__" and sys.argv[1:2] == ["diff"]:
    raise SystemExit(ncoldiff.main(sys.argv[2:]))

import c2build   # noqa: E402  (--c2 is taken out of argv here)
import c2trace   # noqa: E402

# event kinds: a hook's place in hooks() and the ones a tool appends in this order (crates/ncol/src/hooks.rs NUMBERED)
CAND, FIRST, STORE, GIVEBACK, REWRITE, STATE, FN, PREF, PRE, REGSET, PERFUNC = range(11)


def _call(what, log="", **kw):
    req = dict(kw, call=what, build=c2build.name(), root=c2trace.ROOT)
    try:
        return json.loads(c2trace.engine().ncol_call(json.dumps(req), log))
    except ValueError as e:
        if what == "layout":
            sys.exit(str(e))                # a build without the probes: say which have them
        raise


_LAYOUT = {}


def _layout():
    b = c2build.name()
    if b not in _LAYOUT:
        _LAYOUT[b] = _call("layout")
    return _LAYOUT[b]


def __getattr__(name):
    """The probes and sizes (module attributes, read when asked for: the engine may not be needed)."""
    key = {"PRE_HOOK": "before", "REGSET_HOOK": "regset", "PERFUNC_HOOK": "perfunc", "NBLK": "nblk", "NTUP": "ntup"}.get(name)
    if key is None:
        raise AttributeError("module 'c2ncol' has no attribute %r" % name)
    return _call("constants")[key]


def ncol_cfg():
    """The selected build's `ncol` table (19.29, 19.38), or None."""
    return c2build.get("ncol")


def is_x86():
    return c2build.get("arch") == "x86" and "ncol" in (c2build.get("hooks") or {})


def is_modern_x64():
    return bool(ncol_cfg())


def hooks():
    return list(_layout()["hooks"])


def why_specs():
    return _layout()["why_specs"]


def state_export_specs():
    return _layout()["state_export_specs"]


def avail_regs():
    return _layout()["avail_regs"]


def prefwin_regs():
    return _layout()["prefwin_regs"]


def curfunc():
    return _layout()["curfunc"]


def _tuples(f):
    """The record as the Python tools take it: pairs as tuples, registers as numbers."""
    pairs = lambda v: [tuple(x) for x in v]
    for c in f["cands"]:
        for d in (c, c.get("prio_input") or {}):
            if "ranges" in d:
                d["ranges"] = pairs(d["ranges"])
        if c.get("prefwin"):
            c["prefwin"] = tuple(c["prefwin"])
        if "prefs" in c:
            c["prefs"] = [pairs(p) for p in c["prefs"]]
    for k in ("avail", "prefwin"):
        if k in (f.get("state") or {}):
            f["state"][k] = {int(r): pairs(v) for r, v in f["state"][k].items()}
    if "rbp_avail" in (f.get("state") or {}):
        f["state"]["rbp_avail"] = pairs(f["state"]["rbp_avail"])
    return f


def parse_all(text, fn_flags=False, absent0=None, prio_kind=None):
    """A log's NColor runs, one record each: {func, cands, given, state, ..} (crates/ncol/src/record.rs). fn_flags: the FN
    event's last word is FUNC+0xe4; prio_kind: the number of the build's prio_hook; absent0: of the first --absent hook."""
    fns, notes = _call("parse", text, fn_flags=fn_flags, absent0=absent0, prio_kind=prio_kind)
    for n in notes:
        print(n, file=sys.stderr)
    return [_tuples(f) for f in fns]


def report(cands, given, state=None, absent=None):
    return _call("report", cands=cands, given=list(given or []), state=state, absent=absent)


def normalize_raw_il(lines, build):
    """ncolil's: a modern build's IL dump lines in 17.00's layout."""
    return json.loads(c2trace.engine().ncol_call(json.dumps(dict(call="raw_il", build=build, root=c2trace.ROOT, lines=list(lines))), ""))


def normalize_phys_regs(lines):
    return _call("register_names", lines=list(lines))


def main(argv):
    """The command with this process's own way of compiling (c2ltcg.py puts a traced link in the compile's place)."""
    p = _call("plan", argv=list(argv))
    end = p.get("ended")
    if end is None:
        t = p["trace"]
        for k, v in t["env"]:
            os.environ.setdefault(k, v)
        _, _, rc, out, log = c2trace.run_trace(t["src"], t["hooks"], t["cl"] or ["/O2"], keep=t["keep"], func=t["func"] or False)
        if rc:
            sys.stdout.write(out)
            return rc
        end = _call("answer", log, argv=list(argv))
    sys.stdout.write(end["stdout"])
    sys.stderr.write(end["stderr"])
    return end["status"]


if __name__ == "__main__":
    if os.environ.get("C2TRACE_LTCG", "") not in ("", "0"):       # a traced link: tools/c2fltcg.py's, in this process
        sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
    sys.exit(subprocess.run([c2trace.engine_exe(), "ncol"] + sys.argv[1:]).returncode)
