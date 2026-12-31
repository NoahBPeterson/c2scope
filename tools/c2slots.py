#!/usr/bin/env python3
"""Stack-slot packing: what c2's packer did, a replay model, what-if edits, and the original's slot map.
Doc: docs/c2/slots.md

usage: c2trace.py slots <src> --func F [--export SNAP.json] [--keep DIR] [--all] [--tried N]
                        [--what EDIT ...] [--orig ORIG.s | --image EXE --va VA] [--search] [--top K]
                        [--diff] [--quiet] [--ebpadj trace|model] [-- <cl args>]
       c2slots.py what SNAP.json EDIT [EDIT ...]          what-if on an exported snapshot (no compile)
       c2slots.py search SNAP.json --asm OUR.asm (--orig ORIG.s | --image EXE --va VA) [--top K] [--limit N]
                                                          (OUR.asm: DIR/<stem>.asm of the snapshot's compile with --keep DIR)
       c2slots.py orig (--orig ORIG.s | --image EXE --va VA)   the original's frame slots alone (push depth removed)
       c2slots.py ebpadj [--ebpadj trace|model] SNAP.json ...   the traced EBP adjustment against the model's
       c2slots.py log LOG --asm OUR.asm [--func F] [..]   the report from a kept trace log and listing (no compile)

The tool is the Rust crate tools/c2rs/crates/slots (`c2scope slots`); `--help` prints its usage. This file starts it,
and gives the Python tools that import from it (c2force.py, realize.py, framefields.py, effectmine.py, x87round.py)
the same answers through the extension module. A snapshot there is the parsed JSON of `--export`, its `elems` and
`listing` keyed by element number.
"""
import json, os, re, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine

# a frame variable in a listing's operand (framefields.py)
OPSYM = re.compile(r"([_$A-Za-z0-9?@]+)\[(?:esp|ebp|rsp|rbp|r1[0-5]\b)")


def _ask(cmd, **question):
    """One question to crates/slots (api.rs); its refusal ends the tool, as the command would."""
    a = json.loads(engine.engine().slots(engine.ROOT, json.dumps({cmd: question})))
    if "error" in a:
        sys.exit(a["error"])
    return a["ok"]


def _ask_listing(cmd, **question):
    """The same, but a listing that cannot be read is a ValueError (the callers go on without the answer)."""
    try:
        return _ask(cmd, **question)
    except SystemExit as e:
        raise ValueError(str(e.code))


def _keyed(d):
    return {int(k): v for k, v in d.items()}


def _numbered(s):
    s["elems"], s["listing"] = _keyed(s["elems"]), _keyed(s.get("listing", {}))
    return s


def _sent(s):
    return {k: v for k, v in s.items() if k not in ("_bad", "_asm")}


def _unit():
    um = sys.modules.get("unitcompose")
    return getattr(um, "ACTIVE", None) if um else None


def engine_env():
    """The environment of a c2scope slots / slotwant process: a composed unit's line map goes with it."""
    env = dict(os.environ)
    if _unit():
        env["C2SCOPE_UNIT_MAP"] = json.dumps(_unit())
    return env


def is_x64():
    import c2build
    return c2build.get("arch") == "x64"


def build_info():
    """What a traced compile hooks on the selected build (hooks, roles, rules); exits when the build is not ported."""
    return _ask("build_info")


# ---------------------------------------------------------------- snapshots
def trace(src, func, cl, keep=None):
    """A traced compile with the slots hooks: (info, the functions `func` selects, the listing's path, the directory).
    A function is {"name": .., "snap": its snapshot}; the one named exactly `func` comes first."""
    import c2trace
    info = build_info()
    d = keep or tempfile.mkdtemp(prefix="c2slots_")
    _img, _hk, rc, out, log = c2trace.run_trace(src, info["expanded"], cl, keep=d, quiet=True)
    if rc:
        sys.stdout.write(out)
    asm = os.path.join(c2trace.keep_path(d), os.path.splitext(os.path.basename(src))[0] + ".asm")
    snaps = _ask("snapshots", log=log, func=func or "", asm=asm, unit=_unit())
    return info, [dict(name=s["func"], snap=_numbered(s)) for s in snaps], asm, d


def listing_slots(asm, func):
    """{listing symbol: dict(off, size, refs, line, first, call)} for one function of a /FAsc listing."""
    got = _ask("listing_slots", asm=asm, func=func)
    if got is None:
        raise KeyError(func)
    return got


def attach_listing(F, syms):
    """{element: dict(lname, loff, lsize, lrefs, line, ..)} of a traced function (paired with `syms`, its listing's)."""
    return F["snap"]["listing"]


def snapshot(F, info, lst=None):
    """The snapshot of one traced function, with the listing entries `lst`."""
    return dict(F["snap"], listing=lst or {})


def load(path):
    with open(path) as f:
        return _numbered(json.load(f))


def base_order(s):
    """Visiting order = element index order (EnumerateStackElements numbers the sorted list)."""
    return sorted(s["elems"])


def _result(r):
    r["offs"], r["log"] = _keyed(r["offs"]), _keyed(r["log"])
    return r


class model_of:
    """The packer replay of a snapshot: run(order) -> {offs, log, created, cols, nfixed, T, ..}."""

    def __init__(self, s):
        self.s = s

    def run(self, order, record=False):
        return _result(_ask("run", snap=_sent(self.s), order=list(order)))


def run_edits(s, edits):
    """(the model's result after the what-if edits, the edited elements)."""
    got = _ask("run_edits", snap=_sent(s), edits=list(edits))
    return _result(got["res"]), _keyed(got["elems"])


def modelled(s):
    """{bad: differences from the trace, final: {element: offset at the end} or None, agree: [same, compared, differ]}"""
    got = _ask("check", snap=_sent(s))
    got["final"] = None if got["final"] is None else _keyed(got["final"])
    return got


def _one(s, i):
    return dict(elems={i: s["elems"][i]} if i in s["elems"] else {},
                listing={i: s["listing"][i]} if i in s.get("listing", {}) else {})


def ename(s, i):
    """The listing name of element i, else its symbol's, else tv<key>."""
    return _ask("ename", snap=_one(s, i), i=i)


def resolve(s, name):
    """The element a what-if names: #IDX, a listing name, a name stem or L<line>."""
    return _ask("resolve", snap=_sent(s), name=name, unit=_unit())


# ---------------------------------------------------------------- the original
def read_orig(path=None, image=None, va=None):
    """[(va, mnemonic, operands)] of the original function: orig.s lines, or recursive descent in an image."""
    return [tuple(x) for x in _ask("read_orig", path=path, image=image, va=va)]


def orig_slots(ins):
    """[(index into ins, [frame keys])] and the walk's summary."""
    got = _ask("orig_slots", ins=[list(x) for x in ins])
    return [(k, keys) for k, keys in got["slots"]], got["info"]


def align_ins(ours, orig):
    """[(our index, orig index)] of instructions with the same mnemonic and operand shape."""
    return [tuple(p) for p in _ask("align_ins", ours=[list(x) for x in ours], orig=[list(x) for x in orig])]


def orig_map(s, asm, ins):
    """({element: (the original's offset in our packer's coordinates, votes, total)}, info)."""
    got = _ask_listing("orig_map", snap=_sent(s), asm=asm, ins=[list(x) for x in ins], image=None)
    info = got["info"]
    if "region" in info:
        info["region"] = _keyed(info["region"])
    return {i: (o, n, t) for i, o, n, t in got["om"]}, info


# ---------------------------------------------------------------- the command
def _traced_here():
    """Does the traced compile go through Python (c2ltcg.py's link, or a tool's own runner)?"""
    import c2trace
    return any(c2trace._runners().values()) or os.environ.get("C2TRACE_LTCG", "") not in ("", "0")


def main(argv):
    exe = engine.engine_exe()
    sys.stdout.flush()
    env = engine_env()
    if argv[:1] not in (["what"], ["search"], ["orig"], ["ebpadj"], ["log"]) and "--help" not in argv and \
            "-h" not in argv and _traced_here():
        return _from_python_compile(exe, argv, env)
    return subprocess.call([exe, "slots"] + argv, env=env)


def _from_python_compile(exe, argv, env):
    """The compile here, the report in the engine: `slots log` with the same options."""
    import c2trace
    cl = argv[argv.index("--") + 1:] if "--" in argv else []
    own = argv[:argv.index("--")] if "--" in argv else argv
    import argparse
    ap = argparse.ArgumentParser(prog="c2trace.py slots", add_help=False)
    ap.add_argument("src")
    ap.add_argument("--keep")
    for flag in ("--all", "--search", "--diff", "--quiet"):
        ap.add_argument(flag, action="store_true")
    ap.add_argument("--what", nargs="+", default=[])
    for opt in ("--func", "--export", "--tried", "--orig", "--asm-vs", "--image", "--va", "--top", "--limit", "--ebpadj"):
        ap.add_argument(opt)
    a = ap.parse_args(own)
    info = build_info()
    d = a.keep or tempfile.mkdtemp(prefix="c2slots_")
    _img, _hk, rc, out, log = c2trace.run_trace(a.src, info["expanded"], cl, keep=d, quiet=True)
    if rc:
        sys.stdout.write(out)
        sys.stdout.flush()
    kept = c2trace.keep_path(d)
    path = os.path.join(kept, "c2slots.log")
    with open(path, "w") as f:
        f.write(log)
    rest = [x for x in own]
    rest.remove(a.src)
    for k in range(len(rest) - 1, -1, -1):
        if rest[k] == "--keep":
            del rest[k:k + 2]
        elif rest[k].startswith("--keep="):
            del rest[k]
    asm = os.path.join(kept, os.path.splitext(os.path.basename(a.src))[0] + ".asm")
    rc = subprocess.call([exe, "slots", "log", path, "--asm", asm] + rest, env=env)
    if not a.keep:
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    return rc


if __name__ == "__main__":
    import c2trace  # noqa: F401  (takes --c2 and --unit / --f3pack out of argv)
    sys.exit(main(sys.argv[1:]))
