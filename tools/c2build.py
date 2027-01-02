#!/usr/bin/env python3
"""Which c2.dll build the tracing tools target.  Doc: docs/c2/port-1310.md

The default is cl 14.00.50727.762 (VS2005 SP1), for which nothing here is used: every tool keeps its built-in
addresses and offsets. Another build is selected with the environment variable C2_BUILD or with `--c2 BUILD` on
the command line of any tool that imports this module (c2trace.py and its subcommands, helpersweep.py, tsweep.py,
msvc.py); the option is removed from sys.argv here, before the tool parses its arguments, and exported as
C2_BUILD so that child processes (msvc.py) see it. `13.10` and `15.00` are aliases (ALIASES; 15.00 = cl 15.00.30729.01,
VS2008 SP1: docs/c2/port-1500.md).

A non-default build is described by tools/c2builds/<build>.json:
  version, c2_sha256      the pristine c2.dll this table was made for (checked by setup and install)
  image_base              c2.dll's preferred base (hex)
  patch                   cave_rva, text_vsize, entry_rva, iat_loadlibrarya (hex RVAs) for the entry-point cave
                          optional: file_delta (.text RVA minus file offset, hex; 0 when the image is
                          section-aligned on disk), nsec (number of sections, default 5), loadlib "w" (the IAT slot
                          is LoadLibraryW: the cave passes a UTF-16 name; cl 17.00 imports no LoadLibraryA),
                          name_rva (hex: the DLL name goes at this RVA, in another section's file-backed slack,
                          and .text holds only the cave's code: 17.00.50727 RTM has 0x24 bytes past .text)
  dll_build               optional: the build whose cl compiles c2trace.dll (a cross compiler's own cl makes a DLL
                          for its target, which its 32-bit c2.dll cannot load), or a list: the first one set up here
                          (17.00 and 17.00-x86: ["17.00-x86", "14.00"], so VS2012 alone will do)
  setup                   optional defaults of `setup`: {"from", "sdk", "sal"} directories relative to the repository
  dll                     c2trace.dll settings written to the trace config: regname, opname (hex VAs) and tuple /
                          symbol layout overrides (see DLL_SRC in c2trace.py, directive `set`)
  functions               {decorated name: [rva hex, contiguous size, confidence, how it was found]}: every c2
                          function a tool hooks or looks up by name on this build (`c2build.py names` checks it)
  chunks                  optional {name: [[rva, size], ..]}: code of a table function away from its entry (a build
                          with no PDB, 13.00.9466), so an address there is named; index rows of kind "chunk"
  absent_functions        base names the tools hook that this build does not carry (not in its c2.dll, not ported,
                          or not under the tools' spelling): the tool that needs one does not run on this build
  probes                  {va hex: label} mid-function hook addresses that are legal for this build
  globals                 {name: va hex}
  hooks                   {tool key: hook list or spec} replacing the 14.00 lists (regs, scratch, sched, il_spec,
                          il_default, default; scratch_x = the longer list of scratch --why/--export;
                          regs_dec = the decision events (regs_hooks.rs) of `regs --export` / `rasim check
                          --predict`, appended after regs; regs_dec_exit = {regs hook index: decision event} for
                          an event read at that hook's exit); origin = {ra, rp, gr, rm}: the IL at RewriteAsReal
                          and (13.10) at Riscify / MdmAvoidMOBStalls, and every GetReg call (OriginRole in regs_hooks.rs)
  regs_events             {regs hook index: extra event} (13.10: the FPColor events)
  regs_ops                {enterload, last}: OPENTERLOAD and the first pseudo-opcode (hex), which the decision
                          rules compare with (copied into the snapshot as `c2.ops`)
  regs_pref_sites         {regs hook index: site}: Spillcosts' preference sites when they are not x86's six at 21..26
                          (Xbox 360: four, `mov G,gr` .. `mov reg,G`; docs/c2/port-x360.md 5.1)
  regs_model              another target's registers: {names: _RegName by number, order: {class: numbers in
                          ChoosePhysReg's order}, clobber: numbers a call kills}; `regs` names registers from it and
                          `regs --export` writes it into the snapshot for rasim (absent: x86's)
  opsched, sched_delay_cmp  c2sched.py: [cost table VA, rows]; [cmp, test, jcc opcodes] when the build's
                          SchSelectInstrs has the cmp-delay rule (cl 15.00, docs/c2/port-1500.md)
The toolchain lives in work/toolchain/c2-<build> (VS2005-style layout VC/Bin, VC/INCLUDE, VC/LIB, SDK/Include,
SDK/Lib, so tools/msvc.py runs it unchanged) and work/toolchain/c2-<build>-trace (patched c2.dll + c2trace.dll).
Create both with:  uv run tools/c2build.py setup --c2 13.10 [--from DIR] [--include DIR] [--lib DIR] [--link DIR]
[--sdk DIR] [--sal DIR]. It checks all of them first and lists everything that is missing at once. What the
set-up can do without is a note; run the same command again with the option it names and the files are added to the
toolchain that is there. link.exe, the libraries and sal.h are needed where the build compiles c2trace.dll itself
(a table without "dll_build", e.g. 13.10) and a note elsewhere.
Setup ends by checking that the table carries every function the tools hook (`c2build.py names [--all] [--full]`
runs the same check). A full function index work/index/<build>/c2.dll.csv (every name carried over by
tools/c2port.py, or built from the build's own public PDB with tools/pdbindex.py --out) is not needed by any tool:
it only adds names beyond the hooked ones (`il --at` on any function, callers named instead of printed as
addresses). Setup does not create it.
"""
import csv, hashlib, json, os, re, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT = "14.00"
ALIASES = {"14.00": DEFAULT, "14.00.50727.762": DEFAULT, "vs2005": DEFAULT,
           "13.10": "13.10.3077", "vc71": "13.10.3077", "3077": "13.10.3077", "3052": "13.10.3052",
           "15.00": "15.00.30729.1", "15.00.30729.01": "15.00.30729.1", "vc9sp1": "15.00.30729.1",
           "vs2008sp1": "15.00.30729.1", "30729": "15.00.30729.1",
           "17.00": "17.00.61030-x64", "17.00-x64": "17.00.61030-x64", "vs2012": "17.00.61030-x64",
           "vc11": "17.00.61030-x64", "61030": "17.00.61030-x64",
           "17.00-rtm": "17.00.50727-x64", "vs2012rtm": "17.00.50727-x64", "50727-x64": "17.00.50727-x64",
           "17.00-x86": "17.00.61030-x86", "vs2012-x86": "17.00.61030-x86", "vc11-x86": "17.00.61030-x86",
           "9044": "13.00.9044", "13.00": "13.00.9044", "vc6pp": "13.00.9044",
           "8966": "12.00.8966", "12.00": "12.00.8966", "vc6stock": "12.00.8966",
           "9466": "13.00.9466", "vc70": "13.00.9466", "vs2002": "13.00.9466",
           "8153": "15.00.8153-xbox360", "xbox360": "15.00.8153-xbox360", "xenon": "15.00.8153-xbox360",
           "6251": "14.00.6251-xbox360", "xbox360-6251": "14.00.6251-xbox360", "xenon-6251": "14.00.6251-xbox360",
           "xdk6274": "14.00.6251-xbox360",
           "19.16": "19.16.27054-x64", "19.16-x64": "19.16.27054-x64", "vs2017": "19.16.27054-x64",
           "vc15": "19.16.27054-x64", "vc141": "19.16.27054-x64", "27054": "19.16.27054-x64",
           "19.16-x86": "19.16.27054-x86", "vs2017-x86": "19.16.27054-x86", "vc141-x86": "19.16.27054-x86",
           "19.29": "19.29.30159-x64", "19.29-x64": "19.29.30159-x64", "vs2019": "19.29.30159-x64",
           "vc16": "19.29.30159-x64", "vc142": "19.29.30159-x64", "30159": "19.29.30159-x64",
           "19.38": "19.38.33145-x64", "19.38-x64": "19.38.33145-x64", "33145": "19.38.33145-x64"}
_cache = {}


def _argv():
    """Take `--c2 BUILD` / `--c2=BUILD` and `--allow-local` (before any `--`) out of sys.argv and into the environment.
    `--allow-local` = EFFECTMINE_ALLOW_LOCAL=1: a traced compile the compile server does not take runs under wine here
    (c2trace.local_refused); every tool that imports this module accepts it (a no-op where nothing refuses)."""
    a = sys.argv
    end = a.index("--") if "--" in a else len(a)
    if "--allow-local" in a[1:end]:
        os.environ["EFFECTMINE_ALLOW_LOCAL"] = "1"
        del a[a.index("--allow-local", 1)]
        end -= 1
    for k in range(1, end):
        if a[k] == "--c2" and k + 1 < end:
            os.environ["C2_BUILD"] = a[k + 1]
            del a[k:k + 2]
            return
        if a[k].startswith("--c2="):
            os.environ["C2_BUILD"] = a[k][5:]
            del a[k]
            return


_argv()
try:                            # relative paths under a linked directory: read from $PWD
    import logicalcwd
    logicalcwd.fix_argv()
except ImportError:
    pass
try:                            # a note on stderr when this checkout is behind the published one (at most hourly)
    import updatecheck
    updatecheck.at_start()
except ImportError:             # tools copied elsewhere without it
    pass


def name():
    b = (os.environ.get("C2_BUILD") or DEFAULT).strip()
    return ALIASES.get(b, b)


def v13(build=None):
    """True for the 13.10 back ends and VC7.0's (13.00.9466, the same back end one release earlier): FPColor for x87
    values, Riscify, no /fp switch (port-1300-9466.md). 13.00.9044 keeps its own branches (port-1300.md)."""
    b = ALIASES.get(build, build) if build else name()
    return b.startswith("13.10") or b == "13.00.9466"


def has_fp_switch(build=None):
    """Does this build's cl have /fp:fast (Visual C++ 2005 on)? The 12.00 and 13.x compilers have only /Op."""
    b = ALIASES.get(build, build) if build else name()
    return not b.startswith(("12.", "13."))


def cli_name():
    """The shortest `--c2` spelling of this build (15.00 for 15.00.30729.1, 13.10 for 13.10.3077, 3052 for
    13.10.3052): what a printed command line passes to name it."""
    n = name()
    al = sorted((k for k, v in ALIASES.items() if v == n and re.fullmatch(r"\d+\.[\d.]+", k)), key=lambda k: (len(k), k))
    return al[0] if al else n


def table():
    """The build table, or None for the default build."""
    n = name()
    if n == DEFAULT:
        return None
    if n not in _cache:
        p = os.path.join(ROOT, "tools", "c2builds", n + ".json")
        if not os.path.exists(p):
            sys.exit("C2_BUILD=%s: no build table %s" % (n, relpath(p, ROOT)))
        _cache[n] = json.load(open(p))
    return _cache[n]


def get(key, default=None):
    t = table()
    return default if t is None else t.get(key, default)


def no_trace():
    """For a tool that compiles and traces nothing (neartriage), before it imports the trace tools: their hook lists are
    built at import whether they are read or not, so a build without them would get Unported's notes for nothing."""
    Unported.quiet = True


class Unported(list):
    """A hook list a partly ported build (table "partial": true, e.g. cl 17.00 x64) does not have: an empty list, so
    the tools import and compile (tsweep's bdiff / rdiff need no trace); what they would have read from those events
    is missing (a metric such as prio() then fails per variant). A note goes to stderr once per key."""
    _said = set()
    quiet = False

    def __init__(self, key):
        super().__init__()
        self.key = key
        if key not in Unported._said and not Unported.quiet:
            Unported._said.add(key)
            b = name()
            doc = "docs/c2/port-1916.md" if b.startswith("19.16") else (
                "docs/c2/port-1929.md" if b.startswith("19.29") else
                "docs/c2/port-1938.md" if b.startswith("19.38") else "docs/c2/port-1700.md")
            sys.stderr.write("c2 %s: '%s' events are not ported to this build (%s); tools that "
                             "read them have no data\n" % (b, key, doc))

    def __getitem__(self, i):             # import-time code that builds on an element (HOOKS[0] + ",...") gets ""
        return "" if isinstance(i, int) else Unported(self.key)


def hooks(key, default):
    """The hook list (or spec string) `key` for the selected build; `default` is the 14.00 one."""
    t = table()
    if t is None:
        return default
    h = t.get("hooks", {})
    if key not in h:
        if t.get("partial") and default is not None and not isinstance(default, str):
            return Unported(key)
        sys.exit("c2 %s: no '%s' hooks in the build table (not ported; see docs/c2/port-1310.md)" % (name(), key))
    return h[key]


WINDOWS = os.name == "nt"     # a Windows host runs the compilers directly; macOS / Linux run them under wine


def exe(path):
    """A program built here (rasim): `path.exe` on Windows."""
    return path + ".exe" if WINDOWS else path


_RUNS = {}


def rust_bin(path):
    """A tools/c2rs program (c2scope) when this host can run it, else None so the caller takes its Python path:
    C2SCOPE_PY=1, not built, or a binary of another platform (a macOS build in a Linux checkout: `OSError: Exec format
    error`). The first call per path starts it once (`--help`); a binary that cannot start gets a one-line note on
    stderr."""
    if os.environ.get("C2SCOPE_PY", "") not in ("", "0") or not os.path.isfile(path):
        return None
    if path not in _RUNS:
        import subprocess
        try:
            subprocess.run([path, "--help"], capture_output=True, timeout=60)
            _RUNS[path] = True
        except subprocess.TimeoutExpired:
            _RUNS[path] = True                  # it started
        except OSError as e:
            _RUNS[path] = False
            sys.stderr.write("note: %s cannot run on this host (%s): using the Python code (rebuild with `cargo build "
                             "--release --manifest-path tools/c2rs/Cargo.toml`, or C2SCOPE_PY=1 to silence this)\n" % (
                                 relpath(path, ROOT), e.strerror or e))
    return path if _RUNS[path] else None


def link_dir(src, dst):
    """dst -> src for a directory: a symlink, or on Windows without the symlink right (no Developer Mode, not
    elevated) a junction, which needs no right and which every Windows program follows the same way."""
    try:
        os.symlink(src, dst, target_is_directory=True)
    except OSError:
        if not WINDOWS:
            raise
        import _winapi
        _winapi.CreateJunction(os.path.abspath(src), dst)


def relpath(p, start=None):
    """os.path.relpath for messages: on Windows a path on another drive has no relative form, so it stays absolute."""
    try:
        return os.path.relpath(p, start) if start is not None else os.path.relpath(p)
    except ValueError:
        return os.path.abspath(p)


def tcpath(base, *parts):
    """`base/parts...` with each part looked up case-insensitively when the exact spelling is missing: a toolchain
    unpacked in lower case (`vc/bin`, `vc/include`, ...) on a case-sensitive filesystem (Linux, WSL) is found under
    the canonical names VC/Bin, VC/INCLUDE, VC/LIB, SDK/Include, SDK/Lib. On a case-insensitive filesystem (macOS)
    the exact spelling always exists. A part found in no spelling is kept as written (the path does not exist)."""
    p = str(base)
    for part in (q for x in parts for q in str(x).replace("\\", "/").split("/") if q):
        q = os.path.join(p, part)
        if not os.path.exists(q) and os.path.isdir(p):
            low = part.lower()
            hit = sorted(n for n in os.listdir(p) if n.lower() == low)
            if hit:
                q = os.path.join(p, hit[0])
        p = q
    return p


def toolchain(trace=False, build=None):
    """work/toolchain/c2-<build>[-trace] of the selected build (or of `build`), overridable via C2_TOOLCHAIN_DIR."""
    base = os.environ.get("C2_TOOLCHAIN_DIR") or os.path.join(ROOT, "work", "toolchain")
    return os.path.join(base, "c2-" + (build or name()) + ("-trace" if trace else ""))


def orig_c2():
    return tcpath(toolchain(), "VC", "Bin", "c2.dll")


def index_rows(build=None, full=True):
    """Function rows for image.Image: the table's functions and probes, then (full) the optional full index. A
    function whose table entry names its PDB symbol (`?Color@@YIXPAUtagFUNC@@@Z`, cl 15.00 / 17.00) carries it as
    "pdb", so a tool's exact C++ spelling finds the table row as well as the 14.00 one (image.Image.by_sym)."""
    t = table() if build is None else _table_of(build)
    base = int(t["image_base"], 16)
    rows, seen = [], set()
    for sym, v in t.get("functions", {}).items():
        rows.append(dict(va=base + int(v[0], 16), size=int(v[1]), symbol=sym, flags="function"))
        if len(v) > 3 and str(v[3]).startswith("?") and v[3] != sym:
            rows[-1]["pdb"] = v[3]
        seen.add(rows[-1]["va"])
    for n, v in t.get("icount_passes", {}).items():   # icount's pass hooks of a build without a PDB (read in the
        va = base + int(v.split()[0], 16)               # code): function starts, whatever a loose index row says
        if va not in seen:
            rows.append(dict(va=va, size=16, symbol="icount:" + n, flags="function"))
            seen.add(va)
    for va, label in t.get("probes", {}).items():
        rows.append(dict(va=int(va, 16), size=16, symbol=label, flags="probe"))
        seen.add(rows[-1]["va"])
    for sym, runs in t.get("chunks", {}).items():   # a build without a PDB (13.00.9466): a function's code away from
        for va, size in runs:                       # its entry, under its name (kind "chunk": not an entry)
            if base + int(va, 16) not in seen:
                rows.append(dict(va=base + int(va, 16), size=int(size), symbol=sym, flags="chunk"))
                seen.add(rows[-1]["va"])
    idx = index_path(build)
    if full and os.path.exists(idx):
        for r in csv.DictReader(open(idx)):
            r["va"], r["size"] = int(r["va"], 16), int(r["size"])
            if r["va"] not in seen:
                rows.append(r)
    return rows


def index_path(build=None):
    """The optional full function index of a build (work/index/<build>/c2.dll.csv): only names beyond what the tools
    use (`il --at` on any function, names in listings); the build table carries every name a shipped tool hooks."""
    return os.path.join(ROOT, "work", "index", build or name(), "c2.dll.csv")


def _table_of(build):
    n = ALIASES.get(build, build)
    if n not in _cache:
        _cache[n] = json.load(open(os.path.join(ROOT, "tools", "c2builds", n + ".json")))
    return _cache[n]


def by_symbol(rows):
    """{symbol: row} of index_rows (first row wins), with each row's PDB name ("pdb") as a second key."""
    out = {}
    for r in rows:
        out.setdefault(r["symbol"], r)
    for r in rows:
        if r.get("pdb"):
            out.setdefault(r["pdb"], r)
    return out


def lookup(by_sym, key):
    """image.Image.func for a name: the exact symbol, or on a build whose names are C++ (cl 15.00:
    ?Color@@YIXPAUtagFUNC@@@Z) the 14.00 spelling (@Color@4, _Name) when exactly one function has that base name."""
    r = by_sym.get(key)
    if r is None and key[:1] in "@_" and any(k.startswith("?") for k in by_sym):
        base = key[1:].split("@")[0]
        hit = {v["va"]: v for k, v in by_sym.items() if k.startswith("?%s@@Y" % base)}
        r = next(iter(hit.values())) if len(hit) == 1 else None
    return r


# ---------------------------------------------------------------- the names the shipped tools hook
# A tool names a c2 function by its decorated name: `@Name@N` (fastcall, 13.10 / 14.00 spelling) or `?Name@@YI...`
# (the C++ names of the cl 15.00 / 17.00 PDBs); a few look up bare base names (BARE_LISTS). Every
# such name that a build's c2.dll has must be in its table's "functions"; one it does not have (or that is not
# ported) is listed in the table's "absent_functions" (base names). `c2build.py names` and setup check this without
# the full index; tests/run_tests.py (build_table_names_tests) also checks it against the index where one exists.
NAME_RE = re.compile(r"(?<![\w?@$])(@[A-Za-z_]\w*@\d+|\?[A-Za-z_]\w*@@YI[A-Za-z0-9_@$?]*)")


def base_name(sym):
    """`@Color@4`, `?Color@@YIXPAUtagFUNC@@@Z`, `Color` -> `Color`."""
    return sym[1:].split("@")[0] if sym[:1] in "@?_" else sym.split("@")[0]


# lists of bare base names the tools look up (a pattern over the index rows, or a name compared with a row's)
BARE_LISTS = {"icount.py": ("PIPE", "FINE"), "c2force.py": ("FLOW_ENTRY",), "c2x87.py": ("FUNCS",),
              "realize.py": ("KEEP_PASSES",)}
PREFIXES = ("dop2_",)        # every function of these base-name prefixes (c2loops' pass markers: the driver phases)


def _bare_names(path, names):
    """The string constants of module-level assignments to `names` in path (a list / tuple, a dict's values, or a
    string's .split()), read without importing it."""
    import ast
    out = []
    for n in ast.parse(open(path, encoding="utf-8").read()).body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in n.targets):
            v = n.value
            if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "split" \
                    and isinstance(v.func.value, ast.Constant):
                out += v.func.value.value.split()
            elif isinstance(v, (ast.List, ast.Tuple)):
                out += [e.value for e in v.elts if isinstance(e, ast.Constant)]
            elif isinstance(v, ast.Dict):
                out += [e.value for e in v.values if isinstance(e, ast.Constant)]
    return [x for x in out if isinstance(x, str) and re.fullmatch(r"[A-Za-z_]\w*", x)]


def tool_names(build=None):
    """{name: [files]} of the c2 function names this tree hooks: decorated names in the tools, the tests and the docs
    (the hook lists a user copies), in the build table's hook lists, and the base names of BARE_LISTS."""
    out = {}
    files = []
    for sub, ext in (("tools", ".py"), ("tests", ".py"), ("docs/c2", ".md")):
        for dp, dn, fn in os.walk(os.path.join(ROOT, sub)):
            dn[:] = [d for d in dn if d not in ("remote", "c2rs", "__pycache__", "data")]
            files += [os.path.join(dp, f) for f in fn if f.endswith(ext)]
    for d in (ROOT, os.path.join(ROOT, "release")):          # README.md / AGENTS.md (release/ here, the root there)
        if os.path.isdir(d):
            files += [os.path.join(d, f) for f in os.listdir(d) if f in ("README.md", "AGENTS.md")]   # (not a user's notes)
    for p in files:
        rel = relpath(p, ROOT).replace(os.sep, "/")
        for m in NAME_RE.finditer(open(p, encoding="utf-8", errors="replace").read()):
            out.setdefault(m.group(1), set()).add(rel)
    for f, names in BARE_LISTS.items():
        p = os.path.join(ROOT, "tools", f)
        if os.path.isfile(p):
            for n in _bare_names(p, names):
                out.setdefault(n, set()).add("tools/" + f)
    t = table() if build is None else _table_of(build)
    if t is not None:
        for m in NAME_RE.finditer(json.dumps(t.get("hooks", {}))):
            out.setdefault(m.group(1), set()).add("table hooks")
    return {k: sorted(v) for k, v in out.items()}


def resolves(by_sym, key):
    """Does a tool's name find a function: a decorated name as image.Image.func does, a base name (icount) as one
    function whose decorated name starts with it."""
    if key[:1] in "@?_":
        return lookup(by_sym, key) is not None
    pat = re.compile(r"^[@_?]%s@" % re.escape(key))
    return len({r["va"] for k, r in by_sym.items() if pat.match(k)}) == 1


def check_names(build=None, full=False):
    """The tools' names that the build table does not carry: (missing, absent_stale).
    missing: {base name: [names]} of names some build table carries (or full: that this build's index resolves) which
    this table neither resolves nor lists in "absent_functions"; absent_stale: names listed as absent that the table
    carries or (full) that the index resolves. Without full the index is never read (a fresh setup has none)."""
    b = ALIASES.get(build, build) if build else name()
    t = _table_of(b)
    names = tool_names(b)
    tab = by_symbol(index_rows(b, full=False))
    have = {base_name(k) for k, r in tab.items() if r["flags"] == "function"}
    known = set()           # base names of c2 functions (some table carries them, or 14.00 has them), not examples
    i14 = os.path.join(ROOT, "work", "index", "c2.dll.csv")       # 14.00's, built by setup.py from its PDB
    if os.path.isfile(i14):
        known |= {base_name(r["symbol"]) for r in csv.DictReader(open(i14)) if r["symbol"][:1] in "@?_"}
    for f in os.listdir(os.path.join(ROOT, "tools", "c2builds")):
        if f.endswith(".json"):
            tf = _table_of(f[:-5])
            known |= {base_name(k) for k in tf.get("functions", {})}
            known |= {base_name(v[3]) for v in tf.get("functions", {}).values() if len(v) > 3 and str(v[3])[:1] == "?"}
    absent = set(t.get("absent_functions", []))
    idx = by_symbol(index_rows(b)) if full and os.path.exists(index_path(b)) else None
    missing, stale = {}, []
    for k in names:
        bn = base_name(k)
        if resolves(tab, k):
            continue
        if idx is not None and resolves(idx, k):
            if bn in absent:
                stale.append(k)
            elif k[:1] in "@?_" or bn not in have:
                missing.setdefault(bn, []).append(k)
            continue
        if bn in known and bn not in have and bn not in absent:
            missing.setdefault(bn, []).append(k)
    for k, r in (idx or {}).items():           # a prefix the tools match over the rows (c2loops: the dop2_ phases)
        if r.get("flags") == "function" and k[:1] in "@?" and base_name(k).startswith(PREFIXES) \
                and base_name(k) not in have:
            missing.setdefault(base_name(k), []).append(k)
    stale += sorted(absent & have)             # listed as absent and carried
    return missing, sorted(set(stale))


def names_report(build=None, full=False):
    missing, stale = check_names(build, full)
    b = ALIASES.get(build, build) if build else name()
    out = []
    if missing:
        out.append("c2 %s: the build table tools/c2builds/%s.json lacks %d function(s) the tools hook: %s" % (
            b, b, len(missing), ", ".join(sorted(missing))))
    if stale:
        out.append("c2 %s: listed in absent_functions but in the table or the index: %s" % (b, ", ".join(stale)))
    return out


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def _resolve_modern_vc(src, arch):
    """Resolve (bin_dir, inc_dir, lib_dir) for either legacy bin/include/lib or modern VC/Tools/MSVC/<ver> layouts."""
    if os.path.isfile(tcpath(src, "bin", "c2.dll")):
        return tcpath(src, "bin"), tcpath(src, "include"), tcpath(src, "lib")
    msvc_root = tcpath(src, "VC", "Tools", "MSVC")
    if os.path.isdir(msvc_root):
        vers = sorted(d for d in os.listdir(msvc_root) if os.path.isdir(os.path.join(msvc_root, d)))
        if vers:
            src = os.path.join(msvc_root, vers[-1])
    sub = ("Hostx86", "x64") if arch == "x64" else ("Hostx86", "x86")
    b = tcpath(src, "bin", *sub)
    if os.path.isfile(os.path.join(b, "c2.dll")):
        lib_arch = "x64" if arch == "x64" else "x86"
        return b, tcpath(src, "include"), tcpath(src, "lib", lib_arch)
    return tcpath(src, "bin"), tcpath(src, "include"), tcpath(src, "lib")


def drop_telemetry(bin_dir):
    """Remove vctip.exe, Microsoft's telemetry uploader, from one of our toolchain copies. cl starts it after a compile;
    under Wine it hangs and takes CPU for hours (2026-12-30: ten of them, two cores). cl compiles without it."""
    for f in os.listdir(bin_dir) if os.path.isdir(bin_dir) else []:
        if f.lower() in ("vctip.exe", "vctip.exe.config"):
            os.remove(os.path.join(bin_dir, f))


LINK_FILES = re.compile(r"(link\.exe(\.config)?|cvtres\.exe|dbghelp\.dll|ms(pdb|obj)\w*\.dll)$", re.I)


def _nonempty(d):
    return os.path.isdir(d) and bool(os.listdir(d))


def _has(d, name):
    return os.path.isdir(d) and any(f.lower() == name for f in os.listdir(d))


def setup_missing(src_bin, inc, lib, link, sdk, sal, own_dll=False):
    """(what stops the set-up, what only some compiles need): every missing thing, each with the option that gives it.
    own_dll: the set-up compiles c2trace.dll with this very compiler, so it cannot do without the linker, the C library
    and, when there is an SDK, sal.h."""
    stop, notes = [], []
    needed = stop if own_dll else notes
    if not _has(src_bin, "cl.exe"):
        stop.append("cl.exe: not in %s (--from DIR)" % src_bin)
    if not _nonempty(inc):
        stop.append("the compiler's headers: no %s (--include DIR: the include folder of the same Visual C++ version)" % inc)
    if not _has(src_bin, "link.exe") and not (link and _has(link, "link.exe")):
        needed.append("link.exe: not in %s; cl without /c fails with D2027 (--link DIR: a folder with link.exe)" % (link or src_bin))
    if not _nonempty(lib):
        needed.append("libraries: no %s; compiling works, linking does not (--lib DIR)" % lib)
    sdk_inc = tcpath(sdk, "Include")
    for sub, what in (("Include", "<windows.h> will not be found"), ("Lib", "programs cannot be linked with Windows libraries")):
        if not os.path.isdir(tcpath(sdk, sub)):
            notes.append("Windows SDK: no %s; %s (--sdk DIR: a folder with Include and Lib)" % (tcpath(sdk, sub), what))
    spec = tcpath(sdk_inc, "specstrings.h")
    if os.path.isfile(spec) and not any(_has(d, "sal.h") for d in (inc, sdk_inc, sal) if d):
        if re.search(rb'#\s*include\s*[<"]sal\.h[>"]', open(spec, "rb").read()):
            needed.append("sal.h: the SDK's specstrings.h includes it and none of the folders has it, so <windows.h> fails "
                         "with C1083 (--sal DIR: a folder with sal.h, such as VC/include of Visual C++ 2005 or 2008)")
    return stop, notes


def add_missing(tc, tr, lib, link, sdk, sal):
    """Files a toolchain that is already there lacks: only adds, never replaces."""
    def note(what, src):
        print("added %s from %s" % (what, src))
    if link and os.path.isdir(link):
        for root in (tc, tr):
            dst = os.path.join(root, "VC", "Bin")
            for f in sorted(os.listdir(link)) if os.path.isdir(dst) else []:
                if LINK_FILES.match(f) and not _has(dst, f.lower()):
                    shutil.copy(os.path.join(link, f), os.path.join(dst, f))
                    note(f, link)
    inc = os.path.join(tc, "VC", "INCLUDE")
    if sal and _has(sal, "sal.h") and not _has(inc, "sal.h"):
        shutil.copy(tcpath(sal, "sal.h"), os.path.join(inc, "sal.h"))
        note("sal.h", sal)
    dst = os.path.join(tc, "VC", "LIB")
    if _nonempty(lib) and os.path.isdir(dst) and not _nonempty(dst):
        shutil.copytree(lib, dst, dirs_exist_ok=True)
        note("the libraries", lib)
    for sub in ("Include", "Lib"):
        src, dst = os.path.realpath(tcpath(sdk, sub)), os.path.join(tc, "SDK", sub)
        if os.path.isdir(src) and os.path.isdir(dst) and not os.path.islink(dst) and not os.listdir(dst):
            os.rmdir(dst)                # the empty folder an earlier set-up made for a missing SDK
            link_dir(src, dst)
            note("SDK/" + sub, src)


def setup(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="c2build.py setup")
    mb = os.path.join(os.path.dirname(ROOT), "mountandblade-decomp", "work", "toolchain")
    t = table()
    # a build table may name its own defaults: "setup": {"from": DIR, "sdk": DIR, "sal": DIR or ""}, relative to ROOT
    d = {k: (os.path.normpath(os.path.join(ROOT, v)) if v else "") for k, v in ((t or {}).get("setup") or {}).items()}
    ap.add_argument("--from", dest="src", default=d.get("from", os.path.join(mb, "vc71tk")),
                    help="directory with bin/ include/ lib/ (or modern VC/Tools/MSVC/<ver>/) of the compiler")
    ap.add_argument("--sdk", default=d.get("sdk", os.path.join(mb, "vc9sp1", "WinSDK")), help="Windows SDK root (Include/, Lib/)")
    ap.add_argument("--sal", default=d.get("sal", os.path.join(mb, "sal")), help="directory holding a sal.h for SDK 6.0A headers")
    ap.add_argument("--include", help="the compiler's headers, when --from has only bin/")
    ap.add_argument("--lib", help="the compiler's libraries, when --from has only bin/")
    ap.add_argument("--link", help="a folder with link.exe (and its DLLs), when the compiler's bin/ has none")
    a = ap.parse_args(argv)
    if t is None:
        sys.exit("setup is for non-default builds: pass --c2 13.10 (the 14.00 toolchain is set up by setup.py)")
    src_bin, src_inc, src_lib = _resolve_modern_vc(a.src, t.get("arch", "x86"))
    src_inc, src_lib = a.include or src_inc, a.lib or src_lib
    for opt, d, want in (("--include", a.include, None), ("--lib", a.lib, None), ("--link", a.link, "link.exe")):
        if d and not (_has(d, want) if want else _nonempty(d)):
            sys.exit("%s %s: %s" % (opt, d, "no %s in it" % want if want else "no such folder, or it is empty"))
    tc = toolchain()
    own_dll = not t.get("dll_build")
    stop, notes = setup_missing(src_bin, src_inc, src_lib, a.link, a.sdk, a.sal, own_dll)
    c2 = os.path.join(src_bin, "c2.dll")
    if not os.path.isfile(c2):
        sys.exit("\n  ".join(["setup: nothing was written; missing:", "c2.dll: no %s (--from DIR)" % c2] + stop + notes))
    got = sha256(c2)
    if got != t["c2_sha256"]:
        other = [n for n in os.listdir(os.path.join(ROOT, "tools", "c2builds")) if n.endswith(".json")
                 and json.load(open(os.path.join(ROOT, "tools", "c2builds", n))).get("c2_sha256") == got]
        sys.exit("%s is not c2.dll %s (sha256 %s)%s" % (c2, t["version"], got,
                 "; it is %s: use --c2 %s" % (other[0][:-5], other[0][:-5]) if other else ""))
    fresh = not os.path.isdir(tc)
    if fresh and stop:
        sys.exit("\n  ".join(["setup: nothing was written; missing:"] + stop + notes))
    if fresh:
        for n in notes:
            print("note: " + n)
        os.makedirs(os.path.join(tc, "VC"))
        shutil.copytree(src_bin, os.path.join(tc, "VC", "Bin"))
        ex = tcpath(a.src, "extra")
        if os.path.isdir(ex):            # files the stage keeps beside bin/ (c2stage_vs2012: msobj110.dll for /LTCG)
            for f in os.listdir(ex):
                shutil.copy(os.path.join(ex, f), os.path.join(tc, "VC", "Bin", f))
        shutil.copytree(src_inc, os.path.join(tc, "VC", "INCLUDE"))
        if os.path.isdir(src_lib):       # compiling needs no libraries (a toolset downloaded without them)
            shutil.copytree(src_lib, os.path.join(tc, "VC", "LIB"))
        else:
            os.makedirs(os.path.join(tc, "VC", "LIB"))
        if a.sal and os.path.isfile(os.path.join(a.sal, "sal.h")):
            shutil.copy(os.path.join(a.sal, "sal.h"), os.path.join(tc, "VC", "INCLUDE", "sal.h"))
        os.makedirs(os.path.join(tc, "SDK"))
        for sub in ("Include", "Lib"):
            src = os.path.realpath(tcpath(a.sdk, sub))
            if os.path.isdir(src):
                link_dir(src, os.path.join(tc, "SDK", sub))
            else:
                os.makedirs(os.path.join(tc, "SDK", sub))
        print("toolchain %s (c2.dll %s)" % (relpath(tc, ROOT), t["version"]))
    tr = toolchain(True)
    if not os.path.isdir(tr):
        os.makedirs(os.path.join(tr, "VC"))
        shutil.copytree(os.path.join(tc, "VC", "Bin"), os.path.join(tr, "VC", "Bin"))
        for rel in ("VC/INCLUDE", "VC/LIB", "SDK"):
            link_dir(os.path.join(tc, rel), os.path.join(tr, rel))
    add_missing(tc, tr, src_lib, a.link, a.sdk, a.sal)
    if not fresh:                        # what the toolchain of an earlier, perhaps interrupted, set-up still lacks
        vc = os.path.join(tc, "VC")
        stop, _ = setup_missing(os.path.join(vc, "Bin"), os.path.join(vc, "INCLUDE"), os.path.join(vc, "LIB"), None,
                                os.path.join(tc, "SDK"), None, own_dll)
        if stop:
            sys.exit("\n  ".join(["setup: %s is still missing:" % relpath(tc, ROOT)] + stop))
    for d in (tc, tr):
        drop_telemetry(os.path.join(d, "VC", "Bin"))
    import c2trace
    c2trace.install()
    # every c2 function a shipped tool hooks must come from the table itself: a fresh setup has no full index
    # (2026-12: 13.10.3052's regmap / icount failed with "no c2 function @RewriteAsReal@4" without it)
    bad = names_report()
    if bad:
        sys.exit("setup: " + "\n".join(bad) + "\nthe tools that hook these fail with \"no c2 function ...\"; "
                 "this is a bug in the release (report it), not in the setup")
    print("c2 %s: the build table carries every function the tools hook (%d names checked)" % (
        name(), len(tool_names())))


def names_main(argv):
    """c2build.py names [--all] [--full]: the setup check (every hooked name in the table) for the selected build,
    or every table; --full also compares with the full index work/index/<build>/c2.dll.csv where there is one."""
    builds = sorted(f[:-5] for f in os.listdir(os.path.join(ROOT, "tools", "c2builds")) if f.endswith(".json")) \
        if "--all" in argv else [name()]
    if builds == [DEFAULT]:
        sys.exit("names: the default build reads work/index/c2.dll.csv (built by setup.py); pass --c2 BUILD or --all")
    bad = [ln for b in builds for ln in names_report(b, "--full" in argv)]
    print("\n".join(bad) if bad else "%s: every name the tools hook is in the table" % ", ".join(builds))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["setup"]:
        setup(sys.argv[2:])
    elif sys.argv[1:2] == ["names"]:
        names_main(sys.argv[2:])
    else:
        t = table()
        print("c2 build: %s%s" % (name(), "" if t is None else "  (table tools/c2builds/%s.json, toolchain %s)" % (
            name(), relpath(toolchain(), ROOT))))
