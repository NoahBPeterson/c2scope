#!/usr/bin/env python3
"""Score functions built with link-time code generation (/GL + link /LTCG), as c2/c1/link were.

usage: ltcg.py <bin> <src.c> [more sources] [--flags "/O2 /MD /Gy /Gr /TC"] [--internal sym,sym] [--all-internal]
               [--show] [--disasm SYM] [--tag NAME]

Under LTCG the code generator sees callers and callees together: a function that nothing outside the program can
reach may get a custom register convention (c2's @TupFindBlock@4 takes its argument in eax), and inlining crosses
objects. So an object compile can't reproduce those functions. This tool compiles every source with /GL, links them
into a probe DLL with /LTCG, and compares each function in the DLL's map against the original's function of the
same decorated name (or, failing that, of the same base name in the source's own .obj, reported as such; a
`// @ 0x<va>` marker before a definition binds it by address, chk.markers).

Default: every function defined in the sources is exported (a standard-convention root), except those named in
--internal: those stay reachable only through the sources' own calls, so the code generator can give them custom
conventions as in the original. Write callers for them (real ones from the original, or stand-ins) in the sources.

Hand-written stand-in callers (functions named probe_* or stub_*, e.g. in src/c2/probe_<module>.c) are linked as
roots in every mode (exported) but never scored; c2root_* are the generated ones.

--all-internal: no hand list. Each function the original has gets the convention the original gives it: its entry
in c2.dll is read (ltcgstub.Code.facts: registers loaded at entry, ret N; cached in work/ltcg/conv_<bin>.json).
  - plain convention (/Gr __fastcall: nothing but ecx/edx at entry, ret N as declared): exported, a standard root;
  - custom (eax/ebx/edi... at entry, or a different ret N): internal. An exported forwarder
    `c2root_<module>_<k>(its parameters)` calls it under `#pragma inline_depth(0)` and passes the result to an
    external, so it stays out of line as in the original and LTCG picks its registers. A function some hand-written
    stand-in already calls gets no forwarder (the stand-in may pass constants LTCG propagates);
  - address taken outside the sources being built (a data table, another module's code; from the original's
    relocations): c2root_<module> takes its address, which pins a standard convention as in the original.
The forwarders need the source's types, so each source is compiled through a wrapper (work/ltcg/<tag>/<module>.c:
`#include` of the source plus the forwarders). The original's call/address references come from a disassembly of
the whole binary, cached in work/ltcg/xref_<bin>.json. 2026-12-13, tuple.c with probe_tuple.c: 65 MATCH, the same
65 as its hand-written --internal list; tuple.c alone 61 (probe_tuple.c also defines getmem, a callee).

Several sources: a function or global defined twice is a CLASH (the link runs /FORCE:MULTIPLE and keeps the first),
and a module declaring another's function with different parameter/result types is a SIGNATURE CLASH (see
signature_clashes): that module calls a renamed external instead, because /LTCG across it can crash c2 (C1001).

C++ sources (.cpp, link.exe/c1.dll/cl.exe): roots come from mangled names (tools/ltcgcpp.py: names from a first
link, forwarders through a wrapper that includes the source). --no-ltcg builds plain objects (cl.exe), every
function exported. A call is right when the callee binds to the original's target by address too (an unnamed static,
or a body /OPT:ICF folded into another name).

Every function defined in the sources that is not in the probe's map is listed as `absent` (inlined everywhere or
dropped by /OPT:REF) with the original's name when it has one; our own __forceinline helpers are summed in one line.

--disasm SYM: print the original and our version of one function (decorated or base name) side by side, aligned
(`|` differs, `<` original only, `>` ours only).

Wine builds go through a lock (work/locks/wine-build.<n>.lock, flock): at most C2_WINE_SLOTS (default 2) cl/link
runs at once across every process that uses this module (ltcg.py, c2score.py).

Masking: our base relocations exactly; the original's per image.py. rel32 call/jmp targets outside the function are
compared by NAME (ours from the map, the original's from the PDB index); a call to a differently named function
counts as a diff, a call to an unnamed original target is masked.
"""
import argparse, bisect, contextlib, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone
from image import Image, ROOT
import msvc
import ltcgcpp
from chk import align, tokens, markers

DEFAULT_FLAGS = "/O2 /MD /Gy /Gr /TC"   # c2: leaf functions match under /O2 /Gr as C (docs/codegen.md 1.1)
IGNORED = ("probe_", "stub_", "c2root_")  # hand-written / generated stand-in callers: linked as roots, never scored
HAND_STUBS = ("probe_", "stub_")


# ---------------------------------------------------------------- build lock
LOCKDIR = os.path.join(ROOT, "work", "locks")


@contextlib.contextmanager
def build_slot(slots=None):
    """Hold one of C2_WINE_SLOTS (default 2) flock slots for the duration of one wine tool run. The kernel drops a
    dead process's flock, so a killed build never leaves a slot taken."""
    try:
        import fcntl
    except ImportError:              # native Windows: no wine, no lock
        yield None
        return
    slots = max(1, slots or int(os.environ.get("C2_WINE_SLOTS", "2")))
    os.makedirs(LOCKDIR, exist_ok=True)
    waited = 0.0
    while True:
        for i in range(slots):
            f = open(os.path.join(LOCKDIR, "wine-build.%d.lock" % i), "a+")
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                f.close()
                continue
            try:
                if waited:
                    print("  (got build slot %d after %.0f s)" % (i, waited), file=sys.stderr)
                yield i
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
                f.close()
            return
        if not waited:
            print("  waiting for a wine build slot (%d in use, work/locks/)" % slots, file=sys.stderr)
        time.sleep(1)
        waited += 1


# ---------------------------------------------------------------- remote build box: work/c2box/IP
BOXDIR = os.path.join(ROOT, "work", "c2box")


def box_ip():
    """The build box's address (work/c2box/IP), or None: C2_BOX=0 or no file builds here."""
    p = os.path.join(BOXDIR, "IP")
    if os.environ.get("C2_BOX") == "0" or not os.path.exists(p):
        return None
    return open(p).read().strip() or None


def _box_dirs(args):
    """work/ltcg/<tag> directories the arguments name (sources, objects, outputs): synced both ways."""
    base = os.path.join(ROOT, "work", "ltcg") + os.sep
    out = set()
    for a in args:
        m = re.match(r"(?i)^(?:/Fo|/OUT:|/MAP:|/DEF:|@)?(.*)$", a)
        p = m.group(1) if m else a
        if os.path.isabs(p) and p.startswith(base):
            out.add(os.path.join(base, os.path.relpath(p, base).split(os.sep)[0]))
    return sorted(out)


def run_box(ip, tool, args, timeout):
    """Run one cl/link on the box at the same absolute paths: push src/, tools/ and the tag directories, run
    tools/msvc.py there, pull the tag directories back. -> (rc, text)"""
    import shlex, subprocess
    key = os.environ.get("C2_BOX_KEY", os.path.expanduser("~/.ssh/claude-spot"))
    ssh = ["ssh", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new", "-o",
           "UserKnownHostsFile=" + os.path.expanduser("~/.ssh/known_hosts_pods"), "-o", "ConnectTimeout=15",
           "-o", "ServerAliveInterval=30", "-o", "LogLevel=ERROR"]
    rsh = " ".join(shlex.quote(x) for x in ssh)
    dirs = _box_dirs(args)
    q = lambda p: shlex.quote(p)
    rel = ["src/", "tools/msvc.py", "tools/c2build.py"] + [os.path.relpath(d, ROOT) + "/" for d in dirs]
    subprocess.run(["rsync", "-aR", "--no-owner", "--no-group", "-e", rsh] + rel + ["root@%s:%s/" % (ip, ROOT)],
                   cwd=ROOT, check=True)
    cmd = ("cd %s && export C2TRACE_REMOTE=0 MSVC_REMOTE=0 WINE_KEEP=0 WINEDEBUG=-all WINEDLLOVERRIDES='mscoree,mshtml=' DISPLAY=:99"
           " && timeout %d python3 tools/msvc.py --tool %s %s" % (q(ROOT), timeout, tool, " ".join(q(a) for a in args)))
    p = subprocess.run(ssh + ["root@" + ip, cmd], capture_output=True, text=True, errors="replace")
    if dirs:
        subprocess.run(["rsync", "-aR", "--no-owner", "--no-group", "-e", rsh] +
                       ["root@%s:%s/./%s/" % (ip, ROOT, os.path.relpath(d, ROOT)) for d in dirs] + [ROOT + "/"], check=True)
    return p.returncode, p.stdout + p.stderr


def run(tool, args, timeout=3600):
    ip = box_ip()
    if ip:
        try:
            with build_slot(int(os.environ.get("C2_BOX_SLOTS", "12"))):
                return run_box(ip, tool, args, timeout)
        except Exception as e:     # box unreachable: build here
            print("  build box %s failed (%s); building locally" % (ip, e), file=sys.stderr)
    with build_slot():
        return msvc.run(tool, args, capture=True, timeout=timeout)


# ---------------------------------------------------------------- source parsing
C_KEYWORDS = set("""auto break case char const continue default do double else enum extern float for goto if int long
register return short signed sizeof static struct switch typedef union unsigned void volatile while __int64 __int32
__int16 __int8 __fastcall __stdcall __cdecl __declspec __forceinline __inline inline""".split())


def clean_c(text):
    """Comments, string/char literals and preprocessor lines blanked; `#if 0` blocks dropped."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(" "); i = j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(c + c); i = j + 1
        else:
            out.append(c); i += 1
    lines, skip = [], 0
    cont = False
    for line in "".join(out).split("\n"):
        s = line.strip()
        if cont:
            cont = s.endswith("\\"); lines.append(""); continue
        if s.startswith("#"):
            cont = s.endswith("\\")
            d = s[1:].strip()
            if skip:
                if d.startswith("if"):
                    skip += 1
                elif d.startswith("endif") or (skip == 1 and d.startswith(("else", "elif"))):
                    skip -= 1
            elif re.match(r"if\s+0\b|ifdef\s+__cplusplus\b", d):
                skip = 1          # (the headers' extern "C" { ... } guards: C sees neither brace)
            lines.append("")
            continue
        lines.append("" if skip else line)
    return "\n".join(lines)


def split_top(s, sep=","):
    out, depth, cur = [], 0, []
    for c in s:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == sep and depth == 0:
            out.append("".join(cur)); cur = []
        else:
            cur.append(c)
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


def scan_c(t):
    """Top-level function definitions ("def": `) {`) and declarations ("decl": `) ;`) in cleaned C text."""
    out, depth, last, body_at = [], 0, 0, 0
    i, n = 0, len(t)
    while i < n:
        c = t[i]
        if depth == 0 and c in "{;":
            j = i - 1
            while j >= 0 and t[j].isspace():
                j -= 1
            if j >= 0 and t[j] == ")":
                k, d = j, 0                           # the matching "(" of the parameter list
                while k >= 0:
                    if t[k] == ")":
                        d += 1
                    elif t[k] == "(":
                        d -= 1
                        if d == 0:
                            break
                    k -= 1
                head = t[last:k]
                m = re.search(r"([A-Za-z_]\w*)\s*$", head)
                if m and m.group(1) not in C_KEYWORDS and "=" not in head and not re.search(r"\btypedef\b", head):
                    raw = t[k + 1:j]
                    plist = split_top(raw)
                    variadic = "..." in plist
                    plist = [p for p in plist if p != "..."]
                    if plist == ["void"]:
                        plist = []
                    out.append({"kind": "def" if c == "{" else "decl", "name": m.group(1),
                                "head": head[:m.start()].strip(), "static": bool(re.search(r"\bstatic\b", head)),
                                "forceinline": "__forceinline" in head,
                                "inline": bool(re.search(r"\b(__forceinline|__inline|inline)\b", head)),
                                "params": plist, "variadic": variadic, "unprototyped": not raw.strip()})
        if c == "{":
            if depth == 0:
                body_at = i
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                last = i + 1
                if out and out[-1]["kind"] == "def" and "body" not in out[-1]:
                    out[-1]["body"] = t[body_at:i + 1]
        elif c == ";" and depth == 0:
            last = i + 1
        i += 1
    return out


def parse_defs(path):
    """Function definitions in a C source: [{name, head, static, inline, forceinline, params: [decl text],
    variadic}]."""
    return [d for d in scan_c(clean_c(open(path, encoding="latin-1").read())) if d["kind"] == "def"]


# ---------------------------------------------------------------- signatures across modules
def include_closure(src):
    """The source and the project headers it includes (quoted #include, recursively), in include order."""
    out, seen = [], set()

    def visit(p):
        p = os.path.abspath(p)
        if p in seen or not os.path.exists(p):
            return
        seen.add(p)
        for line in open(p, encoding="latin-1"):
            m = re.match(r'\s*#\s*include\s+"([^"]+)"', line)
            if m:
                visit(os.path.join(os.path.dirname(p), m.group(1)))
        out.append(p)
    visit(src)
    return out


BASE_TYPES = [("__int64", "i8"), ("long long", "i8"), ("__int32", "i4"), ("__int16", "i2"), ("__int8", "i1"),
              ("double", "f8"), ("float", "f4"), ("short", "i2"), ("char", "i1"), ("long", "i4"), ("int", "i4"),
              ("signed", "i4"), ("unsigned", "i4"), ("void", "v")]
QUAL = r"\b(const|volatile|extern|static|register|__fastcall|__stdcall|__cdecl|__forceinline|__inline|inline)\b"


class TypeEnv:
    """Classes of C types as one module sees them, for comparing calls across modules: p (pointer), i1/i2/i4/i8,
    f4/f8, v, S:<tag> (struct by value), ? (unknown). Typedefs and object-like #defines from its include closure."""

    def __init__(self, src):
        self.td, self.protos = {}, {}
        for p in include_closure(src):
            raw = open(p, encoding="latin-1").read()
            for m in re.finditer(r"^\s*#\s*define\s+([A-Za-z_]\w*)[ \t]+([^\n]*)$", raw, re.M):
                self.td.setdefault(m.group(1), ("macro", m.group(2).split("//")[0].strip()))
            t = clean_c(raw)
            # typedef <type> [*]NAME[, *NAME2]; and typedef struct/union/enum [tag] { ... } NAME, *PNAME;
            for m in re.finditer(r"\btypedef\b", t):
                k, depth = m.end(), 0
                while k < len(t) and not (t[k] == ";" and depth == 0):
                    depth += t[k] in "{("
                    depth -= t[k] in "})"
                    k += 1
                body = t[m.end():k]
                if "{" in body:
                    lb, rb = body.index("{"), body.rindex("}")
                    kind = body[:lb].split()
                    base = ("enum" if kind and kind[0] == "enum" else
                            "%s %s" % (kind[0], kind[1] if len(kind) > 1 else "anon@%d" % m.start()) if kind else "?")
                    decls = body[rb + 1:]
                else:
                    if re.search(r"\(\s*(?:__\w+\s+)?\*", body):     # function pointer type
                        nm = re.search(r"\(\s*(?:__\w+\s+)?\*\s*(\w+)\s*\)", body)
                        if nm:
                            self.td.setdefault(nm.group(1), ("type", "void*"))
                        continue
                    mm = re.match(r"(.*?)([\s*]+\w+(?:\s*\[[^\]]*\])?(?:\s*,[\s*]*\w+)*)\s*$", body, re.S)
                    if not mm:
                        continue
                    base, decls = mm.group(1), mm.group(2)
                for dname in decls.split(","):
                    nm = re.search(r"(\w+)\s*(\[[^\]]*\])?\s*$", dname)
                    if nm:
                        ptr = "*" in dname or nm.group(2)
                        self.td.setdefault(nm.group(1), ("type", base.strip() + (" *" if ptr else "")))
            for e in scan_c(t):
                if not e["unprototyped"]:
                    self.protos.setdefault(e["name"], e)

    def cls(self, text, depth=0):
        t = re.sub(r"__declspec\s*\([^)]*\)", " ", text)
        t = re.sub(QUAL, " ", t)
        if "*" in t or "[" in t or "(" in t:
            return "p"
        words = re.findall(r"[A-Za-z_]\w*", t)
        if not words:
            return "?"
        if words[0] in ("struct", "union"):
            return "S:" + (words[1] if len(words) > 1 else "?")
        if words[0] == "enum":
            return "i4"
        joined = " ".join(words)
        for k, c in BASE_TYPES:
            if re.search(r"\b%s\b" % k, joined):
                return c
        if depth < 12:
            for w in words:
                if w in self.td:
                    kind, val = self.td[w]
                    rest = " ".join(x for x in words if x != w)
                    return self.cls(val + " " + rest, depth + 1)
        return "?"

    def param_cls(self, ptext):
        """A parameter declaration's class: its name (the identifier that ends the declarator) dropped."""
        t = ptext.strip()
        if re.search(r"[*\[(]", t):
            return "p"
        words = re.findall(r"[A-Za-z_]\w*", t)
        if len(words) >= 2 and words[-1] not in C_KEYWORDS and words[-1] not in self.td:
            t = t[:t.rfind(words[-1])]
        return self.cls(t)

    def sig(self, name):
        e = self.protos.get(name)
        if e is None:
            return None
        return (self.cls(e["head"]), tuple(self.param_cls(p) for p in e["params"]), e["variadic"])


def signature_clashes(srcs, defs_by_src):
    """[(caller module, function, its declaration's classes, defining module, the definition's classes)] where a
    module declares a function another built module defines, with a different type class for the return value or
    a parameter (pointers all count as one class; unknown types are skipped; void against a value result is
    accepted). /LTCG across such a pair can crash
    c2 (C1001: globlopt's `TupFixIval(i64, TY)` against tuple.c's `TupFixIval(TY, __int64)`)."""
    envs = {s: TypeEnv(s) for s in srcs}
    owner = {}
    for s in srcs:
        for d in defs_by_src[s]:
            if not d["static"] and not ignored(d["name"]):
                owner.setdefault(d["name"], s)
    out = []
    for s in srcs:
        own = {d["name"] for d in defs_by_src[s]}
        for name, e in envs[s].protos.items():
            o = owner.get(name)
            if o is None or o == s or name in own:
                continue
            a, b = envs[s].sig(name), envs[o].sig(name)
            if a is None or b is None:
                continue
            same = len(a[1]) == len(b[1]) and a[2] == b[2] and all(
                x == y or "?" in (x, y) for x, y in zip(a[1], b[1])) and (
                a[0] == b[0] or "?" in (a[0], b[0]) or "v" in (a[0], b[0]))   # a result ignored is harmless
            if not same:
                out.append((module_of(s), name, a, module_of(o), b))
    return out


def module_of(src):
    return os.path.basename(src).rsplit(".", 1)[0]


def ignored(base):
    return base is None or base.startswith(IGNORED)


def base_ident(name):
    if name.startswith("?"):
        return name[1:].split("@", 1)[0]
    if name.startswith("@"):
        return name[1:].rsplit("@", 1)[0]
    if name.startswith("_"):
        return name[1:].split("@", 1)[0]
    return name


# ---------------------------------------------------------------- the original's references
def func_rows(img):
    return [r for r in img.rows if r.get("flags") == "function"]


def obj_base(row):
    return re.split(r"[\\/]", row.get("obj", ""))[-1].lower()


def orig_refs(img):
    """{target va: sorted list of referrer function vas, -1 for a reference from outside any function} for direct
    calls/jumps (`calls`) and for relocated dwords holding a function's address (`addr`). Cached by binary stamp."""
    st = os.stat(img.path)
    cache = os.path.join(ROOT, "work", "ltcg", "xref_%s.json" % img.name)
    stamp = "%d-%d" % (st.st_size, int(st.st_mtime))
    if os.path.exists(cache):
        try:
            j = json.load(open(cache))
            if j.get("stamp") == stamp:
                return ({int(k): v for k, v in j["calls"].items()}, {int(k): v for k, v in j["addr"].items()})
        except ValueError:
            pass
    rows = sorted(func_rows(img), key=lambda r: r["va"])
    starts = {r["va"] for r in rows}
    vas = [r["va"] for r in rows]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    calls, addr = {}, {}
    for r in rows:
        code = img.read(r["va"], r["size"])
        for (a, size, mn, op) in md.disasm_lite(code, r["va"]):
            if size >= 5 and (mn == "call" or mn.startswith("j")) and op.startswith("0x"):
                tgt = int(op, 16)
                if tgt in starts and tgt != r["va"]:
                    calls.setdefault(tgt, set()).add(r["va"])
    for loc in img.relocs:
        v = int.from_bytes(img.read(loc, 4), "little")
        if v in starts:
            k = bisect.bisect_right(vas, loc) - 1
            ref = rows[k]["va"] if k >= 0 and loc < rows[k]["va"] + rows[k]["size"] else -1
            if ref != v:
                addr.setdefault(v, set()).add(ref)
    calls = {k: sorted(v) for k, v in calls.items()}
    addr = {k: sorted(v) for k, v in addr.items()}
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    json.dump({"stamp": stamp, "calls": calls, "addr": addr}, open(cache, "w"))
    return calls, addr


def exported_vas(img):
    try:
        img.pe.parse_data_directories(directories=[0])
        return {img.base + e.address for e in img.pe.DIRECTORY_ENTRY_EXPORT.symbols}
    except Exception:
        return set()


class Binder:
    """Original function rows by decorated name, `// @ 0x` marker, or base name (preferring the source's own obj)."""

    def __init__(self, img, srcs):
        self.img = img
        self.by_base = {}
        for r in func_rows(img):
            self.by_base.setdefault(base_ident(r["symbol"]), []).append(r)
        self.marks = {}
        for s in srcs:
            for ident, va in markers(s).items():
                self.marks[(module_of(s), ident)] = va

    def row(self, base, module, decorated=None):
        """-> (row, how) with how in {"name", "marker", "base"} or (None, None)."""
        if decorated and decorated.startswith("?"):
            # C++: an exact mangled name wins over a marker (markers are keyed by identifier, and methods of
            # different classes share one: VirtualHeap::Create, PCHHeapManager::Create in c1's nheapall.obj)
            r = self.img.func(decorated)
            if r and r["symbol"] == decorated and r.get("flags", "function") == "function":
                return r, "name"
        va = self.marks.get((module, base)) or (self.marks.get((module, decorated)) if decorated else None)
        if va:
            r = self.img.func(va)
            if r:
                return r, "marker"
        if decorated:
            r = self.img.func(decorated)
            if r and r.get("flags", "function") == "function" and base_ident(r["symbol"]) == base:
                return r, "name"
        cands = self.by_base.get(base, [])
        own = [r for r in cands if obj_base(r) == module.lower() + ".obj"]
        if len(own) == 1:
            return own[0], "base"
        if len(cands) == 1:
            return cands[0], "base"
        return None, None


def orig_conventions(img, vas):
    """{va: (entry input registers, ret N)} of original functions, read by ltcgstub.Code.facts (MdmFlexParams: a
    parameter the entry block loads into a register arrives in it). Cached in work/ltcg/conv_<bin>.json."""
    st = os.stat(img.path)
    cache = os.path.join(ROOT, "work", "ltcg", "conv_%s.json" % img.name)
    stamp = "%d-%d" % (st.st_size, int(st.st_mtime))
    data = {}
    if os.path.exists(cache):
        try:
            j = json.load(open(cache))
            data = j["conv"] if j.get("stamp") == stamp else {}
        except ValueError:
            pass
    todo = [v for v in vas if str(v) not in data]
    if todo:
        import ltcgstub
        code = ltcgstub.Code(img.path)
        for v in todo:
            try:
                f = code.facts(v)
                data[str(v)] = [list(f["inputs"]), f["pop"]]
            except Exception:
                data[str(v)] = None
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        json.dump({"stamp": stamp, "conv": data}, open(cache, "w"))
    return {v: data.get(str(v)) for v in vas}


def is_standard(env, d, conv):
    """Does the original's entry (input registers, ret N) fit the plain convention of d's declaration? Under /Gr a
    function is __fastcall: the first two parameters of 4 bytes or less in ecx, edx, the rest on the stack, popped by
    the callee. A fit with ecx/edx inputs is ambiguous (a custom convention may pick them too); it counts as standard
    (2026-12-13, tuple.c with its hand stand-ins: 64 MATCH exported, 60 internal).""" 
    if conv is None:
        return False
    inputs, pop = conv
    cls = [env.param_cls(p) for p in d["params"]]
    if "?" in cls or any(c.startswith("S:") for c in cls) or d["variadic"]:
        return False
    head = d["head"]
    if re.search(r"\b__cdecl\b", head):
        return not inputs and pop == 0
    if re.search(r"\b__stdcall\b", head):
        return not inputs and pop == sum(8 if c in ("i8", "f8") else 4 for c in cls)
    regs, stack = [], 0
    for c in cls:
        if len(regs) < 2 and c in ("p", "i1", "i2", "i4"):
            regs.append(("ecx", "edx")[len(regs)])
        else:
            stack += 8 if c in ("i8", "f8") else 4
    if pop != stack or not set(inputs) <= set(regs):
        return False
    return True


def decorated(env, d):
    """Our decorated name of d under /Gr, or None when its argument bytes can't be told."""
    n = stub_bytes(env, d)
    if n is None:
        return None
    if re.search(r"\b__cdecl\b", d["head"]):
        return "_" + d["name"]
    if re.search(r"\b__stdcall\b", d["head"]):
        return "_%s@%d" % (d["name"], n)
    return "@%s@%d" % (d["name"], n)


def plan_roots(img, binder, defs_by_src):
    """{src: [(def, kind, reason)]}, kind "export" (a standard-convention root, exported by its decorated name),
    "call" (an exported forwarder calls it, so it stays out of line and may get a custom convention), or "addr"
    (the stand-in takes its address). See the module docstring."""
    calls, addr = orig_refs(img)
    exports = exported_vas(img)
    bound = {}                                         # (src, name) -> original va
    for s, defs in defs_by_src.items():
        for d in defs:
            if not ignored(d["name"]):
                r, _how = binder.row(d["name"], module_of(s))
                if r:
                    bound[(s, d["name"])] = r["va"]
    built = set(bound.values())
    conv = orig_conventions(img, sorted(built))
    covered = set()                                    # called by a hand-written stand-in: no generated forwarder
    for s, defs in defs_by_src.items():
        for d in defs:
            if d["name"].startswith(HAND_STUBS):
                covered.update(re.findall(r"([A-Za-z_]\w*)\s*\(", d.get("body", "")))
    out = {}
    for s, defs in defs_by_src.items():
        env = TypeEnv(s)
        lst, seen = [], set()
        for d in defs:
            if d["name"] in seen or d["forceinline"]:
                continue
            seen.add(d["name"])
            if d["name"].startswith(HAND_STUBS):
                dec = decorated(env, d)
                lst.append((d, "export" if dec else "call", "hand-written stand-in caller"))
                continue
            if ignored(d["name"]):
                continue
            va = bound.get((s, d["name"]))
            if va is None:
                continue                                 # not in the original: our helper, reached by our callers
            ext_calls = [c for c in calls.get(va, []) if c not in built]
            ext_addr = [c for c in addr.get(va, []) if c not in built]
            who = [base_ident(img.func(c)["symbol"]) for c in ext_calls[:3] if img.func(c)]
            where = ("called from %d outside function(s): %s%s" % (len(ext_calls), ", ".join(who),
                     " ..." if len(ext_calls) > 3 else "")) if ext_calls else "called inside the build only"
            if ext_addr:
                lst.append((d, "addr", "address taken outside the build"))
            elif (va in exports or is_standard(env, d, conv.get(va))) and decorated(env, d):
                lst.append((d, "export", "standard convention in the original" + ("; c2.dll export" if va in exports
                                                                                 else "")))
            elif d["name"] in covered:
                continue                                 # a hand stand-in calls it (maybe with constants)
            else:
                c = conv.get(va)
                lst.append((d, "call", "%s; original entry regs %s" % (where, ",".join(c[0]) if c else "?")))
        out[s] = lst
    return out


def local_decl(ptext, k):
    """A parameter declaration turned into a local of the same type named c2r_<k>."""
    t = re.sub(r"\bregister\b", " ", ptext).strip()
    for m in re.finditer(r"[A-Za-z_]\w*", t):
        if m.group(0) in C_KEYWORDS:
            continue
        rest = t[m.end():].lstrip()
        if rest == "" or rest[0] in ")[":
            t = t[:m.start()] + "c2r_%d" % k + t[m.end():]
            break
    else:
        t = t + " c2r_%d" % k                          # unnamed (not valid C in a definition, but cheap to allow)
    return re.sub(r"\[\s*\]", "[1]", t)


def stub_bytes(env, d):
    """Argument bytes of a __fastcall forwarder with d's parameters, or None (unknown or struct types: __cdecl)."""
    n = 0
    for p in d["params"]:
        c = env.param_cls(p)
        if c in ("?",) or c.startswith("S:"):
            return None
        n += 8 if c in ("i8", "f8") else 4
    return None if d["variadic"] else n


def root_names(src, roots):
    """The exported stand-in callers write_wrapper generates for one source (decorated when __fastcall)."""
    mod = module_of(src)
    env = TypeEnv(src)
    out = []
    for k, (d, kind, _w) in enumerate(roots):
        if kind == "call":
            n = stub_bytes(env, d)
            out.append("c2root_%s_%d" % (mod, k) if n is None else "@c2root_%s_%d@%d" % (mod, k, n))
        elif kind == "export":
            dec = decorated(env, d)
            out.append(dec[1:] if dec.startswith("_") and "@" not in dec else dec)
    return out + (["c2root_%s" % mod] if any(kind == "addr" for _d, kind, _w in roots) else [])


def write_wrapper(out, src, roots):
    """work/ltcg/<tag>/<module>.c: the source plus its stand-in callers. Each called root gets its own exported
    __cdecl forwarder `c2root_<module>_<k>(the root's own parameters)` that passes its parameters through and hands
    the result to an external, as a hand-written stub does (2026-12-13, tuple.c: one shared /Od caller with dummy
    locals scored 63, forwarders 65 like the hand stubs; a discarded result or a caller-side local can change the
    callee's frame). inline_depth(0) keeps the roots out of the forwarders. Roots whose address the original takes
    go to one function c2root_<module>."""
    mod = module_of(src)
    env = TypeEnv(src)
    inc = msvc.winpath(os.path.abspath(src)).replace("\\", "/") if not msvc.NATIVE else os.path.abspath(src)
    L = ["/* generated by tools/ltcg.py --all-internal: not original code */",
         '#include "%s"' % inc, "",
         "extern void __cdecl c2root_use(void*);",
         "#pragma inline_depth(0)"]
    addr = []
    for k, (d, kind, why) in enumerate(roots):
        if kind == "export":
            L.append("/* exported: %s (%s) */" % (d["name"], why))
            continue
        if kind == "addr":
            addr.append("    c2root_use((void*)%s);   /* %s */" % (d["name"], why))
            continue
        params = [local_decl(p, i) for i, p in enumerate(d["params"])]
        call = "%s(%s)" % (d["name"], ", ".join("c2r_%d" % i for i in range(len(params))))
        rc = env.cls(d["head"])
        if rc == "p" or rc.startswith("i"):
            call = "c2root_use((void*)(int)%s)" % call
        conv = "__fastcall" if stub_bytes(env, d) is not None else "__cdecl"
        L.append("void %s c2root_%s_%d(%s) { %s; }   /* %s: %s */"
                 % (conv, mod, k, ", ".join(params) or "void", call, d["name"], why))
    if addr:
        L += ["void __cdecl c2root_%s(void)" % mod, "{"] + addr + ["}"]
    L += ["#pragma inline_depth()", ""]
    path = os.path.join(out, mod + ".c")
    open(path, "w").write("\n".join(L))
    return path


def clash_defines(clashes, srcs):
    """{src: [(name, renamed)]}: a caller module whose declaration of a function clashes with its definition calls
    a renamed (unresolved) external instead, as in a one-module probe, so the link doesn't cross the clash."""
    by_mod = {module_of(s): s for s in srcs}
    out = {}
    for mod, name, _a, _o, _b in clashes:
        out.setdefault(by_mod[mod], []).append((name, "%s__sigclash_%s" % (name, mod)))
    return out


def fmt_sig(sig):
    return "%s(%s%s)" % (sig[0], ", ".join(sig[1]), ", ..." if sig[2] else "")


# ---------------------------------------------------------------- build
def build(srcs, flags, internal, tag, roots=None, force_multiple=False, defines=None, lto=True):
    """Compile (/GL) and link (/LTCG) a probe DLL. roots: {src: plan_roots entry} for --all-internal (wrappers,
    one export per source; C++ sources: ltcgcpp's plan), else every defined function but `internal` is exported.
    defines: {src: [(name, value)]} passed as /D to that source's compile (clash_defines). lto=False: plain /c
    objects and a plain link (binaries built without LTCG, e.g. cl.exe).
    -> (dll, map, unresolved, clashes [(symbol, obj, first obj)], link text)."""
    import ltcgcpp
    gl, ltcg_flag = (["/GL"], ["/LTCG"]) if lto else ([], [])
    out = os.path.join(ROOT, "work", "ltcg", tag)
    os.makedirs(out, exist_ok=True)
    objs = []
    for s in srcs:
        wr = ltcgcpp.write_wrapper if ltcgcpp.is_cpp(s) else write_wrapper
        cs = wr(out, s, roots.get(s, [])) if roots is not None else os.path.abspath(s)
        obj = os.path.join(out, module_of(s) + ".obj")
        if os.environ.get("C2_REUSE_OBJS") == "1" and os.path.exists(obj) and \
                os.path.getmtime(obj) > max(os.path.getmtime(p) for p in include_closure(s)):
            objs.append(obj)          # relink only: the object is newer than the source and its headers
            continue
        if os.path.exists(obj):
            os.remove(obj)
        dflags = ["/D%s=%s" % kv for kv in (defines or {}).get(s, [])]
        rc, text = run("cl", ["/nologo", "/c", *gl, *flags.split(), *dflags, "/Fo" + obj, cs])
        if rc or not os.path.exists(obj):
            sys.exit("COMPILE FAIL %s\n%s" % (s, text[-3000:]))
        objs.append(obj)
    if roots is not None:
        exports = [n for s in srcs for n in (ltcgcpp.root_names if ltcgcpp.is_cpp(s) else root_names)(s, roots.get(s, []))]
    else:
        # first pass without exports, only to learn the decorated names the sources define
        names = defined_functions(objs, out, ltcg_flag)
        local = static_names(os.path.join(out, "names.map"))      # can't be exported (LNK2001, fatal)
        exports = [("/EXPORT:" + n.lstrip("_")) if n.startswith("_") and "@" not in n else "/EXPORT:" + n
                   for n in names if n not in internal and not base_ident(n).startswith("c2root_")
                   and n not in local]
        exports = [e[len("/EXPORT:"):] for e in exports]
    dll, mp = os.path.join(out, "probe.dll"), os.path.join(out, "probe.map")
    for p in (dll, mp):
        if os.path.exists(p):
            os.remove(p)
    args = ["/nologo", "/DLL", "/NOENTRY", *ltcg_flag, "/NODEFAULTLIB", "/OPT:REF", "/FORCE:UNRESOLVED",
            "/MAP:" + mp, "/OUT:" + dll] + (["/FORCE:MULTIPLE"] if force_multiple else []) + nosafeseh(srcs, lto)
    # C2_LIBS=a.lib,b.lib: link these too. /NODEFAULTLIB leaves every C runtime call at address 0, where one unresolved
    # name cannot be told from another (tools/linkside.py compares our link with c2.dll).
    args += [msvc.winpath(p) for p in os.environ.get("C2_LIBS", "").split(",") if p]
    if len(exports) + len(objs) > 200:
        # a response file: the whole of c2 is ~4,500 /EXPORTs, past the box's ssh command line ("Argument list too
        # long", link rc 1 with no message, 2026-12-13)
        rsp = os.path.join(out, "link.rsp")
        with open(rsp, "w") as f:
            for n in exports:
                f.write("/EXPORT:%s\n" % n)
            for o in objs:
                f.write('"%s"\n' % msvc.winpath(o))
        args.append("@" + msvc.winpath(rsp))
    else:
        args += ["/EXPORT:" + n for n in exports] + objs
    with open(os.path.join(out, "link.json"), "w") as f:      # c2fltcg relinks these objects under the trace
        json.dump(args, f)
    rc, text = run("link", args)
    if not os.path.exists(dll) or not os.path.exists(mp):
        sys.exit("LINK FAIL (rc %s)\n%s" % (rc, text[-3000:]))
    unresolved = sorted(set(m[0] or m[1] for m in      # C++: `symbol "demangled" (?mangled)`
                            re.findall(r'unresolved external symbol (?:"[^"]*" \((\S+)\)|(\S+))', text)))
    clashes = sorted(set(re.findall(r"(\S+?\.obj) : \w+ LNK2005: (\S+) already defined in (\S+?\.obj)", text)))
    clashes = [(sym, os.path.basename(a), os.path.basename(b)) for a, sym, b in clashes]
    return dll, mp, unresolved, clashes, text


def nosafeseh(srcs, lto):
    """/SAFESEH:NO for C++ or non-LTCG links: an object with EH tables (.xdata$x) whose handler
    (__CxxFrameHandler3, _except_handler4) is unresolved under /NODEFAULTLIB crashes link.exe under wine while it
    builds the safe-handler table (cl.exe's clmain/dos/mpcl, 2026-12-13). Code is unaffected; c2 (C, LTCG) keeps
    its command line."""
    return ["/SAFESEH:NO"] if not lto or any(s.lower().endswith((".cpp", ".cxx", ".cc")) for s in srcs) else []


def defined_functions(objs, out, ltcg_flag=("/LTCG",)):
    """Decorated names of the functions the sources define: /GL objects hold IL, not symbols, so link a throwaway
    DLL with /LTCG /OPT:NOREF (nothing dropped) and read its map."""
    dll, mp = os.path.join(out, "names.dll"), os.path.join(out, "names.map")
    run("link", ["/nologo", "/DLL", "/NOENTRY", *ltcg_flag, "/NODEFAULTLIB", "/OPT:NOREF", "/FORCE:UNRESOLVED",
                 "/SAFESEH:NO", "/MAP:" + mp, "/OUT:" + dll] + objs)
    return [n for n, _a, _o in read_map(mp) if not n.startswith(("__", "??_C@", "__imp_"))]


def static_names(mp):
    """Names in a link map's "Static symbols" section (file-local functions)."""
    out, on = set(), False
    if os.path.exists(mp):
        for line in open(mp, encoding="latin-1"):
            if line.strip().startswith("Static symbols"):
                on = True
            elif on:
                m = re.match(r"\s*[0-9a-f]{4}:[0-9a-f]+\s+(\S+)", line)
                if m:
                    out.add(m.group(1))
    return out


def read_map(mp):
    """[(decorated name, va, obj)] of the functions in a link map."""
    out = []
    if not os.path.exists(mp):
        return out
    for line in open(mp, encoding="latin-1"):
        m = re.match(r"\s*0001:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{8})\s+f\s+(?:i\s+)?(\S+)", line)
        if m:
            out.append((m.group(1), int(m.group(2), 16), m.group(3)))
    return out


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)


def call_targets(code, va):
    """{offset of rel32 field: target VA} for every e8/e9/0f8x rel32 branch leaving [va, va+len)."""
    out = {}
    for i in MD.disasm(code, va):
        if i.mnemonic in ("call", "jmp") or i.mnemonic.startswith("j"):
            if i.size >= 5 and i.bytes[0] in (0xe8, 0xe9, 0x0f):
                t = int(i.op_str, 16) if i.op_str.startswith("0x") else None
                if t is not None and not (va <= t < va + len(code)):
                    out[i.address - va + i.size - 4] = t
    return out


def load_probe(dll):
    import pefile
    ours = Image.__new__(Image)          # reuse the PE helpers on our probe DLL
    ours.pe = pefile.PE(dll); ours.base = ours.pe.OPTIONAL_HEADER.ImageBase; ours.size = ours.pe.OPTIONAL_HEADER.SizeOfImage
    import pemem
    ours.data = pemem.mapped(ours.pe); ours.relocs = Image._relocs(ours)
    return ours


def side_by_side(row, theirs, omask, va, mine, rmask, out=sys.stdout):
    a, b = tokens(theirs, omask), tokens(mine, rmask)
    import seqmatch
    sm = seqmatch.SequenceMatcher(None, [t[0] for t in a], [t[0] for t in b], autojunk=False)
    W = 52
    print("  --- %s: original %08x (%d bytes, %d insns) | ours %08x (%d bytes, %d insns)"
          % (row["symbol"], row["va"], len(theirs), len(a), va, len(mine), len(b)), file=out)
    offs = lambda toks: [sum(t[1] for t in toks[:k]) for k in range(len(toks))]
    oa, ob = offs(a), offs(b)
    cell = lambda toks, o, k: ("%4x %s" % (o[k], toks[k][2]))[:W] if k is not None else ""
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        mark = {"equal": " ", "replace": "|", "delete": "<", "insert": ">"}[tag]
        for k in range(max(i2 - i1, j2 - j1)):
            x = i1 + k if i1 + k < i2 else None
            y = j1 + k if j1 + k < j2 else None
            m = mark if tag != "replace" else ("|" if x is not None and y is not None else "<" if y is None else ">")
            print("  %-*s %s %s" % (W, cell(a, oa, x), m, cell(b, ob, y)), file=out)


def score(img, dll, mp, binder, defs_by_src, internal=(), show=False, disasm=None, quiet=False, out=sys.stdout):
    """Compare every function of the probe's map with the original. -> list of records
    {name, base, module, status: MATCH|diff|unbound|absent, va, size, ours, diff, aligned, how, orig_va}."""
    ours = load_probe(dll)
    fmap = [(n, va, o) for n, va, o in read_map(mp) if not ignored(base_ident(n))]
    allmap = read_map(mp)
    by_addr = {addr: n for n, addr, _o in allmap}
    addrs = sorted(by_addr)
    src_of = {}                                        # (module, base) and base -> module of its definition
    for s, defs in defs_by_src.items():
        for d in defs:
            src_of.setdefault(d["name"], module_of(s))
    P = (lambda *x: None) if quiet else (lambda s: print(s, file=out))
    recs, seen = [], set()
    mapped = {n for n, _va, _o in fmap}
    obj_at = {a: o for _n, a, o in allmap}
    mods = {module_of(s) for s in defs_by_src}

    def orig_va_of(n, at):
        """The original VA our function n binds to: a callee that is an unnamed static in the original, or one whose
        identical code the original's linker folded into another name's (/OPT:ICF: cl.exe's read_size_t is
        read_int's)."""
        b, o = base_ident(n), obj_at.get(at, "")      # (by address: statics of one name in several objects)
        md = o.rsplit(".", 1)[0] if o.lower().endswith(".obj") and o.rsplit(".", 1)[0] in mods else src_of.get(b, "?")
        r, _h = binder.row(b, md, n)
        return r["va"] if r else None

    for name, va, objname in fmap:
        base = base_ident(name)
        mod = objname.rsplit(".", 1)[0] if objname.lower().endswith(".obj") else src_of.get(base, "?")
        if mod not in {module_of(s) for s in defs_by_src}:
            mod = src_of.get(base, mod)
        seen.add((mod, base))
        row, how = binder.row(base, mod, name)
        rec = {"name": name, "base": base, "module": mod, "ours_va": va}
        if not row:
            rec["status"] = "unbound"
            recs.append(rec)
            P("%-9s unbound  %s" % ("-", name))
            continue
        n0 = row["size"]
        k = addrs.index(va)
        end = addrs[k + 1] if k + 1 < len(addrs) else va + n0 + 16
        mine = ours.read(va, end - va)
        if len(mine) > n0:
            # (int3 padding; zeros after the section's last function)
            mine = mine[:n0] if all(b in (0xcc, 0) for b in mine[n0:]) else mine.rstrip(b"\xcc")
        theirs = img.read(row["va"], n0)
        rmask = ours.reloc_mask(va, len(mine))
        omask = img.paired_mask(row["va"], n0, mine, rmask)   # not reloc_mask alone: the checker trap
        # rel32 branches out of the function: compare target names
        bad_calls = []
        ot, mt = call_targets(theirs, row["va"]), call_targets(mine, va)
        for off in set(ot) | set(mt):
            o = img.func(ot[off]) if off in ot else None
            m = by_addr.get(mt.get(off))
            if off in ot and off in mt and (o is None or m is None or o["symbol"] == m
                                            or base_ident(o["symbol"]) == base_ident(m)
                                            or orig_va_of(m, mt[off]) == o["va"]):   # a static, or folded (ICF)
                omask.update(range(off, off + 4)); rmask.update(range(off, off + 4))
            elif off in ot and off in mt:
                bad_calls.append("%x: orig %s, ours %s" % (off, o["symbol"], m))
        n = min(n0, len(mine))
        pos = sum(1 for i in range(n) if i not in rmask and i not in omask and theirs[i] != mine[i]) + abs(len(mine) - n0)
        rec.update(va=row["va"], size=n0, ours=len(mine), how=how, orig=row["symbol"])
        note = "" if how == "name" else "  (bound by %s: original %s)" % (how, row["symbol"])
        if name in internal:
            note += "  (internal)"
        if pos == 0:
            rec["status"] = "MATCH"
            P("%08x %5d  MATCH  %s%s" % (row["va"], n0, name, note))
        else:
            d, ops, na, nb = align(theirs, omask, mine, rmask)
            rec.update(status="diff", diff=pos, aligned=d, insns=[na, nb])
            P("%08x %5d  %4d diff  aligned %d  (ours %d bytes, %d vs %d insns)  %s%s"
              % (row["va"], n0, pos, d, len(mine), na, nb, name, note))
            for b in bad_calls:
                P("    wrong callee " + b)
            if show:
                for t, x, y in ops:
                    P("    %-7s orig: %s" % (t, " ; ".join(z[2] for z in x)))
                    P("            ours: %s" % " ; ".join(z[2] for z in y))
        if disasm and disasm in (name, base):
            side_by_side(row, theirs, omask, va, mine, rmask)      # always to stdout
        recs.append(rec)
    # defined in the sources but not in the map: inlined into every caller, or dropped
    helpers = []
    for s, defs in defs_by_src.items():
        mod = module_of(s)
        done = set()
        for d in defs:
            b = d["name"]
            dec = d.get("decorated")          # C++ (ltcgcpp pseudo-defs): the mangled name
            if ignored(b) or (dec in mapped if dec else (mod, b) in seen) or (dec or b) in done:
                continue
            done.add(dec or b)
            row, how = binder.row(b, mod, dec)
            rec = {"name": b, "base": b, "module": mod, "status": "absent", "orig": row["symbol"] if row else None}
            if row:
                rec.update(va=row["va"], size=row["size"])
            recs.append(rec)
            if not row and d["forceinline"]:
                helpers.append(b)              # our own __forceinline helper, gone as intended
                continue
            P("%-9s absent   %s  (%s%s; not in the probe: inlined or dropped)"
              % ("%08x" % row["va"] if row else "-", b, "%s: orig %s" % (mod, row["symbol"]) if row else mod + ", not in the original",
                 ", forceinline" if d["forceinline"] else ""))
            if disasm and disasm == b:
                print("  --disasm %s: absent from the probe" % b)
    if helpers:
        P("%-9s absent   %d __forceinline helpers not in the original (as intended): %s"
          % ("-", len(helpers), " ".join(helpers[:10]) + (" ..." if len(helpers) > 10 else "")))
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bin"); ap.add_argument("srcs", nargs="+")
    ap.add_argument("--flags", default=DEFAULT_FLAGS)
    ap.add_argument("--internal", default="")
    ap.add_argument("--all-internal", action="store_true")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--disasm", metavar="SYM")
    ap.add_argument("--tag", help="output folder under work/ltcg (default: first source's name)")
    ap.add_argument("--no-ltcg", action="store_true", help="plain /c objects and link (a binary built without /GL)")
    a = ap.parse_args()
    img = Image(a.bin)
    internal = set(x for x in a.internal.split(",") if x)
    tag = a.tag or module_of(a.srcs[0])
    defs = {s: parse_defs(s) for s in a.srcs}
    binder = Binder(img, a.srcs)
    roots = None
    if a.all_internal:
        roots = plan_roots(img, binder, {s: d for s, d in defs.items() if not ltcgcpp.is_cpp(s)})
        cpp = [s for s in a.srcs if ltcgcpp.is_cpp(s)]
        if cpp:                        # C++: the plan comes from our mangled names (tools/ltcgcpp.py)
            r2, pseudo = ltcgcpp.plan_roots(img, binder, cpp, defs, a.flags, tag)
            roots.update(r2)
            defs.update(pseudo)
        print("stand-in callers: " + ", ".join("c2root_%s (%d roots)" % (module_of(s), len(r)) for s, r in roots.items()))
    csrcs = [s for s in a.srcs if not ltcgcpp.is_cpp(s)]    # C++: a different declaration mangles differently
    sigs = signature_clashes(csrcs, defs) if len(csrcs) > 1 else []
    for mod, name, sa, o, sb in sigs:
        print("SIGNATURE CLASH %s: %s declares %s, %s defines %s (%s calls it as an unresolved external)"
              % (name, mod, fmt_sig(sa), o, fmt_sig(sb), mod))
    dll, mp, unresolved, clashes, _t = build(a.srcs, a.flags, internal, tag, roots, force_multiple=len(a.srcs) > 1,
                                             defines=clash_defines(sigs, a.srcs), lto=not a.no_ltcg)
    recs = score(img, dll, mp, binder, defs, internal, a.show, a.disasm)
    if unresolved:
        print("unresolved (fine for a probe): " + " ".join(unresolved[:12]) + (" ..." if len(unresolved) > 12 else ""))
    for sym, o1, o2 in clashes:
        print("CLASH %s defined in %s and %s (the link kept the first)" % (sym, o2, o1))
    st = lambda k: sum(1 for r in recs if r["status"] == k)
    bound = st("MATCH") + st("diff")
    written = sum(1 for s in defs for d in {d["name"]: d for d in defs[s]}.values() if not ignored(d["name"]))
    print("%d / %d bound functions MATCH  (LTCG, flags %s%s); %d written, %d absent (%d original functions), "
          "%d unbound" % (st("MATCH"), bound, a.flags, ", all internal" if a.all_internal else "", written,
                          st("absent"), sum(1 for r in recs if r["status"] == "absent" and r.get("orig")), st("unbound")))
    return 0 if bound and st("MATCH") == bound else 1


if __name__ == "__main__":
    sys.exit(main())
