#!/usr/bin/env python3
"""The front end's output kept between traced compiles of one unchanged source: only c2 runs again.

cl runs two programs: c1 / c1xx (the front end: headers, templates, the C++ itself) writes a few intermediate files, and
c2 (the back end, all these tools look at) reads them. On a unit with 200 headers the front end is most of the time
(Mount & Blade's map_builder: 8.6 s a compile, 1.1 s with c2 alone), and every tool, and every trial of c2force, repeats
it for the same source. c2trace.run_trace calls compile() here:

  first    cl ... /Bk<dir>/il /showIncludes      /Bk (undocumented): the intermediate files stay, under that name
  then     cl ... /Bk<copy>/il /B1 /Bx nofe.dll  /B1, /Bx (undocumented): the C and C++ front end to run; nofe.dll does
                                                 nothing, so c2 reads the kept files

cl still starts c2 with its own arguments, so listing and object are the ones of a whole compile, byte for byte
(tests/test_fecache.py, for each compiler in BUILDS that is set up).

When kept output is used: the same source text and path, arguments, front end and compiler, and every header that cl said
it read (/showIncludes, `<..>` ones and the toolchain's too) unchanged. A failure of the short run is never a result: the
whole compile decides (except c2's own internal error, which the front end has no part in). Not used with precompiled
headers, debug information, /GL, or a compile server. C2_FECACHE=0 turns it off, and so does CCACHE=0. The files (0.1 to
a few MB a source) are in work/cache with everything else (tools/ccache.py: size cap, prune).
"""
import os, re, shutil, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2build, ccache, msvc

# compilers whose cl takes the switches and gives the whole compile's bytes
BUILDS = ("13.00.9466", "13.10.", "14.00.50727", "14.00.6251", "15.00.30729", "15.00.8153", "17.00.")
# not with these: they change what cl runs, or the front end writes or reads another file than its output
REFUSE = re.compile(r"[/-](?:Y|GL|Z[iI7]|clr|EP?$|P$|Z[sg]|MP|F[rR]|analyze|B|showIncludes|LTCG|link)|@")
INCLUDED = re.compile(r"^Note: including file: *(.+?)\r?$")
NOFE = """/* a front end that does nothing: its output is there already (tools/fecache.py) */
int __stdcall DllEntry(void *h, unsigned r, void *p) { return 1; }
__declspec(dllexport) int __stdcall InvokeCompilerPass(int a, int b, int c) { return 0; }
__declspec(dllexport) int __stdcall InvokeCompilerPassW(int a, int b, int c, int d) { return 0; }
__declspec(dllexport) int __stdcall AbortCompilerPass(int a) { return 0; }
__declspec(dllexport) int __stdcall CloseTypeServerPDB(void) { return 0; }
"""
OUT_CAP = 1 << 20
STATS = {"kept": 0, "reused": 0}
_LOCK = threading.Lock()
_KEYS = {}                      # key -> a lock: threads that compile one source wait for the first one's front end
_NOFE = {}


def runs_here():
    b = c2build.name()
    return b == c2build.DEFAULT or b.startswith(BUILDS)


def usable(args):
    return (os.environ.get("C2_FECACHE", "1") != "0" and ccache.mode() == "1" and runs_here()
            and not any(REFUSE.match(a) for a in args))


def nofe(bindir, build):
    """The path of nofe.dll in the traced toolchain, built there the first time; None when it cannot be."""
    with _LOCK:
        p = os.path.join(bindir, "nofe.dll")
        if p not in _NOFE:
            if not os.path.isfile(p):
                try:
                    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
                        src, tmp = os.path.join(d, "nofe.c"), p + ".%d" % os.getpid()
                        with open(src, "w") as f:
                            f.write(NOFE)
                        rc, _out = build(["/nologo", "/O1", "/LD", src, "/Fo" + os.path.join(d, "nofe.obj"),
                                          "/Fe" + os.path.join(d, "nofe.dll"), "/link", "/NODEFAULTLIB",
                                          "/ENTRY:DllEntry@12"])
                        if rc == 0:
                            shutil.copy(os.path.join(d, "nofe.dll"), tmp)
                            os.replace(tmp, p)
                except OSError:
                    pass
            _NOFE[p] = p if os.path.isfile(p) else None
        return _NOFE[p]


def _unchanged(deps):
    try:
        return all(ccache.file_sha(p) == h for p, h in deps.items())
    except OSError:
        return False


def _split(out):
    """cl's output with /showIncludes -> (the files it read, the output without those lines)"""
    deps, rest = [], []
    for ln in out.splitlines(True):
        m = INCLUDED.match(ln.rstrip("\n"))
        if m:
            deps.append(ccache.host_path(m.group(1)))
        else:
            rest.append(ln)
    return deps, "".join(rest)


def _merge(kept, new):
    """The whole compile's output: the front end's messages from the kept run, and c2's from this one."""
    have = set(kept.splitlines())
    return kept + "".join(ln for ln in new.splitlines(True) if ln.rstrip("\r\n") not in have)


def compile(args, src, bindir, run, build, clean=lambda: None):
    """(rc, output) of cl with args (src among them). run(args) runs the traced cl; build(args) the cl nofe.dll is built
    with; clean() removes what a failed short run left behind."""
    if not usable(args):
        return run(args)
    dll = nofe(bindir, build)
    if not dll:
        return run(args)
    k = ccache.key(src, args, [os.path.abspath(src), "front end 1"] +
                   [ccache.file_sha(os.path.join(bindir, n)) for n in ("cl.exe", "c1.dll", "c1xx.dll")])
    with _LOCK:
        lock = _KEYS.setdefault(k, threading.Lock())
    with tempfile.TemporaryDirectory(prefix="c2fe_", ignore_cleanup_errors=True) as d:
        il = "/Bk" + msvc.winpath(os.path.join(d, "il"))

        def short():
            e = ccache.get(k)
            if not e:
                return None
            try:
                info = ccache.meta(e)
                if not _unchanged(info["deps"]):
                    shutil.rmtree(e, ignore_errors=True)
                    return None
                for n in info["files"]:
                    shutil.copy(os.path.join(e, n), os.path.join(d, n))
            except (OSError, ValueError, KeyError):         # pruned meanwhile
                return None
            w = msvc.winpath(dll)
            rc, out = run(args[:-1] + [il, "/B1" + w, "/Bx" + w] + args[-1:])
            if rc == 0 or "C1001" in out:
                STATS["reused"] += 1
                return rc, _merge(info["out"], out)
            clean()
            return None

        with lock:                              # the first run of a source keeps its output; the others then run at once
            if not (ccache.get(k) and _unchanged(ccache.meta(ccache.get(k)).get("deps", {}))):
                t0 = time.time()
                rc, out = run(args[:-1] + [il, "/showIncludes"] + args[-1:])
                if len(out) >= OUT_CAP:         # msvc.run cuts there: the list of headers may not be whole
                    clean()
                    return run(args)
                deps, out = _split(out)
                files = sorted(n for n in os.listdir(d) if n.startswith("il"))
                try:
                    deps = {p: ccache.file_sha(p) for p in deps + [os.path.abspath(src)]}
                    if any(os.stat(p).st_mtime >= t0 for p in deps):        # edited while cl read it
                        files = []
                except OSError:                 # a name cl printed that this machine cannot read: not kept
                    files = []
                if rc == 0 and files:
                    if ccache.put(k, {n: os.path.join(d, n) for n in files}, dict(files=files, deps=deps, out=out)):
                        STATS["kept"] += 1
                return rc, out
        return short() or run(args)
