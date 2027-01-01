#!/usr/bin/env python3
"""Trace c2.dll's own functions during a real compile.  Doc: docs/c2/tracer.md

usage: c2trace.py install                      build c2trace.dll and patch the traced toolchain copy's c2.dll
       c2trace.py ltcgcfg OUT                   a trace config with only the c2force `conv` hook (T41), for /LTCG links
       c2trace.py il <src> --func S [--at P,P] [--grep RE | --count RE] [-- <cl args>]   IL dump at passes (c2il.py)
       c2trace.py il <src> --func S --diff PASS_A,PASS_B [-- <cl args>]   what the passes between A and B changed
       c2trace.py merges <src> --func S [--pairs] [-- <cl args>]   every tail/head merge and why each pair stopped
                                     (also `il --merges`; tools/c2merges.py)
       c2trace.py scratch <src> --func S [--why] [--color] [-- <cl args>]   scratch-register picks -> listing offsets, and
                                     which registers are Color's instead (C rows); --why: why each pick (c2scratch.py)
       c2trace.py regs <src> [--func S] [--why a,b] [-- <cl args>]   register-allocation report (tools/c2regs.py)
       c2trace.py slots <src> --func S [--what EDIT..] [--orig ORIG.s [--diff]] [--search] [-- <cl args>]   stack-slot packing:
                                     colours, elements, replay model, what-if (tools/c2slots.py)
       c2trace.py loopheads <src> --func S [--orig ORIG.s] [--search] [-- <cl args>]   why each loop head has (or
                                     lacks) its alignment pad: the loop-head flag's history, AlignmentWins, the
                                     original's pads (offset or flag), loop spellings (tools/c2loops.py)
       c2trace.py regmap <src> --func S --asm-vs ORIG.s --asm-func DEC [-- <cl args>]   which register each variable
                                     should have, read off the original's code (tools/regmap.py)
       c2trace.py [options] <src.c> [-- <extra cl args>]
  -H, --hook NAME[+0xOFF][=SPEC,SPEC..][/xSPEC,..]   hook a c2 function by PDB name (@Color@4) or VA (hex);
                                     SPECs are logged at entry, /x... ones at exit (see SPEC below). Repeatable.
                                     With +0xOFF (or a VA inside a function) it is a probe on that instruction:
                                     logged each time it is reached, sN = words at the current esp, no exit.
  --exit                             also log returns of every hook (eax/edx + exit specs)
  --max N                            stop logging after N events
  --raw                              print the raw log, not the decoded one
  --keep DIR                         keep cfg/log/obj/asm in DIR (default: a temp dir)
  --func S                           log only while function S is compiled (default: $C2TRACE_FUNC, else all)
  --unit SPEC | --f3pack DIR         (every tool) SRC is a candidate: compile the unit SPEC composes around it
                                     (tools/unitcompose.py; tracer.md "Composed units")
  default hooks (no -H): @Color@4 and @Spillcosts@12 with a few stack words
SPEC := base {'>' off | '~' table} ['#' n | '$']   base = eax..edi | sN (entry stack word N; s0 = return address, s1 =
        first stack arg) | aN (same word, saved at entry: usable in exit specs) | gHEX (a c2 VA, e.g. a global);
        '>off' loads dword [v+off]; '~T' loads dword [T + 4*v] (T a c2 VA in hex: index a table);
        '#n' logs n dwords at v; '$' logs the C string at v.
        Examples: s1  s1>0x10  ecx#8  a2#4  g10d123ac>0>0>4$ (name of the function being compiled)
                  a1>0x10>0x1c~10cec7b8$ (at ChoosePhysReg exit: name of the register it picked)
Compile flags default to /O2; extra cl args after '--' are appended (e.g. -- /Ox /Oy-).

The traced toolchain is work/toolchain/vs2005-trace (copy of work/toolchain/vs2005); only its VC/Bin/c2.dll is
patched (entry point -> 45-byte cave that LoadLibraryA's c2trace.dll) and VC/Bin/c2trace.dll is added. The helper
DLL reads %C2TRACE_CFG% and writes 5-byte JMP detours into c2's .text in memory; without C2TRACE_CFG it is inert,
so the traced copy compiles exactly like the original.
"""
import json, os, re, struct, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2build                # takes --c2 BUILD out of sys.argv; C2_BUILD selects a non-default c2 (port-1310.md)
import unitcompose            # --unit SPEC / --f3pack DIR: SRC is a candidate, composed into its unit (tracer.md)
unitcompose.take_argv()


def _argv_func(argv):
    """The tool's own --func value (before any `--`), or None: the default of the tracer's function filter."""
    end = argv.index("--") if "--" in argv else len(argv)
    for k in range(1, end):
        if argv[k] == "--func" and k + 1 < end:
            return argv[k + 1]
        if argv[k].startswith("--func="):
            return argv[k][len("--func="):]
    return None


ARGV_FUNC = _argv_func(sys.argv)   # every tool that imports c2trace logs only its --func's compile by default
from image import Image, ROOT
from engine import engine, engine_exe
import ccache, fecache, msvc

# ---------------------------------------------------------------- the traced toolchain and its setup (`install`)
TRACE = os.path.join(ROOT, "work", "toolchain", "vs2005-trace")
ORIG_C2 = os.path.join(ROOT, "Bin", "c2.dll")
CAVE_RVA = 0x1D7BB0          # .text slack: VirtualSize ends at RVA 0x1d7bab, raw data at 0x1d8000
TEXT_HDR_VSIZE = 0x1D6BAB
ENTRY_RVA = 0x1D706D         # __DllMainCRTStartup@12
IAT_LOADLIBRARYA = 0x1D8028  # KERNEL32!LoadLibraryA IAT slot (RVA)
FILE_DELTA, NSEC = 0, 5     # .text RVA - file offset; number of sections (build tables may override: patch)
LOADLIB_W = False
LOADLIB_EXW = False
NAME_RVA = 0                # the DLL name's RVA when it is not after the cave's code (build table patch.name_rva)
DEFAULT_HOOKS = ["@Color@4=s1,s2", "@Spillcosts@12=s1,s2,s3"]
if c2build.table():           # another c2 build: its own toolchain copies and cave addresses (tools/c2builds/*.json)
    TRACE = c2build.toolchain(True)
    ORIG_C2 = c2build.orig_c2()
    CAVE_RVA, TEXT_HDR_VSIZE, ENTRY_RVA, IAT_LOADLIBRARYA = (int(c2build.get("patch")[k], 16) for k in (
        "cave_rva", "text_vsize", "entry_rva", "iat_loadlibrarya"))
    # optional: .text RVA minus file offset (0 when the file is section-aligned like 14.00), section count
    FILE_DELTA, NSEC = int(c2build.get("patch").get("file_delta", "0"), 16), int(c2build.get("patch").get("nsec", 5))
    LOADLIB_W = c2build.get("patch").get("loadlib") == "w"   # the IAT slot is LoadLibraryW (cl 17.00)
    NAME_RVA = int(c2build.get("patch").get("name_rva", "0"), 16)
    LOADLIB_EXW = c2build.get("patch").get("loadlib") == "exw"   # LoadLibraryExW (the Xbox 360 cross c2)
    DEFAULT_HOOKS = c2build.hooks("default", DEFAULT_HOOKS)

TBIN = c2build.tcpath(TRACE, "VC", "Bin")

# c2trace.dll: C, compiled for Windows and loaded into c2.dll by install()
DLL_SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2trace_dll.c"), newline="", encoding="utf-8").read()



def cave(dll="c2trace.dll"):
    """The entry-point cave: LoadLibrary(dll) once at process attach, then c2's own entry. `dll` (c2trace.dll, or
    tools/c2count.py's c2count.dll) must be 11 characters, so the 0x40 bytes the patch checks hold it."""
    assert len(dll) == 11
    c = CAVE_RVA
    ex = LOADLIB_EXW                       # LoadLibraryExW(name, 0, 0): two more pushes (the Xbox 360 c2 imports no
    n = 0x21 + (4 if ex else 0)            # other loader); n = the cave's code length, the string follows it
    code = bytes.fromhex("837c240801") + b"\x75" + bytes([n - 0xc]) + bytes.fromhex("60" "e800000000" "5b")
    if ex:
        code += bytes.fromhex("6a00" "6a00")                                # push 0 (dwFlags); push 0 (hFile)
    code += b"\x8d\x83" + struct.pack("<i", (NAME_RVA or c + n) - (c + 0xd))  # lea eax,[ebx+str]
    code += b"\x50"                                                         # push eax
    code += b"\xff\x93" + struct.pack("<i", IAT_LOADLIBRARYA - (c + 0xd))   # call [ebx+IAT]
    code += b"\x61"                                                         # popad
    code += b"\xe9" + struct.pack("<i", ENTRY_RVA - (c + n))                # jmp original entry
    assert len(code) == n
    if NAME_RVA:                                           # the name lives elsewhere (patch.name_rva): code only
        return code
    if LOADLIB_W or ex:
        out = code + (dll + "\0").encode("utf-16-le")   # 0x21 + 24 / 0x25 + 24: inside the 0x40 the patch checks
        assert len(out) <= 0x40
        return out
    return code + (dll + "\0").encode()


def patch_c2(data, dll="c2trace.dll"):
    data = bytearray(data)
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt = lfanew + 24
    nsec = struct.unpack_from("<H", data, lfanew + 6)[0]
    shdr = opt + struct.unpack_from("<H", data, lfanew + 20)[0]
    assert data[shdr:shdr + 5] == b".text" and nsec == NSEC
    assert struct.unpack_from("<I", data, opt + 16)[0] == ENTRY_RVA, "c2.dll is not the pristine %s build" % (
        c2build.get("version", "50727.762"))
    assert struct.unpack_from("<I", data, shdr + 8)[0] == TEXT_HDR_VSIZE
    co = CAVE_RVA - FILE_DELTA                                             # 14.00 .text: file offset == RVA
    cv = cave(dll)
    room = 0x40 if not NAME_RVA else len(cv)
    assert data[co:co + room] == bytes(room)
    data[co:co + len(cv)] = cv
    struct.pack_into("<I", data, opt + 16, CAVE_RVA)                       # AddressOfEntryPoint
    struct.pack_into("<I", data, shdr + 8, CAVE_RVA + room - 0x1000)       # .text VirtualSize covers the cave
    if NAME_RVA:
        # the DLL name in another section's file-backed slack (17.00.50727 RTM: .text has 0x24 bytes past its
        # VirtualSize, the code alone fits; a .text grown on disk made c2 fail with an internal error)
        name = (dll + "\0").encode("utf-16-le") if LOADLIB_W or LOADLIB_EXW else (dll + "\0").encode()
        for k in range(nsec):
            h = shdr + 40 * k
            vs, va, rs, rp = struct.unpack_from("<IIII", data, h + 8)
            if va <= NAME_RVA and NAME_RVA + len(name) <= va + rs:
                fo = rp + NAME_RVA - va
                assert data[fo:fo + len(name)] == bytes(len(name)), "patch.name_rva is not free"
                data[fo:fo + len(name)] = name
                if NAME_RVA + len(name) > va + vs:
                    struct.pack_into("<I", data, h + 8, NAME_RVA + len(name) - va)   # VirtualSize covers it
                break
        else:
            raise AssertionError("patch.name_rva %x is in no section's raw data" % NAME_RVA)
    import pefile
    pe = pefile.PE(data=bytes(data), fast_load=True)
    struct.pack_into("<I", data, opt + 64, pe.generate_checksum())
    return bytes(data)


def _replace(path, data):
    """Write a file by rename, so a compile that has the old one mapped (another agent's, under wine) keeps it."""
    tmp = path + ".new%d" % os.getpid()
    open(tmp, "wb").write(data)
    os.replace(tmp, path)


def dll_builder():
    """(build, toolchain root) whose cl compiles c2trace.dll. The table's dll_build is a build or a list of them in
    order of preference: the first one set up here is used (17.00: its own x86 cl, else 14.00's); none: this build."""
    db = c2build.get("dll_build")
    got = _tc().dll_builder()
    if got:
        return (got[0] if db else None), got[1]
    if _vcvars32_bat():                   # fallback: no listed build is set up, but the host has a Visual Studio x86 cl
        return "vcvars32", None
    sys.exit("c2trace.dll is compiled by cl %s, and none is set up here (tools/c2build.py setup --c2 BUILD)" %
             " or ".join([db] if isinstance(db, str) else db or [c2build.name()]))


def kernel32_lib(root, cl, env, d):
    """None when the toolchain has kernel32.lib. Else (Visual C++ 2012 from the ISO, no Windows SDK) an import
    library made here, kept as <root>/c2trace-kernel32.lib: link once without it, take every stdcall symbol the
    linker misses (DLL_SRC's and the static CRT's kernel32 functions), `lib /DEF` them, then mark each import
    record "undecorate" (lib names a DEF's `Sleep@4` import "Sleep@4"; Windows exports "Sleep")."""
    lib = c2build.tcpath(root, "SDK", "Lib")
    if os.path.isdir(lib) and any(f.lower() == "kernel32.lib" for f in os.listdir(lib)):
        return None
    out_lib = os.path.join(root, "c2trace-kernel32.lib")
    if os.path.isfile(out_lib):
        return out_lib
    rc, out = run_tool(cl + ["/link", "/NODEFAULTLIB:kernel32.lib"], trace=False, extra_env=env)
    syms = sorted(set(re.findall(r"unresolved external symbol (?:__imp_)?_(\w+@\d+)", out)))
    if not syms:
        sys.exit("no kernel32.lib in %s, and the linker names no missing function:\n%s" % (lib, out))
    dfile = os.path.join(d, "kernel32.def")
    open(dfile, "w").write("LIBRARY kernel32.dll\nEXPORTS\n" + "".join("  %s\n" % x for x in syms))
    tmp = os.path.join(d, "kernel32.lib")
    # link /LIB: the x86 bin/ that MSVC-2012-Decomp's setup unpacks has no lib.exe
    rc, out = run_tool(["--tool", "link", "/LIB", "/nologo", "/MACHINE:X86", "/DEF:" + dfile, "/OUT:" + tmp], trace=False,
                       extra_env=env)
    if rc or not os.path.isfile(tmp):
        sys.exit("lib /DEF for kernel32.lib failed:\n" + out)
    b = bytearray(open(tmp, "rb").read())
    i = 8                                      # "!<arch>\n", then 60-byte member headers
    while i + 60 <= len(b):
        size, m = int(b[i + 48:i + 58].decode().strip()), i + 60
        if b[m:m + 4] == b"\0\0\xff\xff":          # a short import record: name type in bits 2-4 of the word at +18
            w = int.from_bytes(b[m + 18:m + 20], "little")
            b[m + 18:m + 20] = ((w & ~(7 << 2)) | (3 << 2)).to_bytes(2, "little")
        i = m + size + (size & 1)
    _replace(out_lib, bytes(b))
    print("made %s: %d kernel32 functions (no Windows SDK here)" % (os.path.relpath(out_lib, ROOT), len(syms)))
    return out_lib


DLL_KEPT = {"bt"}      # c2trace.dll's variables that live as long as the process; every other one is reset per file



def check_statics(obj):
    """[(section, name)] of c2trace.obj's variables outside .c2td / .c2tb (what batch_enter copies back for each file of a
    process) that are not in DLL_KEPT: such a variable would carry one file's state into the next. None when the
    compiler that built it is too old for the sections (13.00, VC6: the DLL has no `batch` there)."""
    b = open(obj, "rb").read()
    nsec, _, st, ns, oh = struct.unpack_from("<HIIIH", b, 2)
    strs = st + 18 * ns

    def text(o):
        if b[o:o + 4] != b"\0\0\0\0":
            return b[o:o + 8].rstrip(b"\0").decode("latin-1")
        p = strs + struct.unpack_from("<I", b, o + 4)[0]
        return b[p:b.index(b"\0", p)].decode("latin-1")
    secs = [text(20 + oh + 40 * k) for k in range(nsec)]
    flags = [struct.unpack_from("<I", b, 20 + oh + 40 * k + 36)[0] for k in range(nsec)]
    if ".c2tb" not in secs:
        return None
    out, i = [], 0
    while i < ns:
        o = st + 18 * i
        val, sec, _ty, cl, aux = struct.unpack_from("<IhHBB", b, o + 8)
        name = text(o)
        i += 1 + aux
        if sec == 0 and cl == 2 and val:                               # a common variable: the linker puts it in .bss
            out.append(("common", name))
        if sec <= 0 or not flags[sec - 1] & 0x80000000 or secs[sec - 1] in (".c2td", ".c2tb") or name == secs[sec - 1]:
            continue                                                   # (0x80000000: a writable section)
        if name.lstrip("_") not in DLL_KEPT:
            out.append((secs[sec - 1], name))
    return out


def install():
    if not os.path.isdir(TRACE):
        sys.exit("missing %s: cp -RL work/toolchain/vs2005 work/toolchain/vs2005-trace" % TRACE)
    orig = open(ORIG_C2, "rb").read()
    if c2build.table() and c2build.sha256(ORIG_C2) != c2build.get("c2_sha256"):
        sys.exit("%s is not c2.dll %s" % (ORIG_C2, c2build.get("version")))
    _replace(os.path.join(TBIN, "c2.dll"), patch_c2(orig))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = os.path.join(d, "c2trace.c")
        open(src, "w").write(DLL_SRC)
        db, root = dll_builder()              # a cross compiler (17.00 x64) builds c2trace.dll with an x86 cl
        if db == "vcvars32":                  # none set up (no 14.00 / 15.00 x86 cl): the host's Visual Studio x86 cl
            _host_dll(src, d)
            return _installed()
        env = {"C2_BUILD": db} if db else None
        cl = ["/nologo", "/O2", "/MT", "/LD", "/W2", src, "/Fo" + os.path.join(d, "c2trace.obj"),
              "/Fe" + os.path.join(d, "c2trace.dll")]
        inc = c2build.tcpath(root, "SDK", "Include")
        if not any(os.path.isfile(c2build.tcpath(inc, *w)) for w in (("windows.h",), ("um", "windows.h"))):
            cl.insert(1, "/DC2T_NOSDK")       # VC++ 2012 from the ISO alone: DLL_SRC declares what it uses
        k32 = kernel32_lib(root, cl, env, d)
        if k32:
            cl += ["/link", "/NODEFAULTLIB:kernel32.lib", k32]
        rc, out = run_tool(cl, trace=False, extra_env=env)
        if rc:
            sys.exit(out)
        bad = check_statics(os.path.join(d, "c2trace.obj"))
        if bad:
            sys.exit("c2trace.dll: variables outside the sections that are reset for each file (docs/c2/c2force.md "
                     "\"Several files in one process\"): %s" % ", ".join("%s in %s" % (n, x) for x, n in bad))
        _replace(os.path.join(TBIN, "c2trace.dll"), open(os.path.join(d, "c2trace.dll"), "rb").read())
    _installed()


def _vcvars32_bat():
    """The host Visual Studio's vcvars32.bat (Windows only): C2TRACE_VCVARS32, else vswhere's latest install with the VC
    tools. None when there is none."""
    bat = os.environ.get("C2TRACE_VCVARS32")
    if not bat and os.name == "nt":
        vsw = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Microsoft Visual Studio",
                           "Installer", "vswhere.exe")
        p = subprocess.run([vsw, "-latest", "-products", "*", "-requires",
                            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
                           capture_output=True, text=True) if os.path.isfile(vsw) else None
        inst = p.stdout.strip().splitlines()[0] if p and p.stdout.strip() else ""
        bat = os.path.join(inst, "VC", "Auxiliary", "Build", "vcvars32.bat") if inst else None
    return bat if bat and os.path.isfile(bat) else None


def _host_dll(src, d):
    """c2trace.dll built by the host's x86 cl through vcvars32.bat (the dll_builder fallback)."""
    script = os.path.join(d, "build.cmd")
    open(script, "w").write('@call "%s" >nul\r\ncl /nologo /O2 /MT /LD /W2 "%s" /Fo"%s" /Fe"%s"\r\n' % (
        _vcvars32_bat(), src, os.path.join(d, "c2trace.obj"), os.path.join(d, "c2trace.dll")))
    p = subprocess.run(["cmd", "/c", script], capture_output=True, text=True, errors="replace", cwd=d)
    if p.returncode or not os.path.isfile(os.path.join(d, "c2trace.dll")):
        sys.exit(p.stdout + p.stderr)
    _replace(os.path.join(TBIN, "c2trace.dll"), open(os.path.join(d, "c2trace.dll"), "rb").read())


def _installed():
    print("patched %s (entry -> cave at rva %x), built %s" % (os.path.join(TBIN, "c2.dll"), CAVE_RVA,
                                                             os.path.join(TBIN, "c2trace.dll")))
    # local to this checkout (work/ is never shared): e.g. copy the new DLLs to a compile server. Per checkout, not
    # per user: another checkout (c2scope next to this repo) must not run this one's deploy.
    hook = os.path.join(ROOT, "work", "c2trace-post-install")
    if os.path.isfile(hook):
        cmd = open(hook).read().strip()
        if cmd:
            print("running %s: %s" % (hook, cmd))
            subprocess.run(cmd, shell=True, cwd=ROOT)


# ---------------------------------------------------------------- traced compiles: the Rust engine's (crates/toolchain)
LOGCAP_RC = 0xc2          # c2trace.dll ended the compile at its log size cap (C2TRACE_MAXLOG_MB): `# log cap reached`
PCH_HEAD = "#include <atomic>\n"     # a source that starts with it is compiled with that header precompiled
# traced compiles run_trace started in this process: "compiles" (cl ran), "cached" (a ccache hit), "seconds" (both):
# a long-running tool's progress line (c2force's derive) reads them
STATS = {"compiles": 0, "cached": 0, "seconds": 0.0}
_IMAGES = {}


def _tc():
    t = ccache._tc()
    t.func = ARGV_FUNC
    return t


# Compile servers (a Windows machine) for the traced compiles, used when one is reachable. REMOTE_CLIENTS comes from
# ~/.config/c2trace-remote: one client per line, tried in order, each optionally followed by the build prefixes it serves
# (`/path/client.py 13.10`). C2TRACE_REMOTE names one client instead, or 0 for none. A client is a Python script that takes
# cl's arguments and the environment MB_RC_TC (the traced toolchain's directory name), MB_RC_TRACE_CFG and
# MB_RC_TRACE_LOG; it ships the source and the headers it reaches, writes the listing, object and trace log back and exits
# with cl's status, 75 (every slot is busy: asked again) or 76 (it cannot compile this: compiled here).
def __getattr__(k):
    if k == "REMOTE_CLIENTS":
        return _tc().remote_clients(True)
    if k == "FORCE14":                    # 14.00's c2force points (the other builds' are in tools/c2builds)
        globals()[k] = json.loads(engine().force_1400())
        return globals()[k]
    raise AttributeError("module c2trace has no attribute %r" % k)


def force_point(kind="reg"):
    """The build's c2force decision point for `kind` (dict: at, gr, best, regavail), or None if not ported."""
    t = c2build.get("force") if c2build.table() else sys.modules[__name__].FORCE14
    return (t or {}).get(kind)


def force_file(force=None):
    """The directive file c2trace.dll reads (env C2FORCE, or `force`; False: none), joined with C2FORCE_MORE's, or None."""
    return _tc().force_file(force)


def run_tool(args, trace=True, extra_env=None, timeout=None):
    """(exit status, output) of a tool of the (traced) toolchain: cl's arguments, or ["--tool", NAME, ..]. timeout:
    seconds, then it is killed with what it started and subprocess.TimeoutExpired raised."""
    return _tc().run_tool([str(a) for a in args], trace, extra_env, timeout)


def run_remote(args, cfg, log):
    """The traced compile on a compile server (docs/c2/tracer.md), or None to compile here."""
    return _tc().run_remote(list(args), cfg, log)


_RUN_TOOL, _RUN_REMOTE = run_tool, run_remote      # a tool may put its own in their place: run_trace then calls those


def _runners():
    return dict(local=None if run_tool is _RUN_TOOL else run_tool, remote=None if run_remote is _RUN_REMOTE else run_remote)


def run_pch(args, remote=True):
    """A /Yc compile (rwsweep's and c2force's precompiled header): on the compile server when `remote`, it takes it and
    C2TRACE_PCH_REMOTE=1, else here. A /Yu compile that is forced (c2force) always runs here, so its header is made with
    remote=False. (Opt-in: a header made on the server records the server's header paths, so a /Yu compile that then falls
    back to wine cannot use it.) -> (rc, text)."""
    if remote and os.environ.get("C2TRACE_PCH_REMOTE") == "1":
        r = msvc.run_remote(args)
        if r is not None and r[0] == 0:
            return r
    return run_tool(args)


def local_refused():
    """Would a traced compile that the compile server did not take be refused here rather than run under wine? icount and
    effectmine refuse while a server is configured, unless local compiles were asked for (--allow-local, C2S_OFF=1,
    C2TRACE_REMOTE=0)."""
    return _tc().local_refused()


def _native(img):
    """The engine's image under an image.Image."""
    return img._native


def steal_len(img, va):
    """The whole instructions (>= 5 bytes) at va that a hook moves: (length, [(len, kind, cc, target)]); SystemExit when
    va cannot be hooked."""
    return _native(img).displaced(va)


def containing(img, va):
    """The row of the function va lies in, or None. In a build without a PDB any .text address has a row of its own."""
    r = _native(img).containing(va)
    return r and (img.by_va.get(r["va"]) if r["flags"] != "address" else r)


def parse_hook(img, text):
    """NAME[+0xOFF] or VA, '=' entry specs, '/x' exit specs -> dict(va, name, entry, fn, e, x). A hook not at a function
    start is a probe: it logs when that instruction is reached, sN are words at the current esp, no exit."""
    return _tc().parse_hook(_native(img), text)


def force_hooks(img, hooks, fhooks, ff):
    """c2force's hooks for the directive file ff, appended to fhooks. hooks: the traced ones; a point on the same bytes as
    one of them is left out, or shares its hook."""
    return fhooks + _tc().force_hooks(_native(img), hooks, ff)


def write_cfg(cfg, img, hooks, maxn=None, exit_all=False, func=None, forced=None, byfunc=None):
    """Write the trace config c2trace.dll reads (%C2TRACE_CFG%) for these parsed hooks. `func` (None: C2TRACE_FUNC, else the
    tool's own --func; False: all): log only while that function is compiled. byfunc: (--func value, k, j) for a trace that
    needs a function's events from before _CurFunc names it: hooks[k] is SymInit, hooks[j] the IL reader."""
    text = _tc().config(_native(img), hooks, maxn, exit_all, func, None if forced is None else bool(forced), byfunc)
    with open(cfg, "w", newline="\n") as f:
        f.write(text)


def decode(log, hooks, raw):
    return log if raw else engine().decode_log(log, hooks)


_RS = None              # the engine module, from the first _split on


def _split(s):
    """The values of an event line after its `|`: blank-separated, a `[..]` (nested) or `".."` token kept whole."""
    global _RS
    if _RS is None:
        _RS = engine()
    return _RS.split(s)


def func_filter(pat):
    """The `func` lines of the trace config for a --func value. [] selects everything."""
    return engine().func_filter(pat or "")


def curfunc_va():
    """c2 VA of _CurFunc (the FUNC being compiled) in this build."""
    return c2build.get("globals", {}).get("_CurFunc", "10d123ac") if c2build.table() else "10d123ac"


def func_pat(pat):
    """The text a --func value is looked up as in decorated names: `Class::method` -> `?method@Class@`, `C::~C` -> `??1C@`,
    `::name` -> `?name@@`; anything else is returned unchanged (crates/core)."""
    return engine().func_pat(pat) if pat else pat


def func_decl(pat):
    """A --func value as the start of a decorated member name where one is needed to find the definition in the source:
    `Class::method` and `method@Class` -> `?method@Class@`; others unchanged."""
    return engine().func_decl(pat) if pat else pat


def anon_ns(s):
    """`s` with every anonymous namespace's hash removed (`?A0x1a2b3c4d@` -> `?A0x@`): it depends on the source's path."""
    return engine().anon_ns(s) if s and "?A0x" in s else s


def func_match(pat, name):
    """True when the decorated `name` is selected by the --func value `pat` (None or '' selects everything). An EH funclet
    is selected only by a pattern that names one."""
    return not pat or engine().func_match(pat, name)


def listing_proc(text, func):
    """(start, end) of the PROC..ENDP text of the function selected by `func` (any --func form) in a /FAsc listing; a PROC
    named exactly that wins, else the first whose name contains it. KeyError when there is none."""
    return engine().listing_proc(text, func or "")


def split_cl(argv):
    """(tool arguments, cl arguments): everything after the first `--` is passed to cl untouched, so the tool's own
    options may come anywhere before it (before or after the source path)."""
    if "--" in argv:
        k = argv.index("--")
        return argv[:k], argv[k + 1:]
    return argv, []


def keep_path(keep):
    """A --keep directory as an absolute path, against the caller's cwd; from the repository root a relative path outside
    work/ goes under work/keep/."""
    return _tc().keep_path(keep)


def default_build_hint():
    """A line for a failed front end when no compiler was chosen: the default is cl 14.00, and a source written for
    a later one fails in it (`error C3861: '_mm_cvtss_f32': identifier not found`)."""
    return _tc().default_build_hint()


class _Ltcg:
    """The /LTCG link of tools/c2fltcg.py, as run_trace asks for it (C2TRACE_LTCG)."""

    @staticmethod
    def plan(src, cl):
        import c2fltcg
        p = c2fltcg.prepare(src, cl)
        return p["dir"], p["args"]

    @staticmethod
    def link(src, cl, d, cfg, log, ff):
        import c2fltcg
        return c2fltcg.link_traced(src, cl, d, cfg, log, ff)


def run_trace(src, hook_texts, cl, maxn=None, keep=None, exit_all=False, quiet=False, func=None, force=None, byfunc=None):
    """Compile src with the traced c2; returns (img, hooks, rc, cl output, raw log text).
    Relative `src` and `keep` paths are taken against the caller's cwd.
    func: a --func value; events are then logged only while that function is compiled (default: the environment variable
    C2TRACE_FUNC if set, else the tool's own --func; False or C2TRACE_FUNC= empty: everything).
    force: c2force's directive file (False: none) instead of env C2FORCE, for compiles from threads.
    byfunc: (--func value, k, j): only that function's events, those before _CurFunc names it included; hook_texts[k] is
    SymInit's entry, hook_texts[j] the IL reader's (symkeys, opsites; write_cfg)."""
    t = _tc()
    ltcg = _Ltcg if os.environ.get("C2TRACE_LTCG", "") not in ("", "0") else None
    try:
        hooks, rc, out, text, kept, cached, secs, fe = t.run_trace(
            str(src), list(hook_texts), list(cl), maxn, str(keep) if keep else None, exit_all, func, force, byfunc, ltcg=ltcg, **_runners())
    except BaseException:
        STATS["compiles"] += 1
        raise
    STATS["cached" if cached else "compiles"] += 1
    STATS["seconds"] += secs
    if fe:
        fecache.STATS[fe] += 1
    if kept and not quiet:
        print("# kept %s" % kept)
    return c2_image(), hooks, rc, out, text


def c2_image():
    """The selected build's c2.dll: one Image per process and build."""
    ik = (c2build.name(), ORIG_C2)
    if ik not in _IMAGES:
        _IMAGES[ik] = Image("c2", _tc().c2_image())
    return _IMAGES[ik]


def pipe_safe(fn, *args):
    """fn(*args), but a reader that goes away (`c2trace.py regmap ... | head`) ends the program quietly with status
    141 (128 + SIGPIPE, as a C tool would), instead of a BrokenPipeError traceback. Only stdout's own pipe counts: a
    broken pipe elsewhere (a socket) is re-raised."""
    try:
        try:
            return fn(*args)
        finally:                             # also on sys.exit (argparse --help): the buffer is written here
            sys.stdout.flush()
    except OSError as ex:                    # Windows: a closed pipe is EINVAL on flush, not EPIPE
        if not isinstance(ex, BrokenPipeError) and not (os.name == "nt" and ex.errno == 22):
            raise
        try:
            sys.stdout.flush()
            ours = _stdout_closed()
        except OSError:
            ours = True
        if not ours:
            raise
        try:                                 # the interpreter flushes stdout again at exit: send that to /dev/null
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        os._exit(141)


def _stdout_closed():
    """True when stdout is a pipe whose reader has closed it (a zero-byte write does not tell; poll does)."""
    import select
    try:
        p = select.poll()
        p.register(sys.stdout.fileno(), select.POLLOUT)
        return any(ev & (select.POLLERR | select.POLLHUP) for _, ev in p.poll(0))
    except (OSError, AttributeError, ValueError):
        return os.name != "nt"               # Windows has no poll: stdout just flushed fine, so it is not closed


def ltcgcfg(out, ff=None):
    """Write a trace config for an /LTCG link run with the traced toolchain (T41): VS8_ROOT=work/toolchain/vs2005-trace
    C2_BOX=0 C2TRACE_CFG=<Z: path> C2FORCE=<Z: path> tools/ltcg.py ... With the directive file ff, every c2force hook
    its lines need (as a compile's); without, only the callee-convention hook (`conv`)."""
    img = c2_image()
    write_cfg(out, img, force_hooks(img, [], [], ff) if ff else _tc().conv_hooks(_native(img)), forced=True)
    print(out)


# the subcommands that are tools of their own: name -> module
TOOLS = {"scratch": "c2scratch", "merges": "c2merges", "il": "c2il", "regmap": "regmap", "regs": "c2regs", "slots": "c2slots",
         "loopheads": "c2loops"}


def main():
    cmd, rest = (sys.argv[1:2] or [""])[0], sys.argv[2:]
    if cmd == "install":
        return install()
    if cmd == "ltcgcfg":
        return ltcgcfg(*rest[:2])
    if cmd in TOOLS:
        name = "c2merges" if cmd == "il" and "--merges" in split_cl(rest)[0] else TOOLS[cmd]
        return __import__(name).main(rest)
    if not sys.argv[1:] or cmd in ("-h", "--help"):
        print(__doc__)
        return 0 if sys.argv[1:] else 2
    return _tc().trace_main(sys.argv[1:], **_runners())


if __name__ == "__main__":
    sys.exit(pipe_safe(main))
