#!/usr/bin/env python3
"""Run the VS2005 SP1 tools (cl 14.00.50727.762): directly on Windows, elsewhere under this project's own Wine prefix.

usage: msvc.py [--tool cl|link|lib|dumpbin|undname|ml] <MSVC arguments>     (or: msvc.py cl|link|... <arguments>)
Under wine, absolute Unix paths (bare, or after /I /Fo /Fa /Fe /OUT: /LIBPATH: /PDB: /MAP: /DEF: /IMPLIB:) become
Z:\\ paths; on Windows (c2build.WINDOWS) the arguments go to the tool as given and there is no prefix.

Toolchain: work/toolchain/vs2005 (VC/{Bin,INCLUDE,LIB} + SDK/{Include,Lib}); currently a symlink to fn3-test's
copy, unpacked from Microsoft's Vista SDK Feb 2007 ISO by f3check's get_vs2005.py. Its VC/Bin is byte-identical to
Bin/, the binaries we decompile. Prefix: work/toolchain/wineprefix (our own, so our waves never share a wineserver
with another project's; see mountandblade-decomp tools/matching/cl.sh). Override with VS8_ROOT / VS8_PREFIX.

Output goes through a temp file, never the caller's pipe: wine's services inherit cl's stdio and would hold the
caller's pipe open until the wine session ends.
"""
import os, subprocess, sys, tempfile, threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import c2build                # C2_BUILD / --c2 selects another compiler build's toolchain copy (docs/c2/port-1310.md)
TC = Path(os.environ.get("VS8_ROOT") or (c2build.toolchain() if c2build.table() else ROOT / "work" / "toolchain" / "vs2005"))
# the build TC was chosen for, at import (None: VS8_ROOT names a toolchain by hand). A process compiles with this one
# build: setting C2_BUILD later changes nothing here (check_build), so work for another build goes to a child process
BUILD = None if os.environ.get("VS8_ROOT") else c2build.name()


def check_build(want=None):
    """Raise when this process's toolchain is not the build `want` (a corpus row's c2, any c2build alias) or, without
    `want`, not the build C2_BUILD names now (set after this module was imported). 2026-12-01: converge verified
    Mount & Blade's 13.10.3052 rows with the 14.00 toolchain of its own process (C2_BUILD was set only for rwsweep's
    child): 7 variants that match under 13.10.3052 scored DIFF bdiff 268, 646 bytes of 658."""
    if BUILD is None:
        return
    w = c2build.name() if want is None else c2build.ALIASES.get(want, want)
    if w != BUILD:
        raise RuntimeError("this process compiles with cl %s (C2_BUILD at import); %s needs %s: run it in a process "
                           "with C2_BUILD=%s" % (BUILD, "the row" if want is not None else "C2_BUILD now", w, w))
PREFIX = Path(os.environ.get("VS8_PREFIX") or ROOT / "work" / "toolchain" / "wineprefix")
TOOLS = ("cl", "link", "lib", "dumpbin", "undname", "ml")
OPTS = ["/LIBPATH:", "/OUT:", "/DEF:", "/IMPLIB:", "/PDB:", "/MAP:", "/Fo", "/Fa", "/Fe", "/Fd", "/Fp", "/I"]


def tc(rel):
    """A path in the toolchain, matched case-insensitively (c2build.tcpath: a lower-case `vc/bin` unpack on Linux)."""
    return Path(c2build.tcpath(TC, rel))


NATIVE = c2build.WINDOWS


def winpath(p):
    if NATIVE:
        return str(Path(p).resolve())
    return "Z:" + str(Path(p).resolve()).replace("/", "\\")


def _modern_msvc_dir():
    """Latest VC/Tools/MSVC/<ver> directory inside TC when legacy VC/Bin is absent (VS 2017/2019+ layout)."""
    if (tc("VC/Bin") / "cl.exe").is_file():
        return None
    base = tc("VC/Tools/MSVC")
    if base.is_dir():
        vers = sorted(p for p in base.iterdir() if p.is_dir())
        if vers:
            return vers[-1]
    return None


def vc_bin():
    """Compiler binary directory: legacy VC/Bin, or modern VC/Tools/MSVC/<ver>/bin/Hostx86/{x64,x86}."""
    m = _modern_msvc_dir()
    if m is not None:
        arch = c2build.get("arch") or "x64"
        sub = ("Hostx86", "x64") if arch == "x64" else ("Hostx86", "x86")
        p = Path(c2build.tcpath(m, "bin", *sub))
        if p.is_dir():
            return p
    return tc("VC/Bin")


def vc_include():
    m = _modern_msvc_dir()
    if m is not None:
        p = Path(c2build.tcpath(m, "include"))
        if p.is_dir():
            return p
    return tc("VC/INCLUDE")


def vc_lib():
    m = _modern_msvc_dir()
    if m is not None:
        arch = "x64" if (c2build.get("arch") or "x64") == "x64" else "x86"
        p = Path(c2build.tcpath(m, "lib", arch))
        if p.is_dir():
            return p
    return tc("VC/LIB")


def _sdk_ver_dir(base):
    """Latest versioned Windows 10/11 SDK subdirectory (e.g. 10.0.26100.0) inside base, or base itself."""
    if not base.is_dir():
        return base
    if any((base / s).is_dir() for s in ("ucrt", "shared", "um")):
        return base
    vers = sorted(p for p in base.iterdir() if p.is_dir() and p.name[:3].startswith("10."))
    return vers[-1] if vers else base


def sdk_include():
    """SDK/Include as include directories. Supports legacy flat SDK/Include, Win8 shared/um, and Win10/11
    [version/]ucrt, shared, um layouts."""
    inc = tc("SDK/Include")
    root = _sdk_ver_dir(inc)
    if ((root / "um").is_dir() or (root / "ucrt").is_dir()) and not (inc / "windows.h").exists():
        return [p for p in (root / "ucrt", root / "shared", root / "um") if p.is_dir()]
    return [inc]


def sdk_lib():
    """SDK/Lib as library directories: legacy flat SDK/Lib, or Win10/11 [version/]{ucrt,um}/{x64,x86}."""
    lib = tc("SDK/Lib")
    root = _sdk_ver_dir(lib)
    arch = "x64" if c2build.get("arch") == "x64" else "x86"
    if (root / "um" / arch).is_dir() or (root / "ucrt" / arch).is_dir():
        return [p for p in (root / "ucrt" / arch, root / "um" / arch) if p.is_dir()]
    return [lib]


def convert(args):
    if NATIVE:
        return list(args)
    out = []
    for a in args:
        for o in OPTS:
            if a.lower().startswith(o.lower()) and a[len(o):].startswith("/"):
                out.append(a[:len(o)] + winpath(a[len(o):]))
                break
        else:
            out.append(winpath(a) if a.startswith("/") and len(a) > 1 and Path(a).exists() else a)
    return out


def tool_path_dirs():
    """Directories holding compiler binaries and companion DLLs (mspdb*.dll may live in Common7/IDE or
    COMMON/MSDEV98/BIN in VS2005/VS2003/VC6 layouts). Falls back to vc_bin() when none exist."""
    vbin = vc_bin()
    dirs = [winpath(p) for p in (vbin, tc("Common7/IDE"), tc("COMMON/MSDEV98/BIN")) if p.exists()]
    return dirs or [winpath(vbin)]


def env():
    e = os.environ.copy()
    pdirs = tool_path_dirs()
    if NATIVE:                   # cl finds its DLLs (c1xx, c2, mspdb*) beside itself; PATH for the ones it spawns
        e["PATH"] = os.pathsep.join(pdirs) + os.pathsep + e.get("PATH", "")
    else:
        e.update(WINEPREFIX=str(PREFIX), WINEDEBUG="-all", WINEPATH=";".join(pdirs))
    e.update(INCLUDE=";".join(winpath(p) for p in [ROOT / "src" / "include", vc_include()] + sdk_include()),
             LIB=";".join(winpath(p) for p in [vc_lib()] + sdk_lib()))
    return e


_WIN_CREATE_SUSPENDED = 0x00000004
_WIN_TOKEN_ADJUST_DEFAULT = 0x0080
_WIN_TOKEN_VIRTUALIZATION_ENABLED = 24
_WIN_APIS = None
_WIN_APIS_LOCK = threading.Lock()


def _get_win_token_apis():
    """Lazily load Win32/NT APIs to clear UAC virtualization (TokenVirtualizationEnabled=0) on child tools."""
    global _WIN_APIS
    if _WIN_APIS is not None:
        return _WIN_APIS
    with _WIN_APIS_LOCK:
        if _WIN_APIS is not None:
            return _WIN_APIS
        if os.name != "nt":
            _WIN_APIS = False
            return False
        try:
            import ctypes
            from ctypes import wintypes

            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            ntdll = ctypes.WinDLL("ntdll")

            open_process_token = advapi32.OpenProcessToken
            open_process_token.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
            open_process_token.restype = wintypes.BOOL

            set_token_info = advapi32.SetTokenInformation
            set_token_info.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
            set_token_info.restype = wintypes.BOOL

            close_handle = kernel32.CloseHandle
            close_handle.argtypes = (wintypes.HANDLE,)
            close_handle.restype = wintypes.BOOL

            nt_resume_process = ntdll.NtResumeProcess
            nt_resume_process.argtypes = (wintypes.HANDLE,)
            nt_resume_process.restype = ctypes.c_long

            _WIN_APIS = (ctypes, wintypes, open_process_token, set_token_info, close_handle, nt_resume_process)
        except Exception:
            _WIN_APIS = False
        return _WIN_APIS


def run_no_uac_virt(cmd, env=None, stdout=None, stderr=subprocess.STDOUT, timeout=None, cwd=None):
    """Run a child process with TokenVirtualizationEnabled=0 on Windows so manifest-less 32-bit tools (cl.exe)
    do not trigger luafv.sys kernel handle/memory leaks. Falls back to subprocess.run elsewhere."""
    apis = _get_win_token_apis()
    if not apis:
        return subprocess.run(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                              stderr=stderr, timeout=timeout).returncode
    ctypes_mod, wintypes_mod, open_process_token, set_token_info, close_handle, nt_resume_process = apis
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | _WIN_CREATE_SUSPENDED
    with subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                          stderr=stderr, creationflags=flags) as proc:
        try:
            proc_handle = int(proc._handle)
            h_tok = wintypes_mod.HANDLE()
            if open_process_token(wintypes_mod.HANDLE(proc_handle), _WIN_TOKEN_ADJUST_DEFAULT,
                                  ctypes_mod.byref(h_tok)):
                try:
                    disabled = wintypes_mod.DWORD(0)
                    set_token_info(h_tok, _WIN_TOKEN_VIRTUALIZATION_ENABLED,
                                   ctypes_mod.byref(disabled), ctypes_mod.sizeof(disabled))
                finally:
                    close_handle(h_tok)
            status = nt_resume_process(wintypes_mod.HANDLE(proc_handle))
            if status < 0:
                raise OSError("NtResumeProcess failed (NTSTATUS 0x%08x)" % (status & 0xFFFFFFFF))
            return proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        except BaseException:
            try:
                proc.kill()
            except OSError:
                pass
            raise


def server_sockets():
    """Where the prefix's wineserver may have its socket, <dir>/server-<dev>-<ino>/socket, by build of Wine.

    Upstream: <dir> is /tmp/.wine-<uid>. Debian and Ubuntu (their patch fixes/temporary-directory.patch):
    /run/user/<uid>/wine when /run/user/<uid> can be opened, else a random name under $TMPDIR or /tmp, which Wine
    keeps in the file <prefix>/wineserver."""
    st, uid = PREFIX.stat(), os.getuid()
    dirs = ["/tmp/.wine-%d" % uid, "/run/user/%d/wine" % uid]
    try:
        dirs.append(os.path.join(os.environ.get("TMPDIR") or "/tmp", (PREFIX / "wineserver").read_text().strip()))
    except OSError:
        pass
    return ["%s/server-%x-%x/socket" % (d, st.st_dev, st.st_ino) for d in dirs]


def server_alive():
    """True if the prefix's wineserver accepts connections on one of server_sockets()."""
    import socket
    for path in server_sockets():
        with socket.socket(socket.AF_UNIX) as s:
            try:
                s.connect(path)
                return True
            except OSError:
                pass
    return False


KEEPER = PREFIX.parent / (PREFIX.name + ".keeper")
KEEP = os.environ.get("WINE_KEEP", "1") != "0"


def keeper_pid():
    """Pid of this prefix's keeper, if it is still running (0 otherwise)."""
    try:
        pid = int(KEEPER.read_text().strip())
    except (OSError, ValueError):
        return 0
    try:
        os.kill(pid, 0)
    except OSError:
        return 0
    return pid


def start_keeper(e):
    """Hold a resident Wine process in the prefix so the wineserver does not exit between compiles.

    A wineserver with no attached client exits about 3 s after its last process ends; every later compile then pays
    a full cold start. Measured on an M1 Pro (wine-11.16, 32-bit x86 under Rosetta): `cl /c` on tailmerge.c took
    2.37 s with a cold server on every call and 0.74 s with the server resident, and a traced `scratch` compile
    went from 2.49 s to 0.74 s. `wineserver -p` does not help: it cannot start directly on this install
    ("failed to load l_intl.nls"), and started through wine it still exits with the last client. A resident
    `cmd /c ping` has no visible window and is enough for the server to stay up. `regedit /dev/null` was used
    before, but on some Wine builds (Wine Stable 11.0 on macOS) it shows a modal "file not found" dialog.

    The keeper is detached and writes its pid file; it dies on its own when the prefix is reset (`wineserver -k`).
    WINE_KEEP=0 disables it."""
    quiet = dict(env=e, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p = subprocess.Popen(["wine", "cmd", "/c", "ping", "-n", "2147483647", "127.0.0.1"], start_new_session=True, **quiet)
    KEEPER.write_text(str(p.pid))


def stop_keeper():
    """End this prefix's keeper and drop its pid file.

    A keeper can outlive its wineserver (the server died or was killed under it): it then holds no server, and a new
    one would be started beside it. Its pid is only signalled when it still looks like the keeper (a pid can be
    reused after the keeper died)."""
    pid = keeper_pid()
    if pid:
        cmd = ""
        try:
            if os.path.isdir("/proc"):
                cmd = open("/proc/%d/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode("latin-1")
            else:
                cmd = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True).stdout
        except OSError:
            pass
        if any(w in cmd.lower() for w in ("wine", "ping", "cmd")):
            try:
                os.kill(pid, 15)
            except OSError:
                pass
    try:
        KEEPER.unlink()
    except OSError:
        pass


def recover_wine(e):
    """Reset a prefix whose wineserver is gone or wedged, then start a fresh one through wine.

    The keeper may still be running with no server under it, and a stale server socket makes `wine` fail with
    `cannot find the server port: 0x...` instead of starting one (2026-12-03, M&B: every traced compile failed that
    way until VS8_PREFIX pointed at another prefix; `wine cmd /c exit` alone did not recover it, `wineserver -k`
    first does). `wineserver -k` runs only after the first start failed, so an ordinary cold start (no server yet)
    does not kill one another compile has just started. Caller holds the prefix lock."""
    quiet = dict(env=e, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stop_keeper()

    def start():
        # bounded: a start that hangs (a server half-killed under it) held this lock for every later compile
        # (2026-12-12: 26 parallel feeds stuck 12 minutes behind one `wine cmd /c exit`)
        try:
            return subprocess.run(["wine", "cmd", "/c", "exit"], start_new_session=True, timeout=120,
                                  **quiet).returncode
        except (OSError, subprocess.TimeoutExpired):
            return -1
    if start() == 0:
        return
    try:
        subprocess.run(["wineserver", "-k"], timeout=30, **quiet)
    except (OSError, subprocess.TimeoutExpired):
        pass
    start()


def ensure_wine(e, reset=False):
    """Start the prefix's wineserver if it is not running, under a lock file, and keep it resident.

    Without this, parallel runs from a cold start each made wine start its own server, and one of them could exit
    rc 0 with no output at all (9 parallel compiles from cold: about one in three rounds; this was the "parallel
    traces come back empty" bug). A bare `wineserver` cannot start on this install ("failed to load l_intl.nls"),
    so the server is started through wine itself. With the server up, `start_keeper` keeps it up. Windows: nothing.

    reset: the server answered a connect but a wine client failed on it (`cannot find the server port`): kill the
    server and the keeper and start both again.

    If the server cannot be seen although a client runs in the prefix, its socket is in a place server_sockets() does not
    know: a keeper that is running is left alone then. Killed and started again per compile it took the server from under
    the others, and before that each compile added one (2026-12-23, Ubuntu's Wine 9.0: over 1,500, 29 GB, after 75 minutes)."""
    if NATIVE or os.environ.get("MSVC_ENSURE_WINE") == "0":
        # (0: a wine wrapper gives each call its own prefix from a pool; a start here would wait for a busy slot
        # while holding this lock)
        return
    import fcntl
    quiet = dict(env=e, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PREFIX.parent.mkdir(parents=True, exist_ok=True)
    with open(str(PREFIX) + ".lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        if not PREFIX.exists():
            PREFIX.mkdir(parents=True)
            subprocess.run(["wineboot", "-i"], start_new_session=True, **quiet)
        if reset or not server_alive():
            if not reset and keeper_pid() and server_answers(e) and not server_alive():
                return
            recover_wine(e)
            if KEEP:
                start_keeper(e)
        elif KEEP and not keeper_pid():
            start_keeper(e)


def server_answers(e):
    """Does a wine client run in the prefix now? (A wedged server can still accept a connect: server_alive is not enough.)"""
    try:
        return subprocess.run(["wine", "cmd", "/c", "exit"], env=e, start_new_session=True, timeout=120,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def silent_failure(tool, rc, text):
    """cl failed without a word: every failure of its own (a D/C error, a usage error, an internal error) prints
    something, so cl did not get to run. rc < 0 is a signal or our timeout (somebody ended it): not this."""
    return tool == "cl" and rc > 0 and not text.strip()


def remote_on():
    """Whether cl compiles go to the c2s server first (run_remote: one source a call)."""
    return os.environ.get("MSVC_REMOTE") != "0" and os.environ.get("C2TRACE_REMOTE") != "0" and \
        (ROOT / "tools" / "remote" / "c2s_client.py").is_file()


def run_remote(args):
    """A plain (untraced) cl compile on the c2s server, with this build's -trace compiler directory there and no
    trace config, so its c2trace.dll stays idle (docs/c2/remote.md: the patched c2.dll's code is the stock one's).
    -> (rc, text), or None to compile here (MSVC_REMOTE=0 or C2TRACE_REMOTE=0, no client, declined, server down)."""
    if not remote_on():
        return None
    client = ROOT / "tools" / "remote" / "c2s_client.py"
    import time
    wp = lambda q: "Z:" + os.path.abspath(q).replace("/", "\\")
    w = []
    for a in args:
        if a[:2] in ("/I", "-I") and len(a) > 2 and a[2] != "{":
            a = "/I" + wp(a[2:])
        elif a[:3] in ("/Fa", "/Fo", "/Fp") and len(a) > 3:
            a = a[:3] + wp(a[3:])
        elif a[:1] not in "/-" or os.path.isfile(a):
            a = wp(a)
        if a[:2] == "/E" and a not in ("/E", "/EP"):
            a = "-" + a[1:]
        w.append(a)
    # the -trace directory's name as c2trace.TRACE has it: a build table's c2-<build>-trace, else (14.00) vs2005-trace
    # (2026-11-27: c2-14.00-trace was sent for the default build; the server refused every such compile)
    # (BUILD: the toolchain this process compiles with locally, not C2_BUILD as it may have been set since)
    b = BUILD if BUILD is not None else c2build.name()
    trace_dir = c2build.toolchain(True, b) if b != c2build.DEFAULT else str(ROOT / "work" / "toolchain" / "vs2005-trace")
    e = dict(os.environ, MB_RC_TC=os.path.basename(trace_dir), MB_RC_PLAIN="1")
    for k in ("MB_RC_TRACE_CFG", "MB_RC_TRACE_LOG"):
        e.pop(k, None)
    for attempt in range(40):                          # 75: every slot there is busy
        p = subprocess.run([sys.executable, str(client)] + w, env=e, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors="replace")
        if p.returncode != 75:
            break
        time.sleep(0.5 + 0.1 * attempt)
    if p.returncode in (75, 76) or "Traceback (most recent call last)" in p.stderr:   # a client crash: compile here
        if os.environ.get("MSVC_REMOTE_DEBUG"):
            sys.stderr.write("msvc: remote compile declined (%d)\n%s" % (p.returncode, (p.stdout + p.stderr)[-800:]))
        return None
    return p.returncode, p.stdout + p.stderr


def run_tree(cmd, env_, out, timeout):
    """cmd's exit code. A `wine` that is a script has cl as its child: killing the script alone left cl running (13.10 under
    wine loops for ever on a missing #include), so at the time limit everything below cmd is killed, then TimeoutExpired."""
    p = subprocess.Popen(cmd, env=env_, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
    try:
        return p.wait(timeout)
    except BaseException:
        try:
            rows = [tuple(map(int, l.split())) for l in subprocess.run(
                ["ps", "-axo", "pid=,ppid="], capture_output=True, text=True).stdout.splitlines()]
        except (OSError, ValueError):
            rows = []
        tree = [p.pid]
        for q in tree:
            tree += [a for a, b in rows if b == q and a not in tree]
        for q in tree:
            try:
                os.kill(q, 9)
            except OSError:
                pass
        p.wait()
        raise


def run(tool, args, capture=False, timeout=None):
    """timeout (seconds): a compile still running then is killed and fails with rc -9 (2026-11-25: one cl.exe under
    wine ran 2 hours and held a 19,000-function run)"""
    r = run_remote(args) if tool == "cl" else None  # cl goes to the c2s server first when one is up
    if r is not None:
        if capture:
            return r
        sys.stdout.write(r[1])
        return r[0]
    e = env()
    ensure_wine(e)
    for attempt in (0, 1):
        with tempfile.TemporaryFile() as out:
            try:
                cmd = ([] if NATIVE else ["wine"]) + [str(vc_bin() / (tool + ".exe"))] + convert(args)
                if NATIVE:
                    rc = run_no_uac_virt(cmd, env=e, stdout=out, stderr=subprocess.STDOUT, timeout=timeout)
                else:
                    rc = run_tree(cmd, e, out, timeout)
            except subprocess.TimeoutExpired:
                rc = -9
                out.write(b"\nTIMEOUT: %s ran over %d s\n" % (tool.encode(), timeout))
            out.seek(0)
            text = out.read(1 << 20).decode("latin-1")    # (cl can print gigabytes: Spore 0070aed0, 16 GB in memory)
        # A stale server socket can answer a connect while wine cannot reach the server: the first client then
        # fails with `cannot find the server port`. Reset the prefix (server and keeper) once and retry.
        if attempt == 0 and not NATIVE and rc != 0 and "cannot find the server port" in text:
            ensure_wine(e, reset=True)
            continue
        # cl failed and printed nothing: once more. The server is reset only when a trivial client fails on it too
        # (recover_wine then tries another start, under the lock, before `wineserver -k`: a reset kills every compile
        # running in the prefix). A second silent failure is returned as it is. A C1083 is never retried: nothing
        # seen so far was anything but a header that is really missing from the search path.
        if attempt == 0 and not NATIVE and silent_failure(tool, rc, text):
            if not server_answers(e):
                ensure_wine(e, reset=True)
            continue
        break
    if capture:
        return rc, text
    sys.stdout.write(text)
    return rc


if __name__ == "__main__":
    a = sys.argv[1:]
    tool = "cl"
    if a[:1] == ["--tool"]:
        tool, a = a[1], a[2:]
    elif a[:1] and a[0].lower() in TOOLS:        # `msvc.py cl /c x.c`, `msvc.py link ...`: a leading tool name
        tool, a = a[0].lower(), a[1:]
    sys.exit(run(tool, a))
