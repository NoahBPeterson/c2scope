#!/usr/bin/env python3
"""Content-addressed cache for compiles and traces.

A key covers the source text, the text of every file it pulls in with `#include "..."` (recursively, resolved
against the including file's directory and the /I directories, a wine `Z:\\` one as the host path it names), the
compiler arguments with output paths
removed, and any extra strings the caller adds (a trace config, the traced c2.dll's hash). System headers
(`#include <...>`) are not hashed: they belong to the toolchain, which is fixed.

Entries live in work/cache/<key>/ and hold the files the caller stored plus meta.json. Set CCACHE=0 to bypass,
CCACHE=refresh to recompute and overwrite. `uv run tools/ccache.py stats|clear|prune`.

Size cap: CCACHE_MAX_GB (default 20). At most once every 30 minutes (across processes) a store checks the total and, when it
is over the cap, removes the least recently used entries (a hit refreshes an entry's time) down to 80% of the cap.
Trace logs are large (up to hundreds of MB), so an uncapped cache filled the disk within a day.

A disk under the C2_MIN_FREE_GB floor (default 2) stops a traced compile with an error (status 28) before it runs and
after it ran, rather than let truncated output pass as a result (disk_guard).

A compile that died with an internal compiler error (C1001 in the stored output) is never stored, and an entry
holding one is a miss: a traced c2 can crash for reasons the key does not cover (the compile server's copy of the
tracer, a transient failure there). One such crash at 09:24 on 2026-11-19 was replayed by every later run of
icount_tests on 13.10 (`stmt` probe) until the entry was found; the same compile without the cache never crashed.
"""
import hashlib, json, os, re, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from image import ROOT

DIR = os.path.join(ROOT, "work", "cache")
INC = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.M)
OUTPUT_OPTS = ("/Fo", "/Fa", "/Fe", "/Fd", "/Fp", "/FR", "/Fr")      # case-sensitive: /fp:strict is codegen
_file_hash = {}


def mode():
    return os.environ.get("CCACHE", "1")


def file_sha(path):
    st = os.stat(path)
    k = (path, st.st_mtime_ns, st.st_size)
    h = _file_hash.get(k)
    if h is None:
        h = _file_hash[k] = hashlib.sha256(open(path, "rb").read()).hexdigest()
    return h


def include_closure(src, incdirs):
    seen, todo, out = set(), [os.path.abspath(src)], []
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        out.append(p)
        try:
            text = open(p, errors="replace").read()
        except OSError:
            continue
        for name in INC.findall(text):
            for d in [os.path.dirname(p)] + incdirs:
                q = os.path.abspath(os.path.join(d, name))
                if os.path.isfile(q):
                    todo.append(q)
                    break
    return sorted(out)


def host_path(p):
    """A cl argument's path as this machine reads it: a wine `Z:\\dir\\x` (drive Z: is /) as `/dir/x`; others as given."""
    if re.match(r"^[zZ]:[\\/]", p):
        return "/" + p[3:].replace("\\", "/")
    return p


def key(src, args, extra=()):
    # include directories: `/Idir`, `-Idir` or `/I dir`. A wine path (`/IZ:\\...`, as M&B's builds pass them) is read
    # as the host path it names: until 2026-12-04 it was looked up as written, found nothing, and the key held the
    # .cpp alone, so a changed header replayed the old compile (M&B F36: WinMain 0x4d9450 passed its check from the
    # cache after a dxutil.h change made it fail)
    incdirs = []
    for k, a in enumerate(args):
        if a[:2].lower() in ("/i", "-i"):
            d = a[2:] if len(a) > 2 else (args[k + 1] if k + 1 < len(args) else "")
            if d:
                incdirs.append(host_path(d))
    incdirs.append(os.path.join(ROOT, "src", "include"))
    h = hashlib.sha256()
    h.update(b"v2\0")
    srcabs = os.path.abspath(src)
    ext = os.path.splitext(src)[1].lower()
    if ext != ".cpp":
        # the source's extension picks C or C++ (cl: .c is C, decorated names otherwise) and the path below is keyed
        # as "<src>": without it the same text compiled as x.cpp was replayed for x.c (c2fcheap's copies, 2026-12-08:
        # `?three@@YAHH@Z` where `_three` was due). .cpp keys are unchanged, so existing entries stay valid
        h.update(("ext\0%s\0" % ext).encode())
    for p in include_closure(src, incdirs):
        rel = "<src>" if p == srcabs else p
        h.update(("%s\0%s\0" % (rel, file_sha(p))).encode())
    for a in args:
        if a.replace("-", "/", 1).startswith(OUTPUT_OPTS) or os.path.abspath(a) == srcabs:
            a = a[:3].lower()
        h.update((a + "\0").encode())
    for x in extra:
        h.update(b"\1" + (x if isinstance(x, bytes) else str(x).encode()))
    return h.hexdigest()[:40]


def get(k):
    """The entry directory if k is cached (and CCACHE allows reading), else None."""
    if mode() in ("0", "refresh"):
        return None
    d = os.path.join(DIR, k)
    if not os.path.exists(os.path.join(d, "meta.json")):
        return None
    try:
        if _ice(meta(d)):
            return None
    except (OSError, ValueError):
        return None
    try:
        os.utime(d)                   # least recently used order for prune()
    except OSError:
        pass
    return d


def meta(d):
    return json.load(open(os.path.join(d, "meta.json")))


def _ice(info):
    """True when info's compiler output reports an internal compiler error (not a function of the key)."""
    out = info.get("out") if isinstance(info, dict) else None
    return isinstance(out, str) and ("C1001" in out or "INTERNAL COMPILER ERROR" in out)


def put(k, files, info):
    """Store files ({name: path or None}) and info (JSON-able) under k. Returns the entry directory, or None when
    nothing was stored (CCACHE=0, or the compile died with an internal compiler error)."""
    if mode() == "0" or _ice(info):
        return None
    d = os.path.join(DIR, k)
    tmp = d + ".tmp%d" % os.getpid()
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        os.makedirs(tmp)
        for name, path in files.items():
            if path and os.path.exists(path):
                shutil.copy(path, os.path.join(tmp, name))
        with open(os.path.join(tmp, "meta.json"), "w") as f:
            json.dump(info, f)
    except OSError:                   # a full disk: no entry (a partial one would be replayed as a result)
        shutil.rmtree(tmp, ignore_errors=True)
        disk_guard(d, when="storing a cache entry")
        return None
    shutil.rmtree(d, ignore_errors=True)
    try:
        os.rename(tmp, d)
    except OSError:                   # another process stored the same key first
        shutil.rmtree(tmp, ignore_errors=True)
    maybe_prune()
    return d


class DiskFull(SystemExit):
    """Raised (as a SystemExit, so no caller's `except Exception` swallows it) when a disk holding compile output is
    below the free-space floor."""


def min_free():
    """The free-space floor in bytes: C2_MIN_FREE_GB, default 2. A RunPod run filled its 40 GB disk with kept trial
    directories, this cache and wine prefixes, and 26 rows came out as garbage without an error (M&B, 2026-12-03):
    cl and the tracer write truncated files when the disk is full, and nothing downstream noticed."""
    try:
        return float(os.environ.get("C2_MIN_FREE_GB", "2")) * 1e9
    except ValueError:
        return 2e9


def disk_guard(*paths, when="before a compile"):
    """Exit loudly (DiskFull, status 28 = ENOSPC) when the disk of any of paths (or of the cache) has less free space
    than min_free(). Prunes this cache once first when the cache's own disk is the short one."""
    floor = min_free()
    if floor <= 0:
        return
    seen = set()
    for p in list(paths) + [DIR]:
        q = p
        while q and not os.path.exists(q):
            q = os.path.dirname(q)
        if not q:
            continue
        try:
            st = os.stat(q)
            if st.st_dev in seen:
                continue
            seen.add(st.st_dev)
            free = shutil.disk_usage(q).free
            if free < floor and os.path.isdir(DIR) and os.stat(DIR).st_dev == st.st_dev:
                # prune only what reaches the floor (with as much again to spare), and only when the cache can reach it
                # at all: a floor no prune can meet empties nothing
                total, short = total_bytes(), floor - free
                if total >= short:
                    prune(max(0, (total - 2 * short) / 0.8))
                    free = shutil.disk_usage(q).free
        except OSError:
            continue
        if free < floor:
            msg = ("disk full: %.2f GB free on the disk of %s (%s), under the C2_MIN_FREE_GB floor of %.1f GB; "
                   "stopping rather than reading truncated compile output. Free space (work/cache: `uv run "
                   "tools/ccache.py prune`; kept --keep directories: c2force --slim) and rerun"
                   % (free / 1e9, q, when, floor / 1e9))
            sys.stderr.write("c2trace: " + msg + "\n")
            print("# ERROR " + msg)
            sys.stdout.flush()
            raise DiskFull(28)


def total_bytes():
    total = 0
    for name in os.listdir(DIR) if os.path.isdir(DIR) else []:
        try:
            total += sum(e.stat().st_size for e in os.scandir(os.path.join(DIR, name)) if e.is_file())
        except OSError:
            continue
    return total


def max_bytes():
    try:
        return float(os.environ.get("CCACHE_MAX_GB", "20")) * 1e9
    except ValueError:
        return 20e9


def prune(limit=None):
    """Remove least recently used entries until the cache is at most 80% of `limit` (default the cap); returns
    (bytes before, bytes after)."""
    limit = max_bytes() if limit is None else limit
    entries = []
    for name in os.listdir(DIR) if os.path.isdir(DIR) else []:
        d = os.path.join(DIR, name)
        try:
            size = sum(e.stat().st_size for e in os.scandir(d) if e.is_file())
            entries.append((os.stat(d).st_mtime, size, d))
        except OSError:
            continue
    total = before = sum(e[1] for e in entries)
    if total > limit:
        for _t, size, d in sorted(entries):
            if total <= 0.8 * limit:
                break
            shutil.rmtree(d, ignore_errors=True)
            total -= size
    return before, total


def maybe_prune():
    """prune() at most once every 30 minutes across processes (the mtime of work/cache/.prune). A prune walks every
    entry (a 14k-entry cache: ~3 s), and once a minute put that into most tool runs of a busy caller; the 20 GB
    default cap leaves room for half an hour of stores."""
    import time
    mark = os.path.join(DIR, ".prune")
    try:
        if time.time() - os.path.getmtime(mark) < 1800:
            return
    except OSError:
        pass
    try:
        open(mark, "a").close()
        os.utime(mark)
        prune()
    except OSError:
        pass


def main():
    cmd = sys.argv[1:2] or ["stats"]
    if cmd == ["prune"]:
        b, a = prune()
        print("%.1f GB -> %.1f GB (cap %.0f GB)" % (b / 1e9, a / 1e9, max_bytes() / 1e9))
        return
    if cmd == ["clear"]:
        shutil.rmtree(DIR, ignore_errors=True)
        print("cleared", DIR)
        return
    n = size = 0
    for root, _, files in os.walk(DIR):
        n += any(f == "meta.json" for f in files)
        size += sum(os.path.getsize(os.path.join(root, f)) for f in files)
    print("%d entries, %.1f MB in %s" % (n, size / 1e6, DIR))


if __name__ == "__main__":
    main()
