#!/usr/bin/env python3
"""A snapshot of a unit's include closure, so that a long run (rwsweep, effectmine) compiles every variant against
the headers as they were when it started, not the live tree's (Mount & Blade: stream.h edited during a 22-minute
rwsweep made every later variant fail to compile).

  snap = incsnap.Snapshot(tu_path, cl, incsnap.new_dest("tool_inc_"), text=None)   # under work/incsnap (SNAPDIR)
  open(variant, "w").write(snap.text(variant_text))      # `#include "/abs/live/path"` -> the snapshot's copy
  c2trace.run_trace(variant, hooks, snap.cl, ...)         # /I dirs (and /FI files) -> the snapshot's copies

The closure is found the way the remote compile client finds what to ship: from
the unit (its text as the tool will compile it), every `#include` / `#import` line whatever the conditionals
(a superset), a quoted name next to the includer and then its includers, then the /I dirs in order, then msvc.py's
project INCLUDE dir (src/include); a name found in none of them is the toolchain's (work/toolchain, left alone). The
files keep their layout relative to the common directory of everything copied, so a `../x.h` between them still
resolves. Every /I dir is given as its snapshot copy, in the same order; when headers came from src/include an /I of
its copy goes last (cl searches /I before INCLUDE, so the order of the search is unchanged). An include the scan
cannot see (a macro-computed name) is not in the snapshot; such a header would then come from the toolchain or fail.
"""
import os, re, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = re.compile(r'^[ \t]*#[ \t]*(?:include|import)[ \t]*([<"])([^>"\r\n]+)[>"]', re.M)
ABSINC = re.compile(r'^([ \t]*#[ \t]*(?:include|import)[ \t]*")(/[^"\r\n]+|[A-Za-z]:[\\/][^"\r\n]+)(")', re.M)   # /abs or C:\abs
QINC = re.compile(r'^([ \t]*#[ \t]*(?:include|import)[ \t]*")([^"\r\n]+)(")', re.M)
TOOLDIRS = (os.path.join(ROOT, "work", "toolchain") + os.sep,)
SYSDIRS = [os.path.join(ROOT, "src", "include")]


def _remote_enabled():
    """True when C2TRACE_REMOTE asks for remote compilation (not unset/'0'/'local'/'off'/'false')."""
    return os.environ.get("C2TRACE_REMOTE", "").strip().lower() not in ("", "0", "local", "off", "false")


# Where snapshots go: not the system temp folder. Under wine every header lookup in a snapshot resolves the path's
# components, and macOS's $TMPDIR holds tens of thousands of entries: a traced compile of a Mount & Blade unit (244
# headers) took 133 s from a snapshot there and 5 s from the live tree (2026-11-30, 65,162 entries in $TMPDIR).
SNAPDIR = os.environ.get("INCSNAP_DIR") or os.path.join(ROOT, "work", "incsnap")
STALE_SECS = 2 * 86400


def new_dest(prefix):
    """A fresh, empty snapshot folder under SNAPDIR (a small folder: lookups stay fast). Snapshots older than two
    days there (a run that was killed before its atexit cleanup) are removed first."""
    import tempfile, time
    os.makedirs(SNAPDIR, exist_ok=True)
    now = time.time()
    for n in os.listdir(SNAPDIR):
        q = os.path.join(SNAPDIR, n)
        try:
            if now - os.path.getmtime(q) > STALE_SECS:
                shutil.rmtree(q, ignore_errors=True)
        except OSError:
            pass
    return tempfile.mkdtemp(prefix=prefix, dir=SNAPDIR)


def _idir(a):
    return os.path.normpath(os.path.abspath(a[2:])) if a[:2] in ("/I", "-I") and len(a) > 2 else None


def _tool(p):
    return p.startswith(TOOLDIRS) or p + os.sep in TOOLDIRS


def closure(tu, text, idirs):
    """[absolute paths] of every file the unit can include outside the toolchain (the unit itself first)."""
    found, seen = [], set()
    todo = [(os.path.normpath(os.path.abspath(tu)), [], text)]
    dirs_all = [d for d in idirs if not _tool(d)] + SYSDIRS
    while todo:
        f, chain, body = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        found.append(f)
        if body is None:
            try:
                body = open(f, "rb").read().decode("latin-1")
            except OSError:
                continue
        here = chain + [os.path.dirname(f)]
        for kind, name in INC.findall(body):
            name = name.strip().replace("\\", "/")
            if os.path.isabs(name):
                cands = [os.path.normpath(name)]
            else:
                cands = [os.path.normpath(os.path.join(d, name))
                         for d in (list(reversed(here)) if kind == '"' else []) + dirs_all]
            for c in cands:
                if os.path.isfile(c):
                    if not _tool(c):
                        todo.append((c, here, None))
                    break
    return found


class Snapshot:
    def __init__(self, tu, cl, dest, text=None):
        tu = os.path.normpath(os.path.abspath(tu))
        if text is None:
            text = open(tu, "rb").read().decode("latin-1")
        idirs = [d for d in (_idir(a) for a in cl) if d is not None]
        fis = [a[3:] for a in cl if a[:3] == "/FI" and len(a) > 3]
        files = closure(tu, text, idirs)
        for fi in fis:                                  # a forced include: searched like <name>
            p = fi if os.path.isabs(fi) else next((os.path.join(d, fi) for d in idirs + SYSDIRS
                                                   if os.path.isfile(os.path.join(d, fi))), None)
            if p and os.path.isfile(p) and not _tool(p):
                files += [x for x in closure(p, None, idirs) if x not in files]
        files = [f for f in files if f != tu]
        used_sys = [d for d in SYSDIRS if any(f.startswith(d + os.sep) for f in files)]
        keep = [d for d in idirs if not _tool(d)] + used_sys
        try:
            self.root = os.path.commonpath([os.path.dirname(tu)] + [os.path.dirname(f) for f in files] + keep) \
                if files or keep else os.path.dirname(tu)
        except ValueError:          # Windows: the paths are on different drives (no common root); path() mirrors per drive
            self.root = None
        self.dest = os.path.abspath(dest)
        self.remote = _remote_enabled()
        self.map = {}
        self.rel_map = {}
        for f in files:
            to = self.path(f)
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copy2(f, to)
            self.map[f] = to
            try:
                if os.path.commonpath([to, self.dest]) == self.dest:
                    self.rel_map[f] = os.path.relpath(to, self.dest).replace(os.sep, "/")
            except ValueError:
                pass
        for d in keep:
            os.makedirs(self.path(d), exist_ok=True)
        out = []
        for a in cl:
            d = _idir(a)
            if d is not None and not _tool(d):
                out.append(a[:2] + self.path(d))
            elif a[:3] == "/FI" and len(a) > 3 and os.path.isabs(a[3:]) and os.path.normpath(a[3:]) in self.map:
                out.append("/FI" + self.map[os.path.normpath(a[3:])])
            else:
                out.append(a)
        self.cl = out + ["/I" + self.path(d) for d in used_sys if d not in idirs]
        if self.remote:
            norm_dest = os.path.normpath(self.dest)
            if not any(_idir(a) is not None and os.path.normpath(_idir(a)) == norm_dest for a in self.cl):
                self.cl.append("/I" + self.dest)
        self.files = files

    def path(self, p):
        """The snapshot's copy of a live path under the snapshot's root (the path itself outside it)."""
        p = os.path.normpath(os.path.abspath(p))
        if self.root is None:                                     # one tree per drive: dest/C/..., dest/D/...
            drive, rest = os.path.splitdrive(p)
            return os.path.join(self.dest, drive.strip(":\\/").replace("\\", "_") or "_", rest.lstrip("\\/"))
        try:
            if os.path.commonpath([p, self.root]) != self.root:  # (root may be "/": sources under /tmp, headers under /Users)
                return p
        except ValueError:                                        # another drive than the root's
            return p
        return os.path.join(self.dest, os.path.relpath(p, self.root))

    def text(self, t):
        """A unit's text with each `#include "/abs/path"` of a snapshotted file pointed at its copy.
        When C2TRACE_REMOTE is enabled, emit POSIX-independent forward-slash paths relative to self.dest."""
        def sub(m):
            key = os.path.normpath(m.group(2))
            if self.remote and key in self.rel_map:
                return m.group(1) + self.rel_map[key] + m.group(3)
            to = self.map.get(key)
            return m.group(0) if to is None else m.group(1) + to + m.group(3)
        return ABSINC.sub(sub, t)

    def live(self, t):
        """The inverse of text(): each `#include` of a snapshot copy (absolute or relative) pointed back at the
        live file (a variant kept for a reader, or compiled again after the run, when the snapshot is gone)."""
        back_abs = {os.path.normpath(v): k for k, v in self.map.items()}
        back_rel = {}
        for k, rel in (self.rel_map.items() if self.remote else ()):   # local mode: only absolute snapshot paths
            back_rel[rel] = k
            back_rel[rel.replace("/", "\\")] = k
            norm_rel = os.path.normpath(rel).replace("\\", "/")
            back_rel[norm_rel] = k
            back_rel[norm_rel.replace("/", "\\")] = k

        def sub(m):
            raw = m.group(2).strip()
            norm_abs = os.path.normpath(raw)
            to = back_abs.get(norm_abs)
            if to is None:
                norm_rel = os.path.normpath(raw.replace("\\", "/")).replace("\\", "/")
                to = back_rel.get(raw) or back_rel.get(norm_rel)
            return m.group(0) if to is None else m.group(1) + to + m.group(3)
        return (QINC if self.remote else ABSINC).sub(sub, t)

    def summary(self):
        return "%d headers snapshotted under %s" % (len(self.files), self.dest)
