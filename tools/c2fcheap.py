#!/usr/bin/env python3
"""Cheap units for c2force's trial compiles (--cheap auto|full|pch|trim|pch+trim).

A c2force derive compiles one function dozens to hundreds of times (every trial a forced compile of the whole unit).
Everything in the unit but the target is the same each time, so a trial can compile a cheaper unit (tools/cheapunit.py,
the one rwsweep's --cheap uses): a precompiled header of the text before the function and / or the file-scope
definitions the function does not reach removed.

A cheap unit is used only when it is verified against the full unit's base compile (choose):
  1. the function's code bytes and the offsets of its relocations are the full unit's, and
  2. (scope counters too, see below) the names c2 gives the function's frame elements and temporaries are the full unit's: `_var$119076` (a scope
     counter the precompiled header keeps) must be equal, and the temporaries `$T185919` (a counter of the code
     generated for the functions before this one, which a cheap unit does not generate) may differ only by one constant,
     the unit's `delta` (cheap = full + delta in every `$T` name). A `trim` unit that drops earlier definitions shifts
     the scope numbers and is refused; a `pch` unit is taken with its delta.
A run in a cheap unit works in the cheap names: its report lines and trial files carry them. What leaves the run is
translated to the full unit's (to_full): the written directive file and the result's own compile (KEEP/forced, always
the full unit, so the object a caller reads is the whole unit's); the directives a run is given (a second round's file)
are translated to the cheap names (to_cheap). Else the run compiles the full unit.

The cheap compile reaches c2force through one hook: c2trace.run_trace is replaced by `shim`, which compiles the cheap
text (written next to the compile's outputs) instead of the source when it is given the source the unit was made for.
"""
import os, re, tempfile, threading, time
import c2trace, cheapunit

ACTIVE = [None]               # the Cheap in use (None: every compile is the full unit)
_TLS = threading.local()      # .full: this thread compiles the full unit (the result's own compile)
_REAL = [None]                # c2trace.run_trace as it was


class Cheap:
    """A verified cheap unit for one source: compiles of `src` go through unit.make(text)."""

    def __init__(self, unit, src, text, secs=None, delta=(0, 0)):
        self.unit, self.src, self.text, self.secs = unit, os.path.abspath(src), text, secs
        self.delta = delta                  # cheap `$T` numbers minus the full unit's
        self.body = unit.make(text)

    def cl(self):
        return self.unit.cl() + self.unit.cl_extra()

    def write(self, d):
        """<d>/<name>: the cheap text under the source's own name (the compile's outputs are named by its stem, and
        its extension picks C or C++: a .c source written as .cpp compiles to decorated names, `_f PROC` not found)."""
        p = os.path.join(d, os.path.basename(self.src))
        try:
            if os.path.exists(p) and open(p, "r", encoding="latin-1", newline="").read() == self.body:
                return p
        except OSError:
            pass
        os.makedirs(d, exist_ok=True)
        with open(p, "w", encoding="latin-1", newline="") as f:
            f.write(self.body)
        return p


def read_text(src):
    """The source's text as one str per byte (latin-1), line endings kept: positions and the written copy are exact."""
    with open(src, "r", encoding="latin-1", newline="") as f:
        return f.read()


def shim(src, hook_texts, cl, **kw):
    """c2trace.run_trace, compiling the cheap unit's text when `src` is the source the active unit was made for."""
    c = ACTIVE[0]
    if c is None or getattr(_TLS, "full", False) or os.path.abspath(src) != c.src:
        return _REAL[0](src, hook_texts, cl, **kw)
    keep = kw.get("keep")
    keep = c2trace.keep_path(keep) if keep else tempfile.mkdtemp(prefix="c2force_cheap_")
    kw = dict(kw, keep=keep)
    return _REAL[0](c.write(keep), hook_texts, list(cl) + c.cl(), **kw)


def install():
    """Route c2trace.run_trace through shim (once)."""
    if _REAL[0] is None:
        _REAL[0] = c2trace.run_trace
        c2trace.run_trace = shim


class full:
    """`with full():` compiles in this thread use the full unit."""

    def __enter__(self):
        self.was = getattr(_TLS, "full", False)
        _TLS.full = True

    def __exit__(self, *a):
        _TLS.full = self.was


_TNAME = re.compile(r"\$T(\d+)")
_SNAME = re.compile(r"(?<=[A-Za-z_0-9])\$(\d+)")


def _shift(text, d):
    """text with every `$T<n>` moved by d[0] and every scope number `name$<n>` by d[1]."""
    if d[0]:
        text = _TNAME.sub(lambda m: "$T%d" % (int(m.group(1)) + d[0]), text)
    if d[1]:
        text = _SNAME.sub(lambda m: "$%d" % (int(m.group(1)) + d[1]), text)
    return text


def to_cheap(text):
    """Directive text in the full unit's names -> the cheap unit's (when one with a delta is in use)."""
    c = ACTIVE[0]
    return _shift(text, c.delta) if c is not None else text


def to_full(text):
    """Directive text in the cheap unit's names -> the full unit's."""
    c = ACTIVE[0]
    return _shift(text, (-c.delta[0], -c.delta[1])) if c is not None else text


def names_of(asm, func):
    """The frame elements' and temporaries' names in the function's listing, once each in order of appearance (the
    counters in them are the unit's: a directive file names them)."""
    text = open(asm, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    return list(dict.fromkeys(re.findall(r"[A-Za-z_]\w*\$\d+|\$T\d+", text[i:j])))


def summary(asm, func):
    """(code bytes, relocation offsets, element names) of the function in a listing."""
    return cheapunit.code_bytes(asm, func), cheapunit.code_relocs(asm, func), names_of(asm, func)


def name_delta(full, cheap):
    """((dT, dS), why): the cheap unit's element names against the full unit's (two lists of what names_of found).
    Equal but for `$T` numbers that all differ by one constant dT and scope numbers (`_x$118850`) that all differ by
    one constant dS -> ((dT, dS), None); else (None, why)."""
    if len(full) != len(cheap):
        return None, "the elements differ in number (%d against %d)" % (len(cheap), len(full))
    dt, ds = set(), set()
    for a, b in zip(full, cheap):
        if a == b:
            continue
        ma, mb = _TNAME.fullmatch(a), _TNAME.fullmatch(b)
        if ma and mb:
            dt.add(int(mb.group(1)) - int(ma.group(1)))
            continue
        sa, sb = re.fullmatch(r"(.*)\$(\d+)", a), re.fullmatch(r"(.*)\$(\d+)", b)
        if sa and sb and sa.group(1) == sb.group(1) and not ma:
            ds.add(int(sb.group(2)) - int(sa.group(2)))
            continue
        return None, "the element %s is %s in the cheap unit: its names differ in more than the counters" % (a, b)
    if len(dt) > 1 or len(ds) > 1:
        return None, "the counters are shifted by different amounts (`$T` %s, scopes %s)" % (
            ",".join(map(str, sorted(dt)[:3])) or "-", ",".join(map(str, sorted(ds)[:3])) or "-")
    return (dt.pop() if dt else 0, ds.pop() if ds else 0), None


def first_change(code, base):
    for x, y in zip(code, base):
        if x != y:
            return "%x: %s %s against %s %s" % (x[0], x[2], x[1], y[2], y[1])
    return "the end (%d against %d instructions)" % (len(code), len(base))


def build_pch(u, d, cl):
    """u's precompiled header, /Yc with the traced toolchain (cheapunit.build_pch's fallbacks)."""
    os.makedirs(d, exist_ok=True)
    src = os.path.join(d, "pch.cpp")
    u.pch = os.path.join(d, "unit.pch")

    def yc(u, source):
        with open(src, "w", encoding="latin-1", newline="") as f:
            f.write(source)
        if os.path.exists(u.pch):
            os.remove(u.pch)
        rc, out = c2trace.run_pch(["/nologo", "/c", "/O2"] + list(cl) + ["/Yc", "/Fp" + u.pch] + cheapunit.ZM +
                                  ["/Fo" + os.path.join(d, "pch.obj"), src], remote=False)
        if rc or not os.path.exists(u.pch):
            errs = [x.strip() for x in out.splitlines() if re.search(r"\berror C\d+", x)][:2]
            raise RuntimeError("the precompiled header did not build (rc %d): %s" % (rc, " | ".join(errs) or out[-200:]))
    cheapunit.build_pch(u, yc)


def choose(mode, src, func, cl, keep, base_asm, base_rows, compile_fn, rows_fn, full_secs=None, jobs=2, say=print):
    """The cheap unit to use, or None (the full unit). mode: auto, pch, trim, pch+trim (full: None at once).
    compile_fn(path, cl_extra, dir) -> (log, asm path): the base compile's own call on another source file;
    rows_fn(log) -> the names of the function's registered values (regs rows), base_rows those of the base. Every candidate
    is built, compiled once and compared with base_asm; the fastest that reproduces it is taken (auto: when clearly
    faster than the full unit's `full_secs`, if that is known). -> (Cheap or None, [report lines])."""
    import concurrent.futures as cf
    rep = []
    if mode == "full":
        return None, ["unit: full (--cheap full)"]
    try:
        text = read_text(src)
        func_name = func
        units = cheapunit.unit_for(text, func_name, path=os.path.abspath(src))
    except (Exception, SystemExit) as e:
        return None, ["unit: full (no cheap unit: %s)" % " ".join(str(e).split())[-160:]]
    if mode != "auto":
        units = [u for u in units if u.kind == mode]
    if not units:
        return None, ["unit: full (no %s unit for this function)" % mode]
    try:
        base = summary(base_asm, func) + (base_rows,)
    except (Exception, SystemExit) as e:
        return None, ["unit: full (the base listing has no code bytes: %s)" % " ".join(str(e).split())[-120:]]

    def trial(u):
        tag = "cheap_" + u.kind.replace("+", "_")
        d = os.path.join(keep, tag)
        t0 = time.time()
        try:
            if u.pch_at is not None:
                build_pch(u, d, cl)
            c = Cheap(u, src, text)
            if c.body is None:
                raise RuntimeError("the unit cannot take the unmodified text")
            p = c.write(d)
            u.build_secs = time.time() - t0
            t0 = time.time()
            log, asm = compile_fn(p, c.cl(), d)
            u.secs = time.time() - t0
            got = summary(asm, func) + (rows_fn(log),)
        except (Exception, SystemExit) as e:
            u.why = "failed: " + " ".join(str(e).split())[-200:]
            return u, None
        if got[0] != base[0]:
            u.why = "DIFFERENT code (%d instructions against %d; first change at %s)" % (
                len(got[0]), len(base[0]), first_change(got[0], base[0]))
        elif got[1] != base[1]:
            u.why = "DIFFERENT relocations (same bytes; relocated offsets %s against the full unit's)" % (
                sorted(set(got[1] or ()) ^ set(base[1] or ()))[:6])
        elif got[3] != base[3]:
            u.why = "same bytes, but the registered values' names differ (%s ...)" % ", ".join(
                [x for x in got[3] if x not in base[3]][:3])
        else:
            delta, why = name_delta(base[2], got[2])
            if why:
                u.why = "same bytes, but " + why
            else:
                c.delta = delta
                u.delta = delta
        return u, c
    with cf.ThreadPoolExecutor(max(1, min(jobs, len(units)))) as ex:
        res = list(ex.map(trial, units))
    for u, _c in res:
        rep.append("unit trial: %-8s %s" % (u.kind, u.why or "same bytes, relocations and names" + (
            ", %.1f s a compile (%.1f s to build)" % (u.secs, getattr(u, "build_secs", 0)) if u.secs else "")))
    ok = sorted(((u, c) for u, c in res if not u.why and c is not None), key=lambda t: t[0].secs)
    if not ok:
        rep.append("unit: full (no cheaper unit reproduces the base compile)")
        return None, rep
    u, c = ok[0]
    c.secs = u.secs
    rep.append("unit: %s: reproduces the full unit's %d instructions byte for byte%s%s" % (
        u.describe(), len(base[0]), "; its counters are the full unit's (`$T` %+d, scopes %+d: directive text is translated)" %
        c.delta if any(c.delta) else "", "" if not full_secs else " (the full base compile took %.1f s)" % full_secs))
    return c, rep
