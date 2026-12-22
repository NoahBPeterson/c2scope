#!/usr/bin/env python3
"""Cheaper units for a search that compiles one function's variants many times (rwsweep, converge).

A variant differs from the unit only inside one span [lo, hi) of its text (the target's body, and a file-scope
helper placed just before it). Everything before and after is the same in every variant, so a compile need not redo
it all. Two ways, alone or together:

  pch    the unchanged text before the span, up to a file-scope point P, is compiled once into a precompiled header
         (`#pragma hdrstop` at P, /Yc); each variant compiles with /Yu and parses only P onwards. On Mount & Blade's
         units (200+ headers) most of a compile is the front end reading the headers, so this is the big saving.
  trim   the file-scope function definitions the target does not reach by name (its body's identifiers, closed over
         the kept definitions' bodies; constructors and destructors through their class name; operators always kept)
         are removed, before and after the span: c2 compiles fewer functions.

No transformation is trusted: Unit.check compiles the unmodified function through the cheap unit and compares its code
bytes with the full unit's (and the instruction keys); a unit that does not reproduce them is not used. A compile
server cannot take /Yu (it refuses /Y* options), so pch units compile locally; rwsweep picks the
fastest unit that reproduces the bytes, the full unit included, by the measured baseline times.

A head that does not compile alone (a template it uses needs a type completed after the target) gets its pch from
/Yc over the whole unit, else from an earlier point (build_pch). `#line` directives keep the full unit's line
numbers (and with a path its file name) after the places a cheap unit changes. unit_for(text, span, path) is the
plain entry for a caller with a source and a function span (chk.py --fast); docs/c2/tracer.md "Big units".

Also here: where the body of a function that is not defined in the unit is (template instantiations, inline members
of headers), so a tool can say so up front instead of failing late (body_location).
"""
import os, re

HDRSTOP = "\n#pragma hdrstop\n"


# ---------------------------------------------------------------------------------------------------------------
# file-scope structure


def _scan(text):
    """(depth0_semis, preproc_line_ends, depth_at): positions just past each `;` (and each namespace's `}`) at brace
    depth 0 outside #if blocks,
    the end of every preprocessor line, and a function giving the brace depth at a position. Comments, strings and
    character literals are skipped; a preprocessor line (with its continuations) is one unit."""
    semis, pends, marks = [], [], []          # marks: (pos, depth) after each brace
    depth, cond, k, n = 0, 0, 0, len(text)
    branch = []                               # the depth at each open #if: every #else / #elif branch starts from it
    space = False                             # the open depth-0 brace is a namespace's or extern "C"'s
    bol = True
    while k < n:
        c = text[k]
        if bol and c in " \t":
            k += 1
            continue
        if bol and c == "#":
            e = k
            while True:
                e = text.find("\n", e)
                if e < 0:
                    e = n
                    break
                if text[e - 1] == "\\" or (text[e - 1] == "\r" and text[e - 2] == "\\"):
                    e += 1
                    continue
                break
            d = re.match(r"#\s*(\w+)", text[k:e])
            w = d.group(1) if d else ""
            if w in ("if", "ifdef", "ifndef"):
                cond += 1
                branch.append(depth)
            elif w in ("else", "elif") and branch:
                if depth != branch[-1]:
                    depth = branch[-1]
                    marks.append((k, depth))
            elif w == "endif":
                cond -= 1
                if branch:
                    branch.pop()
            pends.append(min(e + 1, n))
            k = e + 1
            bol = True
            continue
        bol = False
        if c == "\n":
            bol = True
            k += 1
        elif c in "\"'":
            q, k = c, k + 1
            while k < n and text[k] != q and text[k] != "\n":
                k += 2 if text[k] == "\\" else 1
            k += 1
        elif text.startswith("//", k):
            e = text.find("\n", k)
            k = n if e < 0 else e
        elif text.startswith("/*", k):
            e = text.find("*/", k + 2)
            k = n if e < 0 else e + 2
        elif c == "{":
            if depth == 0:
                space = bool(re.search(r'(?:\bnamespace(?:\s+\w+)?|\bextern\s*"C(?:\+\+)?")\s*$', text[max(0, k - 200):k]))
            depth += 1
            marks.append((k + 1, depth))
            k += 1
        elif c == "}":
            depth -= 1
            marks.append((k + 1, depth))
            if depth == 0 and space:          # what follows a namespace is no part of it
                (semis if cond == 0 else pends).append(k + 1)
            k += 1
        elif c == ";":
            if depth == 0 and cond == 0:
                semis.append(k + 1)
            k += 1
        else:
            k += 1
    import bisect
    mpos = [m[0] for m in marks]

    def depth_at(p):
        i = bisect.bisect_right(mpos, p) - 1
        return marks[i][1] if i >= 0 else 0
    depth_at.closes = [p for p, d in marks if d == 0 and text[p - 1] == "}"]     # where file scope is reached again
    return semis, pends, depth_at


def _fs_functions(text):
    """[(name, qualifier, head start, body start, end)] of the function definitions at file scope (brace depth 0),
    the head start being just past the previous `;`, `}` or preprocessor line at depth 0."""
    import helpersweep
    semis, pends, depth_at = _scan(text)
    import bisect
    fns = []
    for name, params, b, e, d in helpersweep.functions(text):
        if depth_at(b) == 0:
            # the end by the scan's depth: a head written twice under #if / #else opens two braces and closes one, and
            # brace matching alone ran to the end of the file
            i = bisect.bisect_right(depth_at.closes, b)
            fns.append((name, params, b, depth_at.closes[i] if i < len(depth_at.closes) else e, d))
    ends = sorted(set(semis + pends + [fn[3] for fn in fns]))
    out = []
    for name, _params, b, e, d in fns:
        i = bisect.bisect_right(ends, d) - 1
        hs = ends[i] if i >= 0 else 0
        q = re.search(r"(\w+)\s*::\s*$", text[hs:d])
        out.append((name, q.group(1) if q else None, hs, b, e))
    return out


def file_scope_points(text):
    """Positions where a line may be inserted at file scope outside any #if block: just past a `;` at depth 0, the
    end of a file-scope function body, or the end of a preprocessor line outside #if blocks."""
    semis, pends, depth_at = _scan(text)
    pts = set(semis)
    pts |= {fn[4] for fn in _fs_functions(text)}
    # preprocessor line ends at depth 0 and outside conditionals: recomputed (pends includes lines inside #if)
    cond = 0
    for m in re.finditer(r"^[ \t]*#[ \t]*(\w+)[^\n]*(?:\n|$)", text, re.M):
        w = m.group(1)
        if w in ("if", "ifdef", "ifndef"):
            cond += 1
        elif w == "endif":
            cond -= 1
            if cond == 0 and depth_at(m.start()) == 0:
                pts.add(m.end())
        elif cond == 0 and depth_at(m.start()) == 0:
            pts.add(m.end())
    return sorted(pts)


IDENT = re.compile(r"[A-Za-z_]\w*")


def _idents(text):
    bare = re.sub(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"", " ", text, flags=re.S)
    return set(IDENT.findall(bare))


def _callers_of_static(text, fns, lo, hi):
    """{index in fns} of a function that uses the span's function when that one is `static`, and so on up to one that is not:
    without them cl drops the function itself (Mount & Blade 0x487b00, `static NOINL void decode_utf8`)."""
    out, at = set(), next((i for i, f in enumerate(fns) if f[2] < hi and f[4] > lo), None)
    while at is not None and re.search(r"\bstatic\b", re.sub(r"//[^\n]*|/\*.*?\*/", " ", text[fns[at][2]:fns[at][3]], flags=re.S)):
        name = re.compile(r"\b%s\b" % re.escape(fns[at][0]))
        users = [i for i, f in enumerate(fns) if i != at and i not in out and name.search(text[f[3]:f[4]])]
        if not users:
            break
        at = next((i for i in users if not re.search(r"\bstatic\b", text[fns[i][2]:fns[i][3]])), users[0])
        out.add(at)
    return out


def trim_plan(text, lo, hi):
    """[(start, end)] of file-scope function definitions outside [lo, hi) that the span does not reach by name. Code
    that stays whatever the span is (functions in a namespace or class body, initialisers) must still compile, so what it
    names stays as well; a macro reaches what its replacement names (M&B `LOG_TIMED(str)` -> `log_timed`)."""
    import helpersweep
    fns = _fs_functions(text)
    _semis, _pends, depth_at = _scan(text)
    need = _idents(text[lo:hi])
    for fn in helpersweep.functions(text):
        if depth_at(fn[2]) > 0:
            need |= _idents(text[fn[4]:fn[3]])
    k = 0
    for f in sorted(fns, key=lambda f: f[2]) + [(None, None, len(text), 0, len(text))]:
        for m in re.finditer(r"=[^;{}=][^;{}]*;|=\s*\{[^;]*;", text[k:f[2]]):          # initialisers between functions
            if depth_at(k + m.start()) == 0:
                need |= _idents(m.group(0))
        k = max(k, f[4])
    macros = {}
    for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)((?:[^\n\\]|\\\r?\n|\\.)*)", text, re.M):
        macros.setdefault(m.group(1), set()).update(_idents(m.group(2)))
    keep = _callers_of_static(text, fns, lo, hi)
    for i in keep:
        need |= _idents(text[fns[i][2]:fns[i][4]])
    changed = True
    while changed:
        changed = False
        for name in [x for x in macros if x in need]:
            need |= macros.pop(name)
            changed = True
        for i, (name, qual, hs, b, e) in enumerate(fns):
            if i in keep or hs < hi and e > lo:
                continue
            base = name.lstrip("~")
            if name.startswith("operator") or base in need or (qual and name in (qual, "~" + qual) and qual in need) \
                    or "#" in text[hs:e] and re.search(r"^[ \t]*#", text[hs:e], re.M):
                keep.add(i)
                need |= _idents(text[hs:e])
                changed = True
    return [(hs, e) for i, (name, qual, hs, b, e) in enumerate(fns) if i not in keep and not (hs < hi and e > lo)]


def _cut(text, spans, a, b):
    """text[a:b] without the spans inside it (each replaced by a newline, so line structure stays plausible)."""
    out, k = [], a
    for s, e in spans:
        if s < a or e > b:
            continue
        out.append(text[k:s])
        out.append("\n")
        k = e
    out.append(text[k:b])
    return "".join(out)


# ---------------------------------------------------------------------------------------------------------------
# units


class Unit:
    """One way to compile the variants of `text` (the unit before the variant edits, as rwsweep's apply() takes it)
    whose edits all fall in [lo, hi). pre: the text apply() puts before the unit (the helper prelude).

    lines: `#line` directives keep every line at its number in the full unit (pre + text, or the variant) after the
    places where the cheap unit breaks the line structure: `#pragma hdrstop` and each removed definition (and the
    tail after a variant that added or removed lines), so __LINE__ (an assert's line argument is an immediate in the
    code) is the full unit's. path: the file name too (`#line 1 "<path>"` first, so __FILE__ is the original's; it
    must exist: a /FAsc listing opens the file #line names, C1083 otherwise). line0: the number of text's first line
    (default: after pre's lines, as pre + text compiles). #line does not change where cl looks for a quoted include
    (the directory of the file actually compiled; verified on 13.10.3052 and 14.00): a caller that compiles the cheap
    unit from another directory still passes /I<the source's directory> (cl_extra())."""

    def __init__(self, kind, text, pre, lo, hi, pch_at=None, cut=(), lines=False, path=None, line0=None):
        self.kind, self.text, self.pre, self.lo, self.hi = kind, text, pre, lo, hi
        self.pch_at, self.cut = pch_at, sorted(cut)
        self.lines, self.path = bool(lines or path), os.path.abspath(path) if path else None
        self.line0 = line0 if line0 is not None else (1 if path else pre.count("\n") + 1)
        self.pch = None             # the .pch path once built
        self.pch_whole = False      # the .pch was made by compiling the whole unit with /Yc (build_pch)
        self.pch_failed = []        # [(point, line, mode, why)] of the pch attempts that did not build (build_pch)
        self.secs = None            # the measured baseline compile time
        self.why = None             # why it was not used

    # -- text

    def line_of(self, pos):
        """The full unit's line number of text[pos]."""
        return self.line0 + self.text.count("\n", 0, pos)

    def src_line(self, pos):
        """The line of text[pos] in the source itself (what the reports say: the prelude not counted)."""
        return 1 + self.text.count("\n", 0, pos)

    def _line(self, pos, delta=0):
        """The #line directive that gives the text from pos on its full-unit line numbers."""
        return "#line %d%s\n" % (self.line_of(pos) + delta,
                                 ' "%s"' % self.path.replace("\\", "/") if self.path else "")

    def _seg(self, a, b, delta=0):
        """text[a:b] without the removed definitions inside it (each replaced by a line break; with `lines` also a
        #line for what follows; delta: the lines the variant added before this part)."""
        if not self.lines:
            return _cut(self.text, self.cut, a, b)
        out, k = [], a
        for s, e in self.cut:
            if s < a or e > b:
                continue
            out.append(self.text[k:s])
            out.append("\n" + self._line(e, delta))
            k = e
        out.append(self.text[k:b])
        return "".join(out)

    def _start(self):
        if not self.path:
            return self.pre
        return self.pre + ("" if not self.pre or self.pre.endswith("\n") else "\n") + self._line(0)

    def _head(self):
        """The cheap unit's text before the span (through `#pragma hdrstop` and the text after it, for a pch unit)."""
        if self.pch_at is None:
            return self._start() + self._seg(0, self.lo)
        return self.pch_source() + (self._line(self.pch_at) if self.lines else "") + self._seg(self.pch_at, self.lo)

    def head(self):
        """The unit's text before the span (the part a pch unit compiles once)."""
        return self._start() + self._seg(0, self.lo)

    def make(self, variant):
        """The cheap unit's text for one variant (apply(text, edits)); None when its edits leave [lo, hi)."""
        pre, t = self.pre, self.text
        if self.kind == "full":
            return variant
        n_tail = len(t) - self.hi
        if not variant.startswith(pre) or not variant.endswith(t[self.hi:]) or \
                variant[len(pre):len(pre) + self.lo] != t[:self.lo]:
            return None
        mid = variant[len(pre) + self.lo:len(variant) - n_tail]
        delta = mid.count("\n") - t.count("\n", self.lo, self.hi)
        return self._head() + mid + self._seg(self.hi, len(t), delta)

    def pch_source(self, whole=False):
        """What /Yc compiles: the text up to `#pragma hdrstop` at pch_at; whole: the unit (without variant edits)
        after it too, so the templates the head uses are instantiated at the end of the unit, where the types they
        need are complete (the precompiled header still holds the compiler's state at the hdrstop)."""
        src = self._start() + self._seg(0, self.pch_at) + HDRSTOP
        if whole:
            src += (self._line(self.pch_at) if self.lines else "") + self._seg(self.pch_at, len(self.text))
        return src

    def cl(self):
        """Extra cl arguments for a variant compile."""
        if self.pch_at is None:
            return []
        return ["/Yu", "/Fp" + self.pch] + ZM

    def cl_extra(self):
        """/I<the source's directory> for a unit with a path: its quoted includes resolve from a copy elsewhere."""
        return ["/I" + os.path.dirname(os.path.abspath(self.path))] if self.path else []

    def describe(self):
        parts = []
        if self.pch_at is not None:
            parts.append("pch of %d of %d bytes, to line %d%s" % (
                self.pch_at, len(self.text), self.src_line(self.pch_at),
                ", /Yc over the whole unit" if self.pch_whole else ""))
        if self.pch_failed:
            parts.append("%d pch attempt%s before failed: %s" % (
                len(self.pch_failed), "" if len(self.pch_failed) == 1 else "s",
                "; ".join("line %d %s: %s" % (ln, mode, why[:160]) for _p, ln, mode, why in self.pch_failed)))
        if self.cut:
            parts.append("%d unreached definitions removed (%d bytes)" % (len(self.cut), sum(e - s for s, e in self.cut)))
        if self.lines:
            parts.append("#line")
        return self.kind + (" (" + ", ".join(parts) + ")" if parts else "")


ZM = ["/Zm400"]      # a precompiled header of 200+ headers passes 13.10's default PCH memory (C1076 / C3859)
PCH_TRIES = 5        # build_pch: attempts at most (the point, its whole-unit /Yc, then earlier points)
LINES = True         # candidates() / unit_for(): #line directives by default (tracer.md "Big units")


def pch_attempts(u, tries=PCH_TRIES):
    """[(point, whole)] build_pch tries for u, in order: u's point with the head alone, the same point with /Yc over
    the whole unit, then earlier file-scope points (the one before, then 2, 4, 8 .. points back) with the head
    alone; at most `tries`."""
    pts = [p for p in file_scope_points(u.text) if 0 < p < u.pch_at] + [u.pch_at]
    n = len(pts) - 1
    out, step = [(u.pch_at, False), (u.pch_at, True)], 1
    while n - step >= 0 and len(out) < tries:
        out.append((pts[n - step], False))
        step *= 2
    return out[:tries]


def build_pch(u, build, tries=PCH_TRIES, log=None):
    """Make u's precompiled header, with fallbacks. build(u, source) compiles `source` with /Yc into u.pch and raises
    RuntimeError (with cl's errors) when it does not build. The attempts are pch_attempts(u). A head that does not
    compile alone (Mount & Blade 0x4e6a70: `template class std::vector<Skin>;` before the target makes the head's end
    instantiate vector<ArrSet>::size, and ArrSet is complete only after the target: vector(516) C2036) builds with /Yc
    over the whole unit; else an earlier point. Sets u.pch_at / u.pch_whole to the attempt that built and
    u.pch_failed to [(point, line, mode, why)] of those before it; log(msg) hears of each failure. Raises
    RuntimeError (every attempt's reason) when none builds, u.pch_at then back where it was."""
    p0, failed = u.pch_at, []
    for p, whole in pch_attempts(u, tries):
        u.pch_at, u.pch_whole = p, whole
        mode = "whole unit" if whole else "head"
        try:
            build(u, u.pch_source(whole))
            u.pch_failed = failed
            return u
        except (RuntimeError, OSError) as e:
            why = " ".join(str(e).split())
            # the first error (file name and line, not the whole path), not the instantiation notes after it
            m = re.search(r"(?:\S*?([^\s\\/]+\(\d+\)) : )?((?:fatal )?error C\d+:.{0,160})", why)
            why = ((m.group(1) + " : " if m.group(1) else "") + m.group(2)) if m else why[-200:]
            failed.append((p, u.src_line(p), mode, why))
            if log:
                log("pch at line %d (%s) did not build: %s" % (u.src_line(p), mode, why[:200]))
    u.pch_at, u.pch_whole, u.pch_failed = p0, False, failed
    raise RuntimeError("no precompiled header built (%d attempts): %s" % (
        len(failed), " | ".join("line %d %s: %s" % (ln, mode, why[:160]) for _p, ln, mode, why in failed)))


def candidates(text, pre, lo, hi, d=None, lines=None, path=None, line0=None):
    """The cheap units to try for a span [lo, hi) of text, cheapest first (the full unit is not among them).
    d: where the target's definition starts (the pch point is never after it). lines / path / line0: Unit's #line
    options (lines: LINES by default)."""
    kw = dict(lines=LINES if lines is None else lines, path=path, line0=line0)
    lim = min(lo, d if d is not None else lo)
    pts = [p for p in file_scope_points(text) if p <= lim]
    cut = trim_plan(text, lo, hi)
    out = []
    if pts and pts[-1] > 0:
        p = pts[-1]
        out.append(Unit("pch+trim", text, pre, lo, hi, pch_at=p, cut=[c for c in cut if c[1] <= p or c[0] >= hi],
                        **kw))
        out.append(Unit("pch", text, pre, lo, hi, pch_at=p, **kw))
    if cut:
        out.append(Unit("trim", text, pre, lo, hi, cut=cut, **kw))
    return [u for u in out if u.kind != "pch+trim" or u.cut]


def span_of(text, where):
    """(start, end) of a file-scope function definition: the first one that ends after `where`, a position in text
    (inside the definition, or before it as a `// @ 0x<va>` marker is), or the one rwsweep.body_of finds for a name
    (`name`, `Class::name`, a decorated name). None when there is none."""
    fns = sorted(_fs_functions(text), key=lambda f: f[2])
    if isinstance(where, str):
        import rwsweep, c2trace
        try:
            fn = rwsweep.body_of(text, c2trace.func_decl(where))
        except SystemExit:
            return None
        where = fn[4]
        hit = [f for f in fns if f[2] <= where < f[4]]
        return (hit[-1][2], hit[-1][4]) if hit else (fn[4], fn[3])
    for _name, _q, hs, _b, e in fns:
        if e > where:
            return hs, e
    return None


def unit_for(text, span, path=None, lines=None, kinds=None):
    """The cheap units for one function of a source as it is (no rwsweep prelude, no variant model). span: the
    function's (start, end) in text, or what span_of takes (a position, a name). -> [Unit] cheapest first (pch+trim,
    pch, trim; `kinds` keeps only those); [] when nothing can be precompiled or removed.

        for u in cheapunit.unit_for(text, (lo, hi), path=src):
            if u.pch_at is not None:
                cheapunit.build_pch(u, my_yc)          # my_yc(u, source): cl /Yc /Fp<u.pch> /Zm400 on source
            open(tmp, "w").write(u.make(edited))       # edited: text with changes inside the span only
            cl ... + u.cl() + u.cl_extra() + [tmp]     # /Yu /Fp.. /Zm400 and /I<the source's directory>

    path: the source's path (#line names it, so __FILE__ and the line numbers are the source's; cl_extra() gives
    /I<its directory> for quoted includes, which #line does not move). lines: #line directives (default LINES).
    The span is widened back to a file-scope point (an edit may put a helper just before the definition); the pch
    point is never after the definition's start. Check a unit against the full compile (the target's code bytes and
    relocations) before trusting it, as rwsweep does."""
    if not isinstance(span, tuple):
        span = span_of(text, span)
        if span is None:
            return []
    start, end = span
    lo = max([p for p in file_scope_points(text) if p <= start] or [0])
    out = candidates(text, "", lo, end, start, lines=lines, path=path, line0=1 if path else None)
    return [u for u in out if not kinds or u.kind in kinds]


def code_bytes(asm_path, func):
    """[(offset, bytes hex)] of the function's instructions in a /FAsc listing (labels and names left out: the
    numbering of $LN labels and $SG strings is the unit's, not the function's)."""
    import c2trace
    text = open(asm_path, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    out, off, buf = [], None, []
    for ln in text[i:j].splitlines():
        m = re.match(r"(?:\s+([0-9a-f]{5}))?\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *(?:\t+ (\w+).*)?$", ln)
        if not m:
            continue
        if m.group(1):
            off, buf = int(m.group(1), 16), []
        buf += m.group(2).split()
        if m.group(3):
            out.append((off, "".join(buf), m.group(3)))
            buf = []
    return out


def code_relocs(asm_path, func):
    """Sorted function-relative offsets of the bytes the object next to the listing relocates in the function (None
    without the object): with code_bytes, what the CI rule compares (bytes and where the relocations are)."""
    import c2trace, tsweep
    text = open(asm_path, errors="replace").read()
    i, _j = c2trace.listing_proc(text, func)
    rel = tsweep._obj_relocs(asm_path, re.match(r"(\S+)", text[i:]).group(1))
    return None if rel is None else sorted(rel)


# ---------------------------------------------------------------------------------------------------------------
# where a body lives when the unit has none


def _name_cls(sym):
    """(name, class or template name, is a template member) from a decorated name (the forms helpersweep reads)."""
    import helpersweep
    m = re.match(r"\?\?([01])(?:\?\$)?(\w+)@", sym)
    if m:
        return ("~" if m.group(1) == "1" else "") + m.group(2), m.group(2), "?$" in sym[:5]
    o = re.match(r"\?\?(_[0-6]|[2-9A-Z])(\?\$)?(\w+)@", sym)
    if o and o.group(1) in helpersweep.OPCODES:
        return "operator" + helpersweep.OPCODES[o.group(1)], o.group(3), bool(o.group(2))
    t = re.match(r"\?(\w+)@\?\$(\w+)@", sym)
    if t:
        return t.group(1), t.group(2), True
    m = re.match(r"\?(\w+)@@", sym)
    if m:
        return m.group(1), None, False
    m = re.match(r"\?(\w+)@(\w+)@", sym)
    if m:
        return m.group(1), m.group(2), False
    return sym.strip("?_@"), None, False


def body_location(tu, text, sym, cl):
    """Where the definition of `sym` is when the unit does not define it: (header path or None, what was found).
    Searches the unit's include closure, the toolchain's headers included (the /I dirs)."""
    import incsnap
    name, cls, tmpl = _name_cls(sym)
    idirs = [os.path.normpath(os.path.abspath(a[2:])) for a in cl if a[:2] in ("/I", "-I") and len(a) > 2]
    files = _closure_all(tu, text, idirs)
    nm = re.escape(name) if not name.startswith("operator") else r"operator\s*" + r"\s*".join(map(re.escape, name[8:]))
    if cls:
        cdef = re.compile(r"\b(?:class|struct)\s+%s\b[^;{(]*\{" % re.escape(cls))
        mdef = re.compile(r"\b%s\s*(?:<[^;{}]*>)?\s*::\s*%s\s*\(" % (re.escape(cls), nm))
        for f in files[1:]:
            try:
                body = open(f, "rb").read().decode("latin-1")
            except OSError:
                continue
            if mdef.search(body):
                return f, "%s::%s defined there" % (cls, name)
        for f in files[1:]:
            try:
                body = open(f, "rb").read().decode("latin-1")
            except OSError:
                continue
            m = cdef.search(body)
            if m:
                head = body[max(0, m.start() - 300):m.start()]
                what = "template " if tmpl or re.search(r"template\s*<[^;{}]*>\s*$", head) else ""
                return f, "%sclass %s (the member %s is inside the class body)" % (what, cls, name)
    else:
        fdef = re.compile(r"\b%s\s*\([^;{}]*\)\s*(?:const\s*)?\{" % nm)
        for f in files[1:]:
            try:
                body = open(f, "rb").read().decode("latin-1")
            except OSError:
                continue
            if fdef.search(body):
                return f, "%s defined there" % name
    return None, "no definition of %s found in the unit or its headers" % (cls + "::" + name if cls else name)


def _closure_all(tu, text, idirs):
    """incsnap.closure, the toolchain's headers too (`<hash_map>` is where hash_map::operator[] lives)."""
    import incsnap
    saved = incsnap.TOOLDIRS
    try:
        incsnap.TOOLDIRS = ("\0",)
        return incsnap.closure(tu, text, idirs)
    finally:
        incsnap.TOOLDIRS = saved


def defined_in_unit(text, sym):
    """Is the function's body in the unit's own text (rwsweep's body_of finds it)?"""
    import rwsweep
    try:
        rwsweep.body_of(text, sym)
        return True
    except SystemExit:
        return False
