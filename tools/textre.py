"""textre.py: Python's re for rules that ask many small questions of texts (`import textre as re`).

The lifter's text rules look for one variable in every line of every version (`re.search(r"\\b%s\\b" % t, line)`), some
million times per function, and the answer is nearly always no. re compiles such a pattern again whenever more than
512 others came between, and then tries it at every character, since a pattern that starts with `\\b` has no first
letter to look for. Here the functions of the module (not those of a compiled pattern)

  - keep every pattern they were given, by its text;
  - know a piece of text each match must contain (`t12` for `\\bt12\\b`, `int t12;` for `^\\s+int t12;$`; must_have) and
    answer no at once when the string does not contain it.

Results are re's own: the same match objects, lists and strings. Anything not defined here is re's (__getattr__).
"""
import re as _re

try:
    from re import _parser as _sp
except ImportError:                                # (Python 3.10 and older)
    import sre_parse as _sp

KEEP = 40000                                       # patterns kept per function before the table starts again
_SEARCH, _MATCH, _FULL, _FINDALL, _FINDITER, _SUB, _SUBN, _ESC = [{} for _ in range(8)]
_WORD = _re.compile(r"\\b([A-Za-z_]\w*)\\b", _re.A)
if getattr(_re, "_MAXCACHE", KEEP) < 20000:        # (for re.compile, and the modules that use re itself)
    _re._MAXCACHE = 20000

M = MULTILINE = _re.M
S = DOTALL = _re.S
I = IGNORECASE = _re.I
X = VERBOSE = _re.X
A = ASCII = _re.A
compile = _re.compile
split = _re.split
error = _re.error
Pattern, Match = _re.Pattern, _re.Match


def __getattr__(name):
    return getattr(_re, name)


def must_have(c):
    """The longest text every match of compiled pattern c contains, as far as its top level says ("" when unknown)."""
    if c.flags & _re.I or not isinstance(c.pattern, str):
        return ""
    runs = [[]]

    def walk(items):
        for op, av in items:
            op = str(op)
            if op == "LITERAL":
                runs[-1].append(chr(av))
            elif op == "SUBPATTERN" and not av[1] and not av[2]:
                walk(av[3])
            elif op != "AT":                       # (`^`, `$`, `\b` take no room: the run goes on)
                runs.append([])
    try:
        walk(_sp.parse(c.pattern, c.flags & ~_re.U))
    except Exception:
        return ""
    return max(("".join(r) for r in runs), key=len)


def _new(table, key, p, flags, make):
    c = _re.compile(p, flags)
    lit = must_have(c)
    if len(table) >= KEEP:
        table.clear()
    f = table[key] = make(c, lit if len(lit) > 1 else "", _WORD.fullmatch(c.pattern) if isinstance(c.pattern, str) and not flags else None)
    return f


def _mk_search(c, lit, word):
    go = c.search
    if word:
        def f(s):
            k = s.find(lit or word.group(1))
            return go(s, k) if k >= 0 else None    # (\b sees the character before k)
        return f
    return (lambda s: go(s) if lit in s else None) if lit else go


def _mk_findall(c, lit, word):
    go = c.findall
    if word:
        w = word.group(1)

        def f(s):
            k = s.find(w)
            return go(s, k) if k >= 0 else []
        return f
    return (lambda s: go(s) if lit in s else []) if lit else go


def _mk_finditer(c, lit, _word):
    go = c.finditer
    return (lambda s: go(s) if lit in s else iter(())) if lit else go


def _mk_sub(c, lit, _word):
    go = c.sub
    return (lambda r, s, n=0: go(r, s, n) if lit in s else s) if lit else go


def _mk_subn(c, lit, _word):
    go = c.subn
    return (lambda r, s, n=0: go(r, s, n) if lit in s else (s, 0)) if lit else go


def search(pattern, string, flags=0):
    key = (pattern, flags) if flags else pattern
    f = _SEARCH.get(key) or _new(_SEARCH, key, pattern, flags, _mk_search)
    return f(string)


def match(pattern, string, flags=0):
    key = (pattern, flags) if flags else pattern
    f = _MATCH.get(key) or _new(_MATCH, key, pattern, flags, lambda c, _l, _w: c.match)
    return f(string)


def fullmatch(pattern, string, flags=0):
    key = (pattern, flags) if flags else pattern
    f = _FULL.get(key) or _new(_FULL, key, pattern, flags, lambda c, _l, _w: c.fullmatch)
    return f(string)


def findall(pattern, string, flags=0):
    key = (pattern, flags) if flags else pattern
    f = _FINDALL.get(key) or _new(_FINDALL, key, pattern, flags, _mk_findall)
    return f(string)


def finditer(pattern, string, flags=0):
    key = (pattern, flags) if flags else pattern
    f = _FINDITER.get(key) or _new(_FINDITER, key, pattern, flags, _mk_finditer)
    return f(string)


def sub(pattern, repl, string, count=0, flags=0):
    key = (pattern, flags) if flags else pattern
    f = _SUB.get(key) or _new(_SUB, key, pattern, flags, _mk_sub)
    return f(repl, string, count)


def subn(pattern, repl, string, count=0, flags=0):
    key = (pattern, flags) if flags else pattern
    f = _SUBN.get(key) or _new(_SUBN, key, pattern, flags, _mk_subn)
    return f(repl, string, count)


def escape(pattern):
    got = _ESC.get(pattern)
    if got is None:
        if len(_ESC) >= KEEP:
            _ESC.clear()
        got = _ESC[pattern] = _re.escape(pattern)
    return got
