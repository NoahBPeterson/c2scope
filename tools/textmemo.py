"""textmemo.py: results of the lifter's text rules, kept while one function is lifted (il2c_lift.unit).

unit() writes some hundreds of versions of a function, and most rules see the same text several times: a lift under
another setting often gives the same C++, two chains of rules share their first steps, a stage reads the versions an
earlier stage read. A rule that only depends on its arguments (texts, numbers) is written

    @textmemo.memo
    def rule(text): ..

and runs once per text. What it returns must not be changed by the caller (return a string, a tuple, None; a list
only through memo_list, which hands out copies). A rule that reads the environment, a module's switch or the lifter
(lf) is not one of these unless that is part of its arguments. unit() calls begin(va), which empties all of them at each new
function, so a worker does not grow.

(The patterns those rules build are kept by textre.py.)
"""
import functools

_CACHES = []


def memo(fn):
    """fn, computed once per arguments (hashable) until clear(). An exception is kept as well."""
    kept = {}
    _CACHES.append(kept)

    @functools.wraps(fn)
    def run(*args, **kw):
        key = args if not kw else args + (run, *sorted(kw.items()))
        got = kept.get(key)
        if got is None:
            try:
                got = (fn(*args, **kw), None)
            except Exception as ex:
                got = (None, ex)
            kept[key] = got
        if got[1] is not None:
            raise got[1].with_traceback(None)
        return got[0]
    return run


def memo_list(fn):
    """memo for a function that returns a list of strings or tuples: each caller gets a list of its own."""
    one = memo(fn)

    @functools.wraps(fn)
    def run(*args, **kw):
        got = one(*args, **kw)
        return got if got is None else list(got)
    return run


def table():
    """A dict that clear() empties."""
    kept = {}
    _CACHES.append(kept)
    return kept


def clear():
    for kept in _CACHES:
        kept.clear()


_AT = [None]


def begin(what):
    """The function being lifted; another one than the last empties the caches."""
    if _AT[0] != what:
        _AT[0] = what
        clear()
