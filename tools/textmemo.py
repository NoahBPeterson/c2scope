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
import contextlib
import functools

_CACHES = []
WORK = [0]                        # work(): the units done since the program began
RATE = 20000000                   # units a second (see spent)


def memo(fn=None, keep=0):
    """fn, computed once per arguments (hashable) until clear(). An exception is kept as well. keep: no more results than
    that at a time (`@textmemo.memo(keep=64)`), for large ones that are only asked for again soon."""
    if fn is None:
        return functools.partial(memo, keep=keep)
    kept = {}
    _CACHES.append(kept)
    done = WORK

    @functools.wraps(fn)
    def run(*args, **kw):
        key = args if not kw else args + (run, *sorted(kw.items()))
        got = kept.get(key)
        if got is None:
            if args and type(args[0]) is str:
                done[0] += len(args[0])
            try:
                got = (fn(*args, **kw), None)
            except Exception as ex:
                got = (None, ex)
            if keep and len(kept) >= keep:
                kept.clear()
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


def work(n):
    """n units of work done. A rule under memo counts the length of its text, each time it runs; a loop that is long for
    a short text, or works on something else than a text, says so itself."""
    WORK[0] += n


def spent():
    """The work done so far, in seconds of the machine RATE was measured on. What the lifter leaves out of a function
    that takes long is decided by this and not by the clock: the same function gets the same versions on a busy machine
    and on an idle one. Only differences mean something."""
    return WORK[0] / RATE


@contextlib.contextmanager
def apart():
    """Another function's lift inside this one's, done once for all its callers (regcallee): its work does not count,
    or what the caller gets would depend on what the process lifted before."""
    keep, _HELD[0] = (WORK[0], _HELD[0]), True
    try:
        yield
    finally:
        WORK[0], _HELD[0] = keep


_AT, _HELD = [None], [False]


def begin(what):
    """The function being lifted; another one than the last empties the caches."""
    if _AT[0] != what and not _HELD[0]:
        _AT[0] = what
        clear()
