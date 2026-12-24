"""sinkstep.py: a single-use load folded into its use across a step of the pointer it was loaded through.

    t5 = (int)(*(int*)((char*)(p)));          ->     s = (float)(... *(int*)((char*)(p)) ... + s);
    p = (int)(p + (int)4);                           p = (int)(p + (int)4);
    s = (float)(... t5 ... + s);

The original source had no variable for the loaded value (`sum += (*it)->f; ++it;`); naming it gives c2 a register
candidate with loop-weighted priority that takes a register the original gave another value (00cee380: the element
pointer took ecx from the loop's end pointer; regalloc.md 3.2). Folding it moves the load past the step, so the step
goes after the use. Only when the use is the very next statement after the step, the step's variable is not in the
use's left side, and the temp is read nowhere else.

    uv run tools/sinkstep.py IN.cpp [OUT.cpp]     (no OUT: print)
"""
import collections, os, sys
import textmemo
import textre as re

ASSIGN = re.compile(r"^(\s*)(\w+) = (.*);\s*$")
TYPES = {"int", "unsigned", "char", "short", "long", "float", "double", "signed", "void", "bool", "__int64", "volatile"}
LOAD = re.compile(r"\*\(\s*(?:const\s+)?(?:unsigned\s+)?\w+\s*\*\s*\)")
CALL = re.compile(r"\b(?!(?:%s)\b)[A-Za-z_]\w*\s*\(" % "|".join(TYPES))


def table_first(rhs, t):
    """t stands in the arguments of a virtual call: a call written there runs after that call's table is read"""
    at = re.search(r"\b%s\b" % re.escape(t), rhs).start()
    return any(m.end() <= at for m in re.finditer(r"->s\d+\(|->\*", rhs))


_DECLARES = re.compile(r"^\s*\w+ (\w+);$")


def _words(lines):
    """{word: how often it stands in the lines, those that declare it (`int t5;`) apart}."""
    out = collections.Counter()
    for l in lines:
        ws = _WORDS.findall(l)
        d = _DECLARES.match(l)
        out.update(ws if d is None else [w for w in ws if w != d.group(1)])
    return out


_WORDS = re.compile(r"\w+")


@textmemo.memo
def sink(text, most=3, only=None, plain=False, calls=False):
    """only: fold just that temp; plain: also adjacent folds with nothing between (foldtmp's own case); calls: only
    temps holding a call's result or plain arithmetic (no load), so a call result is used in place as the original
    did (0072ac10: memcpy's result named held eax, the last `lea` could not take it and rotated to edx)."""
    lines = text.split("\n")
    changed = False
    i, seen = 0, None
    while i < len(lines):
        a = ASSIGN.match(lines[i])
        if not a:
            i += 1
            continue
        ind, t, expr = a.group(1), a.group(2), a.group(3)
        if only is not None and t != only or calls and not (CALL.search(expr) or not LOAD.search(expr)):
            i += 1
            continue
        word = re.compile(r"\b%s\b" % re.escape(t))
        if seen is None:                          # how often each word stands in the lines that do not declare it
            seen = _words(lines)
        if seen.get(t) != 2:
            i += 1
            continue
        reads = set(re.findall(r"\b[A-Za-z_]\w*\b", expr))
        moved, j, ok = [], i + 1, False
        while j < len(lines) and j - i - 1 <= most:
            m = ASSIGN.match(lines[j])
            if not m or m.group(1) != ind:
                break
            lhs, rhs = m.group(2), m.group(3)
            if word.search(rhs):                  # the use
                ok = len(word.findall(rhs)) == 1 and lhs != t and lhs not in reads and \
                    not any(re.search(r"\b%s\b" % re.escape(x), rhs) or x == lhs for x in moved) and \
                    not (CALL.search(expr) and table_first(rhs, t))
                break
            if "*" in lhs or lhs == t or ("*" in expr and CALL.search(rhs)):
                break                             # (a call may write what the load reads)
            if CALL.search(expr) and (LOAD.search(rhs) or CALL.search(rhs)):
                break                             # (nor may a call move below a load or another call)
            if lhs in reads:                      # a step of what the load reads: goes after the use
                if not re.fullmatch(r"\(\w+\)\(%s [-+] \(\w+\)\d+\)" % re.escape(lhs), rhs):
                    break
                moved.append(lhs)
            j += 1
        if not ok or not moved and j == i + 1 and not plain:
            i += 1
            continue
        use = ASSIGN.match(lines[j])
        mid = lines[i + 1:j]
        stay = [l for l in mid if ASSIGN.match(l).group(2) not in moved]
        go = [l for l in mid if ASSIGN.match(l).group(2) in moved]
        folded = ind + "%s = %s;" % (use.group(2), word.sub("(" + expr + ")", use.group(3)))
        seen.subtract(_words(lines[i:j + 1]))
        lines[i:j + 1] = stay + [folded] + go
        seen.update(_words(stay + [folded] + go))
        changed = True
    i = 0
    if not changed:
        return None
    out = "\n".join(lines)                        # the temp's now-unused declaration
    for t in set(DECL.findall(out)):
        if len(re.findall(r"\b%s\b" % re.escape(t), out)) == 1:
            out = re.sub(r"^\s*\w+ %s;\n" % re.escape(t), "", out, flags=re.M)
    return out


# (a declaration; `return false;` and `goto L;` read the same way and were deleted: 00c7a7d0 lost its early return)
DECL = re.compile(r"^\s*(?!(?:return|goto)\b)\w+ (\w+);$" if os.environ.get("L2C_SINKRET", "1") != "0" else r"^\s*\w+ (\w+);$", re.M)

COND = re.compile(r"^(\s*)(?:\} )?(?:if|while) \(")


@textmemo.memo
def sink_cond(text, most=3, loads=True):
    """A temp read once, in the condition of an `if` / `while` a few statements below its definition, written in the
    condition (00a587a0: a volatile reload named `t1009` became a Color variable with its own register, so the
    original's scratch pick for it, which moved the rotation cursor, was missing and a later load took ecx where the
    original has edx). The statements between must not write what it reads, and must not store or call when it
    loads. loads=False: only temps with no load."""
    lines = text.split("\n")
    changed, drop = False, set()
    for i, l in enumerate(lines):
        a = ASSIGN.match(l)
        if not a or i in drop:
            continue
        ind, t, expr = a.group(1), a.group(2), a.group(3)
        if not loads and LOAD.search(expr):
            continue
        word = re.compile(r"\b%s\b" % re.escape(t))
        reads = set(re.findall(r"\b[A-Za-z_]\w*\b", expr))
        if sum(len(word.findall(x)) for x in lines if not re.match(r"^\s*\w+ %s;$" % re.escape(t), x)) != 2:
            continue
        for j in range(i + 1, min(len(lines), i + 2 + most)):
            c = COND.match(lines[j])
            if c and c.group(1) == ind and len(word.findall(lines[j])) == 1:
                lines[j] = word.sub(lambda _m: "(" + expr + ")", lines[j])
                drop.add(i)
                changed = True
                break
            m = ASSIGN.match(lines[j])
            if not m or m.group(1) != ind or m.group(2) in reads or m.group(2) == t or word.search(lines[j]) or \
                    LOAD.search(expr) and CALL.search(m.group(3)):
                break
    if not changed:
        return None
    out = "\n".join(x for k, x in enumerate(lines) if k not in drop)
    for t in set(DECL.findall(out)):
        if len(re.findall(r"\b%s\b" % re.escape(t), out)) == 1:
            out = re.sub(r"^\s*\w+ %s;\n" % re.escape(t), "", out, flags=re.M)
    return out


def sink_all(text, **kw):
    """sink repeated until nothing more folds; None if nothing did."""
    x, out = text, None
    for _ in range(50):
        y = sink(x, **kw)
        if not y or y == x:
            break
        x = out = y
    return out


if __name__ == "__main__":
    r = sink(open(sys.argv[1]).read())
    if r is None:
        sys.exit("no change")
    if len(sys.argv) > 2:
        open(sys.argv[2], "w").write(r)
    else:
        print(r)
