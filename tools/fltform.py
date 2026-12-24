"""fltform.py: the grouping of a float expression, read off the instructions, in the version tried first.

chains(text): `x * 86400.0f * 1000.0f` whose two multiplications are both in the code. Under /fp:fast cl multiplies the two
constants itself and leaves one mulss; with `(x * 86400.0f) * 1000.0f`, or the product in a variable that is then
multiplied, it keeps both. The lifter writes one operation per instruction, so two constants next to each other in its text
are two instructions of the original: the first operation is put in parentheses. The same for sums.
"""
import textmemo
import textre as re

_LIT = r"-?\d+\.\d*(?:e[-+]?\d+)?f?(?![\w.])"
_PAIR = re.compile(r" ([-+*/]) (\(%s\)|%s)(?= ([-+*/]) (?:\(%s\)|%s))" % (_LIT, _LIT, _LIT, _LIT))


def _operand(s, k, group):
    """Where the operand that ends before s[k] begins: primaries joined by the operators of `group`, or None."""
    while True:
        j = k
        while j > 0 and s[j - 1] == ")" or j > 0 and s[j - 1] == "]":
            depth, close = 0, s[j - 1]
            while j > 0:
                j -= 1
                depth += (s[j] in ")]") - (s[j] in "([")
                if not depth:
                    break
            if depth or not close:
                return None
        while j > 0 and (s[j - 1].isalnum() or s[j - 1] in "_." or s[j - 2:j] == "->"):
            j -= 2 if s[j - 1] == ">" else 1
            if s[j - 1:j] == ")":                 # (a call's or a cast's: `((T*)p)->x`, `f(a)`)
                got = _operand(s, j, "")
                if got is None:
                    return None
                j = got
                break
        while j > 0 and s[j - 1] in "*&-!~" and (j == 1 or s[j - 2] in "(,= "):
            j -= 1                                # a dereference or a sign in front
        if j == k:
            return None
        if group and len(s[:j]) > 3 and s[j - 1] == " " and s[j - 2] in group and s[j - 3] == " ":
            k = j - 3
            continue
        return j


@textmemo.memo
def _line(s):
    for _round in range(8):
        hit = None
        for m in _PAIR.finditer(s):
            group = "*/" if m.group(1) in "*/" else "+-"
            if m.group(3) not in group:
                continue
            a = _operand(s, m.start(), "*/" if group == "*/" else "+-*/")
            if a is None:
                continue
            if group == "*/" and re.fullmatch(_LIT, s[a:m.start()]):
                continue
            hit = (a, m.end())
            break
        if hit is None:
            break
        s = s[:hit[0]] + "(" + s[hit[0]:hit[1]] + ")" + s[hit[1]:]
    return s


def chains(text, flags):
    if "/fp:fast" not in (flags or "").split() or not _PAIR.search(text):
        return text
    return "\n".join(_line(l) if _PAIR.search(l) else l for l in text.split("\n"))
