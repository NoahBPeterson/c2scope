"""lastform.py: the first version once more, against the instructions, when every other rule has written its part.

Each rule reads one thing off the code that the text as it stands would not compile to, and writes the source that
does: an iterator's steps (iterform), a container that is a member (stepbase), a last call that is a jump although
locals were passed by address (tailscope), a call's floating-point result stored without being rounded in between
(here). L2C_LASTFORM=0 turns all of them off, L2C_ITERFORM / L2C_STEPBASE / L2C_TAILSCOPE / L2C_FLOATRESULT=0 one."""
import os

import textre as re

ON = os.environ.get("L2C_LASTFORM", "1") == "1"
_FCALL = re.compile(r"(?m)^( +)(t\w+) = (\(float\)[^\n]*(?:->|FUN_)[^\n]*\)*);\n((?:\1(?!return)[^\n]*;\n){0,2})(\1[^\n]*\b\2\b[^\n]*;)$")


def float_result(text, lf):
    """`float x = f(); *p = x;` -> `*p = f();`: a call's result kept in a float is rounded there (`fstp [x]; fld [x]`),
    unless /fp:fast; the code stores it once."""
    if "(float)" not in text or os.environ.get("L2C_FLOATRESULT", "1") != "1":
        return None

    def f(m):
        _ind, v, call, mid, use = m.groups()
        at = [x.start() for x in re.finditer(r"\b%s\b" % v, use)]
        if len(at) != 1 or len(re.findall(r"\b%s\b" % v, text)) != 3 or re.search(r"\*\(|->|FUN_|\bg_", mid) or \
                re.search(r"FUN_|->", use[:at[0]]):
            return m.group(0)                           # (something between that the call could change, or a call first)
        return mid + use[:at[0]] + "(" + call + ")" + use[at[0] + len(v):]
    return _FCALL.sub(f, text)


def rules():
    import iterform
    import stepbase
    import tailscope
    return [iterform.forms, stepbase.steps, tailscope.tails, float_result]


def forms(text, lf, compiles):
    if not ON or text is None:
        return text
    for fn in rules():
        try:
            new = fn(text, lf)
        except Exception:
            continue
        if new and new != text and compiles(new):
            text = new
    return text
