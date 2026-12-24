"""lastform.py: the first version once more, against the instructions, when every other rule has written its part.

Each rule reads one thing off the code that the text as it stands would not compile to, and writes the source that
does: an iterator's steps (iterform), a container that is a member (stepbase), a last call that is a jump although
locals were passed by address (tailscope), a call's floating-point result stored without being rounded in between
(here). L2C_LASTFORM=0 turns all of them off, L2C_ITERFORM / L2C_STEPBASE / L2C_TAILSCOPE / L2C_FLOATRESULT=0 one."""
import os

import textre as re

ON = os.environ.get("L2C_LASTFORM", "1") == "1"
_FCALL = re.compile(r"(?m)^( +)(t\w+) = (\(float\)[^\n]*(?:->|FUN_)[^\n]*\)*);\n((?:\1(?!return)[^\n]*;\n){0,2})(\1[^\n]*\b\2\b[^\n]*;)$")

_READS = re.compile(r"^ *\S.*(?:\*\(|\bg_)")       # a read behind the store's own `*(`


def _kept(lf, call):
    """Does the code store this call's result in its frame and read it back there: a variable of the source's?"""
    names = re.findall(r"FUN_([0-9a-f]{8})\(", call)
    for k, i in enumerate(lf.ins if lf and names else ()):
        if i.mnemonic != "call" or i.op_str != hex(int(names[0], 16)):
            continue
        after = lf.ins[k + 1:k + 12]
        at = next((n for n, q in enumerate(after) if q.mnemonic[0] == "f" or q.mnemonic[0] == "j" or q.mnemonic == "call"), None)
        m = at is not None and re.match(r"dword ptr (\[(?:esp|ebp)[^\]]*\])$", after[at].op_str)
        if m and after[at].mnemonic == "fstp" and any(q.op_str.endswith("dword ptr " + m.group(1)) for q in after[at + 1:]):
            return True
    return False


def float_result(text, lf):
    """`float x = f(); *p = x;` -> `*p = f();`: a call's result kept in a float is rounded there (`fstp [x]; fld [x]`),
    unless /fp:fast; the code stores it once."""
    if "(float)" not in text or os.environ.get("L2C_FLOATRESULT", "1") != "1":
        return None

    def f(m):
        _ind, v, call, mid, use = m.groups()
        at = [x.start() for x in re.finditer(r"\b%s\b" % v, use)]
        if len(at) != 1 or len(re.findall(r"\b%s\b" % v, text)) != 3 or re.search(r"\*\(|->|FUN_|\bg_", mid) or \
                re.search(r"FUN_|->", use[:at[0]]) or _READS.search(use[:at[0]]) or _kept(lf, call):
            return m.group(0)                           # (something between that the call could change, or a call first; an
                                                        # address read from memory: cl may read it before the call)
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
