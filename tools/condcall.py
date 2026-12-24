"""condcall.py: a call's result tested once, written in the test (`if (!f(..)) return ..;`), the loads cl scheduled
between the call and the test moved past it.

    t = (int)CALL;                   if ((unsigned char)(CALL) == (unsigned char)0) {
    u = (int)(load);         ->          ...; return ..;
    if ((unsigned char)(t) == 0) {   }
        ...; return ..;              u = (int)(load);
    }

A result kept in a variable and compared is `cmp al, bl` when cl holds 0 in a register; the call in the test is
`test al, al` (00a22df0, an AutoRef function). Only where the test's block leaves (return) and does not read the moved
loads, so the loads still run before every other reader. The writer's text in, the rewritten text out (unchanged when
nothing applies).
"""
import textre as re

ASSIGN = re.compile(r"^(\s+)(t\d+) = (\(int\)|\(unsigned char\)|\(bool\))?(.*);$")
LOAD = re.compile(r"^(\s+)(t\d+) = \(int\)\(\(int\)\(([^()]*(?:\([^()]*\)[^()]*)*)\)\);$")


def _ind(l):
    return len(l) - len(l.lstrip(" "))


def _call(e):
    return bool(re.search(r"(?:->|\b)(?:FUN_[0-9a-f]{8}|s\d+)\(", e))


def rewrite(text, bools=True):
    """bools: only tests of a byte result (`(unsigned char)(t) == ..`), the bool calls; else every test."""
    lines = text.split("\n")
    changed = True
    while changed:
        changed = False
        whole = "\n".join(lines)
        for k, l in enumerate(lines):
            m = ASSIGN.match(l)
            if not m or not _call(m.group(4)) or m.group(4).count("(") != m.group(4).count(")"):
                continue
            pad, t, e = m.group(1), m.group(2), (m.group(3) or "") + m.group(4)
            if len(re.findall(r"\b%s\b" % t, whole)) != 3:     # declaration, definition, the one test
                continue
            q, moved = k + 1, []
            while q < len(lines) and LOAD.match(lines[q]) and LOAD.match(lines[q]).group(1) == pad and \
                    not _call(lines[q]) and not re.search(r"\b%s\b" % t, lines[q]):
                moved.append(q)
                q += 1
            if q >= len(lines):
                continue
            c = re.match(r"^%sif \((.*)\) \{$" % pad, lines[q])
            if not c or len(re.findall(r"\b%s\b" % t, c.group(1))) != 1:
                continue
            if bools and not re.search(r"\((?:unsigned char|bool)\)\(%s\)" % t, c.group(1)):
                continue
            end = next((j for j in range(q + 1, len(lines)) if lines[j].strip() and _ind(lines[j]) <= len(pad)), None)
            if end is None or lines[end] != pad + "}" or not lines[end - 1].strip().startswith("return"):
                continue
            body = "\n".join(lines[q + 1:end])
            names = [LOAD.match(lines[j]).group(2) for j in moved]
            if any(re.search(r"\b%s\b" % n, body) for n in names):
                continue
            # loads of what the test's block writes or calls could change: the block leaves, so no later reader
            cond = re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, c.group(1))
            new = lines[:k] + [pad + "if (%s) {" % cond] + lines[q + 1:end + 1] + [lines[j] for j in moved] + \
                lines[end + 1:]
            new = [x for x in new if x.strip() != "int %s;" % t]
            lines = new
            changed = True
            break
    return "\n".join(lines)
