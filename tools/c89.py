"""c89.py: a unit of a /TC row (C): a declaration after a statement moved to the start of its block.

The readings write `int* lq1 = &..;` where they need it; C (cl 15.00) has declarations only at a block's start, so such
a version did not compile in a C unit. unit(): that and the other C++ the readings write: linkage, `(...)`, a struct's
name without `struct`, a functional cast."""
import textre as re

_T = r"(?:(?:const|volatile|unsigned|signed|struct) )*\w+(?: (?:int|char|short))?"
_DECL = re.compile(r"^( +)(%s(?: ?\*+(?: ?const)?| )) ?(\w+)((?:\[\w+\])*)(?: = (.*))?;$" % _T)
_NOT = re.compile(r"^(?:return|goto|else|case|break|continue|typedef|extern|static|do)\b")


def decls_first(text):
    L, k = text.split("\n"), 0
    depth0 = lambda l: len(l) - len(l.lstrip())
    while k < len(L):
        m = _DECL.match(L[k])
        if not m or _NOT.match(L[k].strip()):
            k += 1
            continue
        ind = len(m.group(1))
        b = k - 1                                 # the line that opens the block
        while b >= 0 and not (L[b].rstrip().endswith("{") and depth0(L[b]) < ind):
            b -= 1
        if b < 0:
            k += 1
            continue
        at = b + 1
        while at < k and _DECL.match(L[at]) and not _NOT.match(L[at].strip()) and depth0(L[at]) == ind:
            at += 1
        if at == k:
            k += 1
            continue
        name = m.group(3)
        if any(re.search(r"\b%s\b" % name, l) for l in L[b + 1:k]):
            k += 1                                # (hides an outer one that is read before it)
            continue
        ty = re.sub(r" ?\bconst\b ?", "", m.group(2)).strip()
        L[k:k + 1] = ["%s%s = %s;" % (m.group(1), name, m.group(5))] if m.group(5) else []
        L.insert(at, "%s%s %s%s;" % (m.group(1), ty, name, m.group(4)))
        k += 1
    return "\n".join(L)


def _close(s, i):
    d = 0
    for k in range(i, len(s)):
        d += (s[k] == "(") - (s[k] == ")")
        if d == 0:
            return k
    return -1


_FCAST = re.compile(r"(?<![\w*] )(?<![\w])(float|double|int|char|short)\((?!\*|\)|__cdecl|__stdcall|__fastcall)")


def unit(text):
    """The text as C, None where it needs C++ (members, references, constructors)."""
    if re.search(r"(?m)^struct \w+ : |->\*|\w& ?\w+[,)]|__forceinline \w+ \w+::|^template", text):
        return None
    t = text.replace('extern "C" ', "")
    t = re.sub(r"\((\.\.\.|void, \.\.\.)\)", "()", t)
    t = re.sub(r"(?m)^__forceinline ", "static __forceinline ", t)
    tags = re.findall(r"(?m)^struct (\w+) \{", t)
    for n in dict.fromkeys(tags):
        if not re.search(r"typedef struct %s\b" % n, t):
            t = re.sub(r"(?m)^(struct %s \{)" % n, r"typedef struct %s %s;\n\1" % (n, n), t, count=1)
    k = 0
    while True:                                   # `float(x)` is `(float)(x)`
        m = _FCAST.search(t, k)
        if not m:
            break
        e = _close(t, m.end() - 1)
        if e < 0:
            break
        t = t[:m.start()] + "((%s)%s)" % (m.group(1), t[m.end() - 1:e + 1]) + t[e + 1:]
        k = m.start() + 2
    if re.search(r"\b(?:bool|true|false)\b", t) and "typedef unsigned char bool;" not in t:
        t = "typedef unsigned char bool;\n#define true 1\n#define false 0\n" + t
    return decls_first(t)
