"""insertform.py: `pair<iterator, bool> insert(const value_type& v)` of a hash table: what it returns, and where.

inserted(): the three words returned (a node, its bucket, a flag) are an iterator of two words inside a pair, both made
by constructors: cl makes the iterator's words before it loads the address the result goes to.
found(): `for (; p; p = p->next) if (equal) break; if (!p) { .. return new } return found;`: the return of the element
found stands behind the one that made a new one."""
import os
import textmemo
import textre as re
from objvals import _blocks, _close, _heads, bare
from calleebody import _split

ON = os.environ.get("L2C_INSERTFORM", "1") == "1"
_R = "struct il2c_R { int m0; int m1; unsigned char m2; il2c_R(int a0, int a1, unsigned char a2) : m0(a0), m1(a1), m2(a2) {} };\n"
_P = ("struct il2c_I { int m0; int m1; il2c_I(int a0, int a1) : m0(a0), m1(a1) {} };\n"
      "struct il2c_P { il2c_I first; bool second; il2c_P(const il2c_I& a, const bool& b) : first(a), second(b) {} };\n")


def _returns(L):
    """[(line, its indentation, [the three values])] of the returns of an il2c_R; None where one cannot be read."""
    out = []
    for k, l in enumerate(L):
        if "return il2c_R(" not in l:
            continue
        m = re.match(r"^( +)return il2c_R\(", l)
        e = _close(l, m.end() - 1) if m else -1
        a = _split(l[m.end():e]) if e > 0 and l[e:] == ");" else []
        if len(a) != 3:
            return None
        out.append((k, m.group(1), a))
    return out


@textmemo.memo
def inserted(text):
    if not ON or _R not in text:
        return text
    L = text.split("\n")
    rs = _returns(L)
    if not rs or {bare(a[2]) for _k, _i, a in rs} != {"0", "1"}:
        return text
    for k, ind, a in rs:
        L[k] = "%sreturn il2c_P(il2c_I(%s, %s), %s);" % (ind, a[0], a[1], "true" if bare(a[2]) == "1" else "false")
    return re.sub(r"\bil2c_R\b", "il2c_P", "\n".join(L).replace(_R, _P))


_NEXT = r"(t\d+) = (\(int\)\(\*\(int\*\)\(\(char\*\)\(\1\)(?: \+ \d+)?\)\))"


@textmemo.memo
def found(text):
    if not ON or "return il2c_" not in text or "} while (" not in text:
        return text
    L = text.split("\n")
    for a, b in _heads(L):
        for k in range(a, b - 6):
            m = re.match(r"^( +)if \((t\d+) != (\(int\)0|t\d+)\) \{$", L[k])
            if not m or L[k + 1] != m.group(1) + "    do {" or len(m.group(1)) != 4:
                continue
            ind, p, z = m.groups()
            e = next((q for q in range(k + 1, b) if L[q].startswith(ind + "}")), None)
            if e is None or L[e] != ind + "}":
                continue
            B = [l.strip() for l in L[k + 2:e]]
            step = ret = eq = None
            pre = []
            # `if (key != p->key) p = p->next; else return found;` in the loop
            if len(B) == 6 and B[2] == "} else {" and B[4] == "}" and B[5] == "} while (%s != %s);" % (p, z):
                c, s = re.match(r"^if \((.*)\) \{$", B[0]), re.match(r"^%s;$" % _NEXT, B[1])
                if c and s and s.group(1) == p and B[3].startswith("return il2c_"):
                    eq, step, ret = "!(%s)" % c.group(1), s.group(0)[:-1], B[3]
            # `do { r = equal(..); } while (!r && (p = p->next, p != 0)); if (p != 0) { return found; }`
            w = [q for q, l in enumerate(B) if l.startswith("} while (")]
            if not eq and len(w) == 1 and w[0] == 1 and len(B) >= 5 and B[-1] == "}" and B[-2].startswith("return il2c_") and \
                    B[2] == "if (%s != %s) {" % (p, z):
                s = re.match(r"^\} while \(\(unsigned char\)\((t\d+)\) == \(unsigned char\)0 && \(%s, (t\d+) != (.*)\)\);$" %
                             _NEXT.replace(r"\1", r"\2"), B[1])
                c = re.match(r"^(t\d+) = \(int\)(.*);$", B[0])
                if s and c and c.group(1) == s.group(1) and s.group(2) == p and s.group(4) == p and s.group(5) == z and \
                        len(re.findall(r"\b%s\b" % c.group(1), text)) == 3 and all(re.match(r"^t\d+ = ", l) for l in B[3:-2]):
                    eq, step, ret, pre = "(unsigned char)(%s) != (unsigned char)0" % c.group(2), "%s = %s" % (p, s.group(3)), B[-2], B[3:-2]
            if not eq:
                continue
            end = b
            while end > e and not L[end - 1].strip():
                end -= 1
            if not L[end - 1].startswith("    return il2c_") or any(re.match(r"^ *(?:\w+:|goto )", l) for l in L[e:end]):
                continue
            new = ["%sfor (; %s != %s; %s) {" % (ind, p, z, step), "%s    if (%s) break;" % (ind, eq), ind + "}",
                   "%sif (%s == %s) {" % (ind, p, z)] + ["    " + l if l else l for l in L[e + 1:end]] + [ind + "}"] + \
                [ind + l for l in pre] + [ind + ret]
            return "\n".join(L[:k] + new + L[end:])
    return text


def _mem(op):
    m = re.match(r"^(\w+), dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+|\d+))?\]$", op)
    return (m.group(1), m.group(2), int(m.group(3) or "0", 0)) if m else None


def iterator_first(ins):
    """The code makes `mpBuckets + n` before it loads the address the pair goes to (`mov esi, [esi + 4]; add esi, eax;
    mov eax, [esp + N]; mov [eax], edi; .. mov [eax + 4], esi`): None where no return of three words is seen."""
    for k in range(len(ins) - 1, -1, -1):
        m = re.match(r"^byte ptr \[(\w+) \+ 8\], 1$", ins[k].op_str) if ins[k].mnemonic == "mov" else None
        if not m:
            continue
        r = m.group(1)
        lo = max(0, k - 14)
        at = [q for q in range(lo, k) if ins[q].mnemonic == "mov" and ins[q].op_str.startswith("%s, dword ptr [esp" % r)]
        s = [q for q in range(lo, k + 8) if q < len(ins) and ins[q].mnemonic == "mov" and
             re.match(r"^dword ptr \[%s \+ 4\], \w+$" % r, ins[q].op_str)]
        if at and s:
            v = ins[s[-1]].op_str.split(", ")[1]
            add = [q for q in range(lo, s[-1]) if ins[q].mnemonic in ("add", "lea") and ins[q].op_str.startswith(v + ",")]
            return bool(add) and add[-1] < at[-1]
    return None


def ahead(ins):
    """What the code reads into a register ahead of its use, where cl would read it there: (the offsets of the words a
    division takes from a register it was just loaded in, the pairs of offsets of two words pushed through one
    register)."""
    div, two = set(), set()
    for k, i in enumerate(ins):
        g = _mem(i.op_str) if i.mnemonic == "mov" else None
        if not g or g[1] == "esp":
            continue
        r = g[0]
        for q in range(k + 1, min(k + 7, len(ins))):
            n, o = ins[q].mnemonic, ins[q].op_str
            if n == "div" and o == r:
                div.add(g[2])
            if n == "push" and o == r:
                z = q + 1
                h = _mem(ins[z].op_str) if z + 1 < len(ins) and ins[z].mnemonic == "mov" else None
                if h and h[0] == r and h[1] == g[1] != r and ins[z + 1].mnemonic == "push" and ins[z + 1].op_str == r:
                    two.add((g[2], h[2]))
            if n in ("call", "jmp", "ret") or n.startswith("j") or re.match(r"^%s\b" % r, o) and n not in ("div", "push", "cmp", "test"):
                break
    return frozenset(div), frozenset(two)


_BARRIER = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n'


@textmemo.memo
def read_ahead(text, div, two):
    """`uint32_t n = mnBucketCount;` handed to an inline function that divides by it, `mnElementCount` read before the
    call it is an argument of: the read is a statement of its own."""
    new = text

    def one(m):
        if int(m.group(5) or 0) not in div:
            return m.group(0)
        return "%sunsigned int il2c_n = %s;\n%s_ReadWriteBarrier();\n%s%s(unsigned int)(il2c_n));" % (
            m.group(1), m.group(3), m.group(1), m.group(1), m.group(2))
    if div and " % (unsigned int)" in new:
        new = re.sub(r"(?m)^( +)(t\d+ = \(unsigned int\)\(\(unsigned int\)\([^;\n]*\) % )\(unsigned int\)\(\(\(int\)\((\*\(int\*\)\(\(char\*\)\((\w+)\)(?: \+ (\d+))?\))\)\)\)\);",
                     one, new, count=1)

    def pair(m):
        if (int(m.group(4) or 0), int(m.group(6) or 0)) not in two:
            return m.group(0)
        return "%s\n%s_ReadWriteBarrier();\n%s" % (m.group(1), m.group(2), m.group(5))
    if two:
        new = re.sub(r"(?m)^(( +)t\d+ = \(int\)\(\*\(int\*\)\(\(char\*\)\((\w+)\)(?: \+ (\d+))?\)\);)\n"
                     r"( +t\d+ = \(int\)\(\*\(int\*\)\(\(char\*\)\(\3\)(?: \+ (\d+))?\)\);)$", pair, new)
    return new if new == text or "_ReadWriteBarrier(void)" in text else _BARRIER + new


def first(text, lf):
    if not ON or "return il2c_R(" not in text:
        return text
    ins = list(getattr(lf, "ins", None) or [])
    x = inserted(text) if iterator_first(ins) else text
    y = found(x)
    return read_ahead(y, *ahead(ins)) if y != x else y
