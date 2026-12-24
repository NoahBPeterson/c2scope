"""structfix2.py: source shapes the original's own instructions show (il2c_lift.unit, after every other version).

Like structfix.py, but each rule first looks at the original's instructions: it makes a version only where they have the
shape its source compiles to. Found by putting one shape of the real source after another into the closest lifted text
of solved Spore functions (2026-12-17, cl 15.00 /O2); each rule names the functions it made match.

  fsel      `movss xmm0, [1.0f]; movss [esp+8], xmm0; fld [esp+8]; ret` is `return c ? 1.0f : 0.0f;`; a plain
            `return 1.0f;` is fld1                                                                   00da6d10, 00da84f0
  sw1       `sub eax, 1; jne` is `switch (x) { case 1: .. }`; a compare with 1 is `add eax, -1` or cmp        00c60850
  condk     `sete dl; lea edx, [edx*4+1]` is `c ? 5 : 1`; written as arithmetic c2 folds it on       00bd7c80
  fpair     floats made in turn and then stored in turn: members of one local structure              008e5320
  base      `lea ecx, [esi+0xc0]; push ecx` with esi dead after: a pointer converted to its second base class,
            `p ? p + 0xc0 : 0`; the plain sum is `add esi, 0xc0`                                     00ec0740
  self      a cmov on a variable itself: `if (n > max) n = max;`, not a new variable for `?:`        008d9170, 00687bc0
  log2      `sar eax, 1; inc ecx; test eax, eax; jne` after a division by the element's size: an inline Log2(last -
            first) (a sort), the length written at each use                                         007749e0
  umax      `or edi, -1` beside `cmp eax, -1`: an unsigned 0xffffffff and an int -1, two constants   00d84d70
  fill      `dec ecx; shr ecx, 2; inc ecx; rep stosd`: `for (p = b; p < e; ++p) *p = v;`             0092cb00
  fless     `comiss` of 0 with x: `x < 0.0f`; with the 0 in a variable on the left cl uses the x87     00967300
  ufdiv     a quotient of two unsigned ints as floats: both written in the division (a variable for the
            dividend makes it a product with 1 / y under /fp:fast)                                   00dde350
  keepjump  a jump over one `mov r, r`: a cmov but for a barrier in the arm; with dwords by value    00a5ba20
  one64     rdtsc in one arm, a call's 64-bit result in the other, taken in halves after: one variable 00fc9a10
  sub       `test esi, esi` of a pointer already read through: what was read is a member object's, so c2 knows
            only that its address is not 0                                                           01041bc0
  ones64    `and esi, edx; cmp esi, -1` on two words side by side: a 64-bit value that is not ~0     00a85090
"""
import collections
import os
import textre as re

import callfold
from structfix import DEF, _drop_decl, _fn, _ind

BAR = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n'
N = r"\(?(-?\d+)\)?"


def _pre(decl, text):
    return text if decl in text else decl + text


def _unwrap(e):
    """e without the parentheses around it (casts stay)."""
    e = e.strip()
    while e.startswith("(") and callfold._close(e, 0) == len(e) - 1:
        e = e[1:-1].strip()
    return e


def _plain(e):
    """e without parentheses around it and without casts to int."""
    while True:
        y = _unwrap(re.sub(r"^\(int\)", "", _unwrap(e)))
        if y == e:
            return e
        e = y


def _reads(t, ls):
    return sum(len(re.findall(r"\b%s\b" % t, l)) for l in ls if not re.match(r"^\s+(?!return\b)(?:\w+ )*\w+\*? ?%s;$" % t, l))


def _block(ls, k):
    """The index of the line that closes the block line k opens."""
    for j in range(k + 1, len(ls)):
        if ls[j].strip() and _ind(ls[j]) <= _ind(ls[k]):
            return j
    return None


def _not(c):
    c = c.strip()
    if c.startswith("!(") and callfold._close(c, 1) == len(c) - 1:
        return _unwrap(c[1:])
    return "!(%s)" % c


# ---- fsel

def _fret(ls, k):
    """(the float constant returned by the statements from k on, the index after them) or None."""
    m = re.match(r"^\s+return (?:\(float\))?\(?(?:\(int\))?(\d[\d.e+-]*)f?\)?;$", ls[k])
    if m:
        return m.group(1), k + 1
    m = re.match(r"^\s+(t\d+) = (?:\(float\))?\(?(\d[\d.e+-]*)f?\)?;$", ls[k])
    if m and k + 1 < len(ls) and re.match(r"^\s+return (?:\(float\))?\(?%s\)?;$" % m.group(1), ls[k + 1]):
        return m.group(2), k + 2
    return None


def _lit(x):
    return repr(float(x)) + "f"


def fsel(text, va, ins=None):
    p = _fn(text, va)
    if not p or not re.search(r"(?m)^extern \"C\" float __\w+ FUN_%08x\(" % va, p[0]):
        return None
    head, ls, tail = p
    ls = [l for l in ls if l.strip()]
    done = False
    for k in range(len(ls)):
        m = re.match(r"^(\s+)if \((.*)\) \{$", ls[k])
        if not m:
            continue
        conds, j = [m.group(2)], k + 1                       # if (a) { if (b) { return K; } } return 0;
        while j < len(ls) and re.match(r"^\s+if \((.*)\) \{$", ls[j]):
            conds.append(re.match(r"^\s+if \((.*)\) \{$", ls[j]).group(1))
            j += 1
        a = _fret(ls, j) if j < len(ls) else None
        if not a:
            continue
        e = a[1]
        for _c in conds:
            if e < len(ls) and ls[e].strip() == "}":
                e += 1
            else:
                break
        else:
            b = _fret(ls, e) if e < len(ls) else None
            if b and float(a[0]) != float(b[0]):
                c = conds[0] if len(conds) == 1 else " && ".join("(%s)" % x for x in conds)
                x, y = _lit(a[0]), _lit(b[0])
                if len(conds) == 1 and c.startswith("!("):
                    c, x, y = _not(c), y, x
                ls[k:b[1]] = ["%sreturn (%s) ? %s : %s;" % (m.group(1), c, x, y)]
                done = True
                break
    return head + "\n".join(_drop_decl(ls, set(re.findall(r"\bt\d+\b", "\n".join(ls))))) + tail if done else None


# ---- sw1

def sw1(text, va, ins=None):
    """`t = x - K; if (t == 0) { A }` as a switch; the value left in eax is then no result."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    ls = [l for l in ls if l.strip()]
    done = None
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\((.+?) ([-+]) \(int\)%s\);$" % N, l)
        if not m or callfold._close("(" + m.group(3) + ")", 0) != len(m.group(3)) + 1:
            continue
        t, K = m.group(2), int(m.group(5)) * (1 if m.group(4) == "-" else -1)
        if not 0 < K < 0x10000 or "sub " not in (ins or "sub "):
            continue
        j = next((q for q in range(k + 1, len(ls)) if re.search(r"\b%s\b" % t, ls[q])), None)
        c = j is not None and re.match(r"^(\s+)if \(%s (==|!=) \(int\)0\) \{$" % t, ls[j])
        if not c or c.group(1) != m.group(1) or j - k > 4 or any(re.match(r"^\s+(if|while|do|\}|return)", x) for x in ls[k + 1:j]):
            continue
        e = _block(ls, j)
        if e is None:
            continue
        rest = ls[j + 1:]                                  # t is not read again before it is set
        u = next((x for x in rest if re.search(r"\b%s\b" % t, x)), None)
        voidret = False
        if u is not None and not re.match(r"^\s+%s = (?!.*\b%s\b)" % (t, t), u):
            voidret = True
        rs = [x for x in ls if re.match(r"^\s+return (?:\(int\))?\(?%s\)?;$" % t, x)]
        if rs and len(rs) == sum(1 for x in ls if re.match(r"^\s+return\b", x)) and " int __" in head[head.rfind("\n", 0, len(head) - 3) + 1:]:
            ls = [re.sub(r"return .*;$", "return;", x) if x in rs else x for x in ls]
            head = re.sub(r"(?m)^(extern \"C\" )int( __\w+ FUN_%08x\()" % va, r"\1void\2", head)
        elif voidret:
            continue
        els = ls[e].strip() == "} else {"
        x = m.group(3)
        if c.group(2) == "==":
            ls[j] = "%sswitch (%s) { case %d: {" % (c.group(1), x, K)
            if els:
                ls[e] = "%s} break; default: {" % c.group(1)
                e = _block(ls, e)
        else:
            if not els:
                continue
            ls[j] = "%sswitch (%s) { default: {" % (c.group(1), x)
            ls[e] = "%s} break; case %d: {" % (c.group(1), K)
            e = _block(ls, e)
        if e is None or ls[e].strip() != "}" or any(re.match(r"^\s+(break|continue);", y) for y in ls[j:e]):
            return None
        ls[e] = "%s} }" % c.group(1)
        ls[k] = ""
        done = t
        break
    return head + "\n".join(_drop_decl([l for l in ls if l], {done})) + tail if done else None


# ---- condk

def condk(text, va, ins=None):
    """`b = (c); t = b * K; u = t + C;` as `u = c ? K + C : C;`."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = set()
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)(t\d+) = \(unsigned char\)\((.* (?:==|!=|<|>|<=|>=) .*)\);$", l)
        if not m or _reads(m.group(2), ls) != 2:
            continue
        b, mul, add, j = m.group(2), 1, 0, k + 1
        cur = b
        last = None
        while j < len(ls) and j < k + 8:
            q = DEF.match(ls[j])
            if not q or not re.search(r"\b%s\b" % cur, ls[j]):
                if re.search(r"\b%s\b" % cur, ls[j]):
                    break
                j += 1
                continue
            e = _plain(q.group(3))
            x = r"(?:\(int\))?\(*(?:\(unsigned char\)|\(int\))*\(?%s\)*" % cur
            a = re.match(r"^%s \* \(int\)%s$" % (x, N), e)
            s = re.match(r"^%s << \(int\)%s$" % (x, N), e)
            c = re.match(r"^%s ([-+]) \(int\)%s$" % (x, N), e)
            d = re.match(r"^%s \+ %s$" % (x, x), e)
            if a:
                mul, add = mul * int(a.group(1)), add * int(a.group(1))
            elif s:
                mul, add = mul << int(s.group(1)), add << int(s.group(1))
            elif c:
                add += int(c.group(2)) * (1 if c.group(1) == "+" else -1)
            elif d:
                mul, add = mul * 2, add * 2
            elif re.match(r"^%s$" % x, e):
                pass
            else:
                break
            last, cur = j, q.group(2)
            done.add(cur)
            j += 1
            if _reads(cur, ls) != 2:
                break
        if last is None or mul == 1 and not add or not add:
            done.clear()
            continue
        for q in range(k, last):
            if re.match(r"^\s+(%s) = " % "|".join(done | {b}), ls[q]):
                ls[q] = ""
        ls[k] = ""
        ls[last] = "%s%s = (%s) ? %d : %d;" % (m.group(1), cur, m.group(3), mul + add, add)
        done |= {b}
        return head + "\n".join(_drop_decl([l for l in ls if l], done)) + tail
    return None


# ---- fpair

def fpair(text, va, ins=None):
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    n, k = 0, 0
    while k < len(ls):
        ds, j = [], k
        while j < len(ls) and re.match(r"^\s+t\d+ = \(float\)\(.*;$", ls[j]) and _ind(ls[j]) == _ind(ls[k]):
            ds.append(DEF.match(ls[j]))
            j += 1
        ts = [d.group(2) for d in ds if d]
        st = ls[j:j + len(ds)]
        if 2 <= len(ds) <= 4 and len(st) == len(ds) and all(
                re.match(r"^\s+\*\(float\*\).* = %s;$" % t, s) and _reads(t, ls) == 2 for t, s in zip(ts, st)):
            q, ind = "il2c_q%d" % n, ds[0].group(1)
            ls[k:j + len(ds)] = ["%s{ float %s[%d];" % (ind, q, len(ds))] + \
                ["%s%s[%d] = %s;" % (ind, q, i, d.group(3)) for i, d in enumerate(ds)] + \
                [re.sub(r"= t\d+;$", "= %s[%d];" % (q, i), s) for i, s in enumerate(st)] + [ind + "}"]
            n += 1
        k = max(j, k + 1)
    return head + "\n".join(_drop_decl(ls, set(re.findall(r"\bt\d+\b", text)))) + tail if n else None


# ---- base

def _base_adj(ins):
    """Offsets K of `lea R, [S+K]; push R` (or `mov ecx`, R itself) where S is not read again before its pop."""
    out = set()
    for k, i in enumerate(ins):
        m = re.match(r"^lea (e\w\w), \[(e\w\w) \+ (0x[0-9a-f]+|\d+)\]$", i)
        if not m or m.group(1) == m.group(2) or m.group(2) in ("esp", "ebp"):
            continue
        s = m.group(2)
        for j in range(k + 1, len(ins)):
            x = ins[j]
            if x.startswith("ret") or x == "pop " + s or x.startswith("mov %s, " % s) and s not in x[8:]:
                out.add(int(m.group(3), 0))
                break
            if s in x:
                break
    return out


def base(text, va, ins=None):
    ks = _base_adj((ins or "").split("\n"))

    def g(m):
        return "((int)(%s) ? (int)(%s) + (int)%s : 0)" % (m.group(1), m.group(1), m.group(2)) if int(m.group(2)) in ks else m.group(0)
    out = []
    for l in text.split("\n"):
        if re.search(r"->\w+\(|FUN_[0-9a-f]{8}\(", l) and not re.match(r"^(extern|struct|\s*virtual)", l):
            l = re.sub(r"\(\(int\)\(\(int\)\((\w+)\) \+ \(int\)(\d+)\)\)", g, l)
        else:
            m = re.match(r"^(\s+(t\d+) = )\(int\)\((?:\(int\)\()?(\w+)\)? \+ \(int\)(\d+)\);$", l)
            if m and int(m.group(4)) in ks and re.search(r"[(,] ?\(unsigned int\)\(%s\)" % m.group(2), text):
                l = "%s((int)(%s) ? (int)(%s) + (int)%s : 0);" % (m.group(1), m.group(3), m.group(3), m.group(4))
        out.append(l)
    return "\n".join(out)


# ---- self

def self_(text, va, ins=None, other=False):
    """`t = (c) ? A : b;` as `if (c) b = A;` and t as b (b a parameter or a variable not read after it)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\(\((.*)\) \? \(int\)(\(.*\)) : \(int\)(\(.*\))\);$", l)
        if not m:
            continue
        ind, t, c, a, b = m.groups()
        A, B = _plain(a), _plain(b)
        if callfold._close("(" + c + ")", 0) != len(c) + 1:
            continue
        if not other and re.match(r"^(a\d+|t\d+)$", B):
            v, e, c = B, a, c
        elif re.match(r"^(a\d+|t\d+)$", A):
            v, e, c = A, b, _not(c)
        else:
            continue
        after = ls[k + 1:]
        if any(re.search(r"\b%s\b" % v, x) for x in after) or sum(1 for x in ls if re.match(r"^\s+%s = " % t, x)) != 1 or \
                any(re.search(r"&\(?%s\b" % v, x) for x in ls):
            continue
        ls[k] = "%sif (%s) %s = (int)%s;" % (ind, c, v, e)
        ls = [re.sub(r"\b%s\b" % t, v, x) if q > k else x for q, x in enumerate(ls)]
        done = True
        for q in range(k + 1, len(ls)):                      # `t2 = v; return t2;` after it: v itself
            d = re.match(r"^\s+(t\d+) = \(int\)\(%s\);$" % v, ls[q])
            if d and _reads(d.group(1), ls) == 2:
                ls[q] = ""
                ls = [re.sub(r"\b%s\b" % d.group(1), v, x) for x in ls]
        ls = [x for x in _drop_decl(ls, {t, v}) if x]
        if v.startswith("a"):                                # (a parameter needs no declaration)
            ls = [x for x in ls if not re.match(r"^\s+\w+ %s;$" % v, x)]
        seen = set()
        ls = [x for x in ls if not (re.match(r"^    (?!return\b)\w+ t\d+;$", x) and (x in seen or seen.add(x)))]
        break
    return head + "\n".join(ls) + tail if done else None


# ---- log2

LOG = "template<class T> static inline T il2c_log2(T n) { int i; for (i = 0; n; ++i) n >>= 1; return i; }\n"


def log2(text, va, ins=None):
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    s = "\n".join(ls)
    m = re.search(r"(?m)^( +)(t\d+) = \(int\)\((t\d+)\);\n +(t\d+) = \(int\)\(\(int\)0\);\n +if \(\2 != \(int\)0\) \{\n +do \{\n"
                  r" +\2 = \(int\)\(\2 >> \(int\)1\);\n +\4 = \(int\)\(\4 \+ \(int\)1\);\n +\} while \(\2 != \(int\)0\);\n +\}\n", s)
    if not m:
        return None
    n = m.group(3)
    s = s[:m.start()] + "%s%s = il2c_log2(%s);\n" % (m.group(1), m.group(4), n) + s[m.end():]
    d = re.findall(r"(?m)^ +%s = (.*);\n" % n, s)
    if len(d) == 1:                                        # the length written at each use
        e = d[0]
        for _i in range(6):
            for x in set(re.findall(r"\bt\d+\b", e)):
                f = re.findall(r"(?m)^ +%s = (.*);$" % x, s)
                if len(f) == 1 and not callfold_calls(f[0]):
                    e = re.sub(r"\b%s\b" % x, lambda _m: "(%s)" % f[0], e)
        s = re.sub(r"(?m)^ +%s = .*;\n" % n, "", s)
        s = re.sub(r"(?m)^( +\w+ %s;)$" % n, r"\1", s)
        s = re.sub(r"\b%s\b(?!;$)" % n, lambda _m: "(%s)" % e, s, flags=re.M)
    ls = s.split("\n")
    for _i in range(5):                                     # what only the old definition read
        for x in set(re.findall(r"(?m)^    int (t\d+);$", "\n".join(ls))):
            ds = [q for q, l in enumerate(ls) if re.match(r"^\s+%s = " % x, l)]
            if len(ds) == 1 and _reads(x, ls) == 1 and not callfold_calls(ls[ds[0]]):
                ls[ds[0]] = ""
        ls = [l for l in ls if l]
    ls = _drop_decl(ls, set(re.findall(r"\bt\d+\b", s)))
    return _pre(LOG, head + "\n".join(ls) + tail)


def callfold_calls(e):
    return bool(re.search(r"->\w+\(|\bFUN_[0-9a-f]{8}\(|\)\)?\(\w", e)) and "FUN_" in e or "->" in e


# ---- umax

def umax(text, va, ins=None):
    done = False
    for t in re.findall(r"(?m)^ +(t\d+) = \(int\)\(\(int\)\(-1\)\);$", text):
        if re.search(r"\b%s (<|>|<=|>=) |(<|>|<=|>=) %s\b|\b%s >> " % (t, t, t), text):
            continue
        text = re.sub(r"(?m)^( +)int %s;$" % t, r"\1unsigned int %s;" % t, text)
        text = re.sub(r"(?m)^( +%s = )\(int\)\(\(int\)\(-1\)\);$" % t, r"\g<1>0xffffffffu;", text)
        done = True
    return text if done else None


# ---- fill

def fill(text, va, ins=None):
    """The run-up of a fill loop's count (`e - b - 1 >> 2) + 1`, under `b < e`): the loop itself."""
    p = _fn(text, va)
    if not p:
        return None
    s = "\n".join(p[1])
    m = re.search(r"(?m)^( +)\{ int\* il2c_p = \(int\*\)\((t\d+)\); for \(unsigned int il2c_n = \(unsigned int\)\((t\d+)\); il2c_n; --il2c_n, "
                  r"\+\+il2c_p\) \*il2c_p = (.*?); \}$", s)
    if not m:
        return None
    ds = {d: e for d, e in re.findall(r"(?m)^ +(t\d+) = (.*);$", s)}

    def ev(x, k=0):
        x = _plain(x)
        return ev(ds[x], k + 1) if x in ds and k < 8 else x
    q = re.match(r"^(\w+) \+ \(int\)1$", ev(m.group(3)))
    q = q and re.match(r"^\(unsigned int\)\((t\d+)\) >> \(int\)2$", ev(q.group(1)))
    q = q and re.match(r"^(\w+) - \(int\)1$", ev(q.group(1)))
    q = q and re.match(r"^(.*) - (.*)$", ev(q.group(1)))
    if not q:
        return None
    end, beg = _plain(q.group(1)), _plain(q.group(2))
    g = re.search(r"(?m)^( +)if \(\(unsigned int\)(.*) < \(unsigned int\)(.*)\) \{\n((?:(?!^\1\}).*\n)*?)^\1\}\n", s[:])
    while g and not g.start() < m.start() < g.end():
        g = re.compile(r"(?m)^( +)if \(\(unsigned int\)(.*) < \(unsigned int\)(.*)\) \{\n((?:(?!^\1\}).*\n)*?)^\1\}\n").search(s, g.start() + 1)
    if not g or _plain(g.group(2)) != beg:
        return None
    inner = [l for l in g.group(4).split("\n") if l.strip() and not re.match(r"^ +t\d+ = ", l) and "il2c_p" not in l]
    if inner:
        return None
    i = g.group(1)
    new = "%s{ int* il2c_e = (int*)(%s); for (int* il2c_p = (int*)(%s); il2c_p < il2c_e; ++il2c_p) *il2c_p = %s; }\n" % (
        i, end, beg, m.group(4))
    ls = (s[:g.start()] + new + s[g.end():]).split("\n")
    b = re.match(r"^\(?(\w+)\)? \+ (t\d+)$", end.replace("(int)", ""))
    if b and b.group(2) in ds:                              # `b + n`, n counted in ints
        f = re.match(r"^(.*) (?:\* \(int\)4|<< \(int\)2)$", ev(ds[b.group(2)]))
        if f:
            ls = [l.replace("(int*)(%s)" % end, "(int*)(%s) + %s" % (b.group(1), f.group(1))) for l in ls]
    for x in list(ds):
        if _reads(x, ls) == 1:
            ls = [l for l in ls if not re.match(r"^\s+%s = " % x, l)]
    return p[0] + "\n".join(_drop_decl(ls, set(ds))) + p[2]


# ---- fless

def fless(text, va, ins=None):
    zs = set(re.findall(r"(?m)^ +(t\d+) = (?:\(float\)0|0\.0f);$", text))
    zs = {z for z in zs if len(re.findall(r"(?m)^ +%s = " % z, text)) == 1}
    z = r"(?:%s)" % "|".join(sorted(zs) + [r"\(float\)\(0\.0f\)", r"\(float\)0", r"0\.0f", r"\(0\.0f\)"])
    flip = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
    out = re.sub(r"(?<=[(])%s (<|>|<=|>=) (t\d+|a\d+)(?=\))" % z, lambda m: "%s %s 0.0f" % (m.group(2), flip[m.group(1)]), text)
    return out


# ---- ufdiv

def ufdiv(text, va, ins=None):
    t = _ufdiv(text)
    if not t:
        return t
    out = []
    for l in t.split("\n"):                                  # `m > (float)(a / b)`: `a / b < m` (no rounding between)
        m = re.match(r"^(\s+if \(!?\(?)\(float\)(\*\(float\*\)\(\(char\*\)\(\w+\)(?: \+ \d+)?\)) (<|>) \(float\)(\(.*/.*\))(\)\)? \{)$", l)
        if m and callfold._close(m.group(4), 0) != len(m.group(4)) - 1:
            m = re.match(r"^(\s+if \()\(float\)(\*\(float\*\)\(\(char\*\)\(\w+\)(?: \+ \d+)?\)) (<|>) \(float\)(\(.*/.*\))(\) \{)$", l)
        if m and callfold._close(m.group(4), 0) == len(m.group(4)) - 1:
            l = "%s%s %s %s%s" % (m.group(1), m.group(4), "<" if m.group(3) == ">" else ">", m.group(2), m.group(5))
        out.append(l)
    return "\n".join(out)


def _ufdiv(text):
    div = re.sub(r"\((\*\(unsigned int\*\)\(\(char\*\)\(+(?:int\)\()?\w+\)+(?: \+ \d+\))?)\) / \(double\)(?=\(\(unsigned int\)\()",
                 r"(double)(\1) / (float)", text)
    text = div
    U = r"\(double\)(\(+\*\((?:volatile )?unsigned int\*\))"
    if not re.search(U, text):
        return None
    t = re.sub(U, lambda m: "(float)" + m.group(1).replace("volatile ", ""), text)
    t = re.sub(r"/ (\(\(unsigned int\)\(\w+\)\))", r"/ (float)\1", t)
    for m in re.finditer(r"(?m)^( +)(t\d+) = (\(float\)\(+\*\(unsigned int\*\).*);\n", t):
        x = m.group(2)
        if len(re.findall(r"(?m)^ +%s = " % x, t)) != 1 or not re.search(r"\b%s / " % x, t):
            continue
        s = t[:m.start()] + t[m.end():]
        s = re.sub(r"(?m)^ +(?!return\b)\w+ %s;\n" % x, "", s)
        return re.sub(r"\b%s\b" % x, lambda _m: m.group(3), s)
    return t


# ---- keepjump

def keepjump(text, va, ins=None):
    t, n = re.subn(r"(?m)^( +)(if \(.*\) \{\n)( +)(t\d+ = \(int\)\((?:t\d+|\(int\)\(a\d+\))\);\n\1\})", r"\1\2\3_ReadWriteBarrier();\n\3\4", text)
    return _pre(BAR, t) if n else None


def keepjump_s(text, va, ins=None):
    import branchform
    t = keepjump(text, va, ins)
    return branchform.sparam(t) if t else None


# ---- one64

def one64(text, va, ins=None):
    s = re.sub(r"(?<!unsigned )__int64\b", "unsigned __int64", text)
    m = re.search(r"(?m)^ +(t\d+) = \(unsigned __int64\)__rdtsc\(\);\n((?: +t\d+ = .*;\n){1,4})( +\} else \{\n)"
                  r" +(t\d+) = \(unsigned __int64\)(.*);\n((?: +(?:t\d+|\*\(int\*\)&\(t\d+\)) = .*;\n){1,4})( +\}\n)", s)
    if not m:
        return None
    a, b = m.group(1), m.group(4)

    def halves(ls, v):
        got, hi = {}, None
        for l in ls.strip("\n").split("\n"):
            q = re.match(r"^ +(?:\*\(int\*\)&\()?(t\d+)\)? = (.*);$", l)
            if not q:
                return None
            if ">> (int)32" in q.group(2):
                hi = q.group(1)
            else:
                r = re.search(r"\b(t\d+)\)*$", q.group(2))
                if not r or r.group(1) not in (v, hi):
                    return None
                got[q.group(1)] = "hi" if r.group(1) == hi else "lo"
        return got
    x, y = halves(m.group(2), a), halves(m.group(6), b)
    if not x or x != y:
        return None
    s = s[:m.start()] + re.search(r"(?m)^ +", s[m.start():]).group(0) + "%s = (unsigned __int64)__rdtsc();\n" % a + m.group(3) + \
        re.search(r"(?m)^ +", s[m.start():]).group(0) + "%s = (unsigned __int64)%s;\n" % (a, m.group(5)) + m.group(7) + s[m.end():]
    for v, h in x.items():
        s = re.sub(r"(?m)^ +(?!return\b)\w[\w ]* %s;\n" % v, "", s)
        s = re.sub(r"\b%s\b" % v, "(%s >> 32)" % a if h == "hi" else "(%s)" % a, s)
    return s


# ---- sub

def sub(text, va, ins=None):
    """Every access of `this` (or the first parameter) at K or above through the address of the member at K."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    for k, l in enumerate(ls):
        m = re.match(r"^(\s{4})(t\d+) = \(int\)\(\(int\)\((self|a\d+)\)\);$", l)
        if not m or sum(1 for x in ls if re.match(r"^\s+%s = " % m.group(2), x)) != 1:
            continue
        t, s = m.group(2), "\n".join(ls)
        ks = [int(x or 0) for x in re.findall(r"\(char\*\)\(%s\)(?: \+ (\d+))?" % t, s)]
        if len(ks) < 2 or min(ks) == 0:
            return None
        K = min(ks)

        def g(h):
            n = int(h.group(1)) - K
            return "(il2c_so%s)" % (" + %d" % n if n else "")
        s = re.sub(r"\(char\*\)\(%s\) \+ (\d+)" % t, lambda h: g(h), s)
        ls = s.split("\n")
        q = next(i for i, x in enumerate(ls) if x == l)
        ls.insert(q + 1, "    char* il2c_so = (char*)(%s) + %d;" % (t, K))
        return head + "\n".join(ls) + tail
    return None


def _known(ins):
    """A register tested against 0 after a load or a store through it."""
    seen = set()
    for x in ins:
        m = re.match(r"^test (e\w\w), (e\w\w)$", x)
        if m and m.group(1) == m.group(2) and m.group(1) in seen:
            return True
        if x.startswith(("call", "jmp", "ret")):
            seen -= {"eax", "ecx", "edx"}
        for r in re.findall(r"\[(e(?:si|di|bx|bp|ax|cx|dx))(?: \+ \w+)?\]", x):
            if not x.startswith("lea"):
                seen.add(r)
        d = re.match(r"^(?:mov|lea|pop|xor|add|sub|and|or|movzx|movsx|sar|shr|shl|imul) (e\w\w)\b", x)
        if d:
            seen.discard(d.group(1))
    return False


# ---- ones64

def ones64(text, va, ins=None):
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    s = "\n".join(ls)
    ds = {}
    for d, e in re.findall(r"(?m)^ +(t\d+) = (.*);$", s):
        ds.setdefault(d, []).append(_plain(e))
    L = re.compile(r"^\*\(int\*\)\(\(char\*\)\((.*)\)(?: \+ (\d+))?\)$")

    def name(x):
        while x in ds and len(ds[x]) == 1 and re.match(r"^t\d+$", ds[x][0]):
            x = ds[x][0]
        return x

    def load(x):
        x = name(_plain(x))
        x = ds[x][0] if x in ds and len(ds[x]) == 1 else x
        m = L.match(_plain(x))
        return (m.group(1), int(m.group(2) or 0)) if m else None
    for m in re.finditer(r"(?m)^( +)(t\d+) = \(int\)\((t\d+) & (t\d+)\);\n", s):
        t = m.group(2)
        a, b = load(m.group(3)), load(m.group(4))
        if not a or not b or a[0] != b[0] or abs(a[1] - b[1]) != 4 or not re.search(r"\b%s (!=|==) \(int\)\(-1\)" % t, s):
            continue
        x, y = name(m.group(3)), name(m.group(4))
        lo, hi = (x, y) if a[1] < b[1] else (y, x)
        off, q = min(a[1], b[1]), "il2c_q64"
        new = s[:m.start()] + s[m.end():]
        new = re.sub(r"\b%s (!=|==) \(int\)\(-1\)" % t, r"%s \1 0xffffffffffffffffui64" % q, new)
        first = min(re.search(r"(?m)^ +%s = " % x, new).start() for x in (lo, hi))
        ahead = [l for l in s[:m.start()].split("\n") if re.search(r"\b(?:%s|%s)\b" % (lo, hi), l) and " = " in l]
        if len(ahead) >= 2 and "{" not in new[first:m.start()] and not any(
                re.search(r"^ +(?! |t\d+ = )", l) for l in ahead):  # (read there first: `mov edx, [esp+8]` after the zero)
            first = new.index("\n", new.rindex(ahead[-1])) + 1
        while (z := re.compile(r" +t\d+ = (?:\(int\)|\()*-?\d+\)*;\n").match(new, first)):
            first = z.end()                                  # (after `n = 0;`, next to the test)
        ind = re.match(r" +", new[first:]).group(0)
        new = new[:first] + "%sunsigned __int64 %s = *(unsigned __int64*)((char*)(%s) + %d);\n" % (ind, q, a[0], off) + new[first:]
        new = re.sub(r"(?m)^ +(?:%s|%s) = .*;\n" % (lo, hi), "", new)
        new = re.sub(r"(?m)^ +(?!return\b)\w+ (?:%s|%s|%s);\n" % (lo, hi, t), "", new)
        for c in (m.group(3), m.group(4)):                   # (a copy read only in the test)
            if c not in (lo, hi) and len(re.findall(r"\b%s\b" % c, new)) == 2:
                new = re.sub(r"(?m)^ +(?:int %s|%s = .*);\n" % (c, c), "", new)
        new = re.sub(r"\b%s\b" % lo, "((unsigned int)%s)" % q, new)
        new = re.sub(r"\b%s\b" % hi, "((unsigned int)(%s >> 32))" % q, new)
        body = new[first:]                                   # the same words read again: the value's halves
        j = first + body.index("\n") + 1
        A = r"\(int\)\(+(?:\(int\))?\(*\*\(int\*\)\(\(char\*\)\(%s\) \+ %d\)\)+" % (re.escape(a[0]), off)
        new = new[:j] + re.sub(r"\(int\)\(\(\(int\)\(\*\(int\*\)\(\(char\*\)\(%s\) \+ %d\)\)\)\)" % (re.escape(a[0]), off),
                               "(int)(unsigned int)%s" % q, new[j:])
        return head + new + tail
    return None


# ---- onevar

def _const(e):
    m = re.match(r"^(?:\((?:int|bool|unsigned char|char|signed char)\)|\()*(-?\d+|true|false)\)*$", e.strip())
    return m.group(1) if m else None


def onevar(text, va, ins=None, pick=0):
    """`if (c) return A; ..; return B;` as one variable with one of the constants from the start: `r = B; if (c) r = A;
    else { .. } return r;`. pick: which constant."""
    import branchform
    import degoto
    N_ = degoto.N
    u = branchform.Unit(text)
    ty = u.ret()
    if not ty or ty in ("void", "float", "double", "__int64", "unsigned __int64"):
        return None
    vals = []

    def value(lst):
        """(the value returned by the last statement of lst, how many statements say it)"""
        e = re.match(r"^return (.*);$", lst[-1].text)
        if not e:
            return None, 1
        e = e.group(1)
        t = re.match(r"^(?:\([\w ]+\)|\()*(t\d+)\)*$", e)
        if t and len(lst) > 1 and lst[-2].kind == "stmt":
            d = re.match(r"^%s = (.*);$" % t.group(1), lst[-2].text)
            if d and _const(d.group(1)) is not None:
                return _const(d.group(1)), 2
        return (_const(e) if _const(e) is not None else e), 1
    nodes = list(branchform.walk_nodes(u.body))
    for l, i, n, _p in nodes:
        if n.kind == "ret":
            v, _c = value(l[:i + 1])
            if v is None:
                return None
            if v not in vals:
                vals.append(v)
    cs = [v for v in vals if re.match(r"^(-?\d+|true|false)$", v)]
    if len(vals) < 2 or pick >= len(cs):
        return None
    K = cs[pick]

    def ends(lst):
        """Does every path through lst return?"""
        return bool(lst) and (lst[-1].kind == "ret" or lst[-1].kind == "if" and bool(lst[-1].els) and
                              ends(lst[-1].then) and ends(lst[-1].els))

    def inside(n):
        return any(x.kind == "ret" for _l, _i, x, _p in branchform.walk_nodes([n]))

    def conv(lst):
        for i, n in enumerate(lst):
            if n.kind == "ret":
                v, c = value(lst[:i + 1])
                return lst[:i + 1 - c] + ([] if v == K else [N_("stmt", text="il2c_r = (%s)(%s);" % (ty, v))])
            if not inside(n):
                continue
            if n.kind != "if":
                raise degoto.Fail("a return in a loop")
            then, els, rest = n.then or [], n.els or [], lst[i + 1:]
            if rest:
                if ends(then):
                    els, rest = els + rest, []
                elif els and ends(els):
                    then, rest = then + rest, []
                elif all(x.kind == "ret" or x.kind == "stmt" and re.match(r"^t\d+ = ", x.text) and
                         _const(x.text.split(" = ", 1)[1][:-1]) is not None for x in rest):
                    then, els, rest = then + rest, els + rest, []      # (a constant's return: on both ways)
                else:
                    raise degoto.Fail("arms")
            then, els = conv(then), conv(els)
            if not then and not els:
                return lst[:i]
            return lst[:i] + [N_("if", cond=n.cond, then=then, els=els or None) if then else
                              N_("if", cond=degoto.negate(n.cond), then=els, els=None)]
        return lst
    b = conv(u.body)
    u.body = [N_("stmt", text="il2c_r = %s;" % K)] + b + [N_("ret", text="return il2c_r;")]
    u.decls.append("    %s il2c_r;" % ty)
    return u.text()


# ---- gap

def gap(text, va, ins=None):
    """A local whose address a call gets, with more room above it than an int takes: a structure of that size."""
    lf = _LF[0]
    if lf is None:
        return None
    offs = sorted(lf.frame_offsets())
    pro = sorted(getattr(lf, "pro", ()))
    sub = next((q for q in pro if lf.ins[q].mnemonic == "sub"), None)
    top = -4 * sum(1 for q in pro if lf.ins[q].mnemonic == "push" and lf.ins[q].op_str in ("ebx", "esi", "edi", "ebp") and
                   (sub is None or q < sub))
    if getattr(lf, "eh", None):
        top = min(top, lf.eh["node"])
    out = text
    for ind, v, n in re.findall(r"(?m)^( +)int (v_l(\d+));$", text):
        n = int(n)
        if not re.search(r"(?<!\*\))&%s\b" % v, text) or len(re.findall(r"(?m)^ +int %s;$" % v, text)) != 1:
            continue
        size = min([o for o in offs if o > -n] + [top]) + n
        if size > 4 and size % 4 == 0:
            out = re.sub(r"(?<!\*\)&)(?<!\*\)&\()(?<![&\w])%s\b" % v, "%s[0]" % v, out)
            out = re.sub(r"(?m)^( +)int %s\[0\];$" % v, r"\1int %s[%d];" % (v, size // 4), out)
    return out


_LF = [None]


# ---- carry

def carry(text, va, ins=None):
    """`x = *p; if (x) do { .. x .. x = p[1]; p = p + 1; } while (x);` as `for (; *p; ++p) { .. *p .. }`."""
    import branchform
    import degoto
    u = branchform.Unit(text)
    done = False
    LD = re.compile(r"^\*\((?:const )?(?:unsigned |signed )?(?:char|short|int)\*\)")

    def bare(e):
        return re.sub(r"^\((?:unsigned char|unsigned short|int|short|char)\)", "", _unwrap(e))
    for lst in list({id(l): l for l, _i, _n, _p in branchform.walk_nodes(u.body)}.values()):
        for i, n in enumerate(lst):
            m = n.kind == "if" and not n.els and len(n.then or []) == 1 and n.then[0].kind == "do" and \
                re.match(r"^(?:\([\w ]+\))?\(?(t\d+)\)? != \([\w ]+\)\(?0\)?$", n.cond)
            if not m or n.then[0].cond != n.cond:
                continue
            x, body = m.group(1), n.then[0].body
            xs = [k for k, q in enumerate(body) if q.kind == "stmt" and re.match(r"^%s = " % x, q.text)]
            if len(xs) != 1 or any(re.search(r"\b%s\b" % x, "\n".join(degoto.emit([q]))) for q in body[xs[0] + 1:]):
                continue
            xd = _unwrap(bare(body[xs[0]].text.split(" = ", 1)[1][:-1]))
            h = re.match(r"^(\*\([\w ]+\*\))\(\(char\*\)\((t\d+)\)(?: \+ (\d+))?\)$", xd)
            if not h:
                continue
            p, K = h.group(2), int(h.group(3) or 0)
            ps = [k for k, q in enumerate(body) if re.search(r"\b%s = " % p, "\n".join(degoto.emit([q])))]
            if len(ps) != 1 or body[ps[0]].kind != "stmt" or (K == 0) != (ps[0] < xs[0]):
                continue
            q = re.match(r"^%s = \(int\)\(%s \+ \(int\)(\d+)\);$" % (p, p), body[ps[0]].text)
            if not q or K and int(q.group(1)) != K:
                continue
            if any(re.search(r"\b%s\b" % p, "\n".join(degoto.emit([r]))) for k, r in enumerate(body) if k > ps[0] and k != xs[0]):
                continue
            pre = [k for k in range(max(0, i - 5), i) if lst[k].kind == "stmt" and re.match(r"^(?:%s|%s) = " % (x, p), lst[k].text)]
            fx = [k for k in pre if lst[k].text.startswith(x + " ")]
            fp = [k for k in pre if lst[k].text.startswith(p + " ")]
            if len(fx) != 1:
                continue
            first = _unwrap(bare(_unwrap(bare(lst[fx[0]].text.split(" = ", 1)[1][:-1]))))
            at = LD.sub("", first)
            at = _plain(re.sub(r"^\(char\*\)", "", _unwrap(at)))
            e = _plain(lst[fp[-1]].text.split(" = ", 1)[1][:-1]) if fp else p
            if at not in (e, p) or not LD.match(first):
                continue
            load = "%s(%s)" % (h.group(1), p)
            nb = [r for k, r in enumerate(body) if k not in (xs[0], ps[0])]
            for _l, _i, r, _p in branchform.walk_nodes(nb):
                for f in ("text", "cond"):
                    if getattr(r, f):
                        setattr(r, f, re.sub(r"\b%s\b" % x, lambda _m: load, getattr(r, f)))
            n.then[0] = degoto.N("for", text="; %s != 0; %s += %s" % (load, p, q.group(1)), body=nb)
            lst[i] = n.then[0]
            del lst[fx[0]]
            done = True
            break
    return u.text() if done else None


# ---- fint

def fint(text, va, ins=None):
    """`fidiv dword [esp+N]`: the int written in the division, a float there."""
    done = False
    for m in re.finditer(r"(?m)^ +(t\d+) = \(double\)(\(t\d+\));\n", text):
        x = m.group(1)
        if len(re.findall(r"\b%s\b" % x, text)) == 3:
            text = re.sub(r"(?m)^ +\w+ %s;\n" % x, "", text.replace(m.group(0), ""))
            text = re.sub(r"\b%s\b" % x, "(double)" + m.group(2), text)
            done = True
    return done and re.sub(r"\(double\)(?=[*(])", "(float)", text)


_BYTES = {"eax": "al|ax|ah", "ecx": "cl|cx|ch", "edx": "dl|dx|dh", "ebx": "bl|bx|bh"}


def _leas(a):
    """The offsets of `lea r1, [r2 + K]` whose r2 is not read again: cl adds in place (`add r2, K`) when the value is
    an int or a plain pointer."""
    a, out = a.split("\n"), set()
    for k, i in enumerate(a):
        m = re.match(r"^lea (e\w\w), \[(e\w\w) \+ (0x\w+|\d+)\]$", i)
        if not m or m.group(1) == m.group(2) or m.group(2) in ("esp", "ebp"):
            continue
        rest = next((j for j in a[k + 1:] if not re.match(r"^(?:pop |add esp|mov esp)", j)), "")
        if m.group(1) == "eax" and rest.startswith("ret"):
            continue                                  # (the value returned: eax is its own register)
        b = m.group(2)
        for j in a[k + 1:]:
            if re.match(r"^(?:ret|pop %s\b)" % b, j) or \
                    re.match(r"^(?:mov|lea|movzx) %s, " % b, j) and b not in j.split(",", 1)[1] or j == "xor %s, %s" % (b, b):
                out.add(int(m.group(3), 0))
                break
            if re.match(r"^(?:j|call)", j) or re.search(r"\b(?:%s|%s)\b" % (b, _BYTES.get(b, b)), j):
                break
    return out


def restr(text, va, ins=None):
    """`lea eax, [esi+K]; mov [edi+4], eax` with esi dead: the address is a `__restrict` pointer (00d94440, 00d7e1c0)."""
    out = text
    for k in _leas(ins):
        for m in re.finditer(r"(?m)^( +)(t\d+) = \(int\)\((.*) \+ \(int\)%d\);$" % k, text):
            t = m.group(2)
            if len(re.findall(r"(?m)^ +%s = " % t, text)) != 1 or not re.search(r"(?m)^    int %s;$" % t, text):
                continue
            out = re.sub(r"(?m)^    int %s;$" % t, "    char* __restrict %s;" % t, out)
            out = out.replace(m.group(0), "@@%s@@" % t)
            out = re.sub(r"(?<![\w.@])%s\b(?!;)" % t, "(int)%s" % t, out)
            out = out.replace("@@%s@@" % t, "%s%s = (char*)(%s + (int)%d);" % (m.group(1), t, m.group(3), k))
    return out


def imp(text, va, ins=None):
    """An import called several times through a register (`mov ebp, [__imp__f]; ..; call ebp; ..; call ebp`): calls of the
    declared import, whose address cl keeps by itself; through a variable of ours it gets another register (0094c3c0)."""
    out = text
    for m in re.finditer(r"(?m)^ +(t\d+) = (?:\(int\)|\()*\*\(int\*\)(g_[0-9a-f]{8})\)*;\n", text):
        t, g = m.groups()
        calls = re.findall(r"\(\((\w+) \((__\w+)\*\)\(([^()]*)\)\)\(%s\)\)\(" % t, text)
        if len(calls) < 2 or len(set(calls)) != 1 or len(re.findall(r"\b%s\b" % t, text)) != len(calls) + 2:
            continue
        ret, conv, ps = calls[0]
        dec = re.search(r"(?m)^[^\n]*\b%s\b[^\n;]*;\n" % g, out)
        if not dec:
            continue
        f = "il2c_i" + g[1:]
        out = out.replace(m.group(0), "", 1)
        out = re.sub(r"(?m)^    int %s;\n" % t, "", out)
        out = re.sub(r"\(\(%s \(%s\*\)\(%s\)\)\((?:%s|\*\(int\*\)%s)\)\)\(" % (ret, conv, re.escape(ps), t, g), f + "(", out)
        out = out[:dec.end()] + "extern \"C\" __declspec(dllimport) %s %s %s(%s);\n" % (ret, conv, f, ps) + out[dec.end():]
    return out


def boolarg(text, va, ins=None):
    """`sete bl` pushed as an argument of a virtual call: the parameter is a bool and the test stands in the call (cl
    moves it ahead of a loop by itself: 00a9bea0)."""
    out = text
    for m in re.finditer(r"(?m)^ +(t\d+) = \(unsigned char\)\(\(int\)\(\(unsigned char\)\((\w+)\)\) ([=!]=) \(int\)\(\(int\)0\)\);\n", text):
        t = m.group(1)
        if len(re.findall(r"\b%s\b" % t, text)) != 3:
            continue
        c = re.search(r"\(\((il2c_vc\d+)\*\)[^\n]*->(s\d+)\(((?:(?!->)[^\n])*?)\(int\)\((?:\(int\)\()?%s\)+" % t, out)
        if not c:
            continue
        n, depth = 0, 0
        for ch in c.group(3):
            depth += (ch == "(") - (ch == ")")
            n += ch == "," and depth == 0
        d = re.search(r"(?s)struct %s \{.*?\b%s\(([^()]*)\);" % (c.group(1), c.group(2)), out)
        ps = d and d.group(1).split(", ")
        if not d or depth or n >= len(ps):
            continue
        ps[n] = "bool"
        st, en = c.start(), c.end()
        call = out[st:en]
        k = call.rindex("(int)(")
        k = call.rindex("(int)((int)(") if "(int)((int)(%s" % t in call else k
        tail = call[k:]
        extra = ")" * (tail.count(")") - tail.count("("))
        out = out[:st] + call[:k] + "(unsigned char)%s %s 0" % (m.group(2), m.group(3)) + extra + out[en:]
        out = out[:d.start(1)] + ", ".join(ps) + out[d.end(1):]
        out = re.sub(r"(?m)^    unsigned char %s;\n" % t, "", out.replace(m.group(0), "", 1))
    return out


def predec(text, va, ins=None):
    """`x = *(T*)a; *(T*)(b - K) = x; b = b - K;` (`fld [a]; fstp [b-K]; sub b, K`): `b = b - K; *(T*)b = *(T*)a;`."""
    return re.sub(r"(?m)^( +)(t\d+) = ([^\n]*);\n +\*\((\w+)\*\)\(\(char\*\)\((\w+)\) - (\d+)\) = \2;\n( +\5 = \(int\)\(\5 - \(int\)\6\);\n)",
                  lambda m: "%s%s*(%s*)((char*)(%s)) = %s;\n" % (m.group(7), m.group(1), m.group(4), m.group(5), m.group(3))
                  if not re.search(r"\b%s\b" % m.group(5), m.group(3)) else m.group(0), text)


_LDW = re.compile(r"^( *)(t\d+) = (?:\(int\)\()?\*\((?:int|float)\*\)\(\(char\*\)\((.*?)\)(?: \+ (\d+))?\)\)?;$")
_STW = re.compile(r"^( *)\*\((?:int|float)\*\)\((?:\(char\*\)\((.*?)\)|(il2c_mp\d+))(?: \+ (\d+))?\) = (?:\(int\)\()?(t\d+)\)?;$")


def wcopy(text, va, ins=None):
    """Three or more words read from one address and written to another with other statements between them: a structure
    copied as one; through a local structure when a call stands between (008dbeb0: `T tmp = *p; *f(a) = tmp;`)."""
    head, body = _od_body(text, va)
    if head is None:
        return None
    ls, sizes, n = body.split("\n"), set(), 0
    mp = {m.group(1): (m.group(2), int(m.group(3))) for m in
          re.finditer(r"(?m)^ *char\* (il2c_mp\d+) = \(char\*\)\((\w+)\) \+ (\d+);$", body)}
    k = 0
    while k < len(ls):
        m = _LDW.match(ls[k])
        k += 1
        if not m:
            continue
        ind, base, got, st = m.group(1), m.group(3), {}, {}
        j, call, dst = k - 1, False, None
        while j < len(ls) and (ls[j].startswith(ind) and not re.match(r"^ *(?:\}|if |do |for |while |return|case |break|switch )", ls[j])):
            x, y = _LDW.match(ls[j]), _STW.match(ls[j])
            if x and x.group(3) == base and not (dst and base == dst):
                got[x.group(2)] = (int(x.group(4) or 0), j)
            elif y and y.group(5) in got:
                q, o = (y.group(2), int(y.group(4) or 0)) if y.group(2) else \
                    (mp.get(y.group(3), (None, 0))[0], mp.get(y.group(3), (None, 0))[1] + int(y.group(4) or 0))
                if q is None or dst not in (None, q):
                    break
                dst = q
                st[y.group(5)] = (o, j)
            elif re.search(r"->|\bFUN_|\)\(\*|memcpy", ls[j]):
                call = call or not st
                if st and len(st) < len(got):
                    break
            elif re.match(r"^ *\*\(|^ *_Read", ls[j]) and not y:
                break
            j += 1
            if len(st) >= 3 and len(st) == len(got):
                break
        ts = [t for t in got if t in st and len(re.findall(r"(?<!int )(?<!float )\b%s\b" % t, body)) == 2]
        if len(ts) < 3 or len(ts) != len(got) or len({st[t][0] - got[t][0] for t in ts}) != 1:
            continue
        off = sorted(got[t][0] for t in ts)
        if off != list(range(off[0], off[0] + 4 * len(off), 4)):
            continue
        o2, sz = min(st[t][0] for t in ts), len(off)
        lines = sorted([got[t][1] for t in ts] + [st[t][1] for t in ts])
        src = "*(il2c_w%d*)((char*)(%s) + %d)" % (sz, base, off[0])
        to = "*(il2c_w%d*)((char*)(%s) + %d)" % (sz, dst, o2)
        if lines == list(range(lines[0], lines[0] + len(lines))) and not call:
            continue                                             # (struct_copies has this one)
        sizes.add(sz)
        n += 1
        new = list(ls)
        if call:
            new[lines[0]] = "%sil2c_w%d il2c_wt%d = %s;" % (ind, sz, n, src)
            new[lines[-1]] = "%s%s = il2c_wt%d;" % (ind, to, n)
            gone = set(lines[1:-1])
        else:
            first = min(st[t][1] for t in ts)
            new[first] = "%s%s = %s;" % (ind, to, src)
            gone = set(lines) - {first}
        ls = [x for i, x in enumerate(new) if i not in gone]
    if not n:
        return None
    b = "\n".join(x for x in ls if not (re.match(r"^ *char\* (il2c_mp\d+) = ", x) and
                                       len(re.findall(r"\b%s\b" % x.split("=")[0].split()[-1], "\n".join(ls))) == 1))
    decl = "".join("struct il2c_w%d { int v[%d]; };\n" % (z, z) for z in sorted(sizes))
    k = re.search(r"(?m)^[^\n;]*\bFUN_%08x\([^;{]*\)\n\{\n" % va, head).start()
    return head[:k] + decl + head[k:] + b


def pslot(text, va, ins=None):
    """A local that starts as a copy of a parameter and has its address taken (`const char* next = s; f(.., &next)`)
    shares that parameter's home when it is initialised from the parameter itself (0090a400)."""
    out = text
    for m in re.finditer(r"(?m)^ +(t\d+) = \(int\)\(\(int\)\((a\d+)\)\);\n +(?:\*\(int\*\)&\((x\d+)\)|(x\d+)) = (?:\(int\))?\(\1\);\n", text):
        t, a, x = m.group(1), m.group(2), m.group(3) or m.group(4)
        if len(re.findall(r"(?m)^ +%s = " % t, text)) != 1 or re.search(r"(?m)^ +(?:\*\(int\*\)&\()?%s\)? [-+|&^]?= |&%s\b" % (a, a), text) or \
                not re.search(r"(?m)^    int %s;$" % x, out):
            continue
        out = out.replace(m.group(0), "", 1)
        out = re.sub(r"(?m)^    int %s;\n" % t, "", out)
        out = re.sub(r"(?m)^    int %s;$" % x, "    int %s = %s;" % (x, a), out, count=1)
        out = re.sub(r"\b%s\b" % t, a, out)
    return out


def fswap(text, va, ins=None):
    """A comparison of two float expressions with its sides exchanged (`a*a + .. < b*b + ..`: cl evaluates the left one
    first: 00b72290)."""
    import degoto
    out, ch, pos = text, False, 0
    for m in list(re.finditer(r"\bif \(", text))[::-1]:
        e = degoto._pend(out, m.end() - 1)
        c = out[m.end():e]
        depth, at = 0, []
        for k, x in enumerate(c):
            depth += (x == "(") - (x == ")")
            if depth == 0 and re.match(r" (?:[<>]=?|[=!]=|&&|\|\|) ", c[k:k + 4]):
                at.append(k)
        if len(at) != 1 or "float" not in c:
            continue
        o = c[at[0]:].split()[0]
        l, r = c[:at[0]], c[at[0] + len(o) + 2:]
        if o not in ("<", ">", "<=", ">=") or not all(re.search(r"\*\(float\*\)|\bt\d+ [-+*/]", q) for q in (l, r)) or "(int)*" in c[:6]:
            continue
        out = out[:m.end()] + r + " " + {"<": ">", ">": "<", "<=": ">=", ">=": "<="}[o] + " " + l + out[e:]
        ch = True
    return out if ch else None


def resv(text, va, ins=None):
    """`bool r = false; if (p) { if (c) r = f(1); else r = f(2); } return r;`: an early `return f(1)` writes the result
    variable the last return reads (00e46140)."""
    import branchform
    import degoto
    N_ = degoto.N
    u = branchform.Unit(text)
    if not u.body or u.body[-1].kind != "ret":
        return None
    e = re.match(r"^return (?:\(\w[\w ]*\)|\()*(t\d+)\)*;$", u.body[-1].text)
    if not e:
        return None
    R = e.group(1)
    ty = re.search(r"(?m)^    ([\w ]+) %s;" % R, text)
    if not ty:
        return None
    n = [0]

    def ends(lst):
        return bool(lst) and (lst[-1].kind == "ret" or lst[-1].kind == "if" and bool(lst[-1].els) and
                              ends(lst[-1].then) and ends(lst[-1].els))

    def conv(lst):
        for i, x in enumerate(lst):
            if x.kind == "ret":
                v = re.match(r"^return (.*);$", x.text).group(1)
                t = re.match(r"^(?:\(\w[\w ]*\)|\()*(t\d+)\)*$", v)
                if t and t.group(1) == R:
                    return lst[:i]
                n[0] += 1
                d = t and i and re.match(r"^%s = \(int\)(.*);$" % t.group(1), lst[i - 1].text or "") if i else None
                if d:
                    return lst[:i - 1] + [N_("stmt", text="%s = (%s)%s;" % (R, ty.group(1), d.group(1)))]
                return lst[:i] + [N_("stmt", text="%s = (%s)(%s);" % (R, ty.group(1), v))]
            if not any(y.kind == "ret" for _l, _i, y, _p in branchform.walk_nodes([x])):
                continue
            if x.kind != "if":
                raise degoto.Fail("a return in a loop")
            then, els, rest = x.then or [], x.els or [], lst[i + 1:]
            if rest:
                if ends(then):
                    els = els + rest
                elif els and ends(els):
                    then = then + rest
                else:
                    raise degoto.Fail("arms")
            then, els = conv(then), conv(els)
            return lst[:i] + ([N_("if", cond=x.cond, then=then, els=els or None)] if then else
                              [N_("if", cond=degoto.negate(x.cond), then=els, els=None)] if els else [])
        return lst
    b = conv(u.body[:-1])
    if not n[0]:
        return None
    u.body = b + [N_("ret", text="return %s;" % R)]
    out = re.sub(r"\*\(int\*\)&\(%s\) = \(int\)" % R, "%s = (%s)" % (R, ty.group(1)), u.text())
    if ty.group(1) in ("unsigned char", "bool"):
        out = re.sub(r"(?m)^(extern \"C\") int ((?:__\w+ )?FUN_%08x\()" % va, r"\1 %s \2" % ty.group(1), out)
    return out


def _holes(lf):
    """(the frame's bytes, the used cells {offset below the entry esp}, the unused dwords of it) from the lift: a local
    struct keeps the room of the members that only live in registers."""
    a = [i for i in lf.ins[:12] if i.mnemonic == "sub" and i.op_str.startswith("esp, ")]
    if not a or any(i.mnemonic == "and" and i.op_str.startswith("esp") for i in lf.ins[:16]):
        return 0, set(), []
    try:
        N = int(a[0].op_str.split(", ")[1], 0)
    except ValueError:
        return 0, set(), []
    pushed = sum(4 for i in lf.ins[:lf.ins.index(a[0])] if i.mnemonic == "push")
    used = {int(x) for l in lf.lines for x in re.findall(r"(?<!\w)_l(\d+)", l)}
    if N > 0x60 or pushed:
        return 0, set(), []
    cells = {(u + 3) // 4 * 4 for u in used if 0 < u <= N}
    return N, cells, [k for k in range(N, 0, -4) if k not in cells]


def hole(text, va, ins=None, pick=0):
    """An unused dword in the frame next to a local: the two are one struct, whose other member stays in a register (an
    iterator {node, bucket}, a {key, flag, pointer} copied by value: 008dbcf0, 00e1e6d0)."""
    lf = _LF[0]
    if lf is None or "il2c_fr0" in text or re.search(r"(?m)^ +(?:\w+ )+v_l\d+\[", text):
        return None
    N, cells, holes = _holes(lf)
    if not holes or not cells:
        return None
    ty = {int(m.group(2)): m.group(1) for m in re.finditer(r"(?m)^ +(int|float|unsigned char|unsigned short|bool) v_l(\d+);$", text)}
    ty = {k: v for k, v in ty.items() if not re.search(r"&\(?v_l%d\b" % k, text)}
    hid = [c for c in sorted(cells) if not re.search(r"\bv_l%d\b" % c, text)]
    slots = [t for t in re.findall(r"(?m)^    int (t\d{1,3});$", text) if not re.search(r"&\(?%s\b" % t, text)]
    plans = []
    for h in holes:
        for d in (4, -4):                          # the member below the hole, then the one above it
            run, k = [], h + d
            while k in ty:
                run.append(k)
                k += d
            for r in ([run, run[:1]] if len(run) > 1 else [run] if run else []):
                plans.append(([(ty[q], "v_l%d" % q) for q in sorted(r, reverse=True)], d))
            if not run and h + d in hid and len(slots) <= 6:
                plans += [([("int", t)], d) for t in slots]
    if pick >= len(plans):
        return None
    mem, d = plans[pick]
    out = text
    for t, v in mem:
        out = re.sub(r"(?m)^ +%s %s;\n" % (t, v), "@@\n" if (t, v) == mem[0] else "", out, count=1)
        out = re.sub(r"\b%s\b" % v, "il2c_h.%s" % v, out)
    f = " ".join("%s %s;" % x for x in mem)
    return out.replace("@@\n", "    struct { %s } il2c_h;\n" % (f + " int il2c_p;" if d > 0 else "int il2c_p; " + f), 1)


def zarg(text, va, ins=None):
    """`xor eax, eax; push eax; lea ecx, [o]; call`: a zero passed as a small class by value (an int 0 is `push 0`:
    013b37c0)."""
    names = set()
    for m in re.finditer(r"(?:xor (e\w\w), \1)\npush \1\n(?:lea|mov) ecx, [^\n]*\ncall (?:0x)?(\w+)", ins or ""):
        names.add("FUN_%08x" % int(m.group(2), 16))
    out = text
    for f in sorted(names):
        d = re.search(r"(?m)^[^\n]*\b%s\(unsigned int\);" % f, out)
        c = re.search(r"->%s\(\(unsigned int\)\((\w+)\)\)" % f, out)
        if not d or not c or len(re.findall(r"->%s\(" % f, out)) != 1 or not (c.group(1) == "0" or re.search(r"(?m)^ +%s = \(int\)\(\(int\)0\);$" % c.group(1), out)):
            continue
        out = out.replace(c.group(0), "->%s(il2c_t0())" % f)
        out = out.replace(d.group(0), "struct il2c_t0 { int x; __forceinline il2c_t0() : x(0) {} };\n" * (
                          "struct il2c_t0" not in out) + d.group(0).replace("(unsigned int)", "(il2c_t0)"))
    return out


_BAR = "extern \"C\" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n"


def fbar(text, va, ins=None):
    """`movss xmm0, [p]; movss [q], xmm0` for one float copied: a barrier between the two (a plain copy is `fld; fstp`
    under /fp:fast: 00a411b0)."""
    out, ch = [], False
    ls = text.split("\n")
    for k, l in enumerate(ls):
        out.append(l)
        m = re.match(r"^( +)(t\d+) = \*\(float\*\)\(.*;$", l)
        n = ls[k + 1] if m and k + 1 < len(ls) else ""
        if m and re.match(r"^ +\(?[^=]* = \(?%s\)?;$" % m.group(2), n) and \
                len(re.findall(r"(?<!float )\b%s\b" % m.group(2), text)) == 2:
            out.append(m.group(1) + "_ReadWriteBarrier();")
            ch = True
    if not ch:
        return None
    return _BAR * ("_ReadWriteBarrier" not in text) + "\n".join(out)


def sumsq(text, va, ins=None):
    """`z*z + (y*y + x*x)` of three members of one vector in their own order, `x*x + y*y + z*z` (010187c0)."""
    import degoto
    T = r"\(*(?:\(float\))?\*\(float\*\)\(\(char\*\)\((\(int\)\(\w+\)|\w+)\)(?: \+ (\d+))?\)\)* \* \(*(?:\(float\))?\*\(float\*\)\(\(char\*\)\(\1\)(?: \+ \2)?\)\)*"

    def flat(e):
        e = e.strip()
        while e[:1] == "(" and degoto._pend(e, 0) == len(e) - 1:
            e = e[1:-1].strip()
        d, at = 0, None
        for k, x in enumerate(e):
            d += (x == "(") - (x == ")")
            if d == 0 and e[k:k + 3] == " + ":
                at = k
        return flat(e[:at]) + flat(e[at + 3:]) if at is not None else [e]
    k, out, ch = 0, text, False
    while True:
        k = out.find("(", k)
        if k < 0:
            break
        e = degoto._pend(out, k)
        c = out[k + 1:e] if e and e > 0 else ""
        if c.count("*(float*)") == 6 and "\n" not in c and ";" not in c:
            ts = flat(c)
            ms = [re.match(r"^%s$" % T, t) for t in ts]
            if len(ts) == 3 and all(ms) and len({m.group(1) for m in ms}) == 1:
                ks = [int(m.group(2) or 0) for m in ms]
                if len(set(ks)) == 3:
                    new = " + ".join("(%s)" % t for _k, t in sorted(zip(ks, ts)))
                    if new != c:
                        out = out[:k + 1] + new + out[e:]
                        ch = True
                        k = e
                        continue
        k += 1
    return out if ch else None


def hwswap(text, va, ins=None):
    """The two halves of one dword of a local, stored high half first in the original: cl turned them round, the source
    has the low half first (00d2a520)."""
    ls, seen, ch = text.split("\n"), {}, False
    for k, l in enumerate(ls):
        m = re.match(r"^ +\*\(unsigned short\*\)(?:&\(?(\w[\w.]*)\)?(?:\[(\d+)\])?|\(\(char\*\)&(\w[\w.]*) \+ (\d+)\)) = (.*);$", l)
        if not m:
            continue
        v, o = (m.group(1), 4 * int(m.group(2) or 0)) if m.group(1) else (m.group(3), int(m.group(4)))
        q = seen.pop((v, o + 2), None) if o % 4 == 0 else None
        if q is not None and not any(re.search(r"^ *(?:%s) = |^ *[{}]|\*/" % "|".join(re.findall(r"t\d+", m.group(5)) or ["@"]), x) for x in ls[q + 1:k]):
            ls[q], ls[k] = ls[k], ls[q]
            ch = True
        else:
            seen[(v, o)] = k
    return "\n".join(ls) if ch else None


def webs(text, va, ins=None):
    """One stack slot that held several unrelated values one after another is several locals (cl gives each value of one
    variable the same slot; separate ones may trade places: 00df5f50's lo, hi of each axis)."""
    head, body = _od_body(text, va)
    if head is None or "goto " in body:
        return None
    ls, ch = body.split("\n"), False
    for m in list(re.finditer(r"(?m)^    (int|float|double|unsigned char|unsigned short) (v_l\d+);$", body)):
        ty, v = m.groups()
        rx = re.compile(r"\b%s\b" % v)
        if re.search(r"&\(?%s\b" % v, body):
            continue
        at, first = [], True
        for k, l in enumerate(ls):
            if re.match(r"^    %s = " % v, l) and not rx.search(l.split(" = ", 1)[1]):
                at.append(k)
        use = [k for k, l in enumerate(ls) if rx.search(l) and not l.startswith("    %s %s;" % (ty, v))]
        at = [k for k in at if k != use[0]] if use else []
        if not at:
            continue
        n, dec = 1, []
        for k, l in enumerate(ls):
            if k in at:
                n += 1
                dec.append("    %s %s_%d;" % (ty, v, n))
            if n > 1:
                ls[k] = rx.sub("%s_%d" % (v, n), l)
        d = next(k for k, l in enumerate(ls) if l == m.group(0))
        ls[d + 1:d + 1] = dec
        ch = True
    return head + "\n".join(ls) if ch else None


def rushort(text, va, ins=None):
    """`mov ax, word [x]` as the value returned: the function returns an unsigned short (008b3400)."""
    m = re.search(r"(?m)^([^\n;]*)\bint ((?:__\w+ )?FUN_%08x\([^;\n]*\)\n\{)" % va, text)
    if not m:
        return None
    body = text[m.end():]
    rs = re.findall(r"(?m)^ *return (.*);$", body)
    if not rs or not all("unsigned short" in r or re.match(r"^\(int\)\(+(?:\(int\))?\(?t\d+\)+$", r) for r in rs):
        return None
    return text[:m.start()] + m.group(1) + "unsigned short " + m.group(2) + re.sub(
        r"(?m)^( *return )(?:\(int\))?(.*;)$", r"\1(unsigned short)\2", body)


# ---------------------------------------------------------------------------------------------------------------

def _has(rx):
    r = re.compile(rx)
    return lambda a: bool(r.search(a))


def _jump_over_mov(a):
    ls = a.split("\n")
    return any(re.match(r"^j\w+ \+2$", x) and re.match(r"^mov e\w\w, e\w\w$", y) for x, y in zip(ls, ls[1:]))


def preinc(text, va, ins=None):
    """`x = p[1]; p = p + 4;` where the instructions are `mov x, [p + 4]; add p, 4`: the source steps p first."""
    out = re.sub(
        r"(?m)^( +)(t\d+) = (\((?:int|float)\)\()\*\((\w[\w ]*)\*\)\(\(char\*\)\((t\d+)\) \+ (\d+)\)\);\n"
        r"\1\5 = \(int\)\(\5 \+ \(int\)\6\);\n",
        lambda m: m.group(0) if m.group(2) == m.group(5) else "%s%s = (int)(%s + (int)%s);\n%s%s = %s*(%s*)((char*)(%s)));\n" % (
            m.group(1), m.group(5), m.group(5), m.group(6), m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)), text)
    return out if out != text else None


def dqinc(text, va, ins=None):
    """A deque iterator's step: `if (++cur == last) { first = *++node; last = first + N; cur = first; }`. The new block
    is a value of its own: with cur read first and last made from it cl gives last and node each other's registers
    (00747720, 008841f0)."""
    x = preinc(text, va) or text
    m = re.search(r"(?m)^( +)if \((t\d+) == (t\d+)\) \{\n((?:\1    t\d+ = [^\n]*;\n)*?)\1    \2 = ([^\n]*);\n"
                  r"((?:\1    t\d+ = [^\n]*;\n)*?)\1    \3 = \(int\)\(\2 \+ ([^\n]*)\);\n\1\}\n", x)
    if not m or re.search(r"\b%s\b" % m.group(2), m.group(4) + m.group(5) + m.group(6)):
        return None
    i = m.group(1)
    n = "tn%s" % m.group(2)[1:]
    x = x[:m.start()] + ("%sif (%s == %s) {\n%s%s    int %s = %s;\n%s%s    %s = (int)(%s + %s);\n%s    %s = %s;\n%s}\n" % (
        i, m.group(2), m.group(3), m.group(4), i, n, m.group(5), m.group(6), i, m.group(3), n, m.group(7), i, m.group(2),
        n, i)) + x[m.end():]
    return x


def ptrsel(text, va, ins=None):
    """`p = &a; if (!(a > b)) p = &b; return *p;` as `*(a > b ? &a : &b)`, what max(const T&, const T&) inlines to."""
    m = re.search(r"(?m)^( +)if \(!\(([^\n]*)\)\) \{\n\1    (t\d+) = \(int\)\(([^;\n]*)\);\n\1\}\n((?:[^\n]*\n)??)"
                  r"([^\n]*\*\((\w+)\*\)\(\(char\*\)\(\3\)\)[^\n]*\n)", text)
    neg = m is not None
    if not m:
        m = re.search(r"(?m)^( +)if \(([^\n]*)\) \{\n\1    (t\d+) = \(int\)\(([^;\n]*)\);\n\1\}\n((?:[^\n]*\n)??)"
                      r"([^\n]*\*\((\w+)\*\)\(\(char\*\)\(\3\)\)[^\n]*\n)", text)
    if not m or "&" not in m.group(4):
        return None
    d = list(re.finditer(r"(?m)^%s%s = \(int\)\(([^;\n]*)\);\n" % (m.group(1), m.group(3)), text[:m.start()]))
    if len(d) != 1 or "&" not in d[0].group(1) or len(re.findall(r"\b%s\b" % m.group(3), text)) != 4:
        return None
    a, b = d[0].group(1), m.group(4)
    a, b = (a, b) if neg else (b, a)
    t = m.group(7)
    use = m.group(6).replace("*(%s*)((char*)(%s))" % (t, m.group(3)), "*((%s) ? (%s*)(%s) : (%s*)(%s))" % (m.group(2), t, a, t, b))
    return text[:d[0].start()] + text[d[0].end():m.start()] + m.group(5) + use + text[m.end():]


def fillw(text, va, ins=None):
    """std::fill_n of words: the pointer is read before the count is tested, the loop's own test the only one."""
    m = re.search(
        r"(?m)^( +)(t\d+) = \(int\)\((\*\(int\*\)[^;\n]*)\);\n\1if \(\(unsigned int\)\(([^\n]*)\) > \(unsigned int\)0\) \{\n"
        r"((?:\1    t\d+ = [^\n]*;\n)*)\1    \{ short\* il2c_p = \(short\*\)\(\2\); for \(unsigned int il2c_n = \(unsigned int\)\((\w+)\); "
        r"il2c_n; --il2c_n, \+\+il2c_p\) \*il2c_p = \(short\)\((\w+)\); \}\n\1\}\n", text)
    if not m:
        return None
    ind, _p, src, cnt, body, n, val = m.groups()
    defs = dict(re.findall(r"(?m)^ +(t\d+) = (.*);$", body))
    zero = all(not re.search(r"\b(?!t\d|int\b|unsigned\b|short\b|\d)\w+", e) for t_, e in defs.items() if t_ != n) and \
        bool(re.search(r"= \(int\)\(\(int\)0\);", body))
    if not zero or re.search(r"\b(?:%s)\b" % "|".join(defs), text[m.end():]) or defs.get(n, "") and cnt.strip("()") not in defs[n]:
        return None
    return text[:m.start()] + "%s{ short* il2c_p = (short*)(%s); for (unsigned int il2c_n = (unsigned int)(%s); il2c_n > 0; --il2c_n, " \
        "++il2c_p) *il2c_p = 0; }\n" % (ind, src, cnt) + text[m.end():]


def _squares(text, down):
    """Each sum of three squares of one vector's members (in place or through temporaries) in member order, or the
    other way round; None when nothing changes."""
    import degoto
    sets = collections.Counter(re.findall(r"(?m)^ +(\w+) = ", text))
    defs = {m.group(1): (m.group(2), m.group(0)) for m in re.finditer(r"(?m)^ +(\w+) = ([^;\n]*);\n", text)
            if sets[m.group(1)] == 1}

    def bare(e):
        e = e.strip()
        while True:
            if e[:1] == "(" and degoto._pend(e, 0) == len(e) - 1:
                e = e[1:-1].strip()
            elif e.startswith("(float)"):
                e = e[7:].strip()
            else:
                return e

    def split(e, op):
        d, at = 0, None
        for k, x in enumerate(e):
            d += (x == "(") - (x == ")")
            if d == 0 and e[k:k + 3] == " %s " % op:
                at = k
        return None if at is None else (e[:at], e[at + 3:])

    def flat(e):
        e = bare(e)
        q = split(e, "+")
        return flat(q[0]) + flat(q[1]) if q else [e]

    def square(e, used):
        e = bare(e)
        if re.match(r"^\w+$", e) and e in defs and len(re.findall(r"\b%s\b" % e, text)) <= 3:
            used.add(e)
            return square(defs[e][0], used)
        q = split(e, "*")
        if not q or bare(q[0]) != bare(q[1]):
            return None
        u = bare(q[0])
        if re.match(r"^\w+$", u) and u in defs and len(re.findall(r"\b%s\b" % u, text)) <= 4:
            used.add(u)
            u = bare(defs[u][0])
        m = re.match(r"^\*\(float\*\)(.*)$", u)
        if not m:
            return None
        a = bare(m.group(1))
        n = re.match(r"^(.*?)(?: \+ (\d+)|\[(\d+)\])$", a)
        return (n.group(1), int(n.group(2) or n.group(3)), u) if n else (a, 0, u)
    for k in [m.end() - 1 for m in re.finditer(r"(?:[=(,*/+-]|return) \(|\(\(", text)]:
        e = degoto._pend(text, k)
        c = text[k + 1:e] if e and e > 0 else ""
        if not c or "\n" in c or ";" in c or " + " not in c:
            continue
        ts = flat(c)
        used = set()
        q = [square(t, used) for t in ts] if len(ts) == 3 else [None]
        if None in q or len({x[0] for x in q}) != 1 or len({x[1] for x in q}) != 3:
            continue
        a = ["*(float*)%s * *(float*)%s" % (x[2][len("*(float*)"):], x[2][len("*(float*)"):]) for x in
             sorted(q, key=lambda x: -x[1] if down else x[1])]
        new = "(%s + %s) + %s" % tuple(a)
        if new == c:
            return None
        out = text[:k + 1] + new + text[e:]
        for u in used:
            if len(re.findall(r"\b%s\b" % u, out)) <= 2 or u in used:
                out = out.replace(defs[u][1], "", 1)
        return out
    return None


def sumsqd(text, va, ins=None):
    """`z*z + y*y + x*x`: the loads come y, z, x (00ea6760)."""
    return _squares(text, True)


def sumsqu(text, va, ins=None):
    """`x*x + y*y + z*z` of members read through temporaries."""
    return _squares(text, False)


def zstruct(text, va, ins=None):
    """Three zeroes made at the start, each kept in a register of its own over a call and stored side by side: a
    zero-constructed structure copied whole (01370950)."""
    zs = re.findall(r"(?m)^    (t\d+) = \(int\)\(\(int\)0\);\n", text)
    zs = [z for z in zs if len(re.findall(r"\b%s\b" % z, text)) == 3]
    st = {}
    for z in zs:
        m = re.search(r"(?m)^( +)\*\(int\*\)(g_([0-9a-f]{8})|\(\((?:char\*)\)\((.*?)\)(?: \+ (\d+))?\)) = \(int\)\(%s\);\n" % z, text)
        if m:
            st[z] = (m.group(4) or "g", int(m.group(3), 16) if m.group(3) else int(m.group(5) or 0), m)
    if len(st) < 3 or len({x[0] for x in st.values()}) != 1:
        return None
    o = sorted(st.values(), key=lambda x: x[1])
    if [x[1] - o[0][1] for x in o] != [4 * k for k in range(len(o))]:
        return None
    last = max(o, key=lambda x: x[2].start())[2]
    first = min(o, key=lambda x: x[2].start())[2]
    if len(re.findall(r"\n", text[first.start():last.end()])) != len(o):
        return None
    n = len(o)
    name = "Z%d_%08x" % (n, va)
    target = o[0][2].group(2)
    out = text[:first.start()] + "%s*(%s*)%s = zs0;\n" % (first.group(1), name, target) + text[last.end():]
    f = re.search(r"(?m)^    %s = \(int\)\(\(int\)0\);\n" % zs[0], out)
    out = out[:f.start()] + "    %s zs0;\n" % name + out[f.end():]
    for z in st:
        out = re.sub(r"(?m)^    %s = \(int\)\(\(int\)0\);\n|^    int %s;\n" % (z, z), "", out)
    h = re.search(r"(?m)^[^\n;]*\bFUN_%08x\([^;\n]*\)\n\{" % va, out)
    ms = ["m%d" % k for k in range(n)]
    return out[:h.start()] + "struct %s { int %s; __forceinline %s() : %s {} };\n\n" % (
        name, ", ".join(ms), name, ", ".join("%s(0)" % x for x in ms)) + out[h.start():]


def vfill(text, va, ins=None):
    """A vector of two or more floats grown by copies of `T()` whose constructor sets nothing: the members are read
    from the frame before the loop, `for (; n > 0; --n, ++p) new (p) T(v)` (006a4600)."""
    m = re.search(
        r"(?m)^( +)(t\d+) = \(int\)\((\*\(int\*\)[^;\n]*)\);\n\1(t\d+) = \(int\)\(([^;\n]*)\);\n\1if \(\(unsigned int\)\([^\n]*\) > "
        r"\(unsigned int\)0\) \{\n(?P<d>(?:\1    float v_l\d+;\n)*)(?P<r>(?:\1    \w+ = v_l\d+;\n){2,4})\1    do \{\n\1        if \(\2 != \(int\)0\) \{\n"
        r"(?P<w>(?:\1            \*\((?:volatile )?float\*\)\(\(char\*\)\(\2\)[^\n]* = \w+;\n)+)\1        \}\n"
        r"\1        \4 = \(int\)\(\4 - \(int\)1\);\n\1        \2 = \(int\)\(\2 \+ \(int\)(?P<sz>\d+)\);\n"
        r"\1    \} while \(\(unsigned int\)\(\4\) > \(unsigned int\)0\);\n\1\}\n", text)
    if not m:
        return None
    n = int(m.group("sz")) // 4
    if n != m.group("r").count("\n") or n != m.group("w").count("\n"):
        return None
    i, name, ms = m.group(1), "U%d_%08x" % (n, va), ["m%d" % k for k in range(n)]
    x = text[:m.start()] + (
        "%(i)s{\n%(i)s    %(n)s uv0;\n%(i)s    %(n)s* up0 = (%(n)s*)(%(p)s);\n%(i)s    for (unsigned int un0 = (unsigned int)(%(c)s); un0 > 0; "
        "--un0, ++up0)\n%(i)s        new ((void*)up0) %(n)s(uv0);\n%(i)s}\n" % {
            "i": i, "n": name, "p": m.group(3), "c": m.group(5)}) + text[m.end():]
    for q in re.findall(r"(?m)^    int& (\w+) = \w+;$|; int& (\w+) = \w+;$", x):       # (a reference kept for the old loop)
        pass
    for r_, t_ in re.findall(r"int& (\w+_r) = (\w+);", x):
        x = re.sub(r"\b%s\b" % r_, t_, x.replace(" int& %s = %s;" % (r_, t_), ""))
    h = re.search(r"(?m)^[^\n;]*\bFUN_%08x\([^;\n]*\)\n\{" % va, x)
    return x[:h.start()] + (
        "inline void* operator new(unsigned int, void* p) { return p; }\n" if "operator new(unsigned int, void* p)" not in x else "") + \
        "struct %s { float %s; __forceinline %s() {} __forceinline %s(const %s& o) : %s {} };\n\n" % (
            name, ", ".join(ms), name, name, name, ", ".join("%s(o.%s)" % (q, q) for q in ms)) + x[h.start():]


def itval(text, va, ins=None):
    """A parameter stepped in its own stack slot (`mov eax, [a8]; add eax, K; mov [a8], eax; cmp eax, [a12]`): an
    iterator passed by value, a class with a copy constructor, and so is the end it is compared with (00eaf310)."""
    h = re.search(r"(?m)^([^\n;]*\bFUN_%08x\()([^;\n]*)(\)\n\{)" % va, text)
    if not h:
        return None
    ps = re.findall(r"\bint (a\d+)", h.group(2))
    b = text[h.end():]
    its = [p for p in ps if re.search(r"(?m)^ +%s = \(int\)\(%s [-+] \(int\)\d+\);$" % (p, p), b) and not re.search(r"&\(?%s\b" % p, b)]
    ends = [p for p in ps for q in its if p != q and re.search(
        r"\b%s != (?:\(int\)\(%s\)|%s\b)" % (q, p, p), b) and not re.search(r"(?m)^ +%s = |&\(?%s\b" % (p, p), b)]
    if not its or not ends:
        return None
    sig = h.group(2)
    for p in set(its + ends):
        sig = re.sub(r"\bint %s\b" % p, "il2c_it %s" % p, sig)
        b = re.sub(r"\b%s\b" % p, p + ".p", b)
    return text[:h.start()] + "struct il2c_it { int p; __forceinline il2c_it(const il2c_it& o) : p(o.p) {} };\n" + \
        h.group(1) + sig + h.group(3) + b


def fsink(text, va, ins=None):
    """`t = *(float*)(a + 4); a += 12; *(float*)(b + 4) = t;` written in one statement: cl copies it through the x87
    stack (fld, fstp) as the original does, not through an xmm register (01078000)."""
    import il2c_lift
    ls, ch, k = text.split("\n"), False, 0
    while k < len(ls):
        m = re.match(r"^( +)(t\d+) = (\*\(float\*\)[^;]*);$", ls[k])
        if m and len(re.findall(r"\b%s\b" % m.group(2), text)) == 3:
            e = m.group(3)
            for j in range(k + 1, min(k + 5, len(ls))):
                if re.match(r"^%s\*\(float\*\)[^;]* = \(?%s\)?;$" % (m.group(1), m.group(2)), ls[j]):
                    ls[j] = re.sub(r"= \(?%s\)?;$" % m.group(2), lambda _m: "= %s;" % e, ls[j])
                    del ls[k]
                    ch = True
                    break
                if not re.match(r"^%st\d+ = |^%sa\d+ = " % (m.group(1), m.group(1)), ls[j]) or "->" in ls[j] or "FUN_" in ls[j]:
                    break
                e = il2c_lift._past_step(e, ls[j])
                if e is None:
                    break
        k += 1
    return "\n".join(ls) if ch else None


def vframe(text, va, ins=None):
    """Floats stored in the frame and read back as whole words into consecutive places (`movss [esp], xmm0; mov edx,
    [esp]; mov [eax], edx`): a structure built in a local and copied (0095f0f0)."""
    head, body = _od_body(text, va)
    if head is None:
        return None
    for m in list(re.finditer(r"(?m)^ +char\* (op\d+) = \(char\*\)\((\w+)\) \+ (\d+);\n", body)):      # `char* op = p + 36; *op = `
        if len(re.findall(r"\b%s\b" % m.group(1), body)) == 2:
            body = body.replace(m.group(0), "").replace("(%s)" % m.group(1), "((char*)(%s) + %s)" % (m.group(2), m.group(3)))
    V = r"\(*(?:\(int\)\(*)?(?:\*\(int\*\)&)?(v_l\d+)(?:\[(\d+)\])?\)*"
    for m in list(re.finditer(r"(?m)^ +(t\d+) = \(int\)(%s);\n" % V, body)):
        t = m.group(1)
        u = re.findall(r"(?m)^ +\*\(int\*\)\([^\n;=]*\) = \(int\)\(%s\);$" % t, body)
        if len(re.findall(r"(?<!int )\b%s\b" % t, body)) == 2 and len(u) == 1:
            body = body.replace(m.group(0), "", 1).replace(u[0], u[0].replace("(int)(%s);" % t, "(int)(%s);" % m.group(2)), 1)
    ls = body.split("\n")
    S = re.compile(r"^( +)\*\(int\*\)\((?:\(char\*\)\((\w+|\(int\)\(\w+\))\)(?: \+ (\d+))?)\) = \(int\)%s;$" % V)
    sts = []
    for k, l in enumerate(ls):
        m = S.match(l)
        if m:
            fo = -int(m.group(4)[3:]) + 4 * int(m.group(5) or 0)
            sts.append((k, m.group(1), m.group(2), int(m.group(3) or 0), fo, m.group(4), m.group(5)))
    groups, used = [], set()
    for a in range(len(sts)):
        if a in used:
            continue
        g = [a]
        for b in range(a + 1, min(a + 12, len(sts))):
            if b not in used and sts[b][2] == sts[a][2] and sts[b][1] == sts[a][1] and sts[b][3] - sts[b][4] == sts[a][3] - sts[a][4] and \
                    sts[b][4] not in [sts[x][4] for x in g] and sts[b][0] - sts[g[-1]][0] < 8:
                g.append(b)
        fo = sorted(sts[x][4] for x in g)
        if len(g) >= 2 and fo == list(range(fo[0], fo[0] + 4 * len(g), 4)):
            groups.append(g)
            used |= set(g)
    # the next word, stored in the frame and to the copy from one register (`mov [esp + 10], eax; mov [esi + 18], eax`)
    for g in groups:
        x = max((sts[q] for q in g), key=lambda q: q[4])
        if x[6] is None:
            continue
        nv, at, hit = int(x[6]) + 1, max(sts[q][0] for q in g), None
        for j in range(at + 1, min(at + 6, len(ls))):
            m = re.match(r"^ +\(?\*\((?:int|float)\*\)&%s\[%d\]\)? = (.*);$" % (x[5], nv), ls[j])
            if m:
                hit = (j, m.group(1))
            m = re.match(r"^ +\*\((?:int|float)\*\)\(\(char\*\)\(%s\) \+ %d\) = (.*);$" % (re.escape(x[2]), x[3] + 4), ls[j])
            if m and hit and m.group(1) == hit[1]:
                ls[j] = ls[j].split("*(", 1)[0] + "*(int*)(0) = 0;"
                sts.append((j, x[1], x[2], x[3] + 4, x[4] + 4, x[5], str(nv)))
                g.append(len(sts) - 1)
                for q in range(at, j):
                    if ls[q].strip() == "_ReadWriteBarrier();":
                        ls[q] = ""
                break
            if not m and not hit and "Barrier" not in ls[j] and ls[j].strip():
                break
    if not groups:
        return None
    if not any("*(int*)&" in ls[sts[x][0]] for g in groups for x in g):
        return None
    scal, kinds, gone = {}, set(), set()
    for n, g in enumerate(groups):
        g = sorted(g, key=lambda x: sts[x][4])
        vs, o0, fo0 = [sts[x] for x in g], sts[g[0]][3], sts[g[0]][4]
        z = len(g)
        kinds.add(z)
        at = max(x[0] for x in vs)
        if len({x[5] for x in vs}) == 1:
            src = "*(il2c_f%d*)&%s[%d]" % (z, vs[0][5], int(vs[0][6] or 0))
        else:
            if any(x[6] for x in vs):
                return None
            key = tuple(x[5] for x in vs)
            if any(key != k_ and set(key) & set(k_) for k_ in scal):
                return None
            src = "vs%d" % len(scal.setdefault(key, []))
            scal[key].append((at, src))
        gone |= {x[0] for x in vs} - {at}
        ls[at] = "%s*(il2c_f%d*)((char*)(%s) + %d) = %s;" % (vs[0][1], z, vs[0][2], o0, src)
    b = "\n".join(l for k, l in enumerate(ls) if k not in gone)
    al = re.search(r"(?m)^ *__declspec\(align\((\d+)\)\) int il2c_al = 0;\n", b)
    decl = "".join("struct %sil2c_f%d { float m[%d]; };\n" % ("__declspec(align(%s)) " % al.group(1) if al else "", z, z)
                   for z in sorted(kinds))
    if al:
        b = b.replace(al.group(0), "")
    if len(scal) > 1:
        return None
    for key, uses in scal.items():               # a structure of its own for each copy
        parts, rest = [], b
        for _at, name in uses:
            q = rest.index(" = %s;\n" % name) + len(" = %s;\n" % name)
            parts.append((name, rest[:q]))
            rest = rest[q:]
        if any(re.search(r"\b%s\b" % v, rest) for v in key):
            return None
        isint = {}
        for v in key:
            d = re.search(r"(?m)^ +(int|float|unsigned int) %s;\n" % v, parts[0][1])
            if not d:
                return None
            isint[v] = d.group(1) != "float"
            parts[0] = (parts[0][0], parts[0][1].replace(d.group(0), "", 1))
        b = "".join("    il2c_f%d %s;\n" % (len(key), name) for name, _t in parts)
        for name, t_ in parts:
            for q, v in enumerate(key):
                t_ = re.sub(r"\b%s\b" % v, "(*(int*)&%s.m[%d])" % (name, q) if isint[v] else "%s.m[%d]" % (name, q), t_)
            b += t_
        b += rest
    h = re.search(r"(?m)^[^\n;]*\bFUN_%08x\([^;{]*\)\n\{\n" % va, head)
    return head[:h.start()] + decl + head[h.start():] + b


def pnew(text, va, ins=None):
    """`p = v->end; v->end = p + N; [EH state] if (p) { .. }` is `new (v->end++) T(x)`: the constructor can throw, so
    cl keeps p in memory too (006a2940, 007e3d90)."""
    m = re.search(
        r"(?m)^( +)(t\d+) = \(int\)\((\w+) \+ \(int\)(\d+)\);\n(?:\1(v_l\d+) = \(int\)\(\3\);\n)?"
        r"\1\*\(int\*\)\((\(char\*\)[^;\n]*)\) = \(int\)\(\2\);\n(?:\1v_l\d+ = \(int\)\(\3\);\n)?"
        r"\1il2c_E e0_0;\n\1if \(\3 == \(int\)0\) \{\n +(break|return|goto \w+);\n\1\}\n"
        r"((?:\1[^\n]*\n)*?)\1\7;\n", text)
    if not m:
        return None
    ind, t2, p, n, _v, where, _out, body = m.groups()
    if "return" in body or "break" in body or "goto" in body or len(re.findall(r"\b%s\b" % t2, text)) != 3 or \
            not re.search(r"(?m)^ +%s = \(int\)\(\*\(int\*\)\(%s\)\);$" % (p, re.escape(where)), text):
        return None
    rest = text[:m.start()] + text[m.end():]
    used = sorted(set(re.findall(r"\b(?:t\d+|v_l\d+|a\d+|pa\d+|self)\b", body)) - {p})
    own = [x for x in used if x[0] in "tv" and not re.search(r"(?m)^ *(?! |int \w+;|float \w+;)[^\n]*\b%s\b" % x, rest)]
    ps = [x for x in used if x not in own]
    if any(re.search(r"(?m)^ *%s(?: [-+*/|&^]?=|\+\+)|&\(?%s\b" % (x, x), body) for x in ps + [p]):
        return None
    decl = lambda x: re.search(r"(?m)(?:^ *|[(,] *)((?:unsigned |signed )?(?:int|char|short|float|double)\*?) %s(?=[;,)])" % x, text)
    if not all(decl(x) for x in ps + own):
        return None
    cls = "P%s_%08x" % (n, va)
    inner = re.sub(r"\b%s\b" % p, "(int)(this)", body)
    src = ("inline void* operator new(unsigned int, void* p) { return p; }\n"
           "inline void operator delete(void*, void*) {}\n" if "operator new(unsigned int, void* p)" not in text else "")
    src += "struct %s { char c[%s]; __forceinline %s(%s) {\n%s%s    } };\n\n" % (
        cls, n, cls, ", ".join("%s %s" % (decl(x).group(1), x) for x in ps),
        "".join("    %s %s;\n" % (decl(x).group(1), x) for x in own), inner)
    out = text[:m.start()] + "%snew ((void*)(*(%s**)(%s))++) %s(%s);\n%s%s;\n" % (
        ind, cls, where, cls, ", ".join(ps), ind, m.group(7)) + text[m.end():]
    h = re.search(r"(?m)^[^\n;]*\bFUN_%08x\([^;\n]*\)\n\{" % va, out)
    return out[:h.start()] + src + out[h.start():]


def retmerge(text, va, ins=None):
    """Two endings alike but for one variable (`t7 = a != b; return t7;` and `t9 = c != b; return t9;`) are one return
    of a variable, which cl doubled behind its jump: `r = a` at the start, `r = c` where found (00ee78c0)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    ret = []                                             # (first line, last line, indent, what is returned)
    for k, l in enumerate(ls):
        m = re.match(r"^( +)return \(?(?:\(\w+\))?\(?(t\d+)\)?\)?;$", l)
        d = m and k and re.match(r"^ +%s = (.*);$" % m.group(2), ls[k - 1])
        m2 = not d and re.match(r"^( +)return (\(.*\bt\d+\b.*\));$", l)
        if d:
            ret.append((k - 1, k, m.group(1), _unwrap(d.group(1))))
        elif m2:
            ret.append((k, k, m2.group(1), _unwrap(m2.group(2))))
    if len(ret) != 2 or any("(*" in e or re.search(r"\w\(", re.sub(r"\((?:int|bool)\)\(", "(", e)) for *_x, e in ret):
        return None
    (j1, k1, i1, e1), (j2, k2, i2, e2) = ret
    v1, v2 = re.findall(r"\bt\d+\b", e1), re.findall(r"\bt\d+\b", e2)
    if len(v1) != len(v2) or re.sub(r"\bt\d+\b", "@", e1) != re.sub(r"\bt\d+\b", "@", e2) or len(i2) != 4:
        return None
    dif = [(a, b) for a, b in zip(v1, v2) if a != b]
    if len(dif) != 1:
        return None
    a, b = dif[0]
    loop = j1 - 1
    while loop >= 0 and len(ls[loop]) - len(ls[loop].lstrip()) > 4:
        loop -= 1
    if loop < 0 or not re.match(r"^    (?:while|for|do)\b", ls[loop]) or sum(1 for l in ls if re.match(r"^ +%s = " % a, l)) != 1:
        return None
    for k in range(k1, j2):                          # between the loop's end and the second return: only `b = x;`
        l = ls[k].strip()
        if k > k1 and l != "}" and not re.match(r"^%s = [^*]*;$" % b, l):
            return None
    out = ls[:j1] + ([""] if j1 != k1 else []) + [i1 + "break;"] + ls[k1 + 1:]
    # the loop's other way out (its condition) sets the variable: the condition moves into the body
    m = re.match(r"^    while \((.*)\) \{$", ls[loop])
    if not m:
        return None
    src = None
    for k in range(k1 + 1, j2):
        m2 = re.match(r"^    %s = (.*);$" % b, out[k])
        if m2:
            src = m2.group(1)
            out[k] = ""
    if not src:
        return None
    out[loop] = "    for (;;) {\n        if (!(%s)) {\n            %s = %s;\n            break;\n        }" % (m.group(1), a, src)
    out[j2], out[k2] = "", "    return (%s);" % re.sub(r"\b%s\b" % b, a, e2)
    return head + "\n".join(l for l in out if l) + tail


def basecast(text, va, ins=None):
    """`t = p + -4; u = t ? p : 0;` (`lea r, [p-4]; neg r; sbb r, r; and r, p`): a pointer converted to a base at 4,
    whose null test cl expands after it has found the common parts: static_cast of the derived pointer (0095fb60)."""
    need, used = {}, []

    def g(m):
        ind, t, x, k, u, a = m.groups()
        if _plain(x) != _plain(a) or len(re.findall(r"\b%s\b" % t, text)) != 3:
            return m.group(0)
        need[int(k)] = 1
        used.append(t)
        return "%s%s = (int)static_cast<il2c_bb%s*>((il2c_bd%s*)((int)(%s) + (int)(-%s)));\n" % (ind, u, k, k, _plain(x), k)
    new = re.sub(r"(?m)^( +)(t\d+) = \(int\)\((\(int\)\(\w+\)|\w+) \+ \(int\)\(-(\d+)\)\);\n"
                 r" +(t\d+) = \(int\)\(\(\(int\)\(\2\) != \(int\)\(\(int\)0\)\) \? \(int\)\((.*)\) : \(int\)\(\(int\)0\)\);\n", g, text)
    if new == text:
        return None
    for t in used:
        new = re.sub(r"(?m)^ +int %s;\n" % t, "", new)
    return _pre("".join("struct il2c_ba%d { char a[%d]; };\nstruct il2c_bb%d { int b; };\nstruct il2c_bd%d : il2c_ba%d, il2c_bb%d { };\n"
                        % ((k,) * 6) for k in need), new)


def _nomethod(text):
    """The two calls of an il2c_m1 method (made for calls on one `this`) written out, each with its own `this`."""
    m = re.search(r"struct (il2c_m1_\w+) \{\n    __forceinline int f\(\) \{\n        int (t\d+);\n((?:        .*\n)+?)        return \2;\n    \}\n\};\n", text)
    c = m and re.search(r"(?m)^( +)(\w+ = )\(\(%s\*\)\((.*)\)\)->f\(\);\n" % m.group(1), text)
    if not c or text.count(m.group(1)) != 2:
        return text
    body = m.group(3).replace("(int)this", c.group(3)).rstrip("\n").split("\n")
    if not re.match(r"^ +%s = " % m.group(2), body[-1]):
        return text
    body[-1] = c.group(2) + body[-1].split(" = ", 1)[1]
    return text.replace(c.group(0), "".join(c.group(1) + l.strip() + "\n" for l in body)).replace(m.group(0), "")


def ptrcmp(text, va, ins=None):
    """`lea eax, [b-K]; cmp [x], eax; ..; lea esi, [b-K]`, the same address made twice: a comparison of pointers and a
    pointer variable (cl finds the common part of two int sums, not of these): 00834990."""
    if not ins:
        return None
    ks = set()
    for m in re.finditer(r"lea (?:e..), \[(e..) ([+-]) (\w+)\]\n(?:(?!mov \1,|call)[^\n]*\n)*?lea e.., \[\1 \2 \3\]\n", ins):
        ks.add(int(m.group(3), 0) * (1 if m.group(2) == "+" else -1))
    new = text
    for k in ks:
        sumr = r"\(int\)\(\(int\)\((\w+)\) \+ \(int\)\(?%d\)?\)" % k
        m = re.search(r"(?m)^( +(t\d+) = )%s;$" % sumr, new)
        if not m:
            continue
        t, b = m.group(2), m.group(3)
        if len(re.findall(r"(?m)^ +%s = " % t, new)) != 1:
            continue
        ptr = "(char*)(%s) %s %d" % (b, "+" if k > 0 else "-", abs(k))
        x = re.sub(r"\(int\)(\*\(int\*\)\((?:[^()\n]|\([^()\n]*\)|\((?:[^()\n]|\([^()\n]*\))*\))*\)) (==|!=) \(?%s\)?(?=\))"
                   % sumr.replace(r"(\w+)", b), lambda q: "(char*)(%s) %s %s" % (q.group(1), q.group(2), ptr), new)
        if x == new:
            continue
        x = x.replace(m.group(0), m.group(1) + ptr + ";")
        x = re.sub(r"(?m)^( +)int %s;$" % t, r"\1char* %s;" % t, x)
        for c in re.findall(r"(?m)^ +(t\d+) = \(int\)\(%s\);\n" % t, x):       # a copy read once: the pointer itself
            if len(re.findall(r"\b%s\b" % c, x)) == 3:
                x = re.sub(r"(?m)^ +(?:int %s|%s = \(int\)\(%s\));\n" % (c, c, t), "", x)
                x = re.sub(r"\b%s\b" % c, t, x)
        x = re.sub(r"(= )%s;" % t, r"\1(int)(%s);" % t, x)
        x = _nomethod(x)
        for m in re.finditer(r"(?m)^ +(t\d+) = \(int\)(\(\(C_\w+\*\).*->FUN_\w+\(\));\n( +.*->FUN_\w+\(.*\b\1\b.*\);\n)", x):
            if len(re.findall(r"\b%s\b" % m.group(1), x)) == 3 and m.group(3).count("->") == 1:   # in its place as an argument
                x = x.replace(m.group(0), re.sub(r"\b%s\b" % m.group(1), lambda _m: m.group(2), m.group(3)))
                x = re.sub(r"(?m)^ +int %s;\n" % m.group(1), "", x)
                break
        new = x
    return new if new != text else None


def armend(text, va, ins=None):
    """`if (c) { A; r = K; return r; } B; r = K; return r;`: `if (c) { A } else { B } r = K; return r;`, where the
    original has the pop before `mov al, K` (the end was common and cl doubled it): 00dd1280."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    for k in range(len(ls) - 1, 0, -1):
        m = re.match(r"^( +)(return .*;)$", ls[k])
        if not m or k + 1 >= len(ls) or ls[k + 1].strip() != "}":
            continue
        ind, want = m.group(1), []
        val = lambda q: re.sub(r"\bt\d+\b", "@", (ls[q - 1].strip() if re.match(r"^ +t\d+ = (?:true|false|\(int\)\(\(int\)\(?-?\d+\)?\));$", ls[q - 1]) else "")
                               + ls[q].strip())
        e2 = None                                            # the return this arm's block runs to
        n = len(ind) - 4
        for q in range(k + 2, len(ls)):
            w = len(ls[q]) - len(ls[q].lstrip())
            if w < n or ls[q].startswith(" " * n + "}"):
                break
            if w == n and re.match(r"^ +return .*;$", ls[q]):
                e2 = q
                break
        if e2 is None or val(k) != val(e2) or not re.search(r"@|true|false|\d", val(k)):
            continue
        two = ls[e2 - 1].strip() and re.match(r"^ +t\d+ = (?:true|false|\(int\)\(\(int\)\(?-?\d+\)?\));$", ls[e2 - 1])
        s1, s2 = (k - 1 if two else k), (e2 - 1 if two else e2)
        if s2 <= k + 2:
            continue
        pad = " " * n
        out = ls[:s1] + [pad + "} else {"] + ["    " + l for l in ls[k + 2:s2]] + [pad + "}"] + ls[s2:]
        return head + "\n".join(out) + tail
    return None


def argin(text, va, ins=None):
    """A load or a call's result used once, as an argument of the next call, written in the argument list though a local
    is set in between (`n = 28; f(p->h, a8, &n)`), and `p->g(f(), 0)` whose vtable is read before f is called: 0094e650."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done, gone = False, set()
    for k, l in enumerate(ls):
        if not re.search(r"->\w+\(|\)\)\(\(|FUN_[0-9a-f]{8}\(", l) or not l.startswith("  ") or l.rstrip().endswith("{"):
            continue
        ind = len(l) - len(l.lstrip())
        for q in range(k - 1, max(k - 6, -1), -1):
            if len(ls[q]) - len(ls[q].lstrip()) != ind:
                break
            m = re.match(r"^ +(t\d+) = \(int\)(.*);$", ls[q])
            load = m and re.match(r"^\(\*\(int\*\)\(\(char\*\)\([^*]*\)(?: [+-] \d+)?\)\)$", m.group(2))
            call = m and re.match(r"^\(\(int \(__\w+\*\)\([^()]*\)\)\(\*\(int\*\)g_[0-9a-f]{8}\)\)\(\)$", m.group(2))
            if load or call:
                t = m.group(1)
                use = r"\(((?:unsigned )?int)\)\(%s\)" % t
                if len(re.findall(r"\b%s\b" % t, "\n".join(ls))) == 3 and len(re.findall(use, ls[k])) == 1 and \
                        (not call or q == k - 1) and not re.search(r"\(\(il2c_vc\d+\*\)\(.*\b%s\b.*\)\)->" % t, ls[k]):
                    ls[k] = re.sub(use, lambda x: "(%s)(%s)" % (x.group(1), _unwrap(m.group(2)) if load else "(int)" + m.group(2)), ls[k])
                    ls[q] = ""
                    gone.add(t)
                    done = True
                    break
            elif not re.match(r"^ +v_l\w+ = \(int\)\(\(int\)-?\(?-?\d+\)?\);$|^ +t\d+ = \(int\)\(\(int\)&v_\w+\);$|^$", ls[q]):
                break
    return head + "\n".join(_drop_decl(ls, gone)) + tail if done else None


def mirror(text, va, ins=None):
    """A value kept both in a temporary and in a local whose address a call gets (`t = t + 1; v = t;`, `t = v` after the
    call): one local, e.g. the `i` of `v.push_back(i)`, stored into the new element through a `__restrict` pointer (the
    original does not read it back after the store): 0071ec20."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    for v in sorted(set(re.findall(r"&(v_l\d+)\b", text))):
        body = "\n".join(ls)
        cp = [(k, m.group(1)) for k, l in enumerate(ls) for m in [re.match(r"^ +%s = \(int\)\((t\d+)\);$" % v, l)] if m]
        if len(cp) < 2 or len({t for _k, t in cp}) != 1 or len(re.findall(r"(?m)^ +%s = " % v, body)) != len(cp):
            continue
        t = cp[0][1]
        back = [k for k, l in enumerate(ls) if re.match(r"^ +%s = \(int\)\(%s\);$" % (t, v), l)]
        sets = [k for k, l in enumerate(ls) if re.match(r"^ +%s = " % t, l) and k not in back]
        if not back or len(sets) != len(cp) or not re.search(r"(?m)^    int %s;$" % v, body) or \
                len(re.findall(r"\b%s = " % t, body)) != len(sets) + len(back) or \
                any(not any(0 < k - q < 4 and len(ls[k]) - len(ls[k].lstrip()) == len(ls[q]) - len(ls[q].lstrip()) for k, _t in cp) for q in sets):
            continue
        drop = set(back) | {k for k, _t in cp}
        out = []
        for k, l in enumerate(ls):
            if k in drop or re.match(r"^    int %s;$" % t, l):
                continue
            l = re.sub(r"\b%s\b" % t, v, l)
            m = re.match(r"^( +)\*\(int\*\)\(\(char\*\)\((t\d+)\)\) = \(int\)\(%s\);$" % v, l)
            if m:
                l = "%s{\n%s    int* __restrict il2c_q = (int*)(%s);\n%s    *il2c_q = %s;\n%s}" % (m.group(1), m.group(1), m.group(2), m.group(1), v, m.group(1))
            out.append(l)
        return head + "\n".join(out) + tail
    return None


def retcond(text, va, ins=None):
    """`if (c) return 1; return 0;` next to another `return false` (`mov eax, 1; ret; xor eax, eax; ret` and elsewhere
    `xor al, al; ret`): a bool function with `return c;` (00ffdbb0)."""
    one = r"(?:t\d+ = \(int\)\(\(int\)1\);\n +return \(int\)\(t\d+\);|return true;|return \(int\)\(\(?\(int\)1\)?\);|t\d+ = true;\n +return (?:\(bool\)\()?t\d+\)?;)"
    zero = one.replace(r"\(int\)1\)", r"\(int\)0\)").replace("true", "false")
    new = re.sub(r"(?m)^( +)if \((.*)\) \{\n +%s\n\1\}\n\1%s\n" % (one, zero), lambda m: "%sreturn (%s);\n" % (m.group(1), m.group(2)), text)
    if new == text:
        return None
    new = re.sub(r"(?m)^( +)(t\d+) = \(unsigned char\)\(\(int\)([01])\);\n +return (?:\(\w+\))?\(?\2\)?;",
                 lambda m: "%sreturn %s;" % (m.group(1), "true" if m.group(3) == "1" else "false"), new)
    return re.sub(r'(?m)^(extern "C" )int (__\w+ FUN_%08x\()' % va, r"\1bool \2", new)


def boolmerge(text, va, ins=None):
    """`do { if (P) { ..; if (E) { A; break; } } B; } while (0);` where the original sets a byte and tests it (`sete al;
    test al, al; je`): an inlined bool function that has `return false` too: `r = P ? (.., E) : false; if (r) A else B`
    (00c26310)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    for k, l in enumerate(ls):
        m = re.match(r"^( +)do \{$", l)
        e = m and _block(ls, k)
        if not e or ls[e].strip() != "} while (0);" or k + 1 >= e or not re.match(r"^ +if \(.*\) \{$", ls[k + 1]):
            continue
        ind = m.group(1)
        f = _block(ls, k + 1)
        if ls[f].strip() != "}":
            continue
        q = [j for j in range(k + 2, f) if re.match(r"^%s        if \(\(\(unsigned char\)(\(.*\))\) != \(unsigned char\)0\) \{$" % ind, ls[j])]
        if len(q) != 1 or _block(ls, q[0]) != f - 1 or ls[f - 2].strip() != "break;" or any(re.search(r"\b(?:break|continue|return)\b", x) for x in ls[k + 2:q[0]] + ls[f + 1:e]):
            continue
        c = re.match(r"^ +if \(\(\(unsigned char\)(\(.*\))\) != \(unsigned char\)0\) \{$", ls[q[0]]).group(1)
        cut = lambda xs, n: [x[n:] if x.startswith(" " * n) else x for x in xs]
        out = ls[:k] + cut(ls[k + 1:q[0]], 4) + [ind + "    il2c_b = %s;" % c, ind + "} else {", ind + "    il2c_b = false;", ind + "}",
                                                  ind + "if (il2c_b) {"] + cut(ls[q[0] + 1:f - 2], 8) + [ind + "} else {"] + ls[f + 1:e] + [ind + "}"] + ls[e + 1:]
        return head + "    bool il2c_b;\n" + "\n".join(out) + tail
    return None


def retshort(text, va, ins=None):
    """`call edi; mov ecx, 0x8000; test cx, ax`: an import that returns a short (GetKeyState(k) & 0x8000): 00847f90."""
    x = re.sub(r"(?m)^(.*__declspec\(dllimport\).*?)\bint (__\w+ il2c_i_[0-9a-f]{8}\()", r"\1short \2", text)
    return re.sub(r"\(\(int (\(__stdcall\*\)\([^()\n]*\))\)\(t\d+\)\)\(", lambda m: m.group(0).replace("((int ", "((short ", 1), x)


def swret(text, va, ins=None):
    """`b = false; switch (k) { default: return b; case 1: case 2: return true; }` (`xor bl, bl; ..; mov al, bl`): the
    result variable set in the case and returned after the switch (00f25490)."""
    m = re.search(r"(?m)^    (t\d+) = (false|true);\n((?:    .*\n)*?)    switch \((.*)\) \{\n      default:\n        (t\d+) = \1;\n"
                  r"        return (?:\(bool\)\()?\5\)?;\n((?:      case -?\d+:\n)+)        (t\d+) = (true|false);\n        return (?:\(bool\)\()?\7\)?;\n    \}\n\}", text)
    if not m:
        return None
    b, v0, mid, k, t2, cases, t3, v1 = m.groups()
    return re.sub(r"(?m)^    bool (?:%s|%s);\n" % (t2, t3), "", text[:m.start()]) + "    %s = %s;\n%s    switch (%s) {\n%s        %s = %s;\n    }\n    return %s;\n}" % (
        b, v0, mid, k, cases, b, v1, b) + text[m.end():]


# (name, what the original must have, the rule, whether it joins the version with all of them)
RULES = [
    ("fsel", _has(r"movss \[esp[^\]\n]*\], xmm\d\nfld \[esp[^\n]*\n(?:[^\n]*\n){0,3}ret"), fsel, True),
    ("sw1", _has(r"sub e\w\w, \w+\n(?:(?:push|mov|pop) [^\n]*\n){0,4}jn?e "), sw1, True),
    ("condk", _has(r"set\w+ (\w)l\n(?:[^\n]*\n)?(?:[^\n]*\n)?lea e\w\w, \[e\1x[^\]\n]* [+-] \w+\]"), condk, True),
    ("fpair", _has(r"\[(e\w\w)(?: \+ \w+)?\], xmm\d\nmovss \[\1 \+"), fpair, False),
    ("base", lambda a: bool(_base_adj(a.split("\n"))), base, True),
    ("self", _has(r"\ncmov"), self_, True),
    ("self2", _has(r"\ncmov"), lambda t, v, a=None: self_(t, v, a, True), False),
    ("log2", _has(r"sar (e\w\w), 1\ninc e\w\w\ntest \1, \1\njne"), log2, True),
    ("umax", lambda a: bool(re.search(r"(?m)^(?:or e\w\w, 0xffffffff|mov e\w\w, 0xffffffff)$", a) and re.search(r"(?m)^cmp .*, -1$|, 0xffffffff$", a)), umax, True),
    ("fill", _has(r"dec ecx\n(?:[^\n]*\n)?shr ecx, 2\n(?:[^\n]*\n)?inc ecx\n(?:[^\n]*\n){0,2}rep stosd"), fill, True),
    ("fless", _has(r"\ncomiss "), fless, True),
    ("ufdiv", _has(r"fild [^\n]*\n(?:[^\n]*\n){0,3}jge [^\n]*\nfadd \[0x"), ufdiv, True),
    ("keepjump", _jump_over_mov, keepjump, True),
    ("keepjumps", _jump_over_mov, keepjump_s, False),
    ("one64", _has(r"\nrdtsc"), one64, True),
    ("sub", lambda a: _known(a.split("\n")), sub, False),
    ("onevar", lambda a: len(re.findall(r"(?m)^ret", a)) > 1 or bool(re.search(r"(?m)^mov (?:al|eax), \w+\n(?:pop|add|ret)", a)),
     onevar, False),
    ("onevar2", lambda a: len(re.findall(r"(?m)^ret", a)) > 1 or bool(re.search(r"(?m)^mov (?:al|eax), \w+\n(?:pop|add|ret)", a)),
     lambda t, v, a=None: onevar(t, v, a, 1), False),
    ("gap", _has(r"(?m)^lea e\w\w, \[e[sb]p"), gap, True),
    ("carry", _has(r"mov(?:zx)? (\w+), (?:byte |word )?\[e\w\w[^\]\n]*\]\n(?:[^\n]*\n){0,5}test \1, \1\njne"), carry, True),
    ("pslot", _has(r"lea (e\w\w), \[(?:esp|ebp)[^\n]*\]\n(?:[^\n]*\n){0,3}?push \1\n"), pslot, True),
    ("fswap", _has(r"u?comiss |fcomi|fcomp"), fswap, True),
    ("resv", _has(r"xor (e\w\w|[a-d]l), \1\n(?:[^\n]*\n)*?ret"), resv, False),
    ("hole", lambda a: bool(_LF[0]) and bool(_holes(_LF[0])[2]), hole, False),
    ("hole1", lambda a: bool(_LF[0]) and bool(_holes(_LF[0])[2]), lambda t, v, a=None: hole(t, v, a, 1), False),
    ("hole2", lambda a: bool(_LF[0]) and bool(_holes(_LF[0])[2]), lambda t, v, a=None: hole(t, v, a, 2), False),
    ("hole3", lambda a: bool(_LF[0]) and bool(_holes(_LF[0])[2]), lambda t, v, a=None: hole(t, v, a, 3), False),
    ("zarg", _has(r"xor (e\w\w), \1\npush \1\n(?:lea|mov) ecx, [^\n]*\ncall "), zarg, True),
    ("fbar", _has(r"movss (xmm\d), \[[^\]\n]*\]\n(?:mov e[^\n]*\n)?movss \[[^\n]*\], \1\n(?![^\n]*\1)"), fbar, True),
    ("sumsqd", _has(r"mulss(?:[^\n]*\n){1,6}?mulss(?:[^\n]*\n){1,6}?mulss|fmul(?:[^\n]*\n){1,5}?fmul(?:[^\n]*\n){1,5}?fmul"), sumsqd, False),
    ("sumsqu", _has(r"mulss(?:[^\n]*\n){1,6}?mulss(?:[^\n]*\n){1,6}?mulss|fmul(?:[^\n]*\n){1,5}?fmul(?:[^\n]*\n){1,5}?fmul"), sumsqu, False),
    ("sumsq", _has(r"fmul st\(0\), st\(0\)|mulss"), sumsq, True),
    ("hwswap", _has(r"mov word \[[^\]\n]*\], [^\n]*\n(?:[^\n]*\n){0,6}?mov word \["), hwswap, True),
    ("webs", _has(r"\[e[sb]p"), webs, True),
    ("preinc", _has(r"mov (e..), \[(e..) \+ (\w+)\]\nadd \2, \3\n"), preinc, True),
    ("dqinc", _has(r"mov (e..), \[(e..) \+ 4\]\nadd \2, 4\nlea e.., \[\1 \+ \w+\]"), dqinc, True),
    ("ptrsel", _has(r"lea e.., \[(?:[^\n]*\n)*?j\w+ \S+\nlea e.., \[|lea e.., \[(?:[^\n]*\n)*?j\w+ \S+\nmov (e..), [^\n]*\n(?:mov|fld|movss)[^\n]*\[\1\]"), ptrsel, True),
    ("fillw", _has(r"rep stosd [^\n]*\nadc ecx, ecx\nrep stosw"), fillw, True),
    ("zstruct", _has(r"xor (e..), \1\n(?:[^\n]*\n)?xor (e..), \2\n(?:[^\n]*\n)?xor (e..), \3\n(?:[^\n]*\n){0,30}?mov \[[^\n]*\], \1\n"), zstruct, True),
    ("vfill", _has(r"movss xmm\d, \[esp[^\n]*\n(?:[^\n]*\n){0,3}?test (e..), \1\nje \S+\nmovss \[\1"), vfill, True),
    ("itval", _has(r"mov (e..), \[esp \+ (\w+)\]\n(?:[^\n]*\n)?add \1, \w+\n(?:[^\n]*\n)?mov \[esp \+ \2\], \1\n"), itval, True),
    ("fsink", _has(r"fld \[e[a-ds]?[^\n]*\n(?:[^\n]*\n){0,2}?fstp \[e"), fsink, True),
    ("vframe", _has(r"(?:movss|fstp) \[e[sb]p(?: [+-] (\w+))?\](?:, xmm\d)?\n(?:[^\n]*\n){0,6}?mov e.., \[e[sb]p(?: [+-] \1)?\]"), vframe, True),
    ("pnew", _has(r"mov \[esp(?: \+ \w+)?\], (e..)\n(?:(?:mov|lea|add)[^\n]*\n){0,3}mov \[esp(?: \+ \w+)?\], (?:0|e..)\n"
                  r"(?:(?:mov|lea|add)[^\n]*\n)?test \1, \1\nje"), pnew, True),
    ("retmerge", _has(r"((?:(?!pop|ret|add esp)[^\n]*\n){3,}(?:(?:pop|add esp)[^\n]*\n)*ret[^\n]*\n)(?:[^\n]*\n)*?\1"), retmerge, True),
    ("basecast", _has(r"neg (e..)\nsbb \1, \1\nand \1, e"), basecast, True),
    ("ptrcmp", _has(r"lea (?:e..), (\[(e..) [+-] \w+\])\n(?:(?!mov \2,|call)[^\n]*\n)*?lea e.., \1\n"), ptrcmp, True),
    ("armend", _has(r"pop e..\nmov (?:al|eax), \w+\n(?:add esp[^\n]*\n)?ret"), armend, True),
    ("boolmerge", _has(r"set\w+ (\w)l\ntest \1l, \1l\nj"), boolmerge, True),
    ("swret", _has(r"xor ([bcd])l, \1l\n(?:[^\n]*\n)*?mov al, \1l\n"), swret, True),
    ("mirror", _has(r"\ninc (e..)\ncmp \1, [^\n]*\nmov \[e[sb]p[^\n]*\], \1\n|\nmov \[e[sb]p[^\n]*\], (e..)\n(?:(?!call)[^\n]*\n)*lea e.., \[e[sb]p"), mirror, True),
    ("retcond", lambda a: len(re.findall(r"(?m)^(?:mov eax, 1|xor eax, eax)\n(?:(?:pop|add esp)[^\n]*\n)*ret", a)) > 1
     and bool(re.search(r"(?m)^(?:xor al, al|mov al, 1)\n(?:(?:pop|add esp)[^\n]*\n)*ret", a)), retcond, True),
    ("argin", _has(r"lea (e..), \[esp[^\n]*\]\n(?:(?:mov e|push|lea)[^\n]*\n){0,4}?push \1\n(?:(?:mov e|push|lea)[^\n]*\n){0,4}mov \[esp[^\n]*\], (?:0x)?[0-9a-f]+\ncall"
                   r"|mov (edi|esi|ebx|ebp), \[(e..)(?: [+-] \w+)?\]\n(?:[^\n]*\n){0,8}?call [^\n]*\n(?:(?:push|add)[^\n]*\n){1,3}mov e.., \[\2 \+ \w+\]\nmov ecx, \3\n"), argin, True),
    ("wcopy", _has(r"mov \[e\w\w(?: \+ \w+)?\], e|fstp \[e|movss \[e"), wcopy, True),
    ("imp", _has(r"mov (e\w\w), \[0x\w{6,}\]\n(?:[^\n]*\n)*?call \1\n(?:[^\n]*\n)*?call \1\n"), imp, True),
    ("retshort", _has(r"call e[^\n]*\n(?:mov e.x, (?:0x)?\w+\n)?test [bcd]x, ax\n"), retshort, True),
    ("boolarg", _has(r"sete (\w)l\n(?:[^\n]*\n)*?push e\1x"), boolarg, True),
    ("restr", lambda a: bool(_leas(a)), restr, True),
    ("predec", _has(r"(?:fstp \[(e\w\w) - (\w+)\]|mov \[(e\w\w) - (\w+)\], e\w\w)\n(?:[^\n]*\n){0,2}sub (?:\1, \2|\3, \4)\n"), predec, True),
    ("fint", _has(r"\nfi(?:div|mul|add|sub)r? "), fint, True),
    ("ones64", _has(r"and (e\w\w), e\w\w\n(?:[^\n]*\n)?cmp \1, -1"), ones64, True),
]


def asm(lf):
    """The original's instructions, one a line; a jump over the next instruction only as `+2`."""
    out, ins = [], lf.ins
    for k, i in enumerate(ins):
        o = i.op_str.replace(" ptr", "").replace("dword ", "")
        if i.mnemonic.startswith("j") and k + 2 < len(ins) and o == hex(ins[k + 2].address):
            o = "+2"
        out.append((i.mnemonic + " " + o).strip())
    return "\n".join(out) + "\n"


def variants(vs, va, lf, have, a=None):
    """New (name, text) versions: each rule whose instructions the original has, on the different readings."""
    _LF[0] = lf
    off = set(os.environ.get("L2C_STRUCTFIX2_OFF", "").split(","))
    a = a or asm(lf)
    rs = [r for r in RULES if r[0] not in off and r[1]("\n" + a)]
    if not rs:
        return []
    out, hit = [], {}
    # the plain readings first, then one of each kind
    order = sorted(range(len(vs)), key=lambda k: (vs[k][0].count("+") + (2 if "fpgroup" in vs[k][0] else 0), k))
    for k in order[:int(os.environ.get("L2C_STRUCTFIX2_N", "200"))]:
        n, t = vs[k]
        if "goto " in t:
            continue
        every, tags = t, []
        for tag, _g, fn, joins in rs:
            if hit.get(tag, 0) >= (4 if tag.startswith("onevar") else 6 if tag.startswith("hole") else 12):
                continue
            try:
                x = fn(t, va, a)
            except Exception:
                x = None
            if not x or x == t:
                continue
            if x not in have:
                have.add(x)
                hit[tag] = hit.get(tag, 0) + 1
                out.append((n + "+" + tag, x))
            if joins:
                try:
                    y = fn(every, va, a) if tags else x
                except Exception:
                    y = None
                if y and y != every:
                    every = y
                    tags.append(tag)
        if len(tags) > 1 and every not in have:
            have.add(every)
            out.append((n + "+s2", every))
        if tags and len(tags) < len(rs) and hit.get("s2v", 0) < 4:   # the rules together, then one result variable
            for tag, _g, fn, _j in rs:
                if tag.startswith("onevar"):
                    try:
                        x = fn(every, va, a)
                    except Exception:
                        continue
                    if x and x not in have:
                        have.add(x)
                        hit["s2v"] = hit.get("s2v", 0) + 1
                        out.append((n + "+s2" + tag, x))
    return out


def settle(vs, va, lf):
    """What the original's instructions leave no doubt about, in every version: a 16-bit return type."""
    if re.search(r"\nmov ax, word \[[^\n]*\]\n(?:(?:pop|add|mov \[)[^\n]*\n)*ret", "\n" + asm(lf)):
        return [(n, rushort(t, va) or t) for n, t in vs]
    return vs


# ---- /Od: cl translates each statement by itself, so the instructions show the statement's own form ------------

def _od_body(text, va):
    m = re.search(r"(?m)^[^\n;]*\bFUN_%08x\([^;{]*\)\n\{\n" % va, text)
    return (text[:m.end()], text[m.end():]) if m else (None, None)


def od_boolvar(text, va, a=None):
    """`return b;` of a bool variable (`mov al, [b]`): the variable read as the bool it is, not a conversion."""
    out = re.sub(r"return \(bool\)\(\(unsigned char\)((?:fb\.)?v_l\w+)\);", r"return *(bool*)&\1;", text)
    return out


def od_andret(text, va, a=None):
    """Nested ifs with `return true` inside and `return false` at the end, whose result goes through a 4-byte
    temporary (`mov [t], 1; jmp; mov [t], 0; mov al, byte [t]`): `return a && b && c;`."""
    head, body = _od_body(text, va)
    if head is None:
        return None
    ls = body.split("\n")
    k = 0
    while k < len(ls) and (re.match(r"^    (?!return\b)[\w ]+?\*? ?\w+(?:\[\d+\])?;$", ls[k]) or not ls[k].strip()):
        k += 1
    decls, rest = ls[:k], ls[k:]
    terms, ind = [], "    "
    pend, ntail = [], 0
    # t = C ? 1 : 0 written as an if
    src = "\n".join(rest)
    src = re.sub(r"( +)if \((.*)\) \{\n +(t\d+) = 1;\n +\} else \{\n +\3 = 0;\n +\}\n +if \(\(int\)\(unsigned char\)\3 != 0\) \{\n",
                 lambda m: "%sif (%s) {\n" % (m.group(1), m.group(2)), src)
    rest = src.split("\n")
    i = 0
    while i < len(rest):
        l = rest[i].strip()
        m = re.match(r"^if \((.*)\) \{$", l)
        if m:
            c = "(%s)" % m.group(1)
            terms.append("(%s, %s)" % (", ".join(pend), c) if pend else c)
            pend, ntail, i = [], ntail + 1, i + 1
            continue
        if re.match(r"^return (?:\((?:bool|unsigned char|int)\))*\(?1\)?;$", l):
            break
        m = re.match(r"^((?:fb\.)?[vt]_?l?\w+ = .*);$", l)
        if not m:
            return None
        pend.append("(" + m.group(1) + ")")
        i += 1
    tail = [x.strip() for x in rest[i + 1:] if x.strip()]
    if pend or len(terms) < 2 or tail[:ntail] != ["}"] * ntail or len(tail) != ntail + 2 or tail[-1] != "}" or \
            not re.match(r"^return (?:\((?:bool|unsigned char|int)\))*\(?0\)?;$", tail[ntail]):
        return None
    decls = [x for x in decls if not (re.match(r"^    int (t\d+);$", x) and re.match(r"^    int (t\d+);$", x).group(1) not in src)]
    return head + "\n".join(decls + ["    return " + " && ".join(terms) + ";", "}"]) + "\n"


def od_orret(text, va, a=None):
    """The same for `return !a || b;`: ifs around `return false`, then `return true`."""
    head, body = _od_body(text, va)
    m = body and re.search(r"(?m)^    if \((t\d+|[^\n]*)\) \{\n((?:        (?:fb\.)?v_l\w+ = [^\n]*;\n)*)        if \(([^\n]*)\) \{\n            return (?:\(\w[\w ]*\))*"
                           r"\(?0\)?;\n        \}\n    \}\n    return (?:\(\w[\w ]*\))*\(?1\)?;\n\}", body)
    if not m:
        return None
    pend = ", ".join("(" + x.strip()[:-1] + ")" for x in m.group(2).strip().split("\n") if x.strip())
    b = "!(%s)" % m.group(3)
    if re.match(r"^.* == 0$", m.group(3)) and " != " not in m.group(3) and "&&" not in m.group(3) and "||" not in m.group(3):
        b = m.group(3)[:-1 - 4] + " != 0"
    first = m.group(1)
    pre = body[:m.start()]
    x = re.search(r"(?m)^    %s = (.*);\n\Z" % re.escape(first), pre) if re.fullmatch(r"t\d+", first.split(" ")[0]) else None
    t = first.split(" ")[0]
    x = re.search(r"(?m)^    %s = (.*);\n\Z" % t, pre) if re.fullmatch(r"t\d+", t) else None
    if x and len(re.findall(r"\b%s\b" % t, body)) == 3:
        pre = re.sub(r"(?m)^    int %s;\n" % t, "", pre[:x.start()])
        first = first.replace(t, x.group(1), 1)
    c = re.match(r"^(.*) != 0$", first)
    neg = "%s == 0" % c.group(1) if c and "&&" not in first and "||" not in first else "!(%s)" % first
    return head + pre + "    return %s || %s;\n}" % (neg, "(%s, %s)" % (pend, b) if pend else b) + body[m.end():]


def od_newjoin(text, va, a=None):
    """`if (p) { ..; t = p; } else { t = 0; } v = t;`: the value of an inlined `new T`, `v = p ? (.., p) : 0;`."""
    def sub(m):
        if re.search(r"(?m)^ *(?:if|return|for|while|switch|goto)\b", m.group(3)):
            return m.group(0)
        st = [x.strip()[:-1] for x in m.group(3).strip().split("\n") if x.strip()]
        return "%s%s = %s != 0 ? (%s) : 0;\n" % (m.group(1), m.group(5), m.group(2), ", ".join(st + ["(int)" + m.group(2)]))
    out = re.sub(r"(?m)^( +)if \(((?:fb\.)?v_l\w+) != 0\) \{\n((?:\1    [^\n{}]*;\n)*)\1    (t\d+) = \2;\n\1\} else \{\n\1    \4 = 0;\n\1\}\n"
                 r"\1((?:fb\.)?v_l\w+) = \4;\n", sub, text)
    for t in set(re.findall(r"(?m)^    int (t\d+);$", out)):
        if len(re.findall(r"\b%s\b" % t, out)) == 1:
            out = re.sub(r"(?m)^    int %s;\n" % t, "", out)
    return out


def od_newret(text, va, a=None):
    """`return new T;` with T's constructor inlined: `return p ? (.., p) : 0;` through one more temporary."""
    m = re.search(r"(?m)^    if \(((?:fb\.)?v_l\w+) != 0\) \{\n((?:        [^\n{}]*;\n)+)        return \1;\n    \}\n +return 0;\n\}", text)
    if not m or re.search(r"\b(?:if|return|for|while)\b", m.group(2)):
        return None
    st = ", ".join(x.strip()[:-1] for x in m.group(2).strip().split("\n"))
    return text[:m.start()] + "    return %s != 0 ? (%s, (int)%s) : 0;\n}" % (m.group(1), st, m.group(1)) + text[m.end():]


def od_byval1(text, va, a=None):
    """The same in a frame with nothing else: the filler as the local of an inlined function (cl rounds a structure's
    room up to 8 bytes: 0042a8b0)."""
    t = od_byval(text, va, a)
    m = t and re.search(r"(?s)#pragma pack\(push, 1\)\nstruct (Fr0_\w+) \{\n    int dead0\[(\d+)\];\n\};\n#pragma pack\(pop\)\n(.*?)    \1 fb;\n", t)
    if not m:
        return None
    return t[:m.start()] + "inline void il2c_pad() { int s[%s]; }\n" % m.group(2) + m.group(3) + "    il2c_pad();\n" + t[m.end():]


def od_byval(text, va, a=None):
    """An object with a copy constructor passed by value takes one hidden 4-byte temporary for each argument: the
    filler of the frame is that much smaller."""
    n = max([len(re.findall(r"(?<=[ (])\*\((?:FUN_|\w+_)[0-9a-f]{8}\*\)", l)) for l in text.split("\n")] or [0])
    if not n or not re.search(r"struct FUN_[0-9a-f]{8} \{ int d\[\d+\]; FUN_[0-9a-f]{8}\(const ", text):
        return None
    ds = [m for m in re.finditer(r"(?m)^ +int (dead_?\w*)\[(\d+)\];$", text) if int(m.group(2)) > n]
    if not ds:
        ds1 = [m for m in re.finditer(r"(?m)^ +char (dead_?\w*)\[(\d+)\];$", text) if int(m.group(2)) > 4 * n]
        if not ds1:
            return None
        d, k = ds1[0], 4 * n
    else:
        d, k = ds[0], n
    new = d.group(0).replace("[%s]" % d.group(2), "[%d]" % (int(d.group(2)) - k))
    return text[:d.start()] + new + text[d.end():]


def od_bytecopy(text, va, a=None):
    """One byte copied with the source loaded before the destination's address (`mov ecx, [q]; mov dl, [ecx+k]; mov
    eax, [p]; mov [eax+k], dl`): the member of an implicit copy constructor, a structure copy of one byte."""
    out = re.sub(r"\*\(unsigned char\*\)(\(\(char\*\)[\w.]+ \+ \d+\)) = (?:\(unsigned char\))*\*\(unsigned char\*\)(\(\(char\*\)[\w.]+ \+ \d+\));",
                 r"*(il2c_B1*)\1 = *(il2c_B1*)\2;", text)
    return None if out == text else "struct il2c_B1 { unsigned char b; };\n" + out


def od_members(text, va, a=None):
    """`*(S4*)p = *(S4*)q` whose instructions load both pointers again for every word: member by member."""
    def sub(m):
        return "".join("%s*(int*)((char*)%s + %d) = *(int*)((char*)%s + %d);\n" % (m.group(1), m.group(3), 4 * k, m.group(4), 4 * k)
                       for k in range(int(m.group(2))))
    return re.sub(r"(?m)^( +)\*\(S(\d+)\*\)(\w+|\(int\)this) = \*\(S\2\*\)(\w+|\(int\)this);\n", sub, text)


def od_copyaddr(text, va, a=None):
    """`t = p + 32; *(S3*)q = *(S3*)t;` (or `t = f(); ..`): the address or the call in its place, no variable."""
    def sub(m):
        if len(re.findall(r"(?<![\w.])%s\b" % re.escape(m.group(2)), text)) != (2 if m.group(2).startswith("fb.") else 3):
            return m.group(0)
        gone.append(m.group(2))
        return "%s%s(%s);\n" % (m.group(1), m.group(4), m.group(3))
    gone = []
    out = re.sub(r"(?m)^( +)((?:fb\.)?[tv]_?l?\w+) = (.*);\n +(\*\(S\d+\*\)(?:\(int\)&)?[\w.]+ = \*\(S\d+\*\))\2;\n", sub, text)
    for x in gone:
        out = re.sub(r"(?m)^ +\w+ %s;\n" % re.escape(x.replace("fb.", "")), "", out, count=1)
    return out


def od_retbool(text, va, a=None):
    """A byte set in every arm and returned at the end whose arms set al (`mov al, 1; jmp end; ..; sbb eax, eax; neg
    eax; end:`): `return true; .. return x < y;` of a bool function."""
    m = re.search(r"(?m)^    return \(int\)(t\d+);\n\}", text)
    if not m:
        return None
    t = m.group(1)
    out = text[:m.start()] + "}" + text[m.end():]
    out = re.sub(r"(?m)^    unsigned char %s;\n" % t, "", out)
    out = re.sub(r"(?m)^( +)(?:%s|\*\(int\*\)&%s) = (?:\(unsigned char\))*(.*);$" % (t, t), r"\1return \2;", out)
    if re.search(r"\b%s\b" % t, out):
        return None
    while True:                                   # `if (a) return x; return y;`: an else would leave its own jump
        x = re.sub(r"(?ms)^( +)(if \([^\n]*\) \{\n +return [^\n]*;\n\1\}) else \{\n(.*?)^\1\}\n(?= *\})", r"\1\2\n\3", out)
        if x == out:
            break
        out = x
    out = re.sub(r"\breturn 1;", "return true;", re.sub(r"\breturn 0;", "return false;", out))
    return re.sub(r"(?m)\bint ((?:__\w+ )?(?:\w+::)?FUN_%08x\()" % va, r"bool \1", out)


def od_setmem(text, va, a=None):
    """A structure stored into a local object's member through its address (`lea ecx, [ebp-0x34]; mov edx, [eax]; mov
    [ecx], edx; ..`): an inlined member function's `v = x;`. With it, `add dx, 1` of a word is `++`."""
    used = set()

    def sub(m):
        used.add(m.group(2))
        return "%s((il2c_P%s*)%s)->set(*(%s*)%s);" % (m.group(1), m.group(2), m.group(3), m.group(2), m.group(4))
    out = re.sub(r"(?m)^( +)\*\((S\d+)\*\)\(int\)\(\(int\*\)(\(\(char\*\)&fb \+ \d+\))\) = \*\(\2\*\)(.*);$", sub, text)
    for u in sorted(used):
        out = re.sub(r"(?m)^(struct %s \{.*)$" % u, r"\1\nstruct il2c_P%s { %s v; __forceinline void set(const %s& x) { v = x; } };" % (u, u, u), out, count=1)
    return od_incw(out, va)


def od_incw(text, va, a=None):
    return re.sub(r"(?m)^( +)(\(\*\(\(unsigned short\*\)\(\(char\*\)&fb \+ \d+\)\)\)) = (?:\(unsigned short\))+\(\(unsigned short\)\2 \+ "
                  r"\(unsigned short\)1\);$", r"\1++\2;", text)


def _count(x, text):
    return len(re.findall(r"(?<![\w.])%s\b" % re.escape(x), text))


def od_structs(text, va, a=None):
    """A structure copied word by word through the address temporaries of one statement: `t = E; *(int*)t = a16; t[1] =
    a20; t[2] = a24;` is `*(S3*)(E) = *(S3*)&a16;`, `t = E; v[0] = t[0]; v[1] = t[1]; ..` is `*(S3*)&v = *(S3*)(E);`."""
    ns = set()

    def decl(n, t):
        return t if re.search(r"(?m)^struct S%d \{" % n, t) else "struct S%d { %s };\n" % (n, " ".join("int m%d;" % k for k in range(n))) + t
    ls, i, done = text.split("\n"), 0, False
    while i < len(ls):
        m = re.match(r"^( +)(t\d+) = (.*);$", ls[i])
        if not m:
            i += 1
            continue
        ind, t, e = m.groups()
        at = lambda k: r"\*\(int\*\)(?:\(char\*\)%s|\(\(char\*\)%s \+ 0\))" % (t, t) if not k else r"\*\(int\*\)\(\(char\*\)%s \+ %d\)" % (t, 4 * k)
        n, first = 0, None
        while i + 1 + n < len(ls):                         # t[k] = consecutive parameters
            m2 = re.match(r"^ +%s = a(\d+);$" % at(n), ls[i + 1 + n])
            if not m2 or (first is not None and int(m2.group(1)) != first + 4 * n):
                break
            first = int(m2.group(1)) if first is None else first
            n += 1
        if n >= 2 and _count(t, text) == n + 2:
            ls[i:i + 1 + n] = ["%s*(S%d*)(%s) = *(S%d*)&a%d;" % (ind, n, e, n, first)]
            ns.add(n)
            done = True
            continue
        n, first = 0, None
        while i + 1 + n < len(ls):                         # t[k] = consecutive globals
            m2 = re.match(r"^ +%s = (?:\(int\))*\*\(int\*\)g_([0-9a-f]{8});$" % at(n), ls[i + 1 + n])
            if not m2 or (first is not None and int(m2.group(1), 16) != first + 4 * n):
                break
            first = int(m2.group(1), 16) if first is None else first
            n += 1
        if n >= 2 and _count(t, text) == n + 2:
            ls[i:i + 1 + n] = ["%s*(S%d*)(%s) = *(S%d*)g_%08x;" % (ind, n, e, n, first)]
            ns.add(n)
            done = True
            continue
        n, v = 0, None
        while i + 1 + n < len(ls):                         # v[k] = t[k]
            m2 = re.match(r"^ +(?:\*\(int\*\)&)?((?:fb\.)?v_l\w+)\[%d\] = (?:\(int\))*%s;$" % (n, at(n)), ls[i + 1 + n])
            if not m2 or (v is not None and m2.group(1) != v):
                break
            v = m2.group(1)
            n += 1
        if n >= 2 and _count(t, text) == n + 2:
            ls[i:i + 1 + n] = ["%s*(S%d*)&%s = *(S%d*)(%s);" % (ind, n, v, n, e)]
            ns.add(n)
            done = True
            continue
        n, v = 0, None
        while i + 1 + n < len(ls):                         # fb.v_l20 = t[0]; fb.v_l16 = t[1]; ..
            m2 = re.match(r"^ +fb\.v_l(\d+) = (?:\(int\))*%s;$" % at(n), ls[i + 1 + n])
            if not m2 or (v is not None and int(m2.group(1)) != v - 4 * n):
                break
            v = int(m2.group(1)) if v is None else v
            n += 1
        if n >= 2 and _count(t, text) == n + 2:
            ls[i:i + 1 + n] = ["%s*(S%d*)&fb.v_l%d = *(S%d*)(%s);" % (ind, n, v, n, e)]
            ns.add(n)
            done = True
            continue
        # `t1 = A; t2 = B; *(S*)t2 = *(S*)t1;`
        m2 = re.match(r"^ +(t\d+) = (.*);$", ls[i + 1]) if i + 2 < len(ls) else None
        m3 = m2 and re.match(r"^ +\*\((S\d+)\*\)%s = \*\(\1\*\)%s;$" % (m2.group(1), t), ls[i + 2])
        if m3 and _count(t, text) == 3 and _count(m2.group(1), text) == 3:
            ls[i:i + 3] = ["%s*(%s*)(%s) = *(%s*)(%s);" % (ind, m3.group(1), m2.group(2), m3.group(1), e)]
            done = True
            continue
        m3 = re.match(r"^ +\*\((S\d+)\*\)%s = (.*);$" % t, ls[i + 1]) if i + 1 < len(ls) else None
        if m3 and _count(t, text) == 3:
            ls[i:i + 2] = ["%s*(%s*)(%s) = %s;" % (ind, m3.group(1), e, m3.group(2))]
            done = True
            continue
        i += 1
    if not done:
        return None
    out = "\n".join(ls)
    for t in set(re.findall(r"(?m)^    int (t\d+);$", out)):
        if _count(t, out) == 1:
            out = re.sub(r"(?m)^    int %s;\n" % t, "", out)
    for n in ns:
        out = decl(n, out)
    return out


def od_forstep(text, va, a=None):
    """`init; do { break; step; } while (0); while (c) { ..; step; }` (a jump over the step at the loop's head): the for
    statement it is."""
    m = re.search(r"(?m)^( +)([^\n]*);\n\1do \{\n\1    break;\n\1    ([^\n]*);\n\1\} while \(0\);\n\1while \((.*)\) \{\n((?:\1    [^\n]*\n)*?)\1    \3;\n\1\}\n", text)
    if not m or re.search(r"(?m)^ *continue;", m.group(5)):
        return None
    ind, c, body = m.group(1), m.group(4), m.group(5)
    return text[:m.start()] + "%sfor (%s; %s; %s) {\n%s%s}\n" % (ind, m.group(2), c, m.group(3), body, ind) + text[m.end():]


def od_orif(text, va, a=None):
    """`if (a != 9) { if (a != 16) { return K; } } ..; return K;`: `if (a == 9 || a == 16) { ..; } return K;`."""
    m = re.search(r"(?m)^    if \((.*)\) \{\n        if \((.*)\) \{\n            return ([^\n]*);\n        \}\n    \}\n((?:[^\n]*\n)*?)    return \3;\n\}", text)
    if not m:
        return None
    ne = [re.match(r"^(.*) != (\w+)$", m.group(k)) for k in (1, 2)]
    if not all(ne) or any("&&" in x.group(0) or "||" in x.group(0) for x in ne):
        return None
    rest = re.sub(r"(?m)^    ", "        ", m.group(4))
    return text[:m.start()] + "    if (%s == %s || %s == %s) {\n%s    }\n    return %s;\n}" % (
        ne[0].group(1), ne[0].group(2), ne[1].group(1), ne[1].group(2), rest, m.group(3)) + text[m.end():]


def od_ternj(text, va, a=None):
    """`if (c) { x = ..; t = A; } else { t = B; } v = t;` with t below the named locals: `v = c ? (x = .., A) : B;`."""
    out = text
    for m in re.finditer(r"(?m)^( +)if \(([^\n]*)\) \{\n((?:\1    [^\n{}]*;\n)*)\1    (t\d+) = ([^\n]*);\n\1\} else \{\n\1    \4 = ([^\n]*);\n\1\}\n"
                         r"\1((?:fb\.)?v_l\w+) = (?:\(\w+\))*\4;\n", text):
        if _count(m.group(4), text) != 4 or re.search(r"(?m)^ *(?:if|return|for|while|switch|goto|else)\b", m.group(3)):
            continue
        st = [x.strip()[:-1] for x in m.group(3).strip().split("\n") if x.strip()]
        out = out.replace(m.group(0), "%s%s = (%s) ? %s : %s;\n" % (
            m.group(1), m.group(7), m.group(2), "(%s)" % ", ".join(st + [m.group(5)]) if st else m.group(5), m.group(6)), 1)
        out = re.sub(r"(?m)^    (?:int|float) %s;\n" % m.group(4), "", out)
    return out


def od_opassign(text, va, a=None):
    """`t = p + (i >> 5) * 4; *(int*)t = X | *(int*)t;`: `at(p, i >> 5) |= X;` with operator[] inlined, whose reference
    cl keeps in its own temporary (00483350)."""
    def sub(m):
        if _count(m.group(2), text) != 4:
            return m.group(0)
        gone.append(m.group(2))
        return "%sil2c_at(%s, %s) %s= %s;\n" % (m.group(1), m.group(3), m.group(4), m.group(6), m.group(5))
    gone = []
    out = re.sub(r"(?m)^( +)(t\d+) = (?:\(int\))*\(([\w.]+) \+ \(int\)\(\(int\)(.*) << 2\)\);\n +\*\(int\*\)\(char\*\)\2 = (?:\(int\))*"
                 r"\((.*) ([|&^]) \(int\)\*\(int\*\)\(char\*\)\2\);\n", sub, text)
    if not gone:
        return None
    for t in gone:
        out = re.sub(r"(?m)^    int %s;\n" % t, "", out)
    m = re.search(r"(?m)^(?:struct D_[0-9a-f]{8} \{|(?:extern \"C\" )?[^\n;]*\bFUN_%08x\([^\n;]*\)\n\{)" % va, out)
    return m and out[:m.start()] + "__forceinline int& il2c_at(int p, unsigned int i) { return ((int*)p)[i]; }\n" + out[m.start():]


def od_retarm(text, va, a=None):
    """`} else { ..; t = X; } return t;` after an arm that returns: `return X;` there."""
    m = re.search(r"(?m)^        (t\d+) = (.*);\n    \}\n    return (?:\(\w+\))?\1;\n\}", text)
    if not m or _count(m.group(1), text) != 3:
        return None
    return re.sub(r"(?m)^    \w+ %s;\n" % m.group(1), "", text[:m.start()]) + "        return %s;\n    }\n}" % m.group(2) + text[m.end():]


def od_table(text, va, a=None):
    """`*(int*)((a << 8) + (b << 6) + g + (c << 4) + d * 4)` of a global table: `g[a][b][c][d]` (00556440)."""
    def sub(m):
        idx, rows = re.findall(r"\(([\w.]+) << (\d+)\)", m.group(2)), []
        if re.sub(r"\([\w.]+ << \d+\)|\(int\)g_[0-9a-f]{8}| \+ ", "", m.group(2)) or len(idx) < 2:
            return m.group(0)
        g = re.search(r"g_[0-9a-f]{8}", m.group(2)).group(0)
        ks = [int(k) for _v, k in idx] + [2]
        if any(x <= y for x, y in zip(ks, ks[1:])):
            return m.group(0)
        dims = "".join("[%d]" % (1 << (x - y)) for x, y in zip(ks, ks[1:]))
        return "((int (*)%s)%s)%s[%s]" % (dims, g, "".join("[%s]" % v for v, _k in idx), m.group(3))
    return re.sub(r"(\*\(int\*\)\(\(char\*\)\(((?:[^()\n]|\([^()\n]*\))*)\) \+ ([\w.]+) \* 4\))", sub, text)


OD_RULES = [
    ("table", _has(r"lea e\w\w, \[e\w\w \+ e\w\w \+ 0x\w{5,}\]"), od_table),
    ("ternj", lambda a: True, od_ternj),
    ("opassign", lambda a: True, od_opassign),
    ("retarm", lambda a: True, od_retarm),
    ("structs", lambda a: True, od_structs),
    ("forstep", lambda a: True, od_forstep),
    ("orif", lambda a: True, od_orif),
    ("setmem", _has(r"lea (e\w\w), \[ebp [^\n]*\nmov (e\w\w), \[e\w\w\]\nmov \[\1\], \2\n"), od_setmem),
    ("incw", _has(r"mov (\w)x, word \[ebp [^\n]*\nadd \1x, 1\n"), od_incw),
    ("boolvar", _has(r"mov al, byte \[ebp - \w+\]\n(?:pop e\w\w\n)*(?:jmp |mov esp, ebp)"), od_boolvar),
    ("andret", _has(r"mov \[ebp - (\w+)\], 1\njmp [^\n]*\nmov \[ebp - \1\], 0\nmov al, byte \[ebp - \1\]"), od_andret),
    ("newjoin", _has(r"mov \[ebp - (\w+)\], e\w\w\njmp [^\n]*\nmov \[ebp - \1\], 0\nmov e\w\w, \[ebp - \1\]\nmov \[ebp"), od_newjoin),
    ("orret", _has(r"mov \[ebp - (\w+)\], 0\njmp [^\n]*\nmov \[ebp - \1\], 1\nmov al, byte \[ebp - \1\]"), od_orret),
    ("newret", _has(r"mov \[ebp - (\w+)\], 0\nmov eax, \[ebp - \1\]\n(?:pop e\w\w\n)*mov esp, ebp"), od_newret),
    ("byval", _has(r"sub esp, \w+\nmov ecx, esp\n"), od_byval),
    ("byval1", _has(r"sub esp, \w+\nmov ecx, esp\n"), od_byval1),
    ("bytecp", _has(r"mov (e\w\w), \[ebp [^\n]*\]\nmov (\w+), byte \[\1(?: \+ \w+)?\]\nmov (e\w\w), \[ebp [^\n]*\]\nmov byte \[\3(?: \+ \w+)?\], \2\n"), od_bytecopy),
    ("members", _has(r"mov (e\w\w), (\[ebp [^\n]*\])\nmov (e\w\w), (\[ebp [^\n]*\])\nmov e\w\w, \[\3\]\nmov \[\1\], e\w\w\nmov (e\w\w), \2\nmov (e\w\w), \4\nmov e\w\w, \[\6 \+ 4\]"), od_members),
    ("cpaddr", _has(r"(?:add e\w\w, \w+|(?:call|add esp,) [^\n]*)\n(?:(?:mov|lea) e\w\w, \[ebp[^\n]*\n)mov e\w\w, \[e\w\w\]\nmov \[e\w\w\], e"), od_copyaddr),
    ("retbool", _has(r"(?:mov al, 1|xor al, al)\njmp "), od_retbool),
]


def od_variants(vs, va, lf, have):
    """New (name, text) versions of an /Od function: every rule its instructions show, each alone and all together."""
    off = set(os.environ.get("L2C_STRUCTFIX2_OFF", "").split(","))
    a = asm(lf)
    rs = [r for r in OD_RULES if r[0] not in off and r[1]("\n" + a)]
    out = []
    for n, t in vs[:12] if rs else []:
        every, tags = t, []
        for tag, _g, fn in rs:
            try:
                x = fn(t, va, a)
                y = fn(every, va, a)
            except Exception:
                continue
            if x and x != t and x not in have:
                have.add(x)
                out.append((n + "+" + tag, x))
            if y and y != every:
                every = y
                tags.append(tag)
        if len(tags) > 1 and every not in have:
            have.add(every)
            out.append((n + "+od2", every))
    return out[:24]
