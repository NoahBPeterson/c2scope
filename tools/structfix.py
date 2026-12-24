"""structfix.py: the C++ structure behind machine-code shapes the lifter writes another way (il2c_lift.unit's last variants).

Each rule takes a unit's text and returns it rewritten, or None / the same text when it does not apply. Found by reading
the closest misses of the solved Spore functions against their real sources (2026-12-16); each comment names the function
the rule was read from. A rule keeps the meaning; the version is kept only where it compiles to the bytes.

  js8       `test dl, dl; js` is `x & 0x80`, not `(signed char)x < 0` (cl writes jl for that)          009dba90
  noret     _CxxThrowException does not return: values stay in eax/ecx/edx across the throwing arm      00838020
  unbias    a loop pointer c2 started K bytes off (`p = a + 8; .. [p - 8]`): the source's own pointer   007af670, 006df120
  result    `r = 0; if (..) return f(); return r;`: one result variable                                 00c4f460
  onetail   the same statements before two returns: written once, after the if (c2 makes the copies)     00a54fb0
  keepread  a loaded value named once and read again at each use (an inlined getter)                    00a6cd90, 007f3b70
  addrfirst `x = *(p - 8); q = p - 8;`: the address first, the load through it                           0094d550
  counted   a loop over a global array that ends at its address: an index from 0                        00c44f50
  whole64   the halves of a 64-bit result used side by side: the 64-bit value itself                     00d39670, 00e36e80
  built     a run of fields each set from its own constant temporary: a constructed object assigned      00b8c0f0
  flagged   `if (C) { r = true; f(); return r; } return false;`: r = C                                 00e36e80
  byval     parameters read from their stack slots in a loop: structures passed by value                 006df120, 005959a0
"""
import os
import textre as re

import callfold

DEF = re.compile(r"^(\s+)(t\d+) = (.+);$")
LOOP = re.compile(r"^\s*(?:do \{|while \(.*\) \{|for \(.*\) \{)$")


def _ind(s):
    return len(s) - len(s.lstrip())


def _fn(text, va):
    """(text before the body's first line, the body lines, the text from the closing brace on) of FUN_<va>."""
    m = re.search(r"(?m)^[^\n;]*\bFUN_%08x\(([^)]*)\)[^;{\n]*\n\{\n" % va, text)
    if not m:
        return None
    e = text.find("\n}", m.end() - 1)
    return None if e < 0 else (text[:m.end()], text[m.end():e].split("\n"), text[e:])


def _drop_decl(lines, names):
    out = []
    for l in lines:
        m = re.match(r"^\s+[\w ]+\*? ?(t\d+);$", l)
        if m and m.group(1) in names and not any(re.search(r"\b%s\b" % m.group(1), x) for x in lines if x is not l):
            continue
        out.append(l)
    return out


def _strip(e):
    """e without its casts and outer parentheses."""
    e = e.strip()
    while True:
        y = re.sub(r"^\((?:(?:unsigned |signed )?(?:int|char|short|bool)|__int64|void\*|char\*)\)", "", e).strip()
        if y.startswith("(") and callfold._close(y, 0) == len(y) - 1:
            y = y[1:-1].strip()
        if y == e:
            return e
        e = y


# ---- js8

def js8(text, va=0, img=None):
    out = []
    pat = re.compile(r"\(signed char\)(\(|t\d+)")
    for l in text.split("\n"):
        k = 0
        while True:
            m = pat.search(l, k)
            if not m:
                break
            k = m.end()
            if m.group(1) == "(":
                c = callfold._close(l, m.end() - 1)
                if c is None:
                    continue
                x, e = l[m.end() - 1:c + 1], c + 1
            else:
                x, e = m.group(1), m.end()
            q = re.match(r" (<|>=) \(signed char\)0\b", l[e:])
            if q:
                new = "((unsigned char)%s & (unsigned char)128) %s (unsigned char)0" % (x, "!=" if q.group(1) == "<" else "==")
                l = l[:m.start()] + new + l[e + q.end():]
                k = m.start() + len(new)
        out.append(l)
    return "\n".join(out)


# ---- noret

_NORET = {}


def _throws(img):
    """Import slots of the CRT's functions that never return."""
    k = id(img)
    if k not in _NORET:
        got = set()
        try:
            pe = img.pe
            if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                pe.parse_data_directories(directories=[1])
            for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for i in e.imports:
                    if i.name in (b"_CxxThrowException", b"abort", b"exit", b"_exit", b"ExitProcess", b"?terminate@@YAXXZ"):
                        got.add(i.address)
        except Exception:
            pass
        _NORET[k] = got
    return _NORET[k]


def noret(text, va=0, img=None):
    slots = _throws(img) if img is not None else ()
    if not slots:
        return None
    done = False
    for f in sorted(set(re.findall(r"\bFUN_([0-9a-f]{8})\(", text))):
        ins = img.insns(int(f, 16), 8)
        if not ins or ins[0].mnemonic != "jmp" or ins[0].bytes[:2] != b"\xff\x25" or \
                int.from_bytes(bytes(ins[0].bytes[2:6]), "little") not in slots:
            continue
        d = re.search(r"(?m)^(extern \"C\" )(?!__declspec\(noreturn\))(\w[\w ]*?) (__stdcall |__cdecl )?FUN_%s\(([^;]*)\);$" % f, text)
        if not d:
            continue
        text = text[:d.start()] + '%s__declspec(noreturn) void %sFUN_%s(%s);' % (d.group(1), d.group(3) or "", f, d.group(4)) + text[d.end():]
        text = re.sub(r"(?m)^(\s+)t\d+ = (?:\(\w[\w ]*\))*(FUN_%s\(.*;)$" % f, r"\1\2", text)
        done = True
    return text if done else None


# ---- unbias

def unbias(text, va, img=None):
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for t in dict.fromkeys(re.findall(r"(?m)^    int (t\d+);$", "\n".join(ls))):
        w = re.compile(r"\b%s\b" % t)
        at = [k for k, l in enumerate(ls) if w.search(l) and l != "    int %s;" % t]
        defs = [k for k in at if re.match(r"^\s+%s = " % t, ls[k])]
        if len(defs) < 2 or defs[0] != at[0]:
            continue
        m = re.match(r"^(\s+)%s = \(int\)\((.*) \+ \(int\)\(?(-?\d+)\)?\);$" % t, ls[defs[0]]) or \
            re.match(r"^(\s+)%s = \(int\)\((.*) - \(int\)(\d+)\);$" % t, ls[defs[0]])
        if not m or w.search(m.group(2)):
            continue
        K = int(m.group(3)) * (-1 if " - (int)%s);" % m.group(3) in ls[defs[0]] else 1)
        if not K or not all(re.match(r"^\s+%s = \(int\)\(%s [-+] \(int\)\(?-?\d+\)?\);$" % (t, t), ls[k]) for k in defs[1:]):
            continue
        # witness: t - K as a value, or t + (K' - Y) with K' = -K
        inv = {}
        for l in ls:
            q = re.match(r"^\s+(t\d+) = \(int\)\((t\d+|\(int\)\(?-?\d+\)?) - (.+)\);$", l)
            if q:
                c = q.group(2)
                if re.match(r"t\d+$", c):
                    cd = [x for x in ls if re.match(r"^\s+%s = " % c, x)]
                    v = re.match(r"^\s+%s = \(int\)\(\(int\)\(?(-?\d+)\)?\);$" % c, cd[0]) if len(cd) == 1 else None
                else:
                    v = re.match(r"\(int\)\(?(-?\d+)\)?$", c)
                if v and int(v.group(1)) == -K and sum(1 for x in ls if re.match(r"^\s+%s = " % q.group(1), x)) == 1 and \
                        not _calls(q.group(3)) and "*" not in q.group(3):
                    inv[q.group(1)] = q.group(3)
        body = [(k, ls[k]) for k in at if k not in defs]
        wit = any(re.search(r"\b%s \+ \(int\)\(?%d\)?\)" % (t, -K), l) or re.search(r"\b%s - \(int\)%d\)" % (t, K), l) or
                  any(re.search(r"\b%s \+ %s\b|\b%s \+ %s\b" % (t, i, i, t), l) for i in inv) for k, l in body)
        if not wit or any(re.search(r"&\(?%s\b" % t, l) for _k, l in body):
            continue

        def off(h):
            n = int((h.group(1) or "0").replace(" ", "")) + K
            return "(char*)(%s)%s" % (t, " %s %d" % ("+" if n > 0 else "-", abs(n)) if n else "")
        new = list(ls)
        for k, l in body:
            l = re.sub(r"\b%s \+ \(int\)\(?%d\)?(?=\))" % (t, -K), "\0", l)
            l = re.sub(r"\b%s - \(int\)%d(?=\))" % (t, K), "\0", l)
            for i, y in inv.items():
                l = re.sub(r"\b(?:%s \+ %s|%s \+ %s)\b" % (t, i, i, t), lambda _m: "(int)\0 - %s" % y, l)
            l = re.sub(r"\(char\*\)\(%s\)( [-+] \d+(?=\)))?" % t, lambda h: off(h).replace(t, "\0"), l)
            l = w.sub(lambda _m: "((int)\0 + (int)(%d))" % K, l)
            new[k] = l.replace("\0", t)
        new[defs[0]] = "%s%s = (char*)(%s);" % (m.group(1), t, m.group(2))
        for k in defs[1:]:
            new[k] = re.sub(r"= \(int\)\(%s ([-+]) \(int\)\(?(-?\d+)\)?\);$" % t, r"= %s \1 (\2);" % t, ls[k])
        new = ["    char* %s;" % t if l == "    int %s;" % t else l for l in new]
        # the copy `u = t` used only in the next test
        k = 0
        while k < len(new):
            c = re.match(r"^(\s+)(t\d+) = \(int\)\(%s\);$" % t, new[k])
            if c:
                u = re.compile(r"\b%s\b" % c.group(2))
                us = [j for j, l in enumerate(new) if u.search(l) and j != k and not re.match(r"^    int %s;$" % c.group(2), l)]
                if len(us) == 1 and us[0] == k + 1:
                    new[us[0]] = re.sub(r"\(int\)%s (==|!=) \(int\)0\b" % t, r"%s \1 0" % t, u.sub("(int)" + t, new[us[0]]))
                    del new[k]
                    continue
            k += 1
        ls, done = new, True
    if not done:
        return None
    dead = [i for i in set(re.findall(r"\bt\d+\b", "\n".join(ls))) if len(re.findall(r"\b%s\b" % i, "\n".join(ls))) == 2 and
            any(re.match(r"^\s+%s = [^*]*;$" % i, l) and not _calls(l) for l in ls)]
    ls = [l for l in ls if not any(re.match(r"^\s+%s = |^\s+int %s;$" % (i, i), l) for i in dead)]
    return head + "\n".join(ls) + tail


def _calls(s):
    return bool(callfold._calls(s)) or "->" in s or "memcpy" in s or "_Interlocked" in s


# ---- result

def result(text, va, img=None):
    p = _fn(text, va)
    if not p or "goto " in "\n".join(p[1]):
        return None
    head, ls, tail = p
    while ls and not ls[-1].strip():
        ls.pop()
    m = re.match(r"^    return (?:\(\w[\w ]*\))*\(?(t\d+)\)?;$", ls[-1]) if ls else None
    if not m:
        return None
    end, r = len(ls) - 1, m.group(1)
    c = re.match(r"^    %s = (?:\(\w[\w ]*\))*\(?(t\d+)\)?;$" % r, ls[end - 1])
    if c:
        end, r = end - 1, c.group(1)
    defs = [k for k, l in enumerate(ls[:end]) if re.match(r"^\s+%s = " % r, l)]
    if len(defs) == 0 and c is None or len(defs) < 1:
        # `r = 0; return r;` at the end alone: set at the top
        d = re.match(r"^    (t\d+) = ((?:\(\w[\w ]*\))*\(?(?:-?\d+|true|false)\)?);$", ls[end - 1]) if end else None
        return None if not d else None
    if _ind(ls[defs[0]]) != 4 or not re.match(r"^    %s = (?:\(\w[\w ]*\))*\(*(?:\(\w+\))*-?(?:\d+|true|false)\)*;$" % r, ls[defs[0]]):
        return None
    ty = next((x.split()[0] for x in ls if re.match(r"^    (?:int|bool|char) %s;$" % r, x)), None)
    if ty is None:
        return None
    done = False
    for k in range(end - 1, defs[0], -1):
        q = re.match(r"^(\s+)return (.+);$", ls[k])
        if not q or _ind(ls[k]) == 4:
            continue
        if all(re.match(r"^\s*\}$", l) for l in ls[k + 1:end]) and not _in_loop(ls, k):
            ls[k] = "%s%s = %s;" % (q.group(1), r, q.group(2))
            done = True
    if not done:
        return None
    return head + "\n".join(ls[:end] + ["    return %s;" % r]) + tail


def _in_loop(ls, k):
    lvl = _ind(ls[k])
    for q in range(k - 1, -1, -1):
        if ls[q].strip() and _ind(ls[q]) < lvl:
            lvl = _ind(ls[q])
            if re.match(r"^\s*(?:do \{|while \(|for \(|switch \()", ls[q]):
                return True
    return False


# ---- onetail

def onetail(text, va, img=None):
    p = _fn(text, va)
    if not p or "goto " in "\n".join(p[1]):
        return None
    head, ls, tail = p
    while ls and not ls[-1].strip():
        ls.pop()
    done = False
    for _ in range(20):
        n = len(ls)
        end = n
        if not re.match(r"^    return\b", ls[-1]):
            return None
        top = n - 1                              # the straight statements at the end
        while top > 0 and re.match(r"^    \S", ls[top - 1]) and ls[top - 1].endswith(";") and not re.match(
                r"^    (?:[\w ]+\*? ?\w+(?:\[\d+\])?;|return\b|break|continue)", ls[top - 1]):
            top -= 1
        if n - top < 2:
            break
        hit = None
        for k in range(top - 1, -1, -1):
            if not re.match(r"^\s+return\b", ls[k]) or ls[k].strip() != ls[-1].strip() or _in_loop(ls, k):
                continue
            d = _ind(ls[k])
            j = 0
            while j < n - top and k - j >= 0 and ls[k - j].strip() == ls[n - 1 - j].strip() and _ind(ls[k - j]) == d:
                j += 1
            if j < 2:
                continue
            q = k + 1                            # what lies between the block's end and the shared tail
            while q < top and re.match(r"^\s*\}$", ls[q]) and _ind(ls[q]) >= 4:
                q += 1
            mid = ls[q:n - j]
            if q != k + 2 and any(x.strip() for x in mid):
                continue                         # (nested blocks: only when nothing runs between)
            hit = (k, j, q, mid)
            break
        if not hit:
            break
        k, j, q, mid = hit
        shared = ls[n - j:]
        if any(x.strip() for x in mid):
            if _ind(ls[q - 1]) != 4 or not re.match(r"^    if \(", next((ls[x] for x in range(k, -1, -1) if _ind(ls[x]) == 4 and ls[x].strip()), "")):
                break
            ls = ls[:k - j + 1] + ["    } else {"] + [("    " + x if x.strip() else x) for x in mid] + ["    }"] + shared
        else:
            ls = ls[:k - j + 1] + ls[k + 1:q] + shared
        done = True
    return head + "\n".join(ls) + tail if done else None


# ---- keepread

LOAD = re.compile(r"^\((?:unsigned |signed )?(?:int|char|short)\)\(+(?:\((?:unsigned |signed )?(?:int|char|short)\)\(?)*"
                  r"\*\((?:unsigned |signed )?(?:int|char|short)\*\)[^;]*$")
NAMES = re.compile(r"\b(?:t\d+|v_l\w+|a\d+|self|this|rp_\w+)\b")
LOCST = re.compile(r"^\s+(?:\(\*\([\w ]+\*\)&(v_l\w+)(?:\[\d+\])?\)|(v_l\w+)(?:\[\d+\])?|\*\([\w ]+\*\)&\(?(v_l\w+)\)?) = ")


def keepread(text, va, img=None, keep=True, first=False):
    """`t = p->f; if (t) .. t + 4 ..`: p->f again at each use (the first definition stays), past stores to locals whose
    address is not out yet, into the blocks that follow, while nothing can change p->f. keep=False: without the first definition; first=True: the first use reads t."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for k in range(len(ls)):
        m = DEF.match(ls[k])
        if not m:
            continue
        ind, t, e = m.groups()
        if not LOAD.match(e) or "&" in e or _calls(e) or "volatile" in e or re.search(r"\b%s\b" % t, e):
            continue
        w = re.compile(r"\b%s\b" % t)
        names = set(NAMES.findall(e))
        if sum(1 for l in ls if re.match(r"^\s+%s = " % t, l)) != 1 or any(re.search(r"&\(?%s\b" % t, l) for l in ls):
            continue
        uses = [q for q in range(len(ls)) if q != k and w.search(ls[q]) and not re.match(r"^\s+[\w ]+ %s;$" % t, ls[q])]
        if len(uses) < 1 or sum(len(w.findall(ls[q])) for q in uses) < 2 or uses[0] < k:
            continue
        new, left, q = {}, len(uses), k + 1
        while q < len(ls) and left:
            l = ls[q]
            if l.strip() and _ind(l) < len(ind):
                break
            if LOOP.match(l) or re.match(r"^\s*(?:case|default|L\w+:|goto)\b", l):
                break
            n = w.search(l)
            if n:
                if not first or left < len(uses):
                    new[q] = w.sub(lambda _m: "(" + e + ")", l)
                left -= 1
            d = re.match(r"^\s+(t\d+|a\d+|self|v_l\w+) = ", l)
            st = re.match(r"^\s+([^=;]*[^=!<>\s]) ?[-+*/|&^]?= [^=]", l)
            if d and d.group(1) in names:
                break
            if _calls(l) or "volatile" in l or re.search(r"\b\w+\s*\(\*|->\*", l):
                break
            if st and not d and not re.match(r"^\s+(?:\} else )?(?:if|while|return|switch)\b", l):
                x = LOCST.match(l)
                v = next((g for g in x.groups() if g), None) if x else None
                if v is None or any(re.search(r"(?<!\*\)&)(?<!\*\)&\()(?:\(int\)&|&)\(?%s\b(?!\[\d+\]\) = )" % v, y) and
                                    not LOCST.match(y) for y in ls[:q]):
                    break
            q += 1
        if not new or left and not keep:
            continue
        for q, l in new.items():
            ls[q] = l
        if not keep:
            ls[k] = ""
        done = True
    if not done:
        return None
    if not keep:
        ls = _drop_decl([l for l in ls if l != ""], set(re.findall(r"\bt\d+\b", text)))
    return head + "\n".join(ls) + tail


# ---- flagged

def flagged(text, va, img=None):
    """`if (C) { r = true; f(); return r; } return false;` (the 1 kept in a register across the call): `r = C; if (r)
    f(); return r;`."""
    p = _fn(text, va)
    if not p or "goto " in "\n".join(p[1]):
        return None
    head, ls, tail = p
    while ls and not ls[-1].strip():
        ls.pop()
    if not ls or not re.match(r"^    return\b", ls[-1]):
        return None
    end = len(ls) - 1
    z = re.match(r"^    return (?:\(\w[\w ]*\))*\(*(t\d+|false)\)*;$", ls[-1])
    if z and z.group(1) != "false":
        if not re.match(r"^    %s = (?:\(\w[\w ]*\))*\(*(?:false|\(int\)0)\)*;$" % z.group(1), ls[end - 1]):
            return None
        end -= 1
    if not z or ls[end - 1] != "    }":
        return None
    k = end - 2
    q = re.match(r"^        return (?:\(\w[\w ]*\))*\(*(t\d+)\)*;$", ls[k])
    if not q:
        return None
    r, k = q.group(1), k - 1
    c = re.match(r"^        %s = (?:\(\w[\w ]*\))*\(*(t\d+)\)*;$" % r, ls[k])
    if c:
        r, k = c.group(1), k - 1
    top = next((x for x in range(k, -1, -1) if _ind(ls[x]) == 4 and ls[x].strip()), None)
    o = re.match(r"^    if \((.*)\) \{$", ls[top]) if top is not None else None
    d = [x for x in range(len(ls)) if re.match(r"^\s+%s = " % r, ls[x])]
    if not o or len(d) != 1 or not top < d[0] <= k or _ind(ls[d[0]]) != 8 or \
            not re.match(r"^\s+%s = (?:\(\w[\w ]*\))*\(*true\)*;$" % r, ls[d[0]]):
        return None
    new = ls[:top] + ["    %s = (%s);" % (r, o.group(1)), "    if (%s) {" % r] + ls[top + 1:d[0]] + ls[d[0] + 1:k + 1] + \
        ["    }", "    return %s;" % r]
    return head + "\n".join(new) + tail


# ---- addrfirst

def addrfirst(text, va=0, img=None):
    ls = text.split("\n")
    done = False
    for k in range(len(ls) - 1):
        a, b = DEF.match(ls[k]), DEF.match(ls[k + 1])
        if not a or not b or a.group(1) != b.group(1):
            continue
        x = re.match(r"^\((int|unsigned char|unsigned short)\)\(\*\(\1\*\)\((\(char\*\)\(.*\)(?: [-+] \d+)?)\)\)$", a.group(3))
        y = re.match(r"^\(int\)&\*\(int\*\)\((.*)\)$", b.group(3)) or re.match(r"^\(int\)\((.*)\)$", b.group(3))
        if not x or not y or re.search(r"\b%s\b" % a.group(2), b.group(3)):
            continue
        norm = lambda s: re.sub(r"\(int\)|\(char\*\)|[()\s]", "", s).replace("+-", "-")
        if norm(x.group(2)) != norm(y.group(1)) or not re.search(r"[-+]\d+$", norm(x.group(2))) or \
                re.search(r"\b%s\b" % b.group(2), a.group(3)):
            continue
        ls[k], ls[k + 1] = ls[k + 1], "%s%s = (%s)(*(%s*)((char*)(%s)));" % (a.group(1), a.group(2), x.group(1), x.group(1), b.group(2))
        done = True
    return "\n".join(ls) if done else None


# ---- counted

def counted(text, va, img=None):
    """`p = G; [i = 0;] do { ..p..; p += S; [i += 1;] } while (p < G2)`: `i = 0; do { ..(G + i * S).. } while (i < N)`."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for k in range(len(ls)):
        m = re.match(r"^(\s+)\} while \(\(?(?:\((?:unsigned )?int\))?\(?(t\d+)\)? (<|!=) \((?:unsigned )?int\)\(?(?:\(int\))?g_([0-9a-f]{8})\)?\);$", ls[k])
        if not m:
            continue
        ind, t, _op, end = m.groups()
        top = next((q for q in range(k - 1, -1, -1) if ls[q] == ind + "do {"), None)
        if top is None:
            continue
        w = re.compile(r"\b%s\b" % t)
        df = [q for q in range(len(ls)) if re.match(r"^\s+%s = " % t, ls[q])]
        if len(df) != 2 or df[0] > top or not top < df[1] < k:
            continue
        a = re.match(r"^%s%s = \(int\)\(\(int\)g_([0-9a-f]{8})\);$" % (ind, t), ls[df[0]])
        s = re.match(r"^\s+%s = \(int\)\(%s \+ \(int\)(\d+)\);$" % (t, t), ls[df[1]])
        if not a or not s or _ind(ls[df[1]]) != len(ind) + 4:
            continue
        lo, hi, S = int(a.group(1), 16), int(end, 16), int(s.group(1))
        if hi <= lo or (hi - lo) % S:
            continue
        n = (hi - lo) // S
        if any(w.search(l) for q, l in enumerate(ls) if q > k) or any(w.search(l) for l in ls[df[1] + 1:k] ) or \
                re.search(r"\bcontinue\b", "\n".join(ls[top:k])):
            continue
        idx = None                               # an index from 0 already there
        for q in range(df[0] - 4 if df[0] > 4 else 0, top):
            z = re.match(r"^%s(t\d+) = \(int\)\(\(int\)0\);$" % ind, ls[q])
            if z:
                i = z.group(1)
                di = [x for x in range(len(ls)) if re.match(r"^\s+%s = " % i, ls[x])]
                if len(di) == 2 and top < di[1] < k and _ind(ls[di[1]]) == len(ind) + 4 and \
                        re.match(r"^\s+%s = \(int\)\(%s \+ \(int\)1\);$" % (i, i), ls[di[1]]) and \
                        not any(re.search(r"\b%s\b" % i, x) for x in ls[di[1] + 1:k]):
                    idx = i
        new = list(ls)
        e = "((int)g_%s + %%s * %d)" % (a.group(1), S)
        if idx is None:
            idx = "il2c_n%d" % k
            new[df[0]] = "%s%s = 0;" % (ind, idx)
            new[df[1]] = "%s    %s = %s + 1;" % (ind, idx, idx)
            decl = ["    int %s;" % idx]
        else:
            new[df[0]] = new[df[1]] = None
            decl = []
        for q in range(top, k):
            if q != df[1] and new[q]:
                new[q] = w.sub(lambda _m: e % idx, new[q])
        new[k] = "%s} while (%s < %d);" % (ind, idx, n)
        ls = decl + _drop_decl([x for x in new if x is not None], {t})
        done = True
        break
    return head + "\n".join(ls) + tail if done else None


# ---- whole64

def whole64(text, va=0, img=None):
    ls = text.split("\n")
    done = False
    for a in re.findall(r"(?m)^\s+(t\d+) = \(__int64\)[^\n]*\);$", text):
        k = next((q for q, l in enumerate(ls) if re.match(r"^\s+%s = \(__int64\)" % a, l)), None)
        if k is None or sum(1 for l in ls if re.match(r"^\s+%s = " % a, l)) != 1:
            continue
        lo, hi, w64, rm = {a}, set(), set(), set()
        for q in range(k + 1, min(k + 8, len(ls))):
            m = DEF.match(ls[q])
            if not m:
                continue
            e = re.sub(r"[()\s]", "", m.group(3))
            if e == "int" + a:
                lo.add(m.group(2))
                rm.add(q)
            elif e in ("__int64%s>>int32" % a, "int%s>>int32" % a, "int%s>>32" % a):
                (w64 if e[0] == "_" else hi).add(m.group(2))
                rm.add(q)
            elif any(e == "int" + x for x in w64):
                hi.add(m.group(2))
                rm.add(q)
        if not hi or any(sum(1 for l in ls if re.match(r"^\s+%s = " % x, l)) != 1 for x in (lo | hi | w64) - {a}):
            continue
        new = list(ls)
        L, H = "|".join(sorted(lo - {a})) or "$^", "|".join(sorted(hi))
        ok = False
        for q in range(k + 1, len(new)):
            l = new[q]
            c = re.search(r"\(unsigned int\)\((?:%s)\), \(unsigned int\)\((?:%s)\)" % (L, H), l)
            if c:
                f = [x for x in callfold._calls(l) if x[1] < c.start() < x[2]]
                if not f or not l[f[-1][0]:].startswith("FUN_"):
                    continue
                s, o, e = f[-1]
                args = callfold._args(l, o, e)
                at = next((i for i, (x, _y) in enumerate(args) if x <= c.start() <= _y), None)
                name = l[s:o]
                d = re.search(r"(?m)^extern \"C\" ([\w ]+?) (__\w+) %s\(" % name, text)
                if at is None or not d:
                    continue
                types = ["int"] * len(args)
                types[at:at + 2] = ["__int64"]
                if any(re.search(r"\(float\)|\(double\)|il2c_b", l[x:y]) for x, y in args):
                    continue
                new[q] = l[:s] + "((%s (%s*)(%s))%s)(" % (d.group(1), d.group(2), ", ".join(types), name) + \
                    l[o + 1:c.start()] + a + l[c.end():]
                ok = True
            elif q + 1 < len(new):
                x = re.match(r"^(\s+)\(\*\(int\*\)&(v_l\w+)\[(\d+)\]\) = \(int\)\((?:%s)\);$" % L, l)
                y = re.match(r"^\s+\(\*\(int\*\)&(v_l\w+)\[(\d+)\]\) = \(int\)\((?:%s)\);$" % H, new[q + 1])
                if x and y and x.group(2) == y.group(1) and int(y.group(2)) == int(x.group(3)) + 1:
                    new[q], new[q + 1] = "%s*(__int64*)&%s[%s] = %s;" % (x.group(1), x.group(2), x.group(3), a), ""
                    ok = True
        if not ok:
            continue
        rest = "\n".join(l for q, l in enumerate(new) if q not in rm and not re.match(r"^\s+(?:int|__int64) t\d+;$", l))
        if any(re.search(r"\b%s\b" % x, rest) for x in (lo | hi | w64) - {a}):
            for x in lo - {a}:
                rest = re.sub(r"\b%s\b" % x, "(int)%s" % a, rest)
            continue
        ls = [l for q, l in enumerate(new) if q not in rm and not any(l == "    %s %s;" % (ty, x) for ty in ("int", "__int64")
                                                                         for x in (lo | hi | w64) - {a})]
        done = True
    return "\n".join(ls) if done else None


# ---- built

def built(text, va=0, img=None):
    ls = text.split("\n")
    CST = re.compile(r"^(\s+)(t\d+) = \((?:int|float)\)\(?(?:\(int\))?\(?(-?\d+)\)?\)?;$")
    STO = re.compile(r"^(\s+)\*\((int|float)\*\)\((\(char\*\)\(.*\))(?: \+ (\d+))?\) = (?:\(int\)\()?(t\d+)\)?;$")
    done, sizes, k = False, set(), 0
    while k < len(ls):
        c, st, q, ind = {}, [], k, None
        while q < len(ls):
            a, b = CST.match(ls[q]), STO.match(ls[q])
            z = a or b
            if not z or ind is not None and z.group(1) != ind:
                break
            ind = z.group(1)
            if a:
                if a.group(2) in c:
                    break
                c[a.group(2)] = (a.group(3), q)
            else:
                st.append((b.group(3), int(b.group(4) or 0), b.group(5), b.group(2), q))
            q += 1
        base = {x[0] for x in st}
        n = len(st)
        offs = sorted(x[1] for x in st)
        if n >= 2 and len(base) == 1 and offs == list(range(offs[0], offs[0] + 4 * n, 4)) and len({x[2] for x in st}) == n and \
                len({x[3] for x in st}) == 1 and all(x[2] in c and c[x[2]][1] < x[4] for x in st) and \
                all(len(re.findall(r"\b%s\b" % x[2], "\n".join(ls))) == 3 for x in st):
            ty = st[0][3]
            v = [c[x[2]][0] for x in sorted(st, key=lambda x: x[1])]
            b, o = st[0][0], offs[0]
            drop = {x[4] for x in st} | {c[x[2]][1] for x in st}
            nm = "il2c_k%s%d" % (ty[0], n)
            sizes.add((nm, ty, n))
            ls = [l for j, l in enumerate(ls) if j < k] + [l for j, l in enumerate(ls) if k <= j < q and j not in drop] + \
                ["%s*(%s*)(%s%s) = %s(%s);" % (ind, nm, b, " + %d" % o if o else "", nm, ", ".join(v))] + ls[q:]
            done = True
            k += 1
            continue
        k += 1
    if not done:
        return None
    decl = "".join("struct %s { %s m[%d]; %s(%s) { %s } };\n" % (
        nm, ty, n, nm, ", ".join("%s x%d" % (ty, i) for i in range(n)), " ".join("m[%d] = x%d;" % (i, i) for i in range(n)))
        for nm, ty, n in sorted(sizes))
    out = "\n".join(ls)
    m = re.search(r"(?m)^(?:extern \"C\" )?[^\n;]*\)\n\{$", out)
    return out[:m.start()] + decl + out[m.start():] if m else None


# ---- byval

def byval(text, va, img=None, pair=False, passed=False):
    """Parameters kept in their stack slots (read or written in a loop) as structures passed by value: c2 gives a
    structure's word no register across blocks. pair: two neighbours as one structure (an iterator, a range), passed on
    whole where a call takes both."""
    p = _fn(text, va)
    if not p or text.startswith("/*C*/"):
        return None
    head, ls, tail = p
    m = re.search(r"\(([^()]*)\)[^()]*\{\n$", head)
    ps = [x.strip() for x in m.group(1).split(",")] if m else []
    body = "\n".join(ls)
    depth, inl = [], set()
    for l in ls:
        while depth and l.strip() and _ind(l) <= depth[-1] and not l.strip().startswith("} while"):
            depth.pop()
        if depth:
            inl |= set(re.findall(r"\ba\d+\b", l))
        if LOOP.match(l):
            depth.append(_ind(l))
    ints = [x.split()[1] for x in ps if re.match(r"^int a\d+$", x)]
    ps2 = list(ps)
    if not pair:
        sel = [a for a in ints if a in inl and not re.search(r"&\(?%s\b" % a, body)]
        if passed:      # a predicate object: only handed on
            sel = [a for a in sel if len(re.findall(r"\b%s\b" % a, body)) == len(re.findall(
                r"(?<=[(,] )\(unsigned int\)\((?:\(int\))*\(?%s\)+(?=[,;)])|\(\(unsigned int\)\((?:\(int\))*\(?%s\)+(?=[,;)])|"
                r"(?<=, )\(unsigned int\)\((?:\(int\))*\(?%s\)+(?=[,;)])" % (a, a, a), body))]
        if not sel:
            return None
        for a in sel:
            body = re.sub(r"\b%s\b" % a, a + ".x", body)
            ps2 = ["il2c_w1 " + a if x == "int " + a else x for x in ps2]
        decl = "struct il2c_w1 { int x; };\n"
    else:
        sel = []
        i = 0
        while i + 1 < len(ps):
            a, b = ps[i], ps[i + 1]
            if re.match(r"^int a\d+$", a) and re.match(r"^int a\d+$", b):
                x, y = a.split()[1], b.split()[1]
                if int(y[1:]) == int(x[1:]) + 4 and re.search(
                        r"\(unsigned int\)\(*(?:\(int\))?\(?%s\)*, \(unsigned int\)\(*(?:\(int\))?\(?%s\)*" % (x, y), _thru(body)):
                    sel.append((x, y))
                    i += 2
                    continue
            i += 1
        if not sel or any(re.search(r"&\(?%s\b" % a, body) for s in sel for a in s):
            return None
        body = _pass_pairs(_thru(body), sel, text)
        if body is None:
            return None
        for x, y in sel:
            body = re.sub(r"\b%s\b(?!\.)(?!\0)" % x, x + ".x", body)
            body = re.sub(r"\b%s\b" % y, x + ".y", body)
            j = ps2.index("int " + x)
            ps2[j:j + 2] = ["il2c_w2 " + x]
        body = body.replace("\0", "")
        decl = "struct il2c_w2 { int x, y; };\nstruct il2c_w0 {};\n"
    if "il2c_e0" in body:
        body = "    il2c_w0 il2c_e0;\n" + body
    i = head.rindex(m.group(0))
    h = head[:i] + "(" + ", ".join(ps2) + ")" + m.group(0)[len(m.group(1)) + 2:]
    q = re.search(r"(?m)^[^\n]*\bFUN_%08x\([^\n]*\n\{\n$" % va, h)
    if not q or h[:q.start()].count("FUN_%08x" % va):
        return None
    return h[:q.start()] + decl + h[q.start():] + body + tail


def byvalp(text, va, img=None):
    return byval(text, va, img, passed=True)


def _thru(body):
    """Plain copies of a parameter read once (`t = a4; f(t, ..)`) read through."""
    for m in list(re.finditer(r"(?m)^\s+(t\d+) = \(int\)\((?:\(int\))?\(?(a\d+)\)?\);\n", body)):
        t, a = m.groups()
        if len(re.findall(r"\b%s\b" % t, body)) == 3:
            nx = body[m.end():].split("\n", 1)[0]
            if re.search(r"\b%s\b" % t, nx):
                body = body[:m.start()] + re.sub(r"\b%s\b" % t, a, nx) + body[m.end() + len(nx):]
                body = re.sub(r"(?m)^\s+int %s;\n" % t, "", body)
                return _thru(body)
    return body


def _pass_pairs(body, sel, text):
    ls = body.split("\n")
    n = 0
    first = {x: y for x, y in sel}
    for k, l in enumerate(ls):
        for s, o, e in callfold._calls(l)[:1]:
            args = [(x, y, _strip(l[x:y])) for x, y in callfold._args(l, o, e)]
            name = l[s:o]
            if not name.startswith("FUN_") or any(re.search(r"\(float\)|il2c_b", a[2]) for a in args):
                continue
            d = re.search(r"(?m)^extern \"C\" ([\w ]+?) (__\w+) %s\(" % name, text)
            member = l[:s].endswith("->")
            if not d or member:
                continue
            types, out, i, hit = [], [], 0, False
            while i < len(args):
                a = args[i][2]
                if a in first and i + 1 < len(args) and args[i + 1][2] == first[a]:
                    types.append("il2c_w2")
                    out.append(a + "\0")
                    i, hit = i + 2, True
                elif hit and i == len(args) - 1 and a in first:      # the garbage of an empty structure's word (a tag)
                    types.append("il2c_w0")
                    out.append("il2c_e0")
                    i += 1
                else:
                    types.append("int")
                    out.append(l[args[i][0]:args[i][1]])
                    i += 1
            if hit:
                ls[k] = l[:s] + "((%s (%s*)(%s))%s)(%s" % (d.group(1), d.group(2), ", ".join(types), name, ", ".join(out)) + l[e:]
                n += 1
    return "\n".join(ls) if n else None


# ---- inreg

def steps(lf):
    """(web read, web written) of every instruction that changes a register in place: `add ebx, 4`."""
    out = set()
    for k, i in enumerate(getattr(lf, "ins", [])):
        if i.mnemonic not in ("add", "sub", "inc", "dec", "and", "or", "xor", "shl", "sar", "shr", "neg", "not", "imul"):
            continue
        r = i.op_str.split(",")[0].strip()
        if r not in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"):
            continue
        a, b = lf.var_read(k, r), lf.var_written(k, r)
        if a != b and re.match(r"t\d+$", a or "") and re.match(r"t\d+$", b or ""):
            out.add((a, b))
    return out


def inreg(text, va, img=None, lf=None, only=None):
    """`u = t + 4; f(u)` with t done, the code `add ebx, 4`: one variable stepped, `t = t + 4; f(t)`."""
    p = _fn(text, va)
    if not p or lf is None:
        return None
    head, ls, tail = p
    done = False
    for a, b in sorted(steps(lf), key=lambda x: (int(x[0][1:]), int(x[1][1:]))):
        if only and (a, b) not in only:
            continue
        wa, wb = re.compile(r"\b%s\b" % a), re.compile(r"\b%s\b" % b)
        db = [k for k, l in enumerate(ls) if re.match(r"^\s+%s = " % b, l)]
        if not db or not any(l == "    int %s;" % a for l in ls) or not any(l == "    int %s;" % b for l in ls):
            continue
        at = [k for k in db if wa.search(ls[k].split(" = ", 1)[1]) and not wb.search(ls[k].split(" = ", 1)[1])]
        if not at or any(re.search(r"&\(?(?:%s|%s)\b" % (a, b), l) for l in ls):
            continue
        k = at[0]
        ind = re.match(r"^\s+", ls[k]).group(0)
        if not (callfold._dead_after(ls, k, ind, a) or callfold._dead_later(ls, k, a) or _done(ls, k, a)):
            continue
        rest = [x for x in db if x != k]
        if rest:                                 # `if (t) u = t + 8; else u = 0;`: the other arm's write
            lo, hi = min(db), max(db)
            if any(wa.search(l) for q, l in enumerate(ls) if q > lo and q not in db) or \
                    any(wb.search(l) and not re.match(r"^\s+int ", l) for l in ls[:lo]) or _in_loop(ls, k) and \
                    not all(_ind(ls[x]) == _ind(ls[k]) for x in db):
                continue
        elif any(wb.search(l) and not re.match(r"^\s+int ", l) for l in ls[:k]):
            continue
        ls = [l for q, l in enumerate(ls) if l != "    int %s;" % b]
        ls = [wb.sub(a, l) for l in ls]
        done = True
    return head + "\n".join(ls) + tail if done else None


def _done(ls, k, a):
    """a is neither read after line k nor kept round a loop k is in (each such loop writes a before reading it)."""
    w = re.compile(r"\b%s\b" % a)
    if any(w.search(l) for l in ls[k + 1:]):
        return False
    lvl, top = _ind(ls[k]), None
    for q in range(k - 1, -1, -1):
        if ls[q].strip() and _ind(ls[q]) < lvl:
            lvl = _ind(ls[q])
            if re.match(r"^\s*(?:do \{|while \(|for \()", ls[q]):
                top = q
    if top is None:
        return True
    f = next((l for l in ls[top:k + 1] if w.search(l)), "")
    m = re.match(r"^\s+%s = (.*)$" % a, f)
    return bool(m) and not w.search(m.group(1))


# ---- bytel

def bytel(text, va=0, img=None):
    """The low byte of a word of a local: the byte itself (a char array in the source)."""
    x = re.sub(r"\(unsigned char\)\(\(\*\(int\*\)&(v_l\w+)(\[\d+\])?\)\)", r"(*(unsigned char*)&\1\2)", text)
    return re.sub(r"\(unsigned char\)\((v_l\w+)\)", r"(*(unsigned char*)&\1)", x)


# ---- loads

def loads(text, va, img=None, nth=None):
    """`mov ecx, [esi + 8]; div ecx`, `mov eax, [m]; cmp edx, eax`: a load c2 would fold into its one use, left apart.
    Written volatile (the sources have a barrier, an inlined accessor)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    got = []
    for k, l in enumerate(ls):
        m = DEF.match(l)
        if not m or not re.match(r"^\(int\)\(\*\(int\*\)\(.*\)\)$", m.group(3)) or _calls(l) or "volatile" in l:
            continue
        w = re.compile(r"\b%s\b" % m.group(2))
        us = [q for q, x in enumerate(ls) if q != k and w.search(x) and x != "    int %s;" % m.group(2)]
        if len(us) != 1 or not k < us[0] <= k + 8 or len(w.findall(ls[us[0]])) != 1:
            continue
        u = ls[us[0]]
        t = m.group(2)
        if re.search(r"(?:==|!=|<|>|<=|>=) (?:\((?:unsigned )?int\))?\(?%s\)?\)" % t, u) or \
                re.search(r"[-+*/%%&|^] (?:\((?:unsigned )?int\))?\(?%s\)" % t, u) or \
                re.search(r"\((?:\((?:unsigned )?int\))?\(?%s\)? (?:==|!=|<|>|<=|>=|[+*&|^]) " % t, u):
            got.append(k)
    if not got or nth is not None and nth >= len(got):
        return None
    for j, k in enumerate(got):
        if nth is None or j == nth:
            ls[k] = re.sub(r"= \(int\)\(\*\(int\*\)", "= (int)(*(volatile int*)", ls[k], count=1)
    return head + "\n".join(ls) + tail


_ONELOAD = r"\(int\)\(\*\(int\*\)(\(\(char\*\)\([^;]*?\)(?: \+ \d+)?\))\)"


def divload(text, va, img=None, nth=None):
    """`mov ecx, [esi + 8]; xor edx, edx; div ecx`: the divisor loaded apart (c2 folds a plain one into `div [m]`), with
    each of the loads passed to the next call loaded in order as the pushes have them (nth picks one)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)(\w+ = .*) ([/%%]) \((unsigned int|int)\)\(+%s\)+;$" % _ONELOAD, l)
        if m and l.count("(") == l.count(")") and not _calls(l):
            ls[k] = "%s{ int il2c_dv = *(volatile int*)%s; %s %s (%s)il2c_dv%s; }" % (
                m.group(1), m.group(5), m.group(2), m.group(3), m.group(4),
                ")" * (m.group(2).count("(") - m.group(2).count(")")))
            done = True
            continue
        m = DEF.match(l)
        if m and re.match(r"^%s$" % _ONELOAD, m.group(3)):
            w = re.compile(r"\b%s\b" % m.group(2))
            us = [x for q, x in enumerate(ls) if q > k and w.search(x)]
            if len(us) == 1 and re.search(r" [/%%] \((?:unsigned )?int\)\(*%s\)+;$" % m.group(2), us[0]):
                ls[k] = l.replace("(*(int*)", "(*(volatile int*)", 1)
                done = True
    if not done:
        return None
    if nth is not None:
        got = []
        for k, l in enumerate(ls):
            m = DEF.match(l)
            if not m or not re.match(r"^\(int\)\(\*\(int\*\)\(.*\)\)$", m.group(3)) or _calls(l):
                continue
            w = re.compile(r"\b%s\b" % m.group(2))
            us = [x for q, x in enumerate(ls) if q > k and w.search(x)]
            if len(us) == 1 and _calls(us[0]) and us[0] in ls[k + 1:k + 6]:
                got.append(k)
        if nth >= len(got):
            return None
        ls[got[nth]] = ls[got[nth]].replace("(*(int*)", "(*(volatile int*)", 1)
    return head + "\n".join(ls) + tail


def elemptr(text, va, img=None):
    """`v = m->b[i]; p = m->b + i` (`mov edi, [ecx + ebx*4]; lea eax, [ecx + ebx*4]`): with b read again for the second
    both sums stay folded; with b in a variable the load goes through p."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for k in range(len(ls) - 2):
        a = re.match(r"^(\s+)(t\d+) = \(int\)\(\*\(int\*\)\(\(char\*\)\((t\d+)\) \+ \((t\d+)\)\*4\)\);$", ls[k])
        if not a:
            continue
        ind, v, b, i = a.groups()
        c = re.match(r"^\s+(t\d+) = \(int\)\(%s \* \(int\)4\);$" % i, ls[k + 1])
        d = c and re.match(r"^\s+(t\d+) = \(int\)\(%s \+ %s\);$" % (b, c.group(1)), ls[k + 2])
        if not d or len(re.findall(r"\b%s\b" % c.group(1), "\n".join(ls))) != 3:
            continue
        for q in range(k - 1, max(-1, k - 4), -1):
            m = DEF.match(ls[q])
            if not m or _calls(ls[q]):
                break
            if m.group(2) == b:
                if re.match(r"^%s$" % _ONELOAD, m.group(3)) and not re.search(r"\b%s\b" % b, "\n".join(ls[k + 3:])):
                    b, ls[q] = m.group(3), ""
                break
        ls[k] = "%s%s = (int)(((int*)(%s))[(unsigned int)(%s)]);" % (ind, v, b, i)
        ls[k + 1] = "%s%s = (int)((int*)(%s) + (unsigned int)(%s));" % (ind, d.group(1), b, i)
        ls[k + 2] = ""
        done = True
    return head + "\n".join(l for l in ls if l) + tail if done else None


# ---- 64-bit words, by-value classes, a reference to this, --p

def bits64(text, va, img=None):
    """`and eax, K; xor ecx, ecx; or eax, ecx; je`: `(flags & K) != 0` with 64-bit flags."""
    return re.sub(r"(?m)^( +)(t\d+) = \(int\)\(\(\(int\)\(\*\(int\*\)(\(\(char\*\)\([^;]*?\)(?: \+ \d+)?\))\)\) & \(int\)(\d+)\);\n"
                  r"( +)(t\d+) = \(int\)\(\(int\)0\);\n +(t\d+) = \(int\)\(\2 \| \6\);\n( +)if \(\7 (==|!=) \(int\)0\)",
                  r"\1if ((*(unsigned __int64*)\3 & \4) \9 0)", text)


def ret64(text, va, img=None, lf=None):
    """eax and edx both set before every ret (`mov edx, [ecx + 4]`, `xor edx, edx`): a 64-bit result."""
    p = _fn(text, va)
    if not p or not getattr(lf, "ins", None):
        return None
    head, ls, tail = p
    if not re.search(r"(?m)^extern \"C\" int __\w+ FUN_%08x\(" % va, head):
        return None
    ok = False
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)return \(int\)\((t\d+)\);$", l)
        if not m:
            if re.match(r"^\s+return\b", l):
                return None
            continue
        d = DEF.match(ls[k - 1]) if k else None
        if not d or d.group(2) != m.group(2):
            return None
        e = d.group(3)
        q = re.match(r"^\(int\)\(\*\(int\*\)(\(\(char\*\)\(.*\)\))\)$", e)
        if q:
            ls[k] = "%sreturn *(__int64*)%s;" % (m.group(1), q.group(1))
            ls[k - 1] = ""
            ok = True
        elif re.match(r"^\(int\)\(\(int\)0\)$", e):
            ls[k] = m.group(1) + "return 0;"
        else:
            return None
    if not ok or not _edx_at_ret(lf.ins):
        return None
    head = re.sub(r"(?m)^(extern \"C\") int (__\w+ FUN_%08x\()" % va, r"\1 __int64 \2", head)
    return head + "\n".join(l for l in ls if l) + tail


def _edx_at_ret(I):
    """Some ret has edx written just before it (after the last call, with no use in between)."""
    for k, i in enumerate(I):
        if i.mnemonic != "ret":
            continue
        for q in range(k - 1, max(-1, k - 8), -1):
            o = I[q].op_str
            if I[q].mnemonic == "call" or I[q].mnemonic.startswith("j"):
                break
            if o.startswith("edx,"):
                return True
            if "edx" in o:
                break
    return False


def bvctor(text, va=0, img=None):
    """A class passed by value that is copied member by member (`mov edx, [ecx + 8]; mov [eax + 8], edx; mov ecx,
    [ecx + 0xc]`): one with a written copy constructor, where a plain struct's copy is scheduled as one block."""
    def f(m):
        n, k = m.group(1), int(m.group(2))
        if not 2 <= k <= 8:
            return m.group(0)
        d = ["d%d" % x for x in range(k)]
        return "struct %s { int %s; %s() {} %s(const %s& o) : %s {} };" % (
            n, ", ".join(d), n, n, n, ", ".join("%s(o.%s)" % (x, x) for x in d))
    if re.search(r"\.d\[", text):
        return None
    return re.sub(r"struct (il2c_bv\d+) \{ int d\[(\d+)\]; \};", f, text)


def selfref(text, va, img=None):
    """`int& r = t;` for the copy of this: a web c2 does not merge with the parameter's register."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    for k, l in enumerate(ls):
        m = re.match(r"^    (t\d+) = \(int\)\(\(int\)\(self\)\);$", l)
        if not m:
            continue
        t = m.group(1)
        if sum(1 for x in ls if re.match(r"^\s+%s = " % t, x)) != 1 or "goto " in "\n".join(ls):
            return None
        w = re.compile(r"\b%s\b" % t)
        if not any(w.search(x) for x in ls[k + 1:]):
            return None
        return head + "\n".join(ls[:k + 1] + ["    int& il2c_rs = %s;" % t] +
                                [w.sub("il2c_rs", x) for x in ls[k + 1:]]) + tail
    return None


def predec(text, va=0, img=None):
    """`mov ecx, [esi - 4]; sub esi, 4`: `--p; x = *p;`."""
    x = re.sub(r"(?m)^( +)(t\d+) = \(int\)\(\*\((int|unsigned char|unsigned short)\*\)\(\(char\*\)\((t\d+)\) - (\d+)\)\);\n"
               r" +\4 = \(int\)\(\4 - \(int\)\5\);$",
               r"\1\4 = (int)(\4 - (int)\5);\n\1\2 = (int)(*(\3*)((char*)(\4)));", text)
    return re.sub(r"(?m)^( +)(t\d+) = \(int\)\((t\d+) - \(int\)(\d+)\);\n((?: +t\d+ = .*\n)?) +\3 = \(int\)\(\2\);$",
                  lambda m: m.group(0) if re.search(r"\b%s\b" % m.group(3), m.group(5)) else
                  "%s%s = (int)(%s - (int)%s);\n%s" % (m.group(1), m.group(3), m.group(3), m.group(4),
                                                      re.sub(r"\b%s\b" % m.group(2), m.group(3), m.group(5)).rstrip("\n")), x)


def argin(text, va, img=None):
    """A load passed straight to the next call, written in the argument: `f(a, *p)`, not `x = *p; f(a, x)`."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\((\*\(int\*\)\(.*\))\);$", l)
        if not m:
            continue
        w = re.compile(r"\b%s\b" % m.group(2))
        us = [q for q, x in enumerate(ls) if q != k and w.search(x) and not re.match(r"^\s+int t\d+;$", x)]
        if len(us) != 1 or not k < us[0] <= k + 4 or len(w.findall(ls[us[0]])) != 1 or not _calls(ls[us[0]]) or \
                "(unsigned int)(%s)" % m.group(2) not in ls[us[0]] or _ind(ls[us[0]]) != _ind(l):
            continue
        names = set(re.findall(r"\bt\d+\b|\bv_l\w+|\ba\d+\b", m.group(3)))
        bad = False
        for x in ls[k + 1:us[0]]:
            d = DEF.match(x)
            bad |= not d and bool(x.strip()) or bool(d and (d.group(2) in names or _calls(x)))
        if bad:
            continue
        ls[us[0]] = ls[us[0]].replace("(unsigned int)(%s)" % m.group(2), "(unsigned int)((int)(%s))" % m.group(3))
        ls[k] = ""
        done = True
    return head + "\n".join(x for x in ls if x) + tail if done else None


def callres(text, va, img=None):
    """`*p = *f(x)`: a call's result used once by the next statement is written there, its object without a copy; the
    extra names change which register the other variables get (Spore 00806c60)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    body = "\n".join(ls)
    n = lambda t: len(re.findall(r"\b%s\b" % t, body)) - len(re.findall(r"(?m)^ +\w[\w ]* %s;$" % t, body))
    done = False
    for k in range(len(ls) - 1):
        l = ls[k]                                   # (as the line before left it: a copy of the call's result is the call
        m = DEF.match(l)                            #  by now, Spore 00c471c0)
        if not m or n(m.group(2)) != 2:
            continue
        t, nx = m.group(2), ls[k + 1]
        c = re.match(r"^\(int\)\((\(int\)\((?:a\d+|self)\)|t\d+)\)$", m.group(3))
        if c and re.search(r"\*\)\(%s\)\)->" % t, nx):
            ls[k + 1] = nx.replace("*)(%s))->" % t, "*)(%s))->" % c.group(1), 1)
        elif _calls(l) and (not _calls(nx) or os.environ.get("L2C_CALLRES2", "1") == "1" and re.match(r"^ +(?:t\d+ = )?(?:\(int\))?\(\(C_[0-9a-f]{8}\*\)\(%s\)\)->" % t, nx) and
                            "FUN_" not in nx.split("->", 1)[1].split("(", 1)[1]) and re.search(r"\(%s\)" % t, nx) and _ind(nx) == _ind(l) and \
                re.match(r"^ +[^{}]*;$", nx) and not re.match(r"^ +if ", nx):
            ls[k + 1] = nx.replace("(%s)" % t, "(%s)" % m.group(3), 1)
        else:
            continue
        ls[k] = ""
        done = True
    return head + "\n".join(x for x in ls if x) + tail if done else None


_STORE = re.compile(r"^\s+(\*\(([\w ]+)\*\)\(.*?\)) = (.*);$")


def arms(text, va, img=None):
    """Arms that each store their own values to the same places and return: the values in variables, stored once at the
    end (`if (a) { x = p; y = q; } else { x = 0; y = -1; } return R(x, y);`; c2 copies the short tail back)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    ls = [l for l in ls if l.strip()]
    if not ls or not re.match(r"^    return\b", ls[-1]) or "goto " in "\n".join(ls):
        return None
    ret, blocks, k = ls[-1].strip(), [], 0
    for k0 in range(len(ls)):
        if re.match(r"^    if \(.*\{$", ls[k0]):
            # the run of returning arms that ends with the function's last statements
            blocks, k = [], k0
            while k < len(ls) and re.match(r"^    if \(.*\{$", ls[k]):
                e = next((q for q in range(k + 1, len(ls)) if _ind(ls[q]) == 4), None)
                if e is None or ls[e] != "    }" or ls[e - 1].strip() != ret or \
                        any(re.match(r"^\s+return\b", x) for x in ls[k + 1:e - 1]):
                    break
                blocks.append((ls[k], ls[k + 1:e - 1]))
                k = e + 1
            if blocks and not any(re.match(r"^    (?:if|do|while|for|switch)\b", x) for x in ls[k:]):
                break
            blocks = []
    if not blocks:
        return None
    blocks.append((None, ls[k:-1]))
    runs = []
    for _c, b in blocks:
        run = []
        for x in reversed(b):
            m = _STORE.match(x)
            if not m:
                break
            run.insert(0, m.groups())
        runs.append(run)
    n = 0
    while all(len(r) > n for r in runs) and len({r[-1 - n][0] for r in runs}) == 1:
        n += 1
    if not n or all(len({r[-1 - q][2] for r in runs}) == 1 for q in range(n)):
        return None
    out = ["    %s il2c_r%d;" % (runs[0][q - n][1], q) for q in range(n)]
    out += ls[:k0]
    whole = "\n".join(ls)
    for x, ((c, b), run) in enumerate(zip(blocks, runs)):
        b, late = list(b[:len(b) - n]), []
        for q in range(n):
            ty, v = run[q - n][1], run[q - n][2]
            m = re.match(r"^\((?:int|unsigned int)\)\((t\d+)\)$", v)
            d = [z for z, y in enumerate(b) if m and re.match(r"^\s+%s = " % m.group(1), y)]
            if len(d) == 1 and _ind(b[d[0]]) == (8 if c else 4) and \
                    len(re.findall(r"\b%s\b" % m.group(1), whole)) - len(re.findall(r"int %s;" % m.group(1), whole)) == 2:
                b[d[0]] = b[d[0]].replace(m.group(1) + " = ", "il2c_r%d = " % q, 1)
            else:
                late.append("        il2c_r%d = %s;" % (q, v))
        out.append("    if" + c[6:] if c and not x else "    } else if" + c[6:] if c else "    } else {")
        out += [y if c else "    " + y for y in b] + late
    out.append("    }")
    out += ["    %s = il2c_r%d;" % (runs[0][q - n][0], q) for q in range(n)] + [ls[-1]]
    return head + "\n".join(out) + tail


def folded(text, va, img=None):
    """The address of one function written at several places, each time as a number in the code: functions with the same
    code that the linker folded (/OPT:ICF), so separate names in the source (c2 keeps one name's address in a register
    over all its uses). Each use gets its own name, `FUN_x_icf2`: to link, they all stand for FUN_x."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    seen, new = {}, []

    def f(m):
        a = m.group(1)
        seen[a] = seen.get(a, 0) + 1
        if seen[a] == 1:
            return m.group(0)
        new.append((a, "FUN_%s_icf%d" % (a, seen[a])))
        return "(int)&" + new[-1][1]
    body = re.sub(r"\(int\)&FUN_([0-9a-f]{8})\b(?!_)", f, "\n".join(ls))
    if not new:
        return None
    L = head.split("\n")
    for a, nm in new:
        d = next((x for x in L if re.search(r"\bFUN_%s\b" % a, x) and x.rstrip().endswith(";")), None)
        if d is None:
            return None
        L.insert(L.index(d) + 1, re.sub(r"\bFUN_%s\b" % a, nm, d))
    return "\n".join(L) + body + tail


def shared_names(text):
    """folded() gives every use of an address its own name. A variable that holds one (`t = (int)&FUN_x_icf6;`) may
    stand for the name of an earlier use: c2 then hoists the two such values of a loop-free stretch in the other order
    (Spore 0138c850). One version per variable, then all of them."""
    held = list(dict.fromkeys(re.findall(r"(?m)^\s+t\d+ = \(int\)\(\(int\)&(FUN_[0-9a-f]{8}_icf\d+)\);$", text)))[:6]
    share = lambda t, n: re.sub(r"&%s\b" % n, "&" + n.split("_icf")[0], t)
    out = [("icfname%d" % k, share(text, n)) for k, n in enumerate(held)]
    if len(held) > 1:
        for n in held:
            text = share(text, n)
        out.append(("icfnames", text))
    return out


def nulltwice(text, va, img=None):
    """`xor esi, esi; jmp` at the function's end: `m = mem ? new (mem) T : 0; if (m) m->AddRef();`, the second test
    gone (c2 sends the null arm past it). The lift has the call in the first arm."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done, k = False, 0
    while k < len(ls):
        m = re.match(r"^(\s+)if \((t\d+) (!=|==) \(int\)0\) \{$", ls[k])
        k += 1
        if not m:
            continue
        ind, t = m.group(1), m.group(2)
        mid = next((q for q in range(k, len(ls)) if ls[q].startswith(ind) and ls[q][len(ind)] != " "), None)
        if mid is None or ls[mid] != ind + "} else {":
            continue
        end = next((q for q in range(mid + 1, len(ls)) if ls[q].startswith(ind) and ls[q][len(ind)] != " "), None)
        if end is None or ls[end] != ind + "}":
            continue
        a, b = ls[k:mid], ls[mid + 1:end]
        if m.group(3) == "==":
            a, b = b, a
        z = re.match(r"^\s+(t\d+) = \(int\)\(\(int\)0\);$", b[0]) if len(b) == 1 else None
        if not z or len(a) < 2:
            continue
        u = z.group(1)
        c = re.match(r"^\s+\(\((\w+)\*\)\((?:\(\(int\)\()?(t\d+)\)*\)->(\w+\(\));$", a[-1])
        same = [x for x in a if re.match(r"^\s+%s = \(int\)\(%s\);$" % (u, t), x)]
        if not c or len(same) != 1:
            continue
        rest = a[:-1]
        if c.group(2) not in (t, u):
            if rest and re.match(r"^\s+%s = \(int\)\((?:%s|%s)\);$" % (c.group(2), t, u), rest[-1]):
                rest = rest[:-1]
            else:
                continue
        if not rest:
            continue
        new = [ind + "if (%s != (int)0) {" % t] + rest + [ind + "} else {"] + b + [
            ind + "}", ind + "if (%s != (int)0) {" % u, ind + "    ((%s*)(%s))->%s;" % (c.group(1), u, c.group(3)), ind + "}"]
        ls[k - 1:end + 1] = new
        k += len(new) - 1
        done = True
    return head + "\n".join(ls) + tail if done else None


_LD = r"\(int\)\((?:\(int\)\()?(\*\(int\*\)(?:g_[0-9a-f]{8}|\(\(char\*\)\((?:\(int\)\(\w+\)|\w+)\)(?: \+ \d+)?\)))\)?\)"


def preinc(text, va, img=None):
    """`if (++count < 1000)`: the loaded and the stepped value without names of their own, which would take registers
    before the ones around them."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    body = "\n".join(ls)
    uses = lambda t: len(re.findall(r"\b%s\b" % t, body)) - len(re.findall(r"(?m)^ +int %s;$" % t, body))
    done = False
    for k, l in enumerate(ls):
        a = re.match(r"^( +)(t\d+) = %s;$" % _LD, l)
        if not a or uses(a.group(2)) != 2:
            continue
        ind, t, M = a.groups()
        q = next((q for q in range(k + 1, min(k + 5, len(ls))) if re.search(r"\b%s\b" % t, ls[q])), None)
        if q is None or q + 2 >= len(ls) or any(not DEF.match(x) or _calls(x) for x in ls[k + 1:q]):
            continue
        b = re.match(r"^%s(t\d+) = \(int\)\(%s ([-+]) \(int\)(\d+)\);$" % (ind, t), ls[q])
        if not b or uses(b.group(1)) != 3:
            continue
        st = ("%s%s = (int)(%s);" % (ind, M, b.group(1)), "%s%s = %s;" % (ind, M, b.group(1)))
        z = next((z for z in range(q + 1, min(q + 4, len(ls) - 1)) if ls[z] in st), None)
        if z is None or any(not re.match(r"^ +\w+ = \(?(?:\(\w+\)\()*\w+\)*;$", x) for x in ls[q + 1:z]):
            continue
        u, w = ls[z + 1], re.compile(r"\b%s\b" % b.group(1))
        if len(w.findall(u)) != 1 or "&&" in u or "||" in u or M in u or not re.match(r"^%s\S" % re.escape(ind), u):
            continue
        new = ("++" if b.group(2) == "+" else "--") + M if b.group(3) == "1" else "%s %s= (int)%s" % (
            M, b.group(2), b.group(3))
        ls[z + 1] = w.sub(lambda _m: "(%s)" % new, u)
        ls[k] = ls[q] = ls[z] = ""
        done = True
    return head + "\n".join(x for x in ls if x) + tail if done else None


def u64(text, va=0, img=None):
    """A 64-bit result taken in halves: unsigned, `(unsigned)(pos >> 32)`; the signed shift leaves a dead `sar 31`."""
    return re.sub(r"(?<!unsigned )__int64\b", "unsigned __int64", text) if ">> (int)32" in text else None


def freread(text, va, img=None):
    """Floats: a parameter or a field read where it is used, not through a name (`x->a = f; r = f > x->b ? f : x->b;`).
    No store to the field in between, no call."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done = False
    for k, l in enumerate(ls):
        m = re.match(r"^    (t\d+) = (a\d+|\*\(float\*\)\(\(char\*\)\((t\d+|\(int\)\(\w+\))\)(?: \+ (\d+))?\));$", l)
        if not m or not any(x == "    float %s;" % m.group(1) for x in ls):
            continue
        t, w = m.group(1), re.compile(r"\b%s\b" % m.group(1))
        us = [q for q, x in enumerate(ls) if w.search(x) and x != "    float %s;" % t and q != k]
        if not us or us[0] < k or any(re.match(r"^\s+%s = " % t, ls[q]) for q in us):
            continue
        mid = ls[k + 1:us[-1]]
        if any(re.match(r"^\s*(?:do|while|for)\b", x) for x in mid):
            continue
        if m.group(3):
            off = int(m.group(4) or 0)
            if any(_calls(x) or re.match(r"^\s+%s = " % re.escape(m.group(3)), x) for x in mid):
                continue
            sts = [re.match(r"^\s+\*\((\w[\w ]*)\*\)\(\(char\*\)\((.*?)\)(?: \+ (\d+))?\) [-+*/]?= ", x) for x in mid
                   if re.match(r"^\s+[*(]+.* [-+*/]?= ", x)]
            if any(not z or z.group(2) != m.group(3) or int(z.group(3) or 0) == off for z in sts):
                continue
        elif any(re.match(r"^\s+%s = " % m.group(2), x) for x in mid):
            continue
        for q in us:
            ls[q] = w.sub(lambda _m: m.group(2), ls[q])
        ls[k] = ""
        done = True
    return head + "\n".join(x for x in ls if x) + tail if done else None


def swaph(text, va=0, img=None, nth=None):
    """Two neighbouring 16-bit fields zeroed: c2 stores the second first."""
    n = [-1]

    def f(m):
        n[0] += 1
        return m.expand(r"\3\4\1") if nth in (None, n[0]) else m.group(0)
    return re.sub(r"(?m)^( +\*\(unsigned short\*\)\(\(char\*\)\((\w+|\(int\)\(\w+\))\)(?: \+ \d+)?\) = [^;\n]*;\n)"
                  r"((?: +t\d+ = \(int\)\(\(int\)0\);\n)?)( +\*\(unsigned short\*\)\(\(char\*\)\(\2\)(?: \+ \d+)?\) = [^;\n]*;\n)",
                  f, text)


def lateload(text, va, img=None):
    """A field loaded among computations that do not use it, moved down to the first statement that stores, calls or
    branches: the scheduler moved it up (the value of an inlined call's object, after its arguments)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    done, k = False, 0
    while k < len(ls) - 1:
        l = ls[k]
        m = DEF.match(l)
        if not m or not re.match(r"^\(int\)\(\*\(int\*\)\(\(char\*\)\(.*\)\)$", m.group(3)) or _calls(l):
            k += 1
            continue
        t, names = m.group(2), set(re.findall(r"\b(?:t\d+|a\d+|v_l\w+|self)\b", m.group(3)))
        q = k + 1
        while q < len(ls):
            d = re.match(r"^\s+(\w+) = .*;$", ls[q])
            if not d or _calls(ls[q]) or _ind(ls[q]) != _ind(l) or d.group(1) in names or re.search(r"\b%s\b" % t, ls[q]):
                break
            q += 1
        if q - 1 > k and any(not DEF.match(x) or "float" in x or " | " in x or " & " in x for x in ls[k + 1:q]):
            ls.insert(q - 1, ls.pop(k))
            done = True
            k = q
        else:
            k += 1
    return head + "\n".join(ls) + tail if done else None


def paramvar(text, va, img=None):
    """`t = a12; do { .. t += 96; } while (..); return t;`: the parameter itself is the loop's variable."""
    m = re.search(r"(?m)^[^\n;]*\bFUN_%08x\(([^)]*)\)[^;{\n]*\n\{\n" % va, text)
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    for a in re.findall(r"\bint (a\d+)\b", m.group(1)):
        d = [k for k, l in enumerate(ls) if re.match(r"^\s+t\d+ = \(int\)\(\(int\)\(%s\)\);$" % a, l)]
        w = re.compile(r"\b%s\b" % a)
        if len(d) != 1 or any(re.match(r"^\s+%s [-+*/|&^]?= " % a, l) or re.search(r"&\(?%s\b" % a, l) for l in ls):
            continue
        k = d[0]
        t = re.match(r"^\s+(t\d+)", ls[k]).group(1)
        e = next((q for q in range(k + 1, len(ls)) if ls[q].strip() and _ind(ls[q]) < _ind(ls[k])), len(ls))
        if any(w.search(x) for x in ls[k + 1:e]) or e < len(ls) and (
                not re.match(r"^\s+return\b", ls[e - 1]) and any(w.search(x) for x in ls[e:])) or \
                sum(bool(re.match(r"^\s+%s = " % t, x)) for x in ls) < 2 or \
                any(re.search(r"\b%s\b" % t, x) for x in ls[:k] if x != "    int %s;" % t):
            continue
        out = [x for q, x in enumerate(ls) if q != k and x != "    int %s;" % t]
        return head + re.sub(r"\b%s\b" % t, a, "\n".join(out)) + tail
    return None


_PUSHNEW = re.compile(
    r"mov eax, dword ptr fs:\[0\];push -1;push \w+;push eax;mov dword ptr fs:\[0\], esp;mov eax, dword ptr \[ecx \+ (\w+)\];"
    r"sub esp, 8;cmp eax, dword ptr \[ecx \+ (\w+)\];jae \w+;lea edx, \[eax \+ (\w+)\];mov dword ptr \[esp\], eax;"
    r"mov dword ptr \[ecx \+ \1\], edx;mov dword ptr \[esp \+ 4\], eax;mov dword ptr \[esp \+ 0x10\], 0;test eax, eax;je \w+;"
    r"mov ecx, dword ptr \[esp \+ 0x18\];push ecx;mov ecx, eax;call (0x\w+);.*"
    r"mov edx, dword ptr \[esp \+ 0x18\];push edx;push eax;call (0x\w+);[^;]*;[^;]*;add esp, 0x14;ret 4")


def pushnew(lf, va):
    """`if (e < c) new (e++) T(a); else ins(e, a);` of a vector's push_back under /EHsc: the two temporaries of `e++`
    and the constructor's unwind state come only from this form (Spore 006f0810)."""
    t = ";".join(("%s %s" % (i.mnemonic, i.op_str)).strip() for i in getattr(lf, "ins", []))
    m = _PUSHNEW.match(t)
    if not m:
        return None
    e, c, n, f, g = (int(x, 0) for x in m.groups())
    return """struct C_%08x { void FUN_%08x(unsigned int, unsigned int); };
struct P_%08x { char pad[%d]; P_%08x(unsigned int); __forceinline static void* operator new(unsigned int, void* w) { return w; } __forceinline static void operator delete(void*, void*) {} };

void __fastcall FUN_%08x(char* self, int edx_unused, int a4)
{
    if (*(P_%08x**)(self + %d) < *(P_%08x**)(self + %d)) {
        new ((*(P_%08x**)(self + %d))++) P_%08x((unsigned int)(a4));
    } else {
        ((C_%08x*)(self))->FUN_%08x((unsigned int)(*(int*)(self + %d)), (unsigned int)(a4));
    }
}
""" % (g, g, f, n, f, va, f, e, f, c, f, e, f, g, g, e)


def _bysites(ins):
    """{call target or ("v", slot): (words before the structure, words of it)} of the calls that build an argument in
    place: `sub esp, K; mov r, esp; mov [r], ..; .. call`."""
    out = {}
    for i, x in enumerate(ins):
        m = re.match(r"^esp, (0x[0-9a-f]+|\d+)$", x.op_str) if x.mnemonic == "sub" else None
        k = int(m.group(1), 0) if m else 0
        if not m or k % 4 or not 8 <= k <= 64:
            continue
        reg, filled, n, obj = None, False, 0, False
        for j in range(i + 1, min(i + 60, len(ins))):
            y = ins[j]
            t = "%s %s" % (y.mnemonic, y.op_str)
            a = re.match(r"^mov (e\w\w), esp$", t)
            if a and reg is None:
                reg = a.group(1)
            elif reg and re.match(r"^mov dword ptr \[%s(?: \+ \w+)?\], " % reg, t):
                filled = True
            elif re.match(r"^\w+ ecx, ", t):
                obj = True
            elif y.mnemonic == "push":
                n += 1
            if y.mnemonic == "call":
                if not filled:
                    break
                c = re.match(r"^(0x[0-9a-f]+)$", y.op_str)
                v = re.match(r"^dword ptr \[e\w\w(?: \+ (\w+))?\]$", y.op_str)
                if c:
                    f = reg == "ecx" and not obj or len(out.get(int(c.group(1), 16), ())) > 2
                    out[int(c.group(1), 16)] = (n, k // 4) + ((1,) if f else ())
                    if j + 2 < len(ins) and "%s %s" % (ins[j + 1].mnemonic, ins[j + 1].op_str) == "mov ecx, eax" and \
                            ins[j + 2].mnemonic == "call":
                        continue        # the object's getter, between the arguments and the call
                elif v:
                    out["v", int(v.group(1) or "0", 0) // 4] = (n, k // 4)
                elif re.match(r"^e\w\w$", y.op_str):
                    for z in reversed(ins[:j]):
                        w = re.match(r"^%s, dword ptr \[e\w\w(?: \+ (\w+))?\]$" % y.op_str, z.op_str)
                        if z.mnemonic == "mov" and z.op_str.startswith(y.op_str + ","):
                            if w:
                                out["v", int(w.group(1) or "0", 0) // 4] = (n, k // 4)
                            break
                break
            if y.mnemonic.startswith(("j", "ret")) or re.search(r"^(?:add|sub) esp", t):
                break
    return out


def _argsplit(s, i):
    """The arguments of the call whose `(` is at s[i], and the index after its `)`."""
    d, a, out = 0, i + 1, []
    for k in range(i, len(s)):
        if s[k] == "(":
            d += 1
        elif s[k] == ")":
            d -= 1
            if not d:
                out.append(s[a:k].strip())
                return [x for x in out if x], k + 1
        elif s[k] == "," and d == 1:
            out.append(s[a:k].strip())
            a = k + 1
    return None, i


def _strip(e):
    while True:
        m = re.match(r"^\((?:unsigned )?int\)(?=[(*])", e)
        if m:
            e = e[m.end():]
        elif e.startswith("(") and e.endswith(")") and _argsplit(e, 0)[1] == len(e) and "," not in e:
            e = e[1:-1]
        else:
            return e


def _place(e, defs, deep=0):
    """(base, offset) of a loaded word, through names assigned once."""
    e = _strip(e)
    if deep < 6 and e in defs:
        return _place(defs[e], defs, deep + 1)
    m = re.match(r"^\*\((?:volatile )?int\*\)(g_([0-9a-f]{8})|\(\(char\*\)(\(.*\))(?: \+ (\d+))?\))$", e)
    if not m:
        return None
    if m.group(2):
        return "g", int(m.group(2), 16)
    b, off = _strip(m.group(3)), int(m.group(4) or 0)
    for _i in range(6):
        d = _strip(defs.get(b, "")) if b in defs else b
        a = re.match(r"^(t\d+|\(int\)\(self\)|self) \+ \(int\)(\d+)$", d)
        if a:
            b, off = _strip(a.group(1)), off + int(a.group(2))
        elif b in defs and re.match(r"^(?:t\d+|self|a\d+)$", d):
            b = d
        else:
            break
    return b, off


def bykey(text, va, img=None, lf=None):
    """Words handed over as one structure by value (the compiler makes room and stores them through a register): read
    whole where they are neighbours in memory, else gathered in a local structure."""
    sites = _bysites(getattr(lf, "ins", None) or []) if lf is not None else {}
    p = _fn(text, va)
    if not sites or not p:
        return None
    head, ls, tail = p
    cnt, defs = {}, {}
    for l in ls:
        m = DEF.match(l)
        if m:
            cnt[m.group(2)] = cnt.get(m.group(2), 0) + 1
            defs[m.group(2)] = m.group(3)
    defs = {k: v for k, v in defs.items() if cnt[k] == 1}
    sizes, locs, over = set(), [], {}
    for k in range(len(ls)):
        l = ls[k]
        for key, (b, n, *free) in sites.items():
            pat = r"->s%d(?=\()" % key[1] if isinstance(key, tuple) else r"\bFUN_%08x(?=\()" % key
            m = re.search(pat, l)
            if not m:
                continue
            args, e = _argsplit(l, m.end())
            if not args or len(args) < b + n or any("il2c_b" in x or not re.match(r"^\(+(?:unsigned )?int\)", x) for x in args[b:b + n]):
                continue
            g = args[b:b + n]
            pl = [_place(x, defs) for x in g]
            if None not in pl and all(x == (pl[0][0], pl[0][1] + 4 * i) for i, x in enumerate(pl)):
                new = "*(il2c_k%d*)%s" % (n, "g_%08x" % pl[0][1] if pl[0][0] == "g" else "((char*)(%s) + %d)" % pl[0])
                pre = []
            elif re.match(r"^\s*(?:\}|while|for)", l):
                continue
            else:
                v = "il2c_kv%d" % len(locs)
                locs.append((v, n))
                ind = re.match(r"^\s*", l).group(0)
                pre = ["%s%s.m%d = (int)(%s);" % (ind, v, i, x) for i, x in enumerate(g)]
                new = v
            sizes.add(n)
            over[key] = (b, n, len(args))
            a = m.start()
            q = re.search(r"\(\(C_%08x\*\)\((?:(?!->).)*\)\)->$" % key, l[:a]) if free else None
            if q:           # the object's register holds the structure's address: no object
                a = q.start()
                if "__cdecl FUN_%08x(" % key not in head:
                    c = re.search(r"(?m)^struct C_%08x .*\n" % key, head)
                    head = head[:c.start()] + 'extern "C" int __cdecl FUN_%08x(...);\n' % key + head[c.start():]
                head = re.sub(r"(__cdecl FUN_%08x)\([^()\n]*\);" % key, r"\1(...);", head)
                over.pop(key)
            l = l[:a] + l[m.start():m.end()] + "(" + ", ".join(args[:b] + [new] + args[b + n:]) + ")" + l[e:]
            ls[k] = "\n".join(pre + [l])
            break
    if not sizes:
        return None
    for key, (b, n, _c) in over.items():
        if isinstance(key, tuple):
            cls = set(re.findall(r"\(\((il2c_vc\d+)\*\)(?:(?!->).)*->s%d\([^\n]*il2c_k" % key[1], "\n".join(ls)))
            for c in cls:
                m = re.search(r"struct %s \{\n(?:.*\n)*?    virtual [\w ]+\*? ?s%d(?=\()" % (c, key[1]), head)
                a, e = _argsplit(head, m.end()) if m else (None, 0)
                if not a or len(a) < b + n:
                    return None
                head = head[:m.end()] + "(" + ", ".join(a[:b] + ["il2c_k%d" % n] + a[b + n:]) + ")" + head[e:]
        else:
            m = re.search(r"(?m)^struct C_%08x \{ ([\w ]+?\**) ?FUN_%08x(?=\()" % (key, key), head)
            if not m:           # a free function: any arguments
                head = re.sub(r"(__cdecl FUN_%08x)\([^()\n]*\);" % key, r"\1(...);", head)
                continue
            a, e = _argsplit(head, m.end())
            if not a or len(a) < b + n:
                return None
            head = head[:e] + "; %s FUN_%08x(%s)" % (
                m.group(1), key, ", ".join(a[:b] + ["il2c_k%d" % n] + a[b + n:])) + head[e:]
    q = re.search(r"(?m)^[^\n]*\bFUN_%08x\([^\n]*\n\{\n$" % va, head)
    if not q:
        return None
    decl = "".join("struct il2c_k%d { int %s; };\n" % (n, ", ".join("m%d" % i for i in range(n))) for n in sorted(sizes))
    return decl + head + "".join("    il2c_k%d %s;\n" % (n, v) for v, n in locs) + "\n".join(ls) + tail


def _live(ls, a, b):
    """The lines a..b-1 without the blocks inside that end in a return."""
    out, k = [], a
    while k < b:
        if ls[k].endswith("{"):
            e = next((q for q in range(k + 1, b) if ls[q].strip() and _ind(ls[q]) <= _ind(ls[k])), None)
            if e and ls[e].strip() == "}" and re.match(r"^\s+return\b", ls[e - 1]):
                k = e + 1
                continue
        out.append(ls[k])
        k += 1
    return out


def samediff(text, va, img=None):
    """`mov eax, esi; sub eax, esi`: a pointer minus itself that c2 did not fold is the field read twice in the source
    (`l = e; memcpy(f, l, (char*)e - (char*)l)`)."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    defs, done = {}, False
    for k, l in enumerate(ls):
        m = DEF.match(l)
        if m:
            defs.setdefault(m.group(2), []).append((k, m.group(3)))
    for k, l in enumerate(ls):
        m = DEF.match(l)
        d = re.match(r"^\(int\)\((t\d+) - (t\d+)\)$", m.group(3)) if m else None
        if not d:
            continue
        a, b = d.groups()
        if len(defs.get(a, [])) == 1 and len(defs.get(b, [])) == 1 and _strip(defs[a][0][1]) == b and \
                re.match(r"^\(int\)\(+(?:int\)\()?\*\(int\*\)", defs[b][0][1]):
            q = defs[a][0][0]
            if any(_calls(x) or re.match(r"^\s+\*\(", x) for x in _live(ls, defs[b][0][0] + 1, q)):
                continue
            ls[q] = ls[q].replace("(int)(%s)" % b, defs[b][0][1])
            done = True
    return head + "\n".join(ls) + tail if done else None


def constcopy(text, va, img=None):
    """A local structure filled with constants that went through registers first: a constant structure copied."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    body = "\n".join(ls)
    k, done, out, n_ = 0, set(), [], 0
    while k < len(ls):
        vals, names, j = {}, {}, k
        var = None
        while j < len(ls):
            c = re.match(r"^\s+(t\d+) = \(int\)\(\(int\)(\d+|\(-\d+\))\);$", ls[j])
            w = re.match(r"^\s+\(?\*\(int\*\)&(v_l\w+)\[(\d+)\]\)? = \(int\)\((t\d+)\);$", ls[j])
            if c and c.group(1) not in names and len(re.findall(r"\b%s\b" % c.group(1), body)) == 3:
                names[c.group(1)] = c.group(2)
            elif w and w.group(3) in names and var in (None, w.group(1)) and int(w.group(2)) not in vals:
                var = w.group(1)
                vals[int(w.group(2))] = names[w.group(3)]
            else:
                break
            j += 1
        n = len(vals)
        if n >= 2 and len(names) == n and sorted(vals) == list(range(n)) and "int %s[%d];" % (var, n) in body:
            ind = " " * _ind(ls[k])
            out.append("%sconst il2c_cs%d il2c_cc%d = { %s };" % (ind, n, n_, ", ".join(vals[i] for i in range(n))))
            out.append("%s*(il2c_cs%d*)&%s = il2c_cc%d;" % (ind, n, var, n_))
            n_ += 1
            done.add(n)
            k = j
        else:
            out.append(ls[k])
            k += 1
    q = re.search(r"(?m)^[^\n]*\bFUN_%08x\([^\n]*\n\{\n$" % va, head)
    if not done or not q:
        return None
    return "".join("struct il2c_cs%d { int d[%d]; };\n" % (n, n) for n in sorted(done)) + head + "\n".join(
        _drop_decl(out, set(re.findall(r"\bt\d+\b", body)))) + tail


def _ustrip(e):
    while True:
        e = e.strip()
        m = re.match(r"^\((?:unsigned char|bool|unsigned int|int)\)(?=[(*\w])", e)
        if m and not _top_amp(e) and not re.match(r"^\(int\)\(t\d+\) != ", e):
            e = e[m.end():]
        elif e.startswith("(") and e.endswith(")") and (_argsplit(e, 0)[1] == len(e)):
            e = e[1:-1]
        else:
            return e


def _top_amp(e):
    """Index of an `&` operator outside all brackets, or 0."""
    d = 0
    for k, c in enumerate(e):
        d += (c == "(") - (c == ")")
        if c == "&" and not d and k and e[k - 1] == " " and e[k + 1:k + 2] == " ":
            return k
    return 0


def okchain(text, va, img=None):
    """`bool ok = true; ok &= c != 0; ok &= f(c); return ok;`: the `and bl, 1` of the first step, and each result
    folded in at once. The value stored in a global is read from there again."""
    p = _fn(text, va)
    if not p or "goto " in text:
        return None
    head, ls, tail = p
    body = "\n".join(ls)
    while ls and not ls[-1].strip():
        ls.pop()
    ret = re.match(r"^    return \((?:unsigned char|bool|int)\)(\(.*\));$", ls[-1]) if ls else None
    if not ret:
        return None
    defs = {}
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)(t\d+) = (.*);$", l)
        if m:
            defs.setdefault(m.group(2), []).append((k, m.group(3)))
    uses = lambda t: len(re.findall(r"\b%s\b" % t, body)) - len(defs.get(t, [])) - 1
    leaves, gone, one = [], set(), [False]

    def walk(e, at):
        e = _ustrip(e)
        k = _top_amp(e)
        if k:
            return walk(e[:k], at) and walk(e[k + 1:], at)
        if e == "1":
            one[0] = True
            return True
        if re.match(r"^t\d+$", e) and len(defs.get(e, [])) == 1 and uses(e) == 1:
            q, x = defs[e][0]
            if _ind(ls[q]) != 4:
                return False
            gone.add(q)
            return walk(x, q)
        leaves.append((at, e))
        return True

    if not walk(ret.group(1), len(ls) - 1) or not one[0] or len(leaves) < 2:
        return None
    leaves.sort(key=lambda x: x[0])
    out, new_head, first = {}, head, None
    for at, e in leaves:
        c = re.match(r"^FUN_([0-9a-f]{8})\(.*\)$", e)
        z = re.match(r"^\(int\)\((t\d+)\) != \(int\)\(\(int\)0\)$", e)
        if c:
            d = re.sub(r"(?m)^(extern \"C\" )(?:int|unsigned char|bool) (__cdecl FUN_%s\()" % c.group(1), r"\1bool \2", new_head)
            if d == new_head and "bool __cdecl FUN_%s(" % c.group(1) not in d:
                return None
            new_head = d
        elif z:
            t = z.group(1)
            g = next((q for q in range(at + 1, min(at + 3, len(ls)))
                      if re.match(r"^    \*\(int\*\)g_[0-9a-f]{8} = \(int\)\(%s\);$" % t, ls[q])), None)
            if g is not None:
                G = ls[g].split(" = ")[0].strip()
                for q in range(g + 1, len(ls)):
                    ls[q] = re.sub(r"\b%s\b" % t, G, ls[q])
                first = (t, G)
                e = "%s != 0" % G
                at = g + 0.5
        else:
            return None
        out.setdefault(at, []).append(e)
    if first:
        out = {k: [re.sub(r"\b%s\b" % first[0], first[1], x) if k > min(out) else x for x in v] for k, v in out.items()}
    res = ["    bool il2c_ok = true;"]
    for q, l in enumerate(ls[:-1]):
        if q not in gone:
            res.append(l)
        for k in (q, q + 0.5):
            res += ["    il2c_ok &= %s;" % x for x in out.get(k, [])]
    res += ["    il2c_ok &= %s;" % x for x in out.get(len(ls) - 1, [])]
    res.append("    return il2c_ok;")
    new_head = re.sub(r'(?m)^(extern "C" )?(?:int|unsigned char) (?=[^;\n]*\bFUN_%08x\([^;\n]*\n\{)' % va, r"\1bool ", new_head)
    return new_head + "\n".join(_drop_decl(res, set(re.findall(r"\bt\d+\b", body)))) + tail


def refarg(text, va, img=None):
    """A reference-counting pointer passed by value (`push ecx; mov eax, esp; mov [eax], edi; test edi, edi; je;` and a
    call through edi's table or a count): the object is made in the argument, so the step belongs to its constructor,
    and the arguments pushed before it to the outer call."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    cls, done, k = [], set(), 0
    while k < len(ls):
        c = re.match(r"^(\s*)if \((t\d+) != \(int\)0\) \{$", ls[k])
        e = next((q for q in range(k + 1, min(k + 5, len(ls))) if c and ls[q] == c.group(1) + "}"), None)
        if not c or e is None or e == k + 1:
            k += 1
            continue
        T, x, rest = c.group(2), ls[e - 1].strip(), None
        a = re.match(r"^(t\d+) = \(int\)\(%s\);$" % T, ls[k + 1].strip()) if e == k + 3 else None
        o = "(?:%s%s)" % (T, "|" + a.group(1) if a else "")
        v = re.match(r"^\(\(il2c_vc(\d+)\*\)\(%s\)\)->s(\d+)(?=\()" % o, x)
        i = re.match(r"^\*\(int\*\)\(\(char\*\)\(%s\) \+ (\d+)\) \+= \(int\)1;$" % o, x)
        if e > k + 2 and not a or not v and not i:
            k += 1
            continue
        if v:
            args, _e = _argsplit(x, v.end())
            if args and not (re.match(r"^il2c_bi_i\(\(int\)\(%s\)\)$" % T, args[0])):
                k += 1
                continue
            rest = args[1:] if args else []
            step = "((%sil2c_rv%d*)p)->s%s();" % ("", len(cls), v.group(2))
            n = int(v.group(2))
        else:
            rest, step, n = [], "*(int*)((char*)p + %s) += 1;" % i.group(1), -1
        q = e + 1
        while q < len(ls) and not _calls(ls[q]) and DEF.match(ls[q]):
            q += 1
        m = re.search(r"\bFUN_([0-9a-f]{8})(?=\()", ls[q]) if q < len(ls) else None
        if not m or "__cdecl FUN_%s(" % m.group(1) not in head or _ind(ls[q]) != _ind(ls[k]):
            k += 1
            continue
        args, z = _argsplit(ls[q], m.end())
        at = next((j for j, y in enumerate(args or []) if _strip(y) == T), None)
        name, src = "il2c_rp%d" % len(cls), T
        # the pointer's own load inside the constructor: T is loaded just before, at most one step of the index between
        for b in range(k - 1, max(k - 3, -1), -1):
            y = re.match(r"^\s+%s = \(int\)\((\*\(int\*\)\(.*\))\);$" % T, ls[b])
            if y and len(re.findall(r"\b%s\b" % T, "\n".join(ls[:k] + ls[e + 1:q] + ls[q + 1:]))) == 2:
                src = y.group(1)
                if b == k - 2:
                    st = re.match(r"^\s+(t\d+) = \(int\)\(\1 - \(int\)1\);$", ls[k - 1])
                    ad = re.match(r"^(.*\((t\d+)\)\*(\d+))(?: - (\d+))?\)$", src)
                    if not st or not ad or ad.group(2) != st.group(1):
                        src = T
                        break
                    o_ = int(ad.group(3)) - int(ad.group(4) or 0)
                    src = ad.group(1) + (" %s %d" % ("+" if o_ > 0 else "-", abs(o_)) if o_ else "") + ")"
                ls[b] = ""
                break
            if not re.match(r"^\s+t\d+ = \(int\)\(t\d+ - \(int\)1\);$", ls[b]):
                break
        if at is None and rest:
            args = args + ["%s(%s)" % (name, src)] + rest
            fl = False
        elif at is not None and not rest:
            fl = i and at + 1 < len(args) and args[at + 1].startswith("*(float*)")
            args[at:at + (2 if fl else 1)] = ["%s(%s%s)" % (name, src, ", " + args[at + 1] if fl else "")]
        else:
            k += 1
            continue
        j = 0
        while j + 2 < len(args):        # a triple of floats after it: a vector by value
            w = args[j:j + 3]
            if all(re.match(r"^(?:t|a)\d+$", y) and re.search(r"\bfloat %s\b" % y, text) for y in w):
                args[j:j + 3] = ["il2c_rf3(%s)" % ", ".join(w)]
                done.add("f3")
            j += 1
        ls[q] = ls[q][:m.end()] + "(" + ", ".join(args) + ")" + ls[q][z:]
        head = re.sub(r"(__cdecl FUN_%s)\([^()\n]*\);" % m.group(1), r"\1(...);", head)
        cls.append(("struct il2c_rv%d { %s };\n" % (len(cls), " ".join("virtual void s%d();" % y for y in range(n + 1))) if v else "") +
                   "struct %sh { int p; __forceinline %sh(const int& x) : p(x) { if (p) %s } %sh(const %sh&); };\n"
                   "struct %s { %sh h;%s __forceinline %s(const int& x%s) : h(x)%s {} %s(const %s&); };\n" % (
                       name, name, step, name, name,
                       name, name, " float f;" if fl else "", name, ", const float& y" if fl else "", ", f(y)" if fl else "", name, name))
        b = q - 1       # arithmetic for one argument belongs in it: it is computed after the objects are made
        while b > e:
            y = DEF.match(ls[b])
            w = re.compile(r"\b%s\b" % y.group(2)) if y else None
            if not y or not re.match(r"^\(int\)\(", y.group(3)) or sum(len(w.findall(z)) for z in ls[b + 1:]) != 1 or \
                    len(w.findall(ls[q])) != 1 or w.search(y.group(3)) and not re.search(r"^\s+%s = " % y.group(2), "\n".join(ls[:b]), re.M):
                break
            ls[q] = w.sub(lambda _m: "(%s)" % y.group(3), ls[q])
            ls[b] = ""
            b -= 1
        ls[k:e + 1] = []
    q = re.search(r"(?m)^[^\n]*\bFUN_%08x\([^\n]*\n\{\n$" % va, head)
    if not cls or not q:
        return None
    if "f3" in done:
        cls.append("struct il2c_rf3 { float x, y, z; __forceinline il2c_rf3(float a, float b, float c) : x(a), y(b), z(c) {} il2c_rf3(const il2c_rf3&); };\n")
    # a class with a copy constructor does not go through `...`: the callees take it by type
    h = head[:q.start()] + "".join(cls) + head[q.start():]
    for f in set(re.findall(r"FUN_([0-9a-f]{8})\([^\n]*il2c_rp\d", "\n".join(ls))):
        sig = None
        for l in ls:
            m = re.search(r"\bFUN_%s(?=\()" % f, l)
            if m and "il2c_rp" in l:
                a, _z = _argsplit(l, m.end())
                sig = ", ".join(re.match(r"il2c_r\w+", y).group(0) if y.startswith("il2c_r") else
                                "float" if re.match(r"^\*\(float\*\)", y) or re.search(r"\bfloat %s\b" % re.escape(y), text)
                                else "unsigned int" for y in a)
        d = re.search(r"(?m)^extern \"C\" ([\w ]+?) __cdecl FUN_%s\(\.\.\.\);\n" % f, h)
        if not d or not sig:
            return None
        c0 = max(h.rfind("\n", 0, h.index("struct " + x)) + 1 for x in re.findall(r"il2c_r[pf]\d+", sig)) if "il2c_r" in sig else 0
        h = h[:d.start()] + h[d.end():]
        q = re.search(r"(?m)^[^\n]*\bFUN_%08x\([^\n]*\n\{\n$" % va, h)
        h = h[:q.start()] + "%s __cdecl FUN_%s(%s);\n" % (d.group(1), f, sig) + h[q.start():]
    return h + "\n".join(ls) + tail


def nulltail(text, va, img=None):
    """`p = mem ? new (mem) T : 0; p->f(a); return p;`: c2 copies the code after the join into both arms, and the copy
    for the null pointer works on the constant 0. One tail again."""
    p = _fn(text, va)
    if not p:
        return None
    head, ls, tail = p
    body = [k for k, l in enumerate(ls) if l.strip()]
    k = next((k for k in reversed(body) if ls[k] == "    }"), None)
    if k is None:
        return None
    o = next((q for q in range(k - 1, -1, -1) if ls[q].startswith("    if (") and _ind(ls[q]) == 4), None)
    m = re.match(r"^    if \((t\d+) != \(int\)0\) \{$", ls[o]) if o is not None else None
    t2 = [l for l in ls[k + 1:] if l.strip()]
    z = re.match(r"^    (t\d+) = \(int\)\(\(int\)0\);$", t2[0]) if t2 else None
    n = len(t2) - 1
    if not m or not z or n < 2 or k - n <= o + 1 or not re.match(r"^\s+return\b", t2[-1]):
        return None
    M, Z, a, names = m.group(1), z.group(1), ls[k - n:k], {}
    names[Z] = M
    for x, y in zip(a, t2[1:]):
        if x[4:] != re.sub(r"\b(?:t\d+|il2c_vc\d+)\b", lambda w: names.get(w.group(0), w.group(0)), y):
            u, v = re.findall(r"\b(?:t\d+|il2c_vc\d+)\b", x), re.findall(r"\b(?:t\d+|il2c_vc\d+)\b", y)
            if len(u) != len(v):
                return None
            for i, j in zip(u, v):
                if names.setdefault(j, i) != i:
                    return None
            if x[4:] != re.sub(r"\b(?:t\d+|il2c_vc\d+)\b", lambda w: names.get(w.group(0), w.group(0)), y):
                return None
    new = ls[:k - n] + ["        il2c_nt = %s;" % M, "    } else {", "        il2c_nt = (int)0;", "    }"] + [
        re.sub(r"\b%s\b" % M, "il2c_nt", x[4:]) for x in a]
    return head + "    int il2c_nt;\n" + "\n".join(_drop_decl(new, set(names))) + tail


def sret(text, va, img=None):
    import il2c_lift
    return il2c_lift.by_value(text, va)


RULES = [("bykey", bykey), ("js8", js8), ("noret", noret), ("unbias", unbias), ("result", result), ("onetail", onetail),
         ("flagged", flagged), ("keepread", keepread),
         ("again", lambda t, v, i=None: keepread(t, v, i, first=True)),
         ("addrfirst", addrfirst), ("counted", counted), ("whole64", whole64), ("built", built),
         ("bypair", lambda t, v, i=None: byval(t, v, i, pair=True)), ("byval", byval), ("byvalp", byvalp), ("elemptr", elemptr), ("bits64", bits64), ("ret64", ret64),
         ("bvctor", bvctor), ("predec", predec), ("selfref", selfref), ("argin", argin), ("callres", callres), ("arms", arms), ("folded", folded), ("nulltwice", nulltwice), ("preinc", preinc), ("uhalf", u64), ("paramvar", paramvar), ("nulltail", nulltail), ("samediff", samediff), ("constcopy", constcopy), ("okchain", okchain), ("refarg", refarg), ("freread", freread), ("lateload", lateload),
         ("swaph", swaph), ("sret", sret), ("inreg", inreg),
         ("bytel", bytel), ("loads", loads),
         ("divload", divload)]
SINGLES = [("swaph", swaph), ("divload", divload), ("loads", loads)]      # (each place alone too)


def variants(vs, va, img, have, lf=None, first=None):
    """New (name, text) versions: for the first few different readings, every rule that changes the text alone, then all
    of them together."""
    off = set(os.environ.get("L2C_STRUCTFIX_OFF", "").split(","))
    out, base = [], []
    for n, t in vs:
        if n in ("regs", "plain", "natural", "structured", "guard", "read", "goto", "reuse") or n.endswith(
                ("+reload", "+fold", "+value", "+rsall", "+raise", "+inplace")) and n.count("+") == 1:
            base.append((n, t))
    if vs and vs[0] not in base:
        base.insert(0, vs[0])
    # plain readings first, then the ones with values named or raised, then the rest
    base.sort(key=lambda x: 0 if "+" not in x[0] else 1 if x[0].endswith(("+value", "+raise")) else 2)
    hit = {}
    if "pushnew" not in off and lf is not None:
        x = pushnew(lf, va)
        if x:
            out.append(("pushnew", x))
    for n, t in base[:20]:
        every, tags = t, []
        for tag, fn in RULES:
            if tag in off:
                continue
            if tag == "inreg":
                fn = lambda t_, v_, i_=None: inreg(t_, v_, i_, lf=lf)
            if tag == "ret64":
                fn = lambda t_, v_, i_=None: ret64(t_, v_, i_, lf=lf)
            if tag == "bykey":
                fn = lambda t_, v_, i_=None, f_=fn: f_(t_, v_, i_, lf=lf)
            try:
                x = fn(t, va, img)
            except Exception:
                x = None
            if not x or x == t:
                continue
            if x not in have and hit.get(tag, 0) < 8:
                have.add(x)
                hit[tag] = hit.get(tag, 0) + 1
                out.append((n + "+" + tag, x))
            if tag in ("loads", "divload", "selfref", "argin", "callres", "lateload", "byvalp"):
                continue
            try:
                y = fn(every, va, img) if tags else x
            except Exception:
                y = None
            if y and y != every and not (tag in ("again", "keepread")):
                every = y
                tags.append(tag)
        if len(tags) > 1 and every not in have:
            have.add(every)
            out.append((n + "+sfix", every))
    for n, t in base[:2]:
        for tag, fn in SINGLES:
            if tag in off:
                continue
            for j in range(6):
                try:
                    x = fn(t, va, img, nth=j)
                except Exception:
                    x = None
                if x and x != t and x not in have:
                    have.add(x)
                    out.append(("%s+%s%d" % (n, tag, j), x))
    if first and "first" not in off:
        # the first form's steps (il2c_lift.first_form) on the readings it was not built from
        k = 0
        for n, t in vs:
            if n.startswith("regs") or k >= 3 or "goto " in t or not (n.endswith(("+tidy", "+value", "+raise"))):
                continue
            k += 1
            try:
                x = first(t)
            except Exception:
                x = None
            if x and x not in have:
                have.add(x)
                out.append((n + "+first", x))
        # ... and the fixes for what is read where on the first forms, the ones of il2c_lift included
        k = 0
        for n, t in [x for x in vs + out if x[0].endswith("+first")]:
            if k >= 6 or "goto " in t:
                continue
            y = t
            for tag in ("samediff", "freread", "preinc", "uhalf", "constcopy"):
                if tag not in off:
                    try:
                        y = dict(RULES)[tag](y, va, img) or y
                    except Exception:
                        pass
            if y != t and y not in have:
                k += 1
                have.add(y)
                out.append((n + "+sfix", y))
    if "inreg" not in off:
        for n, t in [x for x in out if x[0].endswith(("+again", "+keepread"))][:6]:
            x = inreg(t, va, img, lf=lf)
            if x and x not in have:
                have.add(x)
                out.append((n + "+inreg", x))
    if "argin" not in off:
        for n, t in [x for x in out if x[0].endswith(("+predec", "+inreg"))][:6]:
            x = argin(t, va, img)
            if x and x not in have:
                have.add(x)
                out.append((n + "+argin", x))
    if "lateload" not in off:
        for n, t in [x for x in out if x[0].endswith(("+sfix", "+preinc"))][:5]:
            x = lateload(t, va, img)
            if x and x not in have:
                have.add(x)
                out.append((n + "+lateload", x))
    if "divload" not in off:
        # a hash container's insert: the first form (or the result class) first, then the bucket count apart
        for n, t in (sorted([x for x in out if x[0].endswith(("+first", "+sret"))],
                            key=lambda x: not x[0].endswith("+first"))[:4] +
                     [x for x in vs if x[0].endswith("+sret")][:3]):
            e = None if "elemptr" in off else elemptr(t, va)
            for n_, t_ in [(n, t)] + ([(n + "+elemptr", e)] if e else []):
                for j in (None, 0, 1):
                    try:
                        x = divload(t_, va, img, nth=j)
                    except Exception:
                        x = None
                    if x and x not in have:
                        have.add(x)
                        out.append(("%s+divload%s" % (n_, "" if j is None else j), x))
    return out


if __name__ == "__main__":
    import sys
    fn = dict(RULES)[sys.argv[1]]
    sys.stdout.write(fn(open(sys.argv[3]).read(), int(sys.argv[2], 16), None) or "no change\n")
