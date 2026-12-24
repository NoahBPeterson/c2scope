"""Inlined member functions written as member functions again: a pass over a lifted unit's text.  Doc: docs/c2/lift2il.md,
"Classes".

A member function cl inlined leaves its `this` behind as a temporary of its own (an inlinee's parameter), and c2's
register allocator sees that: `lea edi, [ebx+4]; .. [edi] ..` written as plain statements on a local pointer often
swaps the two registers, written as an inline member function on the subobject it does not. Two shapes say where one was:

- a pointer to a subobject (`t = base + K`) that the code calls member functions on or reads through: the statements
  from its first use to its last;
- an inlined destructor: loads of a few neighbouring members of one object, then an `if` on them around a call that
  takes one (a string's or a vector's buffer freed, a reference released).

    releases(text) -> the unit with the inlined Release() of a reference-counted class written as that member

    methods(text, va) -> the unit with those statements as __forceinline members of stand-in classes, or None
"""
import collections
import textmemo
import textre as re

from eh_scopes import ind, segments, units

T = r"\bt\d+\b"
TOK = re.compile(T)
DECL = re.compile(r"^    ((?:unsigned |signed )?(?:int|char|short|float|double|bool|__int64)\*?) "
                  r"(t\d+|v_l\d+|x\d+)((?:\[\d+\])?);$")
NAME = re.compile(r"(?<![.\w])(?:t\d+|a\d+|x\d+|self|v_l\d+)\b")
WINDOW = 32                       # how far apart the members of one small object lie


def _pure(e):
    return not re.search(r"->\w+\(|\b(?:FUN_[0-9a-f]{8}|_\w+|sqrt|acos|Sse\w+)\(", e)


@textmemo.memo(keep=64)
def _names(text):
    """How often each name stands in the text (not as a member: `.x`)."""
    return collections.Counter(re.findall(r"(?<![.\w])\w+", text))


class Unit:
    def __init__(self, text, va):
        m = re.search(r"(?m)^[^\n;]*\bFUN_%08x\(([^)]*)\)[^;{]*\n\{\n" % va, text)
        if not m:
            raise ValueError("no function")
        self.head, self.sig, self.tail = text[:m.start()], m.group(0), ""
        lines = text[m.end():].split("\n")
        end = next(k for k, l in enumerate(lines) if l == "}")
        self.tail = "\n".join(lines[end:])
        self.decls = [l for l in lines[:end] if DECL.match(l)]
        self.body = [l for l in lines[:end] if not DECL.match(l) and l.strip()]
        self.type, self.dim = {}, {}
        for l in self.decls:
            q = DECL.match(l)
            self.type[q.group(2)], self.dim[q.group(2)] = q.group(1), q.group(3)
        for p in m.group(1).split(","):
            q = re.match(r"^\s*([\w ]+\*?)\s+(a\d+|self)$", p)
            if q:
                self.type[q.group(2)] = q.group(1).strip()
        self.type.setdefault("self", "char*")
        self.classes, self.n, self.va, self.seen, self.only = [], 0, va, 0, None

    def text(self):
        b = "\n".join(self.body)
        keep = [d for d in self.decls if re.search(r"(?<![.\w])%s\b" % DECL.match(d).group(2), b)]
        me = "FUN_%08x(" % self.va                     # (a function that calls itself from a member: declared before it)
        own = self.sig.split("\n{")[0] + ";\n" if any(me in c for c in self.classes) and me not in self.head else ""
        return self.head + own + "\n".join(self.classes) + ("\n\n" if self.classes else "") + self.sig + \
            "\n".join(keep + self.body) + "\n" + self.tail

    def count(self, name, lines=None):
        return _names("\n".join(self.body if lines is None else lines)).get(name, 0)

    def defs(self, name):
        return re.findall(r"(?m)^\s+%s = (.*);$" % name, "\n".join(self.body))

    # ---- the blocks, innermost last
    def blocks(self, lines=None, path=()):
        lines = self.body if lines is None else lines
        yield path, lines
        n = 0
        for u in units(lines):
            for kind, x in segments(u):
                if kind == "block":
                    for r in self.blocks(x, path + (n,)):
                        yield r
                    n += 1

    def put(self, path, new, lines=None):
        lines = self.body if lines is None else lines
        if not path:
            return new
        out, n = [], 0
        for u in units(lines):
            for kind, x in segments(u):
                if kind == "block":
                    out += self.put(path[1:], new, x) if n == path[0] else x
                    n += 1
                else:
                    out.append(x)
        return out

    # ---- one region as a member function
    def wrap(self, path, us, i, j, base, K, ptrs):
        """Statements us[i..j] of a block as a member function on `base + K` (base: an expression; ptrs: temporaries
        that hold that address). True when it was done."""
        self.seen += 1
        if self.only is not None and self.seen not in self.only:
            return False
        reg = [l for u in us[i:j + 1] for l in u]
        rt = "\n".join(reg)
        if re.search(r"(?m)^\s*(?:return\b|goto |\w+:;?$|case .*:|default:)|\bo\d+\b|\be\d+_\d+\b|__EH|__EN|__LV", rt):
            return False
        if not reg or len(reg) > 60:
            return False
        for u in us[i:j + 1]:
            if re.search(r"(?m)^\s*(?:break|continue);$", "\n".join(u)) and not re.match(r"^\s*(?:do|while|for)\b", u[0]):
                return False
        allt = "\n".join(self.body)
        if "il2c_r" in allt and re.search(r"\br[po]\d+\b", rt):
            return False                           # (an object of refptr.py's: known by name only here)
        inner = {m.group(1) for m in re.finditer(r"(?m)^\s+(t\d+) = ", rt)} | \
            {m for m in re.findall(r"\((t\d+) = ", rt)}
        names = [n for n in sorted(set(NAME.findall(rt))) if n not in ptrs]
        outs, params, loc = [], [], []
        marked = self.put(path, [l for u in us[:i] for l in u] + [" " * ind(us[i][0]) + "@@"] +
                          [l for u in us[j + 1:] for l in u])
        at = next(k for k, l in enumerate(marked) if l.strip() == "@@")
        d, loop = ind(marked[at]), False
        for l in reversed(marked[:at]):
            if ind(l) < d:
                d, loop = ind(l), loop or bool(re.match(r"^\s*(?:do|while|for)\b", l))
        for n in names:
            outside = self.count(n) - self.count(n, reg)
            if n in inner:
                # (a register used again: what is read before and after it are other values)
                again = not loop and not self.count(n, marked[at:]) and re.match(r"^\s+%s = " % n, next(
                    l for l in reg if re.search(r"\b%s\b" % n, l))) and not re.search(
                        r"\b%s\b" % n, next(l for l in reg if re.search(r"\b%s\b" % n, l)).split(" = ", 1)[1])
                if outside and not again:
                    outs.append(n)
                else:
                    loc.append(n)
            else:
                params.append(n)
        if len(outs) > 1:
            return False
        bt = re.escape(base)
        for n in outs:
            # assigned on every path, or also set before: its value comes in too
            # (or read before that: `*(char*)t = *(char*)u; t = u;`)
            first = next(l for l in reg if re.search(r"\b%s\b" % n, l))
            read = not re.match(r"^\s+%s = " % n, first) or re.search(r"\b%s\b" % n, first.split(" = ", 1)[1])
            if read or not any(re.match(r"^\s+%s = " % n, u[0]) and len(u) == 1 for u in us[i:j + 1]):
                before = allt.split(reg[0], 1)[0]
                if not re.search(r"(?m)^\s+%s = " % n, before):
                    return False
                params.append(n)
        pl, args = [], []
        for n in params:
            ty = self.type.get(n)
            if ty is None:
                return False
            if n.startswith("v_l"):
                d = self.dim.get(n, "")
                pl.append("%s (&%s)%s" % (ty, n, d) if d else "%s& %s" % (ty, n))
            elif re.search(r"&\(?%s\b" % n, rt) or (n[0] in "ax" and re.search(r"(?m)^\s+%s = " % n, rt)):
                pl.append("%s& %s" % (ty, n))
            else:
                pl.append("%s %s" % (ty, n))
            args.append(n)
        self.n += 1
        cls = "il2c_m%d_%08x" % (self.n, self.va)
        body = reg
        off = lambda m: "*(%s*)((char*)this%s)" % (m.group(1), " + %d" % (int(m.group(2) or 0) - K)
                                                   if int(m.group(2) or 0) != K else "")
        near = lambda m: off(m) if K <= int(m.group(2) or 0) < K + WINDOW else m.group(0)
        out = []
        for l in body:
            l = re.sub(r"\*\(([\w ]+\*?)\*\)\(\(char\*\)\(%s\)(?: \+ (\d+))?\)" % bt, near, l)
            l = re.sub(r"\(int\)\(%s \+ \(int\)(\d+)\)" % bt, lambda m: "((int)this + (int)%d)" % (
                int(m.group(1)) - K) if K <= int(m.group(1)) < K + WINDOW else m.group(0), l)
            for p in ptrs:
                l = re.sub(r"\b%s\b" % p, "(int)this", l)
            out.append(l)
        if base not in ("(int)(self)",):
            # a parameter the rewriting left without a use
            t2 = "\n".join(out)
            keep = [k for k, n in enumerate(args) if re.search(r"(?<![.\w])%s\b" % n, t2)]
            pl, args = [pl[k] for k in keep], [args[k] for k in keep]
        else:
            t2 = "\n".join(out)
            keep = [k for k, n in enumerate(args) if re.search(r"(?<![.\w])%s\b" % n, t2)]
            pl, args = [pl[k] for k in keep], [args[k] for k in keep]
        d0 = min(ind(l) for l in out)
        rt_ = self.type.get(outs[0], "int") if outs else "void"
        code = ["        %s %s;" % (self.type.get(n, "int"), n) for n in loc] + \
            (["        %s %s;" % (rt_, outs[0])] if outs and outs[0] not in args else []) + \
            [" " * (8 + ind(l) - d0) + l.lstrip() for l in out] + \
            (["        return %s;" % outs[0]] if outs else [])
        self.classes.append("struct %s {\n    __forceinline %s f(%s) {\n%s\n    }\n};" % (
            cls, rt_, ", ".join(pl), "\n".join(code)))
        pad = " " * ind(us[i][0])
        call = "%s%s((%s*)(%s))->f(%s);" % (pad, "%s = " % outs[0] if outs else "", cls,
                                            "(int)(%s + (int)%d)" % (base, K) if K else base, ", ".join(args))
        new = us[:i] + [[call]] + us[j + 1:]
        self.body = self.put(path, [l for u in new for l in u])
        return True

    # ---- 1. a pointer to a subobject
    def copies(self):
        """`t2 = (int)(t1);` with one definition each: t2 is t1."""
        for _ in range(60):
            tx = "\n".join(self.body)
            for m in re.finditer(r"(?m)^\s+(t\d+) = \(int\)\((t\d+)\);$", tx):
                a, b = m.group(1), m.group(2)
                if a != b and len(self.defs(a)) == 1 and len(self.defs(b)) == 1 and not re.search(
                        r"&\(?(?:%s|%s)\b" % (a, b), tx) and re.match(r"^\(int\)\(.* \+ \(int\)\d+\)$", self.defs(b)[0]):
                    self.body = [re.sub(r"\b%s\b" % a, b, l) for l in self.body if l != m.group(0).lstrip("\n")]
                    break
            else:
                return

    def subobjects(self):
        done = True
        while done and self.n < 24:
            done = False
            for path, lines in list(self.blocks()):
                us = units(lines)
                for i, u in enumerate(us):
                    m = re.match(r"^\s+(t\d+) = \(int\)\((t\d+|\(int\)\((?:self|a\d+)\)) \+ \(int\)(\d+)\);$", u[0]) \
                        if len(u) == 1 else None
                    if not m:
                        continue
                    p, base, K = m.group(1), m.group(2), int(m.group(3))
                    if len(self.defs(p)) != 1 or (p, "x") in self.tried:
                        continue
                    self.tried.add((p, "x"))
                    here = self.count(p, [l for x in us for l in x])
                    mem = i > 0 and len(us[i - 1]) == 1 and re.search(
                        r"\(char\*\)\(%s\) \+ (\d+)\)" % re.escape(base), us[i - 1][0])
                    if here != self.count(p) or here < (2 if mem and K <= int(mem.group(1)) < K + WINDOW else 3):
                        continue                          # (a lone use: a member read for the call says it is one)
                    if not re.search(r"\(\(C_[0-9a-f]{8}\*\)\(%s\)\)->|\(char\*\)\(%s\)" % (p, p), "\n".join(self.body)):
                        continue
                    last = max(k for k, x in enumerate(us) if self.count(p, x))
                    lo = i
                    inside = "\n".join(l for x in us[i:last + 1] for l in x)
                    # the loads of its members cl did before forming the address
                    while lo > 0 and len(us[lo - 1]) == 1:
                        # (and what else only the region reads: its arguments' arithmetic)
                        q = re.match(r"^\s+(t\d+) = (.*);$", us[lo - 1][0])
                        if not q or not _pure(q.group(2)) or q.group(1) == base or self.count(q.group(1)) != 1 + len(
                                re.findall(r"\b%s\b" % q.group(1), inside)):
                            break
                        lo -= 1
                        inside = us[lo][0] + "\n" + inside
                    # stores to the outer object ahead of the first use (its vtable pointer) are the caller's own
                    own = i + 1
                    while lo == i and own < last and len(us[own]) == 1 and not self.count(p, us[own]) and re.match(
                            r"^\s+\*\([\w ]+\*?\*\)\(\(char\*\)\(%s\)(?: \+ \d+)?\) = \(\w+\)\(\(int\)g_[0-9a-f]{8}\);$" % re.escape(base), us[own][0]):
                        own += 1
                    reg = us[lo:i] + us[own:last + 1]
                    lo += own - i - 1
                    us2 = us[:i] + us[i + 1:own] + reg + us[last + 1:] if own > i + 1 else us[:lo] + reg + us[last + 1:]
                    if self.wrap(path, us2, lo, lo + len(reg) - 1, base, K, [p]):
                        done = True
                        break
                    for k in range(last - 1, i, -1):                  # (as far as it can: the pointer stays)
                        if self.count(p, [l for x in us[i + 1:k + 1] for l in x]) < 2:
                            break
                        if self.wrap(path, us, i + 1, k, base, K, [p]):
                            done = True
                            break
                    if done:
                        break
                if done:
                    break

    # ---- 2. an inlined destructor
    def dtors(self):
        done = True
        while done and self.n < 24:
            done = False
            for path, lines in list(self.blocks()):
                # an object in the frame: its members as loads through its address
                us = [[re.sub(r"\(\*\(([\w ]+\*?)\*\)&(v_l\d+)(?:\[(\d+)\])?\)(?! = )", lambda m: "*(%s*)((char*)((int)&%s)%s)" % (
                    m.group(1), m.group(2), " + %d" % (4 * int(m.group(3))) if int(m.group(3) or 0) else ""), l) for l in u] for u in units(lines)]
                for j, u in enumerate(us):
                    if len(u) < 3 or not re.match(r"^\s*if \(.*\) \{$", u[0]) or any(
                            l.strip().startswith("} else") for l in u):
                        continue
                    key = "\n".join(u)
                    if key in self.tried:
                        continue
                    self.tried.add(key)
                    if not re.search(r"->\w+\(|\bFUN_[0-9a-f]{8}\(", key) or len(u) > 9:
                        continue
                    need = set(TOK.findall(key)) - {m.group(1) for l in u for m in [re.match(r"^\s+(t\d+) = ", l)] if m}
                    if not need or re.search(r"(?<![.\w])(?:a\d+|x\d+|v_l\d+)\b", re.sub(
                            r"\(\(char\*\)\(\(int\)&v_l\d+\)", "", key)):
                        continue
                    i, base, offs, ok = j, None, [], True
                    while i > 0 and need and ok and j - i < 8:
                        q = re.match(r"^\s+(t\d+) = (.*);$", us[i - 1][0]) if len(us[i - 1]) == 1 else None
                        if not q or q.group(1) not in need:
                            break
                        t, e = q.group(1), q.group(2)
                        need.discard(t)
                        ld = re.match(r"^\(int\)\(\*\(int\*\)\(\(char\*\)\((t\d+|\(int\)\((?:self|a\d+)\)|\(int\)&v_l\d+)\)(?: \+ (\d+))?\)\)$", e)
                        if ld:
                            if base not in (None, ld.group(1)):
                                ok = False
                            base = ld.group(1)
                            offs.append(int(ld.group(2) or 0))
                        elif re.search(r"\(char\*\)|->|FUN_|v_l|\ba\d+|self", e):
                            ok = False
                        else:
                            need |= set(TOK.findall(e))
                        i -= 1
                    need -= {base}
                    if not ok or need or not offs or base is None or max(offs) - min(offs) >= WINDOW:
                        continue
                    if base in {m.group(1) for x in us[i:j + 1] for l in x for m in [re.match(r"^\s+(t\d+) = ", l)] if m}:
                        continue
                    us2 = units(lines)                            # (only the region's lines as loads)
                    if self.wrap(path, us2[:i] + us[i:j + 1] + us2[j + 1:], i, j, base, min(offs), []):
                        done = True
                        break
                if done:
                    break


def voided(text, va):
    """A function that ends with an inlined destructor leaves the freeing call's eax behind, which reads as its
    result: `int f() { ..; t = F(t); .. return t; }` with one temporary returned everywhere and F's result among
    what it holds, as void. None when the shape is another."""
    m = re.search(r"(?m)^(extern \"C\" )?int (__\w+ FUN_%08x\()" % va, text)
    if not m:
        return None
    body = text[m.start():]
    rets = re.findall(r"(?m)^\s+return\b(.*);$", body)
    ts = {re.sub(r"^ \(int\)\((t\d+)\)$", r"\1", r) for r in rets}
    if len(ts) != 1 or not re.fullmatch(r"t\d+", next(iter(ts))):
        return None
    t = next(iter(ts))
    if not re.search(r"(?m)^\s+if \(.*\) \{\n\s+%s = \(int\)FUN_[0-9a-f]{8}\(\(unsigned int\)\(t\d+\)\);$" % t, body):
        return None
    body = re.sub(r"(?m)^(\s+)return\b.*;$", r"\1return;", body)
    body = re.sub(r"(?m)^(\s+)%s = \(int\)(FUN_[0-9a-f]{8}\(\(unsigned int\)\(t\d+\)\);)$" % t, r"\1\2", body)
    return text[:m.start()] + (m.group(1) or "") + "void " + body[len(m.group(1) or "") + len("int "):]


def methods(text, va, which="sd", only=None):
    """only: the numbers (from 1, in the order they are found) of the regions to write as members, None for all."""
    return _methods(text, va, which, None if only is None else frozenset(only))


@textmemo.memo
def _methods(text, va, which, only):
    if which == "v":
        text, which = voided(text, va), "sd"
        if text is None:
            return None
    try:
        u = Unit(text, va)
    except (ValueError, StopIteration):
        return None
    if "__EH" in text:
        return None
    n = 0

    def rewrite(u):
        u.tried, u.n, u.only = set(), n, only
        u.copies()
        if "s" in which:
            u.subobjects()
        if "d" in which:
            u.dtors()
        return bool(u.classes)
    out = u.text() if rewrite(u) else None
    n = u.n
    # the inline constructors and destructors of the unit's stand-in classes (eh_scopes, eh_unit), each as a function
    text, at = out or text, 0
    while True:
        m = re.compile(r"(?m)^struct (?!il2c_)(\w+) [^\n]*\{[^\n]*$").search(text, at)
        if not m:
            break
        end = re.compile(r"(?m)^\}?[^\n]*\};$").search(text, m.start())
        stop = end.end() if end else len(text)
        new = text[m.start():stop]
        added = []
        for b in list(re.finditer(r"(?m)^(.*__forceinline ~?\w+\([^)]*\) \{)\n((?:        .*\n|\n)*?)    \}", new)):
            body = [l[4:] for l in b.group(2).split("\n") if l.strip()]
            fake = "void FUN_%08x()\n{\n%s\n}\n" % (va, "\n".join(body))
            try:
                u = Unit(fake, va)
            except (ValueError, StopIteration):
                continue
            ps = re.search(r"\(([^)]*)\) \{$", b.group(1)).group(1)
            for q in ps.split(","):
                q = re.match(r"^\s*([\w ]+\*?)&? (\w+)$", q)
                if q:
                    u.type[q.group(2)] = q.group(1)
            if rewrite(u):
                n = u.n
                added += u.classes
                done = "\n".join("    " + l for l in [d for d in u.decls if u.count(DECL.match(d).group(2))] + u.body)
                new = new.replace(b.group(0), b.group(1) + "\n" + done + "\n    }", 1)
        if added:
            out = text = text[:m.start()] + "\n".join(added) + "\n" + new + text[stop:]
            at = m.start() + len("\n".join(added)) + 1 + len(new)
        else:
            at = stop
    return out


RELEASE = re.compile(
    r"(?P<pre>(?:^[ ]+t\d+ = [^\n]*;\n){0,3})^(?P<ind>[ ]+)(?:(?P<r>t\d+) = \(int\))?_InterlockedDecrement\(\(long volatile\*\)\((?P<q>t\d+)\)\);\n"
    r"^[ ]+if \((?P<r2>t\d+) == \(int\)\(?0\)?\) \{\n"
    r"(?:^[ ]+(?P<one>t\d+) = \(int\)\(\(int\)\(?1\)?\);\n)?"
    r"^[ ]+_InterlockedExchange\(\(long volatile\*\)\((?P<q2>t\d+)\), \(long\)\((?P<v>[^\n]*)\)\);\n"
    r"^[ ]+if \((?P<p>t\d+) != [^\n{]*\{\n"
    r"^[ ]+delete \((?P<cls>il2c_vc\d+)\*\)\((?P<p2>t\d+)\);[^\n]*\n"
    r"^[ ]+\}\n^(?P=ind)\}\n", re.M)


def releases(text):
    """`if (--p->refs == 0) { p->refs = 1; delete p; }` with the null test a `delete this` makes (cl keeps it in an
    inlined member function; written out, it knows p is not null): the class's Release()."""
    out, at, want = [], 0, set()
    for m in RELEASE.finditer(text):
        p = m.group("p")
        if m.group("p2") != p or m.group("r") != m.group("r2"):
            continue
        # the count's address: `q = p + K`, through a copy, in the lines before
        head = text[max(0, m.start("ind") - 1500):m.start("ind")].split("\n")
        K, q, q2 = None, m.group("q"), m.group("q2")
        for _ in range(3):
            d = [l for l in head if re.match(r"^\s+%s = " % q, l)]
            if not d:
                break
            x = re.match(r"^\s+\w+ = \(int\)\(%s \+ \(int\)(\d+)\);$" % p, d[-1])
            y = re.match(r"^\s+\w+ = \(int\)\((t\d+)\);$", d[-1])
            if x:
                K = int(x.group(1))
                break
            if not y:
                break
            q = y.group(1)
        if K is None or K % 4:
            continue
        want.add((m.group("cls"), K))
        out.append(text[at:m.start()] + m.group("pre"))
        # `if (mpObject) mpObject->Release();`: the pointer is read again for the call, and only then does cl not
        # know that it is not null
        obj, before = p, [l for l in text[max(0, m.start() - 1500):m.start()].split("\n") if l.strip()]
        if len(before) >= 2 and re.match(r"^\s+if \(%s != [^{]*\{$" % p, before[-1]):
            d = re.match(r"^\s+%s = \(int\)\((.*)\);$" % p, before[-2])
            if d and "*(int*)" in d.group(1) and not re.search(r"->|FUN_", d.group(1)):
                obj = d.group(1)
        out.append("%s((%s*)(%s))->il2c_release%d();\n" % (m.group("ind"), m.group("cls"), obj, K))
        at = m.end()
    if not want:
        return text
    text = "".join(out) + text[at:]
    for cls, K in want:
        text = re.sub(r"(?m)^struct %s \{\n" % cls, lambda m_: m_.group(0) + (
            "    __forceinline int il2c_release%d() {\n        long r = _InterlockedDecrement((long volatile*)((char*)this + %d));\n"
            "        if (r == 0) {\n            _InterlockedExchange((long volatile*)((char*)this + %d), 1);\n"
            "            delete this;\n        }\n        return r;\n    }\n" % (K, K, K)), text, count=1)
    return ('extern "C" long __cdecl _InterlockedDecrement(long volatile*);\n'
            'extern "C" long __cdecl _InterlockedExchange(long volatile*, long);\n'
            "#pragma intrinsic(_InterlockedDecrement, _InterlockedExchange)\n") + text
