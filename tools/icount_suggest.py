#!/usr/bin/env python3
"""icount --suggest: concrete source edits for each instruction run, compiled and judged.  Doc: docs/c2/icount.md section 7

icount names the verdict class of every extra / missing run and a generic lever text. This module turns the class
into candidate edits at the run's source line (the generators below), compiles each with stock cl (the same compile
path icount uses; the forced compiler is never a lever), runs icount's alignment against the original on the new
listing, and reports for each run which edits removed it without adding others (slotwant's `## levers` / `## verified`).

Edits never change the number of lines, so a run is the same (kind, source line) before and after; a variant's runs
are compared with the base by that key. A candidate is `yes` when its target run is gone and no new run appeared and
the total number of extra + missing instructions did not grow; `better` when the total shrank; `partly` when the
target run lost instructions; `no` / `worse` otherwise.

Generators (families, by verdict class; a class without one says so in the report):
  swap     the operands of a commutative + or * (exact: the two operands of ONE operator, `(a+b)+c` -> `(b+a)+c`
           or `c+(a+b)`, never a re-association)
  name     a sub-expression named as a local float / int, `float ic_t = SUB;` before the statement
  temp     the whole right-hand side stored through a temporary (`float ic_t = RHS; lhs = ic_t;`)
  inline   a single-use or multi-use local un-named (its declaration blanked, the uses spelled with the expression);
           also an alias `T& r = CHAIN;` / a pointer local `T* q = CHAIN;` given up (realize's unalias)
  name2    a sub-expression written twice named once
  alias2   a member chain read twice, the later reads through `T& ic_r = CHAIN;` (loadcse R3; realize alias2)
  ptrlocal a pointer member chain loaded into `T* ic_q = CHAIN;` (loadcse R2; realize ptrlocal)
  index    a repeated subscript `[a.b]` named `int ic_i = a.b;`
  zero     a zero or constructor store spelled another way (vector4 ctor <-> member stores, named zero, `T x(..)`)
  opeq     `x += y` <-> `x = x + y`
  loop     `for (int i = 0; i < n; i++)` spelled `++i`, `n > i`, `int i = 0, ic_n = n`
"""
import collections, difflib, hashlib, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

KEYWORDS = {"return", "if", "else", "while", "for", "do", "switch", "case", "default", "break", "continue", "goto",
            "delete", "new", "throw", "try", "catch", "sizeof", "typedef", "using", "namespace", "static_cast",
            "const_cast", "reinterpret_cast", "dynamic_cast"}
TYPEW = {"float", "double", "int", "unsigned", "short", "long", "char", "signed", "__int64", "bool"}


# ---------------------------------------------------------------- source text
def mask_text(t):
    """t with comments, string / char literals and preprocessor lines blanked (same length, newlines kept)."""
    out, i, n = list(t), 0, len(t)
    while i < n:
        c = t[i]
        if t.startswith("//", i):
            j = t.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif t.startswith("/*", i):
            j = t.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if t[k] != "\n":
                    out[k] = " "
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and t[j] != c and t[j] != "\n":
                j += 2 if t[j] == "\\" else 1
            for k in range(i + 1, min(j, n)):
                if t[k] != "\n":
                    out[k] = " "
            i = j + 1
        elif c == "#" and (i == 0 or t[i - 1] == "\n"):
            j = t.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


class Src:
    def __init__(self, text):
        self.text = text
        self.m = mask_text(text)
        self.ls = [0]
        for k, c in enumerate(text):
            if c == "\n":
                self.ls.append(k + 1)

    def line_of(self, pos):
        import bisect
        return bisect.bisect_right(self.ls, pos)

    def span(self, ln):
        """(start, end) of line ln (1-based), end before the newline"""
        a = self.ls[ln - 1]
        b = self.ls[ln] - 1 if ln < len(self.ls) else len(self.text)
        return a, b

    def mline(self, ln):
        a, b = self.span(ln)
        return self.m[a:b]

    def func_range(self, ln):
        """(open, close) positions of the braces of the innermost block at line ln that is a function body: the
        outermost `{` whose block holds ln and whose header is not a class / namespace (brace depth 1 inside a
        namespace is taken as the function when it follows a `)`)."""
        pos = self.ls[ln - 1]
        best = None
        stack = []
        for k, c in enumerate(self.m):
            if c == "{":
                stack.append(k)
            elif c == "}" and stack:
                o = stack.pop()
                if o <= pos <= k:
                    hd = self.m[max(0, o - 200):o].rstrip()
                    if hd.endswith(")") or re.search(r"\)\s*(const\s*)?(?:\w+\s*)?$", hd) or hd.endswith("const"):
                        if best is None or (k - o) > (best[1] - best[0]):
                            best = (o, k)
            if k > pos and not stack:
                break
        return best

    def enclosing(self, pos, lo, hi):
        """(open, close) of the innermost brace pair inside (lo, hi) that holds pos"""
        stack, best = [], (lo, hi)
        for k in range(lo, hi + 1):
            c = self.m[k]
            if c == "{":
                stack.append(k)
            elif c == "}" and stack:
                o = stack.pop()
                if o <= pos <= k and (k - o) < (best[1] - best[0]):
                    best = (o, k)
        return best


# ---------------------------------------------------------------- edits
class Edit:
    """A source edit: replacements (pos, old, new) on the original text; never adds or removes a newline."""
    def __init__(self, gen, name, what, reps, line, note=""):
        self.gen, self.name, self.what, self.reps, self.line, self.note = gen, name, what, reps, line, note
        assert all("\n" not in o and "\n" not in n for _, o, n in reps), name

    def apply(self, text):
        out = text
        for pos, old, new in sorted(self.reps, key=lambda r: (-r[0], -len(r[1]))):
            assert out[pos:pos + len(old)] == old, (self.name, pos, old)
            out = out[:pos] + new + out[pos + len(old):]
        return out

    def key(self):
        return hashlib.sha1(repr(sorted(self.reps)).encode()).hexdigest()[:10]

    def lo_hi(self):
        return min(p for p, _, _ in self.reps), max(p + len(o) for p, o, _ in self.reps)

    def overlaps(self, other):
        a, b = self.lo_hi()
        c, d = other.lo_hi()
        return not (b < c or d < a)

    def diff(self, text, ctx=0):
        old = text.split("\n")
        new = self.apply(text).split("\n")
        out = []
        for k, (a, b) in enumerate(zip(old, new)):
            if a != b:
                out.append("L%d: %s" % (k + 1, a.strip()[:130]))
                out.append("  -> %s" % b.strip()[:130])
        return out


# ---------------------------------------------------------------- expression parser (masked text -> tree)
class PErr(Exception):
    pass


NUM = re.compile(r"(?:0[xX][0-9a-fA-F]+|(?:\d+\.\d*|\.\d+|\d+)(?:[eE][-+]?\d+)?)[fFlLuU]*")
IDENT = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*")
BINP = {"+": 1, "-": 1, "*": 2, "/": 2}


def split_top(m, a, b):
    """positions in [a, b) of depth-0 separators the arithmetic parser does not handle: the segment ends"""
    cuts, d, k = [], 0, a
    while k < b:
        c = m[k]
        if c in "([{":
            d += 1
        elif c in ")]}":
            d -= 1
        elif d == 0:
            two = m[k:k + 2]
            if two in ("==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^="):
                cuts.append((k, k + 2))
                k += 2
                continue
            if two in ("->", "::", "++", "--"):
                k += 2
                continue
            if c in "<>?:,=&|^%":
                cuts.append((k, k + 1))
        k += 1
    return cuts


def segments(m, a, b):
    """[(s, e)] the arithmetic segments of m[a:b] between the depth-0 separators"""
    out, s = [], a
    for c0, c1 in split_top(m, a, b):
        out.append((s, c0))
        s = c1
    out.append((s, b))
    return [(x, y) for x, y in out if m[x:y].strip()]


class Parser:
    def __init__(self, m, a, b):
        self.m, self.i, self.b = m, a, b

    def ws(self):
        while self.i < self.b and self.m[self.i].isspace():
            self.i += 1

    def trees(self, a, b):
        """every parsable segment of m[a:b] as a tree (unparsable ones are dropped)"""
        out = []
        for s, e in segments(self.m, a, b):
            p = Parser(self.m, s, e)
            try:
                t = p.expr(1)
                p.ws()
                if p.i == e:
                    out.append(t)
            except PErr:
                pass
        return out

    def expr(self, minp):
        l = self.unary()
        while True:
            self.ws()
            if self.i >= self.b:
                return l
            c = self.m[self.i]
            nx = self.m[self.i + 1:self.i + 2]
            if c not in BINP or BINP[c] < minp or nx == "=" or (c == "-" and nx == ">") or nx == c and c in "+-":
                return l
            self.i += 1
            ops = self.i
            r = self.expr(BINP[c] + 1)
            l = dict(t="bin", op=c, l=l, r=r, s=l["s"], e=r["e"], ops=ops - 1)

    def unary(self):
        self.ws()
        if self.i >= self.b:
            raise PErr
        s = self.i
        c = self.m[self.i]
        if c in "-+!~*&":
            self.i += 1
            x = self.unary()
            return dict(t="un", op=c, x=x, s=s, e=x["e"])
        if c == "(":
            # a cast: (float)x, (unsigned int)x
            mm = re.match(r"\(\s*((?:const\s+)?[A-Za-z_][\w: ]*?(?:\s*[*&]+)?)\s*\)", self.m[self.i:self.b])
            if mm and set(re.findall(r"[A-Za-z_]\w*", mm.group(1))) & TYPEW and \
                    set(re.findall(r"[A-Za-z_]\w*", mm.group(1))) <= TYPEW | {"const"}:
                self.i += mm.end()
                x = self.unary()
                return dict(t="cast", x=x, s=s, e=x["e"], ty=mm.group(1).strip())
        return self.postfix()

    def balanced(self, o):
        d, k = 0, o
        while k < self.b:
            c = self.m[k]
            if c in "([{":
                d += 1
            elif c in ")]}":
                d -= 1
                if d == 0:
                    return k
            k += 1
        raise PErr

    def postfix(self):
        self.ws()
        s = self.i
        kids = []
        c = self.m[self.i] if self.i < self.b else ""
        if c == "(":
            e = self.balanced(self.i)
            inner = self.trees(self.i + 1, e)
            self.i = e + 1
            node = dict(t="paren", s=s, e=self.i, inner=inner[0] if len(inner) == 1 else None, kids=inner)
        else:
            mm = NUM.match(self.m, self.i, self.b) or IDENT.match(self.m, self.i, self.b)
            if not mm:
                raise PErr
            self.i = mm.end()
            node = dict(t="atom", s=s, e=self.i, kids=[], num=bool(NUM.match(self.m, s, self.b)) and not
                        IDENT.match(self.m, s, self.b))
        while True:
            self.ws()
            if self.i >= self.b:
                break
            c = self.m[self.i]
            if c == "(" and node["t"] == "atom":
                e = self.balanced(self.i)
                node["kids"] = node["kids"] + self.trees(self.i + 1, e)
                self.i = e + 1
                node["call"] = True
            elif c == "[":
                e = self.balanced(self.i)
                node["kids"] = node["kids"] + self.trees(self.i + 1, e)
                self.i = e + 1
            elif self.m.startswith("->", self.i) or c == ".":
                self.i += 2 if c == "-" else 1
                self.ws()
                mm = IDENT.match(self.m, self.i, self.b)
                if not mm:
                    raise PErr
                self.i = mm.end()
            elif self.m.startswith("++", self.i) or self.m.startswith("--", self.i):
                self.i += 2
            else:
                break
            node = dict(node, e=self.i, t="atom" if node["t"] == "atom" else "atom")
        e = self.i
        while e > s and self.m[e - 1].isspace():
            e -= 1
        node["e"] = e
        return node


def walk(t):
    """every node of a tree, the root first, kids (call arguments, subscripts, parenthesised segments) included"""
    if t is None:
        return
    yield t
    for k in ("l", "r", "x"):
        if k in t and isinstance(t[k], dict):
            yield from walk(t[k])
    for kid in t.get("kids", []):
        yield from walk(kid)


def has_ident(t, text):
    return bool(re.search(r"[A-Za-z_]", text[t["s"]:t["e"]]))


def prec_of(n):
    return BINP.get(n["op"], 0) if n["t"] == "bin" else 9


def wrap(node, text, atom_ok=True):
    s = text[node["s"]:node["e"]]
    return s if node["t"] in ("atom", "paren", "cast", "un") else "(%s)" % s


# ---------------------------------------------------------------- sites: the statements of a line
class Site:
    op = ""
    lhs_pos = None
    ty = None
    lhs = None
    ps = None
    text = ""


def prev_code_line(S, ln):
    k = ln - 1
    while k >= 1:
        t = S.mline(k).strip()
        if t:
            return t
        k -= 1
    return ""


def line_sites(S, ln):
    """[Site] for the single-line statement(s) of line ln: kind decl / assign / return / cond. Each has `trees`
    (the arithmetic segments of its expressions), `ps` (the position a declaration may be inserted at, or None),
    `lhs`, `rhs` (absolute (s, e)), `ty`."""
    ml = S.mline(ln)
    a, b = S.span(ln)
    st = ml.strip()
    if not st:
        return []
    ind = a + (len(ml) - len(ml.lstrip()))
    prev = prev_code_line(S, ln)
    can_prefix = prev == "" or prev[-1] in "{};:" or prev.endswith("*/")
    if prev.endswith(")") or prev.endswith("else") or prev.endswith("do"):
        can_prefix = False
    P = Parser(S.m, 0, 0)
    out = []
    # conditions
    mm = re.match(r"(?:\}\s*)?(else\s+)?(if|while)\s*\(", st)
    if mm:
        o = ind + ml.lstrip().index("(")
        P.b = b
        try:
            P.i = o
            e = P.balanced(o)
        except PErr:
            return []
        s = Site()
        s.kind, s.line, s.ps = "cond", ln, ind if (can_prefix and mm.group(2) == "if" and not mm.group(1)
                                                      and not st.startswith("}")) else None
        s.trees = P.trees(o + 1, e)
        s.ty, s.lhs, s.rhs = None, None, (o + 1, e)
        s.text = S.text[o + 1:e]
        # a braceless body on the same line: parse the statement after the condition too
        rest = S.m[e + 1:b].strip()
        out.append(s)
        if rest and rest.endswith(";") and not rest.startswith("{"):
            out += _stmt_sites(S, ln, e + 1 + (len(S.m[e + 1:b]) - len(S.m[e + 1:b].lstrip())), b, False)
        return out
    if st.startswith("for"):
        s = Site()
        s.kind, s.line, s.ps, s.trees, s.ty, s.lhs, s.rhs, s.text = "for", ln, None, [], None, None, None, st
        return [s]
    return _stmt_sites(S, ln, ind, b, can_prefix and not st.startswith("}"))


def _stmt_sites(S, ln, a, b, can_prefix):
    m = S.m
    seg = m[a:b].rstrip()
    if not seg.endswith(";"):
        return []
    end = a + len(seg) - 1
    P = Parser(m, 0, 0)
    P.b = end
    # `else x = ...;` / `} else`: skip the keyword
    mm = re.match(r"(?:\}\s*)?else\s+", seg)
    if mm:
        a += mm.end()
        can_prefix = False
        seg = m[a:b].rstrip()
    mm = re.match(r"return\b\s*", seg)
    if mm:
        s = Site()
        s.kind, s.line, s.ps, s.ty, s.lhs = "return", ln, a if can_prefix else None, None, None
        s.rhs = (a + mm.end(), end)
        s.trees = Parser(m, 0, 0).trees(*s.rhs) if False else _trees(m, *s.rhs)
        s.text = S.text[s.rhs[0]:s.rhs[1]]
        return [s]
    # first depth-0 single `=` or compound assignment
    d, k, eq = 0, a, None
    while k < end:
        c = m[k]
        if c in "([{":
            d += 1
        elif c in ")]}":
            d -= 1
        elif d == 0 and c == "=":
            p, nx = m[k - 1], m[k + 1] if k + 1 < len(m) else ""
            if nx != "=" and p not in "=!<>":
                eq = k
                break
        k += 1
    if eq is None:
        return []
    op = ""
    lhs_end = eq
    if m[eq - 1] in "+-*/" and m[eq - 2] != m[eq - 1]:
        op, lhs_end = m[eq - 1], eq - 1
    lhs = m[a:lhs_end].strip()
    s = Site()
    s.line, s.rhs, s.op = ln, (eq + 1 + (len(m[eq + 1:end]) - len(m[eq + 1:end].lstrip())), end), op
    s.text = S.text[s.rhs[0]:s.rhs[1]]
    s.trees = _trees(m, *s.rhs)
    s.ps = a if can_prefix else None
    s.lhs_pos = (a, lhs_end)
    md = re.match(r"((?:const\s+|static\s+|volatile\s+|register\s+)*[A-Za-z_][\w:]*(?:<[^;(){}]*>)?(?:[\s]*[*&]+\s*|\s+))"
                  r"([A-Za-z_]\w*)$", lhs)
    if md and md.group(1).split()[0] not in KEYWORDS and not op:
        s.kind, s.ty, s.lhs = "decl", md.group(1).strip(), md.group(2)
    elif re.fullmatch(r"[\w:.\[\]()*&<>\- ]+", lhs) and lhs.split()[0] not in KEYWORDS:
        s.kind, s.ty, s.lhs = "assign", None, lhs
        s.trees = s.trees
    else:
        return []
    return [s]


def _trees(m, a, b):
    return Parser(m, a, b).trees(a, b)


# ---------------------------------------------------------------- the generators
def idents_of(text):
    return {w for w in re.findall(r"[A-Za-z_]\w*", text) if w not in KEYWORDS and w not in TYPEW}


def assigned_between(S, a, b, names):
    """True when m[a:b] assigns to (or takes the address of / increments) one of names, or calls through them"""
    seg = S.m[a:b]
    for n in names:
        if re.search(r"(?<![\w.>])%s\b[^;=]*?(?:[-+*/|&^]?=(?!=)|\+\+|--)" % re.escape(n), seg) or \
                re.search(r"(?:\+\+|--|&)\s*%s\b" % re.escape(n), seg):
            return True
    return False


def float_context(s):
    """The statement is float arithmetic: a float literal, a float declaration, or a float-typed local"""
    return bool(re.search(r"\d\.\d*f\b|\bfloat\b|\d+\.?\d*f\b", s.text)) or (s.ty or "").startswith("float")



CTX = {}

def _unwin(p):
    """a cl /I argument's path as a local one (Z:\\home\\x -> /home/x under wine's Z: drive)"""
    if re.match(r"[A-Za-z]:\\", p):
        p = p[2:]
    return p.replace("\\", "/")


def load_texts(src, cl, cap=500):
    """[text] of the source and the project headers it includes (quote and angle includes found through the file's
    own directory and the /I directories; the toolchain's and SDK's headers are left out)"""
    incs = [os.path.dirname(os.path.abspath(src))]
    for a in cl:
        if a.startswith(("/I", "-I")) and len(a) > 2:
            d = _unwin(a[2:])
            if os.path.isdir(d) and not re.search(r"toolchain|vc71|vc9|WinSDK|DXSDK|sal", d):
                incs.append(d)
    seen, texts, todo = set(), [], [os.path.abspath(src)]
    while todo and len(texts) < cap:
        f = todo.pop(0)
        if f in seen or not os.path.isfile(f) or os.path.getsize(f) > 3_000_000:
            continue
        seen.add(f)
        try:
            tx = open(f, errors="replace").read()
        except OSError:
            continue
        texts.append(tx)
        for mm in re.finditer(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', tx, re.M):
            for d in [os.path.dirname(f)] + incs:
                c = os.path.normpath(os.path.join(d, mm.group(1)))
                if os.path.isfile(c):
                    todo.append(c)
                    break
    return texts



def local_type(S, name, ln):
    """the declared builtin type of a local or parameter `name` visible at line ln (its declaration or the
    function's signature), or None"""
    fr = S.func_range(ln)
    lo = (fr[0] - 600) if fr else 0
    seg = S.m[max(0, lo):S.ls[ln - 1]]
    best = None
    for mm in re.finditer(r"\b((?:const\s+)?(?:unsigned\s+|signed\s+)?(?:float|double|int|short|char|long|bool|__int64|"
                          r"[A-Za-z_][\w:]*))\s*([*&]*)\s*\b%s\b\s*(?:=|;|,|\)|\[)" % re.escape(name), seg):
        if mm.group(1).split()[-1] in KEYWORDS:
            continue
        best = mm
    if not best:
        return None
    return best.group(1).split()[-1] + ("*" if "*" in best.group(2) else "")


def expr_type(S, text, ln):
    """float / double / int for an arithmetic expression, from its literals, locals and members; None when unknown"""
    T = CTX.get("types")
    kinds = set()
    if re.search(r"\d\.?\d*[eE]?[-+]?\d*f\b|\d\.\d*f?\b", text):
        kinds.add("float" if re.search(r"\d\.?\d*f\b", text) else "double")
    for ch in CHAIN.finditer(text):
        ty = chain_type(T, ch.group(0)) if T else None
        if ty:
            kinds.add(ty.split()[-1])
        else:
            kinds.add("?")
    rest = CHAIN.sub(" ", text)
    for w in re.finditer(r"(?<![\w.>:])([A-Za-z_]\w*)\b(?!\s*\()", rest):
        n = w.group(1)
        if n in KEYWORDS or n in TYPEW:
            continue
        ty = local_type(S, n, ln)
        kinds.add(ty if ty else "?")
    if "double" in kinds:
        return "double"
    if "float" in kinds:
        return "float"
    if kinds and kinds <= {"int", "short", "char", "bool", "unsigned", "long", "__int64"}:
        return "int"
    return None


def gen_swap(S, sites, out, ln):
    for s in sites:
        for t in s.trees:
            for n in walk(t):
                if n["t"] != "bin" or n["op"] not in "+*":
                    continue
                l, r = n["l"], n["r"]
                ltxt, rtxt = S.text[l["s"]:l["e"]], S.text[r["s"]:r["e"]]
                if ltxt.replace(" ", "") == rtxt.replace(" ", ""):
                    continue
                mid = S.text[l["e"]:r["s"]]
                if l["t"] == "bin" and BINP[l["op"]] <= BINP[n["op"]]:
                    nr = "(%s)" % ltxt
                else:
                    nr = ltxt
                nl = rtxt
                new = nl + mid + nr
                old = S.text[l["s"]:r["e"]]
                out.append(Edit("swap", "swap:%s" % n["op"], "operands of `%s` swapped: `%s` -> `%s`" % (
                    n["op"], _clip(old), _clip(new)), [(l["s"], old, new)], s.line))


def _clip(x, n=64):
    x = re.sub(r"\s+", " ", x)
    return x if len(x) <= n else x[:n - 3] + "..."


def tmpname(S, f):
    """a name unused in the file"""
    for k in range(40):
        n = "ic_t%d" % k
        if n not in S.text:
            return n
    return "ic_tmp"


def gen_name(S, sites, out, ln):
    for s in sites:
        if s.ps is None:
            continue
        for t in s.trees:
            for n in walk(t):
                if n["t"] != "bin" or not has_ident(n, S.text):
                    continue
                if t is n and s.kind in ("assign", "decl", "return") and not s.op:
                    continue                      # the whole right-hand side: `temp`
                sub = S.text[n["s"]:n["e"]]
                if re.search(r"[A-Za-z_]\w*\s*\(", re.sub(r"\(\s*(?:%s)\b[^)]*\)" % "|".join(TYPEW), "", sub)):
                    continue                      # a call in it: moved before the statement it would see other state
                ty = expr_type(S, sub, s.line)
                if ty is None:
                    continue
                nm = tmpname(S, None)
                out.append(Edit("name", "name", "`%s %s = %s;` before the statement, the sub-expression read through it" % (
                    ty, nm, _clip(sub)), [(s.ps, "", "%s %s = %s; " % (ty, nm, sub)), (n["s"], sub, nm)], s.line,
                    note="the value is rounded through a %s home" % ty if ty != "int" else ""))


def gen_temp(S, sites, out, ln):
    for s in sites:
        if s.ps is None or s.kind not in ("assign", "decl", "return") or s.op:
            continue
        roots = [t for t in s.trees if t["t"] == "bin"]
        if not roots or len(s.trees) != 1:
            continue
        if re.search(r"[A-Za-z_]\w*\s*\(", re.sub(r"\(\s*(?:%s)\b[^)]*\)" % "|".join(TYPEW), "", s.text)) and s.kind == "return":
            continue
        ty = expr_type(S, s.text, s.line)
        if ty is None:
            continue
        nm = tmpname(S, None)
        rs, re_ = s.rhs
        out.append(Edit("temp", "temp", "stored through a temporary: `%s %s = %s; ... = %s;`" % (ty, nm, _clip(s.text), nm),
                        [(s.ps, "", "%s %s = %s; " % (ty, nm, s.text)), (rs, S.text[rs:re_], nm)], s.line,
                        note="the value is rounded through a %s home" % ty if ty != "int" else ""))


def func_bounds(S, ln):
    fr = S.func_range(ln)
    return fr if fr else (0, len(S.text) - 1)


def find_decl_line(S, name, ln, lo):
    """(line, site) of the nearest declaration `T name = EXPR;` of a local before ln, within the function"""
    for k in range(ln, max(0, S.line_of(lo)) - 1, -1):
        for s in line_sites(S, k):
            if s.kind == "decl" and s.lhs == name and k <= ln:
                return k, s
    return None


def gen_inline(S, sites, out, ln, win):
    """locals declared at one line (`T x = EXPR;`) read in the window or declared in it: the declaration blanked,
    every use spelled with EXPR"""
    lo, hi = func_bounds(S, ln)
    seen = set()
    names = set()
    for k in range(win[0], win[1] + 1):
        for s in line_sites(S, k):
            if s.kind == "decl":
                names.add(s.lhs)
            names |= idents_of(S.text[s.rhs[0]:s.rhs[1]]) if s.rhs else set()
    for nm in sorted(names):
        d = find_decl_line(S, nm, win[1], lo)
        if not d or nm in seen:
            continue
        dl, ds = d
        seen.add(nm)
        if not ds.trees and not re.fullmatch(r"[\w.>\-\[\]:& ]+", ds.text):
            continue
        a, b = S.span(dl)
        dstart = ds.lhs_pos[0]
        dend = ds.rhs[1] + 1                      # through the `;`
        expr = ds.text
        ty = ds.ty or ""
        blk = S.enclosing(dstart, lo, hi)
        # uses after the declaration in its block
        uses = [mm.start() for mm in re.finditer(r"(?<![\w.>:])%s\b" % re.escape(nm), S.m[dend:blk[1]])]
        uses = [dend + u for u in uses]
        if not uses or len(uses) > 12:
            continue
        bad = False
        for u in uses:
            tail = S.m[u + len(nm):u + len(nm) + 4].lstrip()
            head = S.m[max(0, u - 3):u].rstrip()
            if re.match(r"(=(?!=)|\+=|-=|\*=|/=|\+\+|--)", tail) or head.endswith(("&", "++", "--")) or \
                    S.m[u + len(nm):].lstrip().startswith("("):
                bad = True
        if bad:
            continue
        if re.search(r"[A-Za-z_]\w*\s*\(", re.sub(r"\(\s*(?:%s)\b[^)]*\)" % "|".join(TYPEW), "", expr)):
            continue                              # a call: moving it would change what it sees
        ids = {w for w in idents_of(expr)}
        if assigned_between(S, dend, uses[-1], ids):
            continue
        simple = re.fullmatch(r"[\w.>\-\[\]:&* ]+", expr) is not None and "*" not in expr.strip()[1:]
        atomic = bool(re.fullmatch(r"[\w:]+(?:(?:->|\.)\w+|\[[^\]]*\])*", expr.strip())) or \
            (len(ds.trees) == 1 and ds.trees[0]["t"] in ("atom", "paren", "cast") and not ds.trees[0].get("call") and
             "?" not in expr)
        repl = expr if atomic else "(%s)" % expr
        reps = [(dstart, S.text[dstart:dend], " " * 0)]
        for u in uses:
            reps.append((u, nm, repl))
        k = ds.line
        what = "`%s %s = %s;` un-named: %d use%s spelled `%s`" % (ty, nm, _clip(expr, 40), len(uses),
                                                             "" if len(uses) == 1 else "s", _clip(repl, 40))
        if any(S.line_of(u) < dl for u in uses):
            continue
        out.append(Edit("inline", "inline:%s" % nm, what, reps, dl,
                        note="" if ty.startswith(("float", "int", "double")) else "alias / pointer local given up"))
        # one use only, when several: the first use inline, the declaration kept
        if len(uses) > 1 and len(uses) <= 4 and ty.startswith(("float", "int", "double")):
            out.append(Edit("inline", "inline1:%s" % nm, "the first use of `%s` spelled `%s` (the name kept for the "
                            "others)" % (nm, _clip(repl, 40)), [(uses[0], nm, repl)], dl))


CHAIN = re.compile(r"(?<![\w.>:])[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*|\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\])+")


DECL = re.compile(r"^[ \t]*((?:const\s+|volatile\s+|mutable\s+|static\s+)*[A-Za-z_][\w:]*(?:<[^;{}()]*>)?)"
                  r"((?:[ \t]*\*+)?[ \t]+[^;{}()=]*?(?:=[^;{}()]*)?(?:,[^;{}()]*)*);", re.M)


class Types:
    """declared types of members / variables by name, read from the source and the headers it includes"""
    def __init__(self, texts):
        self.texts = texts
        self.cache = {}

    def of(self, name):
        """Counter {(type, is_array): n} of the declarations of `name`"""
        if name in self.cache:
            return self.cache[name]
        ty = collections.Counter()
        for t in self.texts:
            if name not in t:
                continue
            for mm in re.finditer(r"(?:^|(?<=[;{}]))[ \t]*((?:(?:const|volatile|mutable|static|unsigned|signed|struct)\s+)*[A-Za-z_][\w:]*"
                                  r"(?:<[^;{}()]*>)?)([ \t]*\*+)?[ \t]+([^;{}()]*\b%s\b[^;{}()]*);" % re.escape(name), t, re.M):
                w = mm.group(1).split()[0]
                if w in KEYWORDS or w in ("typedef", "return", "friend", "else", "goto", "delete", "new"):
                    continue
                base = re.sub(r"\s+", " ", mm.group(1)).strip()
                stars0 = (mm.group(2) or "").replace(" ", "")
                for dec in re.split(r",", mm.group(3)):
                    dm = re.match(r"\s*(\*+)?\s*(%s)\s*(\[[^\]]*\])?\s*(?:=.*)?$" % re.escape(name), dec.strip())
                    if dm:
                        ty[(base + stars0 + (dm.group(1) or ""), bool(dm.group(3)))] += 1
        self.cache[name] = ty
        return ty


def member_types(texts, name):
    return Types(texts).of(name)


def chain_type(texts, chain):
    """the type of the l-value CHAIN from its last component, or None (ambiguous / unknown). A trailing subscript
    strips one pointer star (or the array)."""
    mm = re.search(r"(?:->|\.)([A-Za-z_]\w*)((?:\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\])*)$", chain)
    if not mm:
        return None
    name, subs = mm.group(1), mm.group(2)
    nsub = len(re.findall(r"\](?=\s*(?:\[|$))", subs)) if subs else 0
    ty = (texts if isinstance(texts, Types) else Types(texts)).of(name)
    ts = {t for t, arr in ty}
    if len(ts) != 1:
        return None
    t, arr = next(iter(ty))
    for _ in range(nsub):
        if arr:
            arr = False
        elif t.endswith("*"):
            t = t[:-1]
        else:
            return None
    return t


def prefixes(chain):
    """the prefixes of a chain at accessor boundaries (not the root alone), longest first"""
    cuts = [mm.start() for mm in re.finditer(r"->|\.|\[", chain)]
    # subscripts nested inside brackets are not accessors of the chain
    d, outc = 0, []
    for k, c in enumerate(chain):
        if c == "[":
            if d == 0:
                outc.append(k)
            d += 1
        elif c == "]":
            d -= 1
        elif d == 0 and (chain.startswith("->", k) or (c == "." and chain[k - 1:k] != ".")):
            outc.append(k)
    outc = sorted(set(outc))
    return [chain[:c] for c in outc[1:]] + [chain]


def collect_chains(S, win, texts_unused=None):
    """[(chain text, abs start, abs end, is_read)] of the maximal chains in the window lines"""
    out = []
    for k in range(win[0], win[1] + 1):
        a, b = S.span(k)
        ml = S.m[a:b]
        for mm in CHAIN.finditer(ml):
            tail = ml[mm.end():].lstrip()
            head = ml[:mm.start()].rstrip()
            rd = not re.match(r"(=(?!=)|\+=|-=|\*=|/=|\+\+|--)", tail) and not head.endswith(("&", "++", "--"))
            out.append((mm.group(0), a + mm.start(), a + mm.end(), rd, tail[:1] == "(" and True))
    return out


def gen_alias(S, win, out, texts, kinds=("alias2", "ptrlocal")):
    lo, hi = func_bounds(S, win[0])
    occ = collections.defaultdict(list)          # prefix text -> [(abs start, abs end)]
    for ch, s_, e_, rd, call in collect_chains(S, win):
        if not rd:
            continue
        for p in prefixes(ch):
            if call and p == ch:
                continue
            occ[re.sub(r"\s+", "", p)].append((s_, s_ + len(p)))
    done = 0
    for p, oc in sorted(occ.items(), key=lambda kv: (-len(kv[1]), -len(kv[0]))):
        oc = sorted(set(oc))
        if len(oc) < 2:
            continue
        ty = chain_type(texts, p)
        if not ty:
            continue
        first = oc[0]
        fl = S.line_of(first[0])
        sites = line_sites(S, fl)
        ps = next((x.ps for x in sites if x.ps is not None and x.ps <= first[0]), None)
        if ps is None:
            continue
        ids = idents_of(p)
        if assigned_between(S, ps, oc[-1][1], ids - {p.split("->")[0].split(".")[0].split("[")[0]} | set()):
            continue
        root = re.match(r"[A-Za-z_]\w*", p).group(0)
        if assigned_between(S, ps, oc[-1][1], {root}) and not ty.endswith("*"):
            pass
        nm = "ic_r" if "alias2" in kinds else "ic_q"
        if ty.endswith("*") and "ptrlocal" in kinds:
            rn = "ic_q"
            reps = [(ps, "", "%s %s = %s; " % (ty, rn, S.text[first[0]:first[1]]))] + [
                (a_, S.text[a_:b_], rn) for a_, b_ in oc]
            out.append(Edit("ptrlocal", "ptrlocal", "`%s %s = %s;` before the first of %d reads, all read through it" % (
                ty, rn, _clip(p, 50), len(oc)), reps, fl))
        if "alias2" in kinds:
            rn = "ic_r"
            for sel, tag in ((oc[1:], "reads 2..%d" % len(oc)), (oc, "all %d reads" % len(oc))):
                if len(sel) < 1 or (tag.startswith("all") and len(oc) == 2 and False):
                    continue
                reps = [(ps, "", "%s& %s = %s; " % (ty, rn, S.text[first[0]:first[1]]))] + [
                    (a_, S.text[a_:b_], rn) for a_, b_ in sel]
                out.append(Edit("alias2", "alias2", "`%s& %s = %s;` before the first of %d reads, %s through it" % (
                    ty, rn, _clip(p, 50), len(oc), tag), reps, fl))
        done += 1
        if done >= 3:
            break


def gen_index(S, win, out):
    """a repeated subscript expression `[a.b]` named once"""
    occ = collections.defaultdict(list)
    for k in range(win[0], win[1] + 1):
        a, b = S.span(k)
        ml = S.m[a:b]
        for mm in re.finditer(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]", ml):
            if not re.search(r"[A-Za-z_]", mm.group(1)):
                continue
            ex = mm.group(1)
            if re.fullmatch(r"\s*\w+\s*", ex) and False:
                continue
            occ[re.sub(r"\s+", "", ex)].append((a + mm.start(1), a + mm.end(1)))
    for ex, oc in sorted(occ.items(), key=lambda kv: -len(kv[1])):
        if len(oc) < 2 or re.fullmatch(r"\w+", ex) and False:
            continue
        fl = S.line_of(oc[0][0])
        ps = next((x.ps for x in line_sites(S, fl) if x.ps is not None and x.ps <= oc[0][0]), None)
        if ps is None:
            continue
        ids = idents_of(ex)
        if assigned_between(S, ps, oc[-1][1], ids):
            continue
        nm = "ic_i"
        raw = S.text[oc[0][0]:oc[0][1]]
        reps = [(ps, "", "int %s = %s; " % (nm, raw))] + [(a_, S.text[a_:b_], nm) for a_, b_ in oc]
        out.append(Edit("index", "index", "subscript `[%s]` (%d times) named `int %s = %s;`" % (_clip(ex, 40), len(oc), nm, _clip(raw, 40)),
                        reps, fl))


def gen_name2(S, win, out):
    """a sub-expression written twice in the window named once"""
    occ = collections.defaultdict(list)
    for k in range(win[0], win[1] + 1):
        for s in line_sites(S, k):
            for t in s.trees:
                for n in walk(t):
                    if n["t"] == "bin" and has_ident(n, S.text):
                        occ[re.sub(r"\s+", "", S.text[n["s"]:n["e"]])].append((n["s"], n["e"], s))
    for ex, oc in sorted(occ.items(), key=lambda kv: (-len(kv[1]), -len(kv[0]))):
        oc.sort()
        flat, last = [], -1
        for o in sorted(set(oc), key=lambda x: (x[0], x[1])):
            if o[0] >= last:                       # the same text nested in itself does not count
                flat.append(o)
                last = o[1]
        if len(flat) < 2:
            continue
        first = flat[0]
        if first[2].ps is None:
            continue
        ps = first[2].ps
        ids = idents_of(ex)
        if assigned_between(S, ps, flat[-1][1], ids):
            continue
        if re.search(r"[{}]", S.m[ps:flat[-1][1]]):
            continue
        raw = S.text[first[0]:first[1]]
        ty = expr_type(S, raw, first[2].line)
        if ty is None:
            continue
        nm = tmpname(S, None)
        reps = [(ps, "", "%s %s = %s; " % (ty, nm, raw))] + [(a_, S.text[a_:b_], nm) for a_, b_, _ in flat]
        out.append(Edit("name2", "name2", "`%s %s = %s;` named once, %d uses" % (ty, nm, _clip(raw, 50), len(flat)), reps,
                        first[2].line, note="rounded through a %s home" % ty if ty != "int" else ""))
        if len(out) > 40:
            break


def gen_zero(S, win, out):
    for k in range(win[0], win[1] + 1):
        a, b = S.span(k)
        ml = S.m[a:b]
        st = ml.strip()
        ind = a + len(ml) - len(ml.lstrip())
        sites = line_sites(S, k)
        # X = T(0.0f, 0.0f, 0.0f);  ->  X.x = ..; X.y = ..; X.z = ..;   (vector4 and its kin)
        mm = re.match(r"([\w.\->\[\]]+)\s*=\s*(vector4|rgl::vector4)\s*\(([^()]*)\)\s*;$", st)
        if mm:
            args = [x.strip() for x in mm.group(3).split(",")]
            if len(args) == 3:
                new = " ".join("%s.%s = %s;" % (mm.group(1), f, v) for f, v in zip("xyz", args))
                out.append(Edit("zero", "zero:members", "`%s = %s(..)` spelled as member stores" % (mm.group(1), mm.group(2)),
                                [(ind, S.text[ind:ind + len(st)], new)], k))
            nm = tmpname(S, None).replace("ic_t", "ic_v")
            out.append(Edit("zero", "zero:temp", "`%s = %s(..)` through a named temporary" % (mm.group(1), mm.group(2)),
                            [(ind, S.text[ind:ind + len(st)], "%s %s(%s); %s = %s;" % (mm.group(2), nm, mm.group(3), mm.group(1), nm))], k))
        # three member stores on three lines -> one ctor (the other two lines emptied)
        mm = re.match(r"([\w.\->\[\]]+)\.x\s*=\s*([^;]+);$", st)
        if mm and k + 2 <= S.line_of(len(S.text)):
            l2, l3 = S.mline(k + 1).strip(), S.mline(k + 2).strip()
            m2 = re.match(re.escape(mm.group(1)) + r"\.y\s*=\s*([^;]+);$", l2)
            m3 = re.match(re.escape(mm.group(1)) + r"\.z\s*=\s*([^;]+);$", l3)
            if m2 and m3:
                reps = [(ind, S.text[ind:ind + len(st)], "%s = vector4(%s, %s, %s);" % (mm.group(1), mm.group(2).strip(),
                                                                                      m2.group(1).strip(), m3.group(1).strip()))]
                for kk in (k + 1, k + 2):
                    aa, bb = S.span(kk)
                    ii = aa + len(S.mline(kk)) - len(S.mline(kk).lstrip())
                    reps.append((ii, S.text[ii:bb], ""))
                out.append(Edit("zero", "zero:ctor", "three member stores to `%s` as one vector4 constructor" % mm.group(1), reps, k))
        for s in sites:
            if s.kind in ("assign", "decl") and not s.op and re.fullmatch(r"-?0(?:\.0*)?f?", s.text.strip()) and s.ps is not None:
                nm = "ic_z"
                out.append(Edit("zero", "zero:named", "the zero stored through `float %s = 0.0f;`" % nm,
                                [(s.ps, "", "float %s = %s; " % (nm, s.text.strip())), (s.rhs[0], S.text[s.rhs[0]:s.rhs[1]], nm)], k))
            if s.kind == "decl" and s.ty and re.match(r"%s\s*\(" % re.escape(s.ty.split()[-1]), s.text.strip()) and not s.ty.endswith(("*", "&")):
                tp = s.ty
                args = s.text.strip()[len(tp.split()[-1]):]
                out.append(Edit("zero", "zero:direct", "`%s %s = %s%s;` as `%s %s%s;`" % (tp, s.lhs, tp, _clip(args, 30), tp, s.lhs, _clip(args, 30)),
                                [(s.lhs_pos[0], S.text[s.lhs_pos[0]:s.rhs[1]], "%s %s%s" % (tp, s.lhs, args))], k))


def gen_opeq(S, win, out):
    for k in range(win[0], win[1] + 1):
        for s in line_sites(S, k):
            if s.kind != "assign":
                continue
            lhs = S.text[s.lhs_pos[0]:s.lhs_pos[1]].strip()
            if s.op:
                new = "%s = %s %s %s" % (lhs, lhs, s.op, wrap_text(s.text))
                out.append(Edit("opeq", "opeq:expand", "`%s %s= ..` spelled `%s = %s %s ..`" % (lhs, s.op, lhs, lhs, s.op),
                                [(s.lhs_pos[0], S.text[s.lhs_pos[0]:s.rhs[1]], new)], k))
            else:
                mm = re.match(r"%s\s*([-+*/])\s*(.+)$" % re.escape(lhs), s.text.strip())
                if mm and re.fullmatch(r"[\w.\->\[\]]+", lhs):
                    rest = mm.group(2)
                    if not re.search(r"[-+*/]", rest) or rest.strip().startswith("("):
                        out.append(Edit("opeq", "opeq:fold", "`%s = %s %s ..` spelled `%s %s= ..`" % (lhs, lhs, mm.group(1), lhs, mm.group(1)),
                                        [(s.lhs_pos[0], S.text[s.lhs_pos[0]:s.rhs[1]], "%s %s= %s" % (lhs, mm.group(1), rest))], k))


def wrap_text(t):
    t = t.strip()
    return t if re.fullmatch(r"[\w.\->\[\]]+", t) or (t.startswith("(") and t.endswith(")")) else "(%s)" % t


def gen_loop(S, win, out):
    for k in range(win[0], win[1] + 1):
        a, b = S.span(k)
        ml = S.m[a:b]
        mm = re.match(r"(\s*)for\s*\((int\s+)?(\w+)\s*=\s*([^;]+);\s*(\w+)\s*(<|<=|>|>=|!=)\s*([^;]+?)\s*;\s*(\w+)(\+\+|--)\s*\)", ml)
        if not mm:
            continue
        i = mm.group(3)
        if mm.group(5) != i or mm.group(8) != i:
            continue
        base = a + mm.start()
        tx = S.text[a:b]
        # ++i
        cs, ce = mm.start(8), mm.end(9)
        out.append(Edit("loop", "loop:pre", "`%s%s` spelled `%s%s`" % (i, mm.group(9), mm.group(9), i),
                        [(a + cs, S.text[a + cs:a + ce], mm.group(9) + i)], k))
        # bound on the left
        flip = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "!=": "!="}[mm.group(6)]
        cs, ce = mm.start(5), mm.end(7)
        out.append(Edit("loop", "loop:flip", "`%s %s %s` spelled `%s %s %s`" % (i, mm.group(6), _clip(mm.group(7), 20), _clip(mm.group(7), 20), flip, i),
                        [(a + cs, S.text[a + cs:a + ce], "%s %s %s" % (mm.group(7), flip, i))], k))
        # bound copied into a local in the init
        if mm.group(2) and not re.fullmatch(r"-?\d+", mm.group(7).strip()):
            cs, ce = mm.start(3), mm.end(7)
            n = "ic_n"
            init = "%s = %s, %s = %s; %s %s %s" % (i, mm.group(4), n, mm.group(7), i, mm.group(6), n)
            out.append(Edit("loop", "loop:bound", "the bound `%s` copied into `int %s` in the init" % (_clip(mm.group(7), 24), n),
                            [(a + cs, S.text[a + cs:a + ce], init)], k))


# ---------------------------------------------------------------- classes -> generator families
FAMILY = [
    # (prefix of the verdict class, [generators in the order tried], one line for the report)
    ("x87:", ["swap", "inline", "name2", "name", "temp", "opeq"], None),
    ("lower:Opeq", ["opeq", "swap", "inline"], None),
    ("lower:", ["swap", "inline", "name", "temp", "opeq"], None),
    ("made-by:lower", ["swap", "inline", "name", "temp"], None),
    ("made-by:riscify-undo", ["zero", "name", "inline", "temp"], None),
    ("riscify-undo", ["zero", "name", "inline", "temp"], None),
    ("made-by:riscify", ["zero", "alias2", "ptrlocal", "inline"], None),
    ("riscify", ["zero", "alias2", "ptrlocal", "inline"], None),
    ("removed-by:GlobalOptimize/CSE", ["alias2", "ptrlocal", "index", "inline", "name2"], None),
    ("removed-by:GlobalOptimize/LocalCopyProp", ["index", "alias2", "ptrlocal", "name2", "inline"], None),
    ("removed-by:GlobalOptimize/Canonicalize", ["index", "name2", "inline", "alias2"], None),
    ("removed-by:GlobalOptimize/SingleUseCopyProp", ["name2", "index", "inline"], None),
    ("removed-by:GlobalOptimize/sweep1", ["name2", "index", "alias2", "inline"], None),
    ("removed-by:GlobalOptimize/DeadStores", [], "needs a read of the stored value before it is overwritten: no "
                                                "mechanical edit (the original's source has that read)"),
    ("kept:alias", ["inline", "ptrlocal", "alias2"], None),
    ("kept:", ["inline", "ptrlocal", "alias2"], None),
    ("structure", ["inline", "temp", "name", "swap", "zero"], None),
    ("inline", ["inline", "zero", "name", "swap"], None),
    ("loop:", ["loop", "inline"], None),
    ("folded", ["index", "inline", "alias2"], None),
    ("regalloc:callee-saved", [], "one more callee-saved register in the original: a value lives across a call there "
                                 "(c2trace.py regs --why / regmap name it); no mechanical source edit"),
    ("regalloc:", [], "a register-allocation difference: c2trace.py regs --why / regmap / rasim need; no mechanical "
                      "source edit"),
    ("merged:", [], "block merging: c2trace.py merges --off OFF names the pair; no mechanical source edit"),
    ("peephole:", [], "a peephole or scheduling difference: no mechanical source edit"),
]


def family_for(verdict):
    for pre, gens, why in FAMILY:
        if verdict.startswith(pre):
            return gens, why
    return [], "no generator for this class"


def window_for(verdict, ln):
    """the source lines whose statements the generators look at"""
    if verdict.startswith("x87:") or verdict.startswith("lower:") or verdict.startswith("made-by:lower"):
        return (ln - 2, ln + 1)
    if verdict.startswith(("removed-by", "kept", "folded")):
        return (ln - 3, ln + 3)
    return (ln - 2, ln + 2)


def generate(S, texts, verdict, ln, gens=None):
    CTX["types"] = texts if isinstance(texts, Types) else Types(texts)
    texts = CTX["types"]
    """[Edit] for one run: its class's generators, interleaved, de-duplicated by the resulting text"""
    fam, why = family_for(verdict)
    if gens:
        fam = [g for g in fam if g in gens]
    if not fam:
        return [], why
    win = window_for(verdict, ln)
    win = (max(1, win[0]), min(len(S.ls), win[1]))
    sites = []
    for k in range(win[0], win[1] + 1):
        sites += line_sites(S, k)
    per = {}
    for g in fam:
        o = []
        try:
            if g == "swap":
                gen_swap(S, sites, o, ln)
            elif g == "name":
                gen_name(S, sites, o, ln)
            elif g == "temp":
                gen_temp(S, sites, o, ln)
            elif g == "inline":
                gen_inline(S, sites, o, ln, win)
            elif g == "name2":
                gen_name2(S, win, o)
            elif g in ("alias2", "ptrlocal"):
                gen_alias(S, win, o, texts, kinds=(g,))
            elif g == "index":
                gen_index(S, win, o)
            elif g == "zero":
                gen_zero(S, win, o)
            elif g == "opeq":
                gen_opeq(S, win, o)
            elif g == "loop":
                gen_loop(S, win, o)
        except (PErr, AssertionError, IndexError, ValueError):
            o = []
        # nearest to the run's line first
        o.sort(key=lambda e: (abs(e.line - ln), e.line))
        per[g] = o
    out, seen = [], set()
    k = 0
    while any(per.values()):
        for g in fam:
            if per[g]:
                e = per[g].pop(0)
                try:
                    txt = e.apply(S.text)
                except AssertionError:
                    continue
                if txt in seen or txt == S.text:
                    continue
                seen.add(txt)
                out.append(e)
        k += 1
    return out, None


# ---------------------------------------------------------------- compile and judge
def key_counts(runs):
    c = collections.Counter()
    for r in runs:
        c[(r["kind"], r["line"])] += r["n"]
    return c


def compile_variant(ic, text, src, func, cl, d):
    """(asm path, None) for one stock compile of `text` (as the file's own name in directory d), or (None, why).
    The compile goes where icount's goes (the server, or wine with --allow-local); a server that declines is not
    worked around."""
    import c2trace, tsweep, msvc
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, os.path.basename(src))
    open(p, "w").write(text)
    cl2 = list(cl)
    if os.path.abspath(os.path.dirname(p)) != os.path.abspath(os.path.dirname(src)):
        cl2 = ["/I" + msvc.winpath(os.path.dirname(os.path.abspath(src)))] + cl2     # the file's own directory first
    real = c2trace.run_remote

    def guarded(args, cfg, log):
        r = real(args, cfg, log)
        if r is None and not ic.ALLOW_LOCAL and c2trace.local_refused():
            sys.exit("icount --suggest: the compile server did not take this compile (--allow-local compiles under wine)")
        return r
    c2trace.run_remote = guarded
    import contextlib, io
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):                  # c2trace echoes cl's errors; they come back as `why`
            img, hk, rc, out, log = c2trace.run_trace(p, [], cl2, keep=os.path.join(d, "t"), quiet=True, func=func)
    except SystemExit as e:
        return None, "compile failed: %s; %s" % (e, tsweep.cl_errors(buf.getvalue(), 200))
    finally:
        c2trace.run_remote = real
    asm = os.path.join(d, "t", os.path.splitext(os.path.basename(p))[0] + ".asm")
    if rc or not os.path.exists(asm):
        return None, "cl rc %s: %s" % (rc, tsweep.cl_errors(out))
    return asm, None


def measure(ic, asm, func, orig, asm_func):
    """dict(ours, orig, bdiff, counts {(kind, line): n}, items) of one listing against the original"""
    import tsweep
    an = ic.Listing(func, asm, orig, asm_func)
    runs = ic.run_lines(an)
    na, nb = an.counts()
    try:
        bd = tsweep.bdiff(an.ours, an.orig)
    except Exception:
        bd = None
    return dict(ours=na, orig=nb, bdiff=bd, counts=key_counts(runs), items=sum(r["n"] for r in runs), runs=runs)


def judge(base, var, target):
    """verdict word and the details for one variant against the base; target = [(kind, line)] of the runs the edit is for"""
    fixed = [k for k in base["counts"] if var["counts"].get(k, 0) == 0]
    added = [(k, n) for k, n in var["counts"].items() if n > base["counts"].get(k, 0)]
    cut = [k for k in base["counts"] if 0 < var["counts"].get(k, 0) < base["counts"][k]]
    hit = [t for t in target if t in fixed]
    part = [t for t in target if t in cut]
    d_items = var["items"] - base["items"]
    if hit and not added and d_items <= 0:
        v = "yes"
    elif hit and d_items < 0:
        v = "better"
    elif (hit or part) and d_items <= 0:
        v = "partly"
    elif d_items < 0:
        v = "better"
    elif d_items > 0 or added:
        v = "worse" if d_items > 0 else "no"
    else:
        v = "no"
    return v, fixed, added, cut


def suggest(ic, an, rep, a, cl, src):
    """The `--suggest` report: dict for --json; prints the text. ic = the icount module (the caller's own copy:
    running as a script and importing the tool would give two)."""
    import c2trace, tempfile, atexit, shutil
    text = open(src, errors="replace").read()
    S = Src(text)
    types = Types(load_texts(src, cl))
    func, orig, asm_func = a.func, a.orig, a.asm_func
    cap, per_run, maxc = a.suggest_cap, a.suggest_per_run, a.suggest_compiles
    base_runs = ic.run_lines(an)
    if len(base_runs) != len(rep["runs"]):
        print("\n## suggest: the report's runs and the listing's disagree (%d vs %d); not run" % (len(rep["runs"]), len(base_runs)))
        return dict(error="run count mismatch")
    base = dict(ours=an.counts()[0], orig=an.counts()[1], counts=key_counts(base_runs),
                items=sum(r["n"] for r in base_runs))
    try:
        import tsweep
        base["bdiff"] = tsweep.bdiff(an.ours, an.orig)
    except Exception:
        base["bdiff"] = None
    order = sorted(range(len(rep["runs"])), key=lambda i: (-len(rep["runs"][i]["items"]), i))
    sel = [i for i in order if rep["runs"][i].get("line") is not None][:cap]
    sel.sort()
    per = {}
    nogen = {}
    for i in sel:
        r = rep["runs"][i]
        eds, why = generate(S, types, r["verdict"], r["line"])
        per[i] = eds[:per_run]
        if why:
            nogen[i] = why
    # one compile per distinct edit, the runs' lists interleaved so every run gets its first candidate first
    plan, seen = [], {}
    k = 0
    while len(plan) < maxc and any(k < len(v) for v in per.values()):
        for i in sel:
            if k < len(per[i]):
                e = per[i][k]
                ky = e.key()
                if ky not in seen and len(plan) < maxc:
                    seen[ky] = len(plan)
                    plan.append(e)
        k += 1
    print("\n## suggest (%d of %d runs, %d source edits to compile%s)" % (
        len(sel), len(rep["runs"]), len(plan), "" if len(plan) < sum(len(v) for v in per.values()) else ""))
    root = a.keep + "/suggest" if a.keep else None
    if root is None:
        root = tempfile.mkdtemp(prefix="suggest-", dir=_scratch_base())
        atexit.register(shutil.rmtree, root, True)
    res = {}
    for n, e in enumerate(plan):
        asm, err = compile_variant(ic, e.apply(text), src, func, cl, os.path.join(root, "v%d" % n))
        if asm is None:
            res[e.key()] = dict(error=err)
        else:
            try:
                res[e.key()] = measure(ic, asm, func, orig, asm_func)
            except Exception as ex:
                res[e.key()] = dict(error="analysis: %s" % ex)
        sys.stderr.write("  suggest: compiled %d/%d %s: %s\n" % (n + 1, len(plan), e.name,
                                                              res[e.key()].get("error", "ok")[:100]))
    # combined: every edit that was better or yes and does not overlap the others kept
    good = []
    for e in plan:
        m = res[e.key()]
        if "error" in m:
            continue
        tg = [(rep["runs"][i]["kind"], rep["runs"][i]["line"]) for i in sel if any(x is e or x.key() == e.key() for x in per[i])]
        v = judge(base, m, tg)[0]
        if v in ("yes", "better"):
            good.append((m["items"], e))
    good.sort(key=lambda x: x[0])
    combo = []
    for _, e in good:
        if all(not e.overlaps(c) and e.line != c.line for c in combo):
            combo.append(e)
    cres = None
    if len(combo) >= 2 and len(plan) < maxc + 2:
        ce = Edit("combined", "combined", "%d edits together: %s" % (len(combo), ", ".join("%s@%d" % (c.name, c.line) for c in combo)),
                  [r for c in combo for r in c.reps], min(c.line for c in combo))
        asm, err = compile_variant(ic, ce.apply(text), src, func, cl, os.path.join(root, "vcombo"))
        cres = dict(edit=ce, m=(measure(ic, asm, func, orig, asm_func) if asm else dict(error=err)))
        sys.stderr.write("  suggest: compiled the combination: %s\n" % cres["m"].get("error", "ok")[:100])
    # report
    out = dict(base=dict(ours=base["ours"], orig=base["orig"], bdiff=base["bdiff"], items=base["items"]), runs=[],
               candidates={})
    print("  base: ours %d, orig %d instructions, bdiff %s, %d extra + missing instructions in %d runs" % (
        base["ours"], base["orig"], base["bdiff"], base["items"], len(base_runs)))
    printed = {}
    for i in sel:
        r = rep["runs"][i]
        tg = [(r["kind"], r["line"])]
        print("\nrun %d  %s %s  line %s  `%s`" % (i + 1, r["kind"].upper(), r["verdict"], r["line"], (r.get("src") or "")[:60]))
        ent = dict(run=i + 1, kind=r["kind"], verdict=r["verdict"], line=r["line"], candidates=[], none=nogen.get(i))
        if i in nogen:
            print("  no generator: %s" % nogen[i])
        elif not per[i]:
            print("  no source edit of this class's families applies at this line (%s)" % ", ".join(family_for(r["verdict"])[0]))
            ent["none"] = "no edit applies at this line"
        sig = tuple(e.key() for e in per[i])
        if sig and sig in printed:
            # the same edits as an earlier run's: only what each does for this one
            hits = []
            for e in per[i]:
                m = res.get(e.key())
                if m is not None and "error" not in m:
                    v = judge(base, m, tg)[0]
                    if v in ("yes", "better", "partly"):
                        hits.append("%s %s@L%d" % (v.upper(), e.name, e.line))
                    ent["candidates"].append(dict(name=e.name, gen=e.gen, line=e.line, verdict=v, same_as_run=printed[sig]))
            print("  the same %d edits as run %d: %s" % (len(per[i]), printed[sig], ", ".join(hits) or "none helps this run"))
            out["runs"].append(ent)
            continue
        printed[sig] = i + 1
        for e in per[i]:
            ky = e.key()
            m = res.get(ky)
            if m is None:
                print("  [%s] %-14s not compiled (--suggest-compiles %d)" % (e.gen, e.name, maxc))
                continue
            if "error" in m:
                print("  [%s] %-14s L%d  did not compile: %s" % (e.gen, e.name, e.line, m["error"][:100]))
                ent["candidates"].append(dict(name=e.name, line=e.line, error=m["error"]))
                continue
            v, fixed, added, cut = judge(base, m, tg)
            fx = sorted(x for x in fixed)
            ids = [j + 1 for j, rr in enumerate(rep["runs"]) if (rr["kind"], rr["line"]) in fixed]
            print("  %-6s %-14s L%d  %s: insns %d (base %d), bdiff %s (base %s), runs fixed %s%s, added %s" % (
                v.upper(), e.name, e.line, e.what[:90], m["ours"], base["ours"], m["bdiff"], base["bdiff"],
                len(ids), (" " + ",".join(map(str, ids[:10]))) if ids else "", len(added)))
            if v in ("yes", "better", "partly"):
                for ln_ in e.diff(text):
                    print("        " + ln_)
                if e.note:
                    print("        note: " + e.note)
            ent["candidates"].append(dict(name=e.name, gen=e.gen, line=e.line, what=e.what, verdict=v, ours=m["ours"],
                                          orig=m["orig"], bdiff=m["bdiff"], items=m["items"], fixed_runs=ids,
                                          added=[dict(kind=k[0], line=k[1], n=n) for k, n in added],
                                          diff=e.diff(text), note=e.note))
        out["runs"].append(ent)
    if cres:
        m = cres["m"]
        print("\ncombined: %s" % cres["edit"].what)
        if "error" in m:
            print("  did not compile: %s" % m["error"][:100])
        else:
            tg = [(rep["runs"][i]["kind"], rep["runs"][i]["line"]) for i in sel]
            v, fixed, added, cut = judge(base, m, tg)
            ids = [j + 1 for j, rr in enumerate(rep["runs"]) if (rr["kind"], rr["line"]) in fixed]
            print("  %s: insns %d (base %d), bdiff %s (base %s), extra+missing %d (base %d), runs fixed %d, added %d" % (
                v.upper(), m["ours"], base["ours"], m["bdiff"], base["bdiff"], m["items"], base["items"], len(ids), len(added)))
            out["combined"] = dict(what=cres["edit"].what, verdict=v, ours=m["ours"], bdiff=m["bdiff"], items=m["items"],
                                   fixed_runs=ids, added=len(added))
    return out


def _scratch_base():
    import c2trace
    b = os.path.join(c2trace.ROOT, "work", "icount", "sg")
    os.makedirs(b, exist_ok=True)
    return b
