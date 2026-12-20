#!/usr/bin/env python3
"""Experimental source transformations for one C++ function (Sprint 3 recovery catalogue).

Every transformation is applied to the text of one function body, as a character-level replacement, and is
generated only where a conservative syntactic check shows it cannot change what the program does (see SAFETY).
These heuristics cannot prove equivalence. Review each candidate before use.

Families (name: what it does / the safety condition checked)
  comm      A op B -> B op A for op in + * & | ^ == != : both operands free of calls, assignments, ++/--, commas;
            operands that contain a lower-binding operator are parenthesised (no reassociation, so float sums
            keep their exact grouping; + and * are exactly commutative in IEEE arithmetic).
  mirror    A < B -> B > A (and <=, >, >=): same operand conditions; exact also for NaN.
  logswap   A && B -> B && A, A || B -> B || A: both operands read only locals/parameters/constants (no member,
            index, deref, global or call), so neither can fault or depend on the other's short circuit.
  stmtswap  two adjacent simple statements swapped: neither calls anything, neither writes memory (only
            non-address-taken locals), neither writes what the other reads or writes, and neither declares a name
            the other mentions.
  splitinit `T a = e;` -> `T a; a = e;` for a scalar or pointer type that is not const/reference/array.
  hoist     `T a = e;` -> `a = e;` with `T a;` declared at the top of the function body (also a for-init
            `for (T i = e; ..)`): the name is declared once in the function and never mentioned before its
            declaration; scalar/pointer type only.
  mention   `(void)v;` after a local's declaration (or at the body start for a parameter): reads a scalar, no
            effect.
  ifswap    `if (C) X else Y` -> `if (!(C)) { Y } else { X }`: C evaluated once either way; when C is a single
            A == B / A != B also `if (A != B) { Y } else { X }` (exact for every type, NaN included).
  ifnorm    `if (!(C)) X else Y` -> `if (C) { Y } else { X }` (the inverse of ifswap).
  negfold   `!(A == B)` -> `(A != B)`, `!(A != B)` -> `(A == B)`.
  (sprint3 recovery, after the crash: ifnorm/negfold/ifswap-fold added; logswap/guardswap refuse operands with / or
  % (a guarded division must not move ahead of its guard); hoist refuses a name mentioned after its declaring
  scope; orsplit's two ifs are braced.  Pre-crash text: provenance/pre-crash/transforms.py.)
  andnest   `if (A && B) S` (no else) -> `if (A) { if (B) S }`: the short circuit is the nesting.
  orsplit   `if (A || B) return R;` -> `if (A) return R; if (B) return R;` (R pure).
  ormerge   the reverse of orsplit for two adjacent guards with the same pure return.
  guardswap two adjacent guards `if (C1) J; if (C2) J;` (same jump J, J pure) swapped when C1, C2 read only
            locals/parameters/constants (so C2 cannot be one that C1 protects, e.g. a null test).
  compound  `x = x op e;` <-> `x op= e;` for a plain local x (evaluated once either way).
"""
import random
import re

KEYWORDS = set("""alignas alignof asm auto bool break case catch char class const const_cast constexpr continue
decltype default delete do double dynamic_cast else enum explicit export extern false float for friend goto if
inline int long mutable namespace new noexcept nullptr operator private protected public register reinterpret_cast
return short signed sizeof static static_assert static_cast struct switch template this throw true try typedef
typeid typename union unsigned using virtual void volatile wchar_t while __int64 __int32 __int16 __int8 __forceinline
__declspec __vector4 __cdecl __stdcall __fastcall __restrict __w64""".split())
TYPE_KW = set("""bool char double float int long short signed unsigned void wchar_t __int64 __int32 __int16 __int8
const volatile struct class union enum __vector4""".split())
SCALAR_KW = set("""bool char double float int long short signed unsigned wchar_t __int64 __int32 __int16
__int8""".split())
STMT_KW = {"if", "else", "for", "while", "do", "switch", "return", "break", "continue", "goto", "case", "default",
           "try", "catch", "throw"}

PUNCT = sorted("""->* <<= >>= ... -> ++ -- << >> <= >= == != && || += -= *= /= %= &= |= ^= :: ## { } [ ] ( ) ; : ?
, . + - * / % ^ & | ~ ! = < > #""".split(), key=len, reverse=True)
TOKEN_RE = re.compile(
    r"(?P<ws>\s+)|(?P<com>//[^\n]*|/\*.*?\*/)|(?P<pp>^[ \t]*#[^\n]*(?:\\\n[^\n]*)*)"
    r"|(?P<str>L?\"(?:\\.|[^\"\\\n])*\")|(?P<chr>L?'(?:\\.|[^'\\\n])*')"
    r"|(?P<num>(?:0[xX][0-9a-fA-F]+|\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)[uUlLfF]*)"
    r"|(?P<id>[A-Za-z_]\w*)|(?P<p>" + "|".join(re.escape(p) for p in PUNCT) + r")|(?P<other>.)",
    re.S | re.M)

BINPREC = {"*": 13, "/": 13, "%": 13, "+": 12, "-": 12, "<<": 11, ">>": 11, "<": 10, ">": 10, "<=": 10, ">=": 10,
           "==": 9, "!=": 9, "&": 8, "^": 7, "|": 6, "&&": 5, "||": 4}
ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}
COMM_OPS = {"+", "*", "&", "|", "^", "==", "!="}
MIRROR = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
PREFIX_UNARY = {"-", "+", "!", "~", "*", "&", "++", "--"}


class Tok:
    __slots__ = ("k", "v", "s", "e")

    def __init__(self, k, v, s, e):
        self.k, self.v, self.s, self.e = k, v, s, e

    def __repr__(self):
        return "%s:%r" % (self.k, self.v)


def tokenize(text):
    out = []
    for m in TOKEN_RE.finditer(text):
        k = m.lastgroup
        if k in ("ws", "com"):
            continue
        out.append(Tok(k, m.group(), m.start(), m.end()))
    return out


def match_close(toks, i):
    """index of the bracket closing toks[i] (one of ( [ {), or None."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    o = toks[i].v
    c = pairs[o]
    d = 0
    for j in range(i, len(toks)):
        v = toks[j].v
        if toks[j].k != "p":
            continue
        if v == o:
            d += 1
        elif v == c:
            d -= 1
            if d == 0:
                return j
    return None


def match_open(toks, j):
    pairs = {")": "(", "]": "[", "}": "{"}
    c = toks[j].v
    o = pairs[c]
    d = 0
    for i in range(j, -1, -1):
        if toks[i].k != "p":
            continue
        v = toks[i].v
        if v == c:
            d += 1
        elif v == o:
            d -= 1
            if d == 0:
                return i
    return None


class Func:
    """The target function: its tokens, body range, parameters, locals and statement structure."""

    def __init__(self, text, name):
        self.text = text
        self.name = name
        self.toks = toks = tokenize(text)
        self.type_names = self._type_names()
        cand = None
        for i, t in enumerate(toks):
            if t.k == "id" and t.v == name and i + 1 < len(toks) and toks[i + 1].v == "(":
                # skip a qualified call / declaration: the definition's ')' is followed by '{' (or const {)
                c = match_close(toks, i + 1)
                if c is None:
                    continue
                j = c + 1
                while j < len(toks) and toks[j].k == "id" and toks[j].v in ("const", "throw"):
                    j += 1
                if j < len(toks) and toks[j].v == "{":
                    cand = (i, i + 1, c, j)
        if cand is None:
            raise ValueError("definition of %s not found" % name)
        self.name_i, self.popen, self.pclose, self.bopen = cand
        self.bclose = match_close(toks, self.bopen)
        self.params = self._params()
        self.blocks = []          # list of lists of items
        self.items = []           # every item, flat
        self._parse_block(self.bopen + 1, self.bclose, depth=1, parent=None)
        self.locals = {}          # name -> list of declaring items
        for it in self.items:
            for nm in it.get("decl_names", []):
                self.locals.setdefault(nm, []).append(it)
        self.addr_taken = self._addr_taken()

    # ----- lexical helpers
    def _type_names(self):
        names = set()
        t = self.toks
        for i, x in enumerate(t):
            if x.k == "id" and x.v in ("struct", "class", "union", "enum") and i + 1 < len(t) and t[i + 1].k == "id":
                names.add(t[i + 1].v)
            if x.k == "id" and x.v == "typedef":
                j = i + 1
                while j < len(t) and t[j].v != ";":
                    j += 1
                if t[j - 1].k == "id":
                    names.add(t[j - 1].v)
        return names

    def is_typeish(self, tok):
        return tok.k == "id" and (tok.v in TYPE_KW or tok.v in self.type_names)

    def _params(self):
        t = self.toks
        ps, cur = [], []
        d = 0
        for j in range(self.popen + 1, self.pclose):
            v = t[j].v
            if v in ("(", "["):
                d += 1
            elif v in (")", "]"):
                d -= 1
            if v == "," and d == 0:
                ps.append(cur)
                cur = []
            else:
                cur.append(t[j])
        if cur:
            ps.append(cur)
        names = []
        for p in ps:
            ids = [x for x in p if x.k == "id" and x.v not in KEYWORDS and x.v not in self.type_names]
            if ids and len(p) > 1:
                names.append(ids[-1].v)
        return names

    def _addr_taken(self):
        t = self.toks
        out = set()
        for i in range(self.bopen, self.bclose):
            if t[i].v == "&" and t[i].k == "p" and not self.is_operand_end(i - 1) and t[i + 1].k == "id":
                out.add(t[i + 1].v)
        # reference declarations bind an alias: `T& r = x;` - treat x as address-taken too
        for it in self.items:
            if it["kind"] == "decl" and it.get("is_ref"):
                for x in self.toks[it["s"]:it["e"] + 1]:
                    if x.k == "id":
                        out.add(x.v)
        return out

    def is_operand_end(self, i):
        if i < 0:
            return False
        t = self.toks[i]
        if t.k in ("num", "str", "chr"):
            return True
        if t.k == "id":
            return t.v not in KEYWORDS or t.v in ("this", "true", "false")
        return t.v in (")", "]")

    # ----- statement structure
    def _parse_stmt(self, i, end, depth, parent, block):
        """parse one statement starting at i; append items; return index after it."""
        t = self.toks
        v = t[i].v
        if t[i].k == "pp":
            return i + 1
        if v == "{":
            c = match_close(t, i)
            it = {"kind": "block", "s": i, "e": c, "depth": depth, "parent": parent}
            block.append(it)
            self.items.append(it)
            self._parse_block(i + 1, c, depth + 1, it)
            return c + 1
        if v == ";":
            return i + 1
        if t[i].k == "id" and v in ("if", "while", "switch", "for"):
            po = i + 1
            pc = match_close(t, po)
            it = {"kind": v, "s": i, "e": None, "hs": po, "he": pc, "depth": depth, "parent": parent}
            block.append(it)
            self.items.append(it)
            if v == "for":
                self._for_header(it)
            sub = []
            nxt = self._parse_stmt(pc + 1, end, depth + 1, it, sub)
            it["body"] = (pc + 1, nxt - 1)
            it["body_items"] = sub
            self.blocks.append(sub)
            if v == "if" and nxt < end and t[nxt].v == "else":
                sub2 = []
                n2 = self._parse_stmt(nxt + 1, end, depth + 1, it, sub2)
                it["else"] = (nxt + 1, n2 - 1)
                it["else_kw"] = nxt
                it["else_items"] = sub2
                self.blocks.append(sub2)
                nxt = n2
            it["e"] = nxt - 1
            return nxt
        if t[i].k == "id" and v == "do":
            sub = []
            nxt = self._parse_stmt(i + 1, end, depth + 1, None, sub)
            # while ( ... ) ;
            pc = match_close(t, nxt + 1)
            it = {"kind": "do", "s": i, "e": pc + 1, "hs": nxt + 1, "he": pc, "depth": depth, "parent": parent,
                  "body_items": sub}
            block.append(it)
            self.items.append(it)
            self.blocks.append(sub)
            return pc + 2
        if t[i].k == "id" and v in ("case", "default"):
            j = i
            while t[j].v != ":" or (j + 1 < end and t[j + 1].v == ":"):
                j += 1
            it = {"kind": "label", "s": i, "e": j, "depth": depth, "parent": parent}
            block.append(it)
            self.items.append(it)
            return j + 1
        if t[i].k == "id" and i + 1 < end and t[i + 1].v == ":" and v not in KEYWORDS:
            it = {"kind": "label", "s": i, "e": i + 1, "depth": depth, "parent": parent}
            block.append(it)
            self.items.append(it)
            return i + 2
        # simple statement up to ';' at nesting 0
        j = i
        d = 0
        while j < end:
            x = t[j].v
            if t[j].k == "p":
                if x in ("(", "[", "{"):
                    d += 1
                elif x in (")", "]", "}"):
                    d -= 1
                elif x == ";" and d == 0:
                    break
            j += 1
        it = {"kind": "simple", "s": i, "e": j, "depth": depth, "parent": parent}
        self._classify_simple(it)
        block.append(it)
        self.items.append(it)
        return j + 1

    def _parse_block(self, s, e, depth, parent):
        block = []
        self.blocks.append(block)
        i = s
        while i < e:
            i = self._parse_stmt(i, e, depth, parent, block)
        return block

    def _for_header(self, it):
        t = self.toks
        semi = [j for j in range(it["hs"] + 1, it["he"]) if t[j].v == ";" and self._depth_between(it["hs"] + 1, j) == 0]
        it["for_semis"] = semi
        if semi:
            init = (it["hs"] + 1, semi[0] - 1)
            d = self._decl_at(init[0], init[1])
            if d:
                it["for_decl"] = d
                it["decl_names"] = [d["name"]]

    def _depth_between(self, a, b):
        d = 0
        for j in range(a, b):
            v = self.toks[j].v
            if v in ("(", "[", "{"):
                d += 1
            elif v in (")", "]", "}"):
                d -= 1
        return d

    def _decl_at(self, s, e):
        """A single-declarator declaration in toks[s..e] (e: last token before ';').  -> dict or None."""
        t = self.toks
        if s > e:
            return None
        j = s
        typ = []
        while j <= e and (t[j].k == "id" and (t[j].v in TYPE_KW or t[j].v in self.type_names or t[j].v == "static")
                          or t[j].v in ("*", "&", "::")):
            typ.append(t[j])
            j += 1
        if not typ or not any(x.k == "id" for x in typ):
            # identifier type name not declared in this file (a typedef from a header) followed by name
            if j <= e - 0 and t[j].k == "id" and j + 1 <= e and t[j + 1].k == "id" and t[j].v not in KEYWORDS:
                typ = [t[j]]
                j += 1
                while j <= e and t[j].v in ("*", "&"):
                    typ.append(t[j])
                    j += 1
            else:
                return None
        if j > e or t[j].k != "id" or t[j].v in KEYWORDS:
            return None
        name_i = j
        nxt = t[j + 1].v if j + 1 <= e else ";"
        if j + 1 > e:
            init = None
        elif nxt == "=":
            init = (j + 2, e)
        else:
            return {"name": t[name_i].v, "name_i": name_i, "type": typ, "init": None, "complex": True}
        # one declarator only (a comma at depth 0 in the initializer means several)
        if init:
            d = 0
            for k in range(init[0], init[1] + 1):
                v = t[k].v
                if v in ("(", "[", "{"):
                    d += 1
                elif v in (")", "]", "}"):
                    d -= 1
                elif v == "," and d == 0:
                    return {"name": t[name_i].v, "name_i": name_i, "type": typ, "init": init, "complex": True}
        tv = [x.v for x in typ]
        scalar = ("const" not in tv and "&" not in tv and "static" not in tv and "volatile" not in tv and
                  (tv[-1] == "*" or any(x in SCALAR_KW for x in tv)) and "__vector4" not in tv)
        return {"name": t[name_i].v, "name_i": name_i, "type": typ, "init": init, "complex": False,
                "scalar": scalar, "is_ref": "&" in tv}

    def _classify_simple(self, it):
        t = self.toks
        s, e = it["s"], it["e"]  # e is the ';'
        first = t[s]
        if first.k == "id" and first.v in ("return", "break", "continue", "goto", "throw"):
            it["kind"] = "jump"
            it["jump"] = first.v
            return
        d = self._decl_at(s, e - 1)
        if d and (d["init"] is not None or d.get("complex") or t[d["name_i"] + 1].v == ";"):
            it["kind"] = "decl"
            it["decl"] = d
            it["decl_names"] = [d["name"]]
            it["is_ref"] = d.get("is_ref", False)
            return
        it["kind"] = "expr"


class Edit:
    __slots__ = ("family", "s", "e", "new", "line", "note", "extra")

    def __init__(self, family, s, e, new, line, note, extra=None):
        self.family, self.s, self.e, self.new, self.line, self.note = family, s, e, new, line, note
        self.extra = extra or []          # further (s, e, new) replacements applied with this one

    def apply(self, text):
        reps = sorted([(self.s, self.e, self.new)] + list(self.extra), key=lambda r: r[0], reverse=True)
        for s, e, new in reps:
            text = text[:s] + new + text[e:]
        return text

    def key(self):
        return "%s@%d-%d" % (self.family, self.s, self.e)


class Gen:
    """Generates every safe single edit of one function."""

    def __init__(self, text, name):
        self.f = Func(text, name)
        self.text = text
        self._line_starts = [0] + [m.end() for m in re.finditer(r"\n", text)]

    def line_of(self, char_pos):
        import bisect
        return bisect.bisect_right(self._line_starts, char_pos)

    def tx(self, a, b):
        """text of tokens a..b inclusive."""
        return self.text[self.f.toks[a].s:self.f.toks[b].e]

    # ----- expression purity
    def span_info(self, a, b):
        """(pure, reads_memory) for tokens a..b: pure = no calls/assignments/++/--/commas/new/delete."""
        t = self.f.toks
        pure, mem = True, False
        locals_ = set(self.f.locals) | set(self.f.params)
        for j in range(a, b + 1):
            x = t[j]
            if x.k == "p":
                if x.v in ASSIGN or x.v in ("++", "--", ","):
                    pure = False
                if x.v == "(" and j > a and (self.f.is_operand_end(j - 1) or (t[j - 1].k == "id" and t[j - 1].v not in ("sizeof",))):
                    # a call: identifier( or )( or ]( ; a cast `(T)` is preceded by an operator
                    if not (t[j - 1].k == "id" and t[j - 1].v in TYPE_KW):
                        pure = False
                if x.v in ("->", ".", "[", "::"):
                    mem = True
                if x.v == "*" and not self.f.is_operand_end(j - 1):
                    mem = True
            elif x.k == "id":
                if x.v in ("new", "delete", "volatile", "asm", "__asm", "throw"):
                    pure = False
                if x.v not in KEYWORDS and x.v not in locals_ and x.v not in self.f.type_names:
                    mem = True        # a global (or something we cannot classify)
                if x.v.startswith("_") and j + 1 <= b and t[j + 1].v == "(":
                    pure = False      # intrinsics / barriers
            elif x.k == "str":
                mem = True
        if a <= b and t[a].v == "(" and t[a].k == "p":
            pass
        return pure, mem

    def operand_bwd(self, k, prec):
        """start index of the left operand of the binary operator at k, or None."""
        t = self.f.toks
        j = k - 1
        start = None
        while j > self.f.bopen:
            x = t[j]
            if x.k == "p" and x.v in (")", "]"):
                o = match_open(t, j)
                if o is None:
                    return None
                start = o
                j = o - 1
                continue
            if x.k == "p" and x.v in ("(", "[", "{", ",", ";", "?", ":", "}") or x.v in ASSIGN:
                break
            if x.k == "id" and x.v in ("return", "case", "else", "do"):
                break
            if x.k == "p" and x.v in BINPREC:
                binary = self.f.is_operand_end(j - 1)
                if binary:
                    if BINPREC[x.v] < prec:
                        break
                    start = j
                    j -= 1
                    continue
                start = j      # prefix unary
                j -= 1
                continue
            if x.k == "p" and x.v in ("!", "~", "++", "--", ".", "->", "::"):
                start = j
                j -= 1
                continue
            if x.k in ("id", "num", "str", "chr"):
                if x.k == "id" and x.v in KEYWORDS and x.v not in ("this", "true", "false", "sizeof") and x.v not in TYPE_KW:
                    break
                start = j
                j -= 1
                continue
            return None
        if start is None:
            return None
        # do not start an operand with a binary operator
        if t[start].k == "p" and t[start].v in BINPREC and self.f.is_operand_end(start - 1):
            return None
        return start

    def operand_fwd(self, k, prec, right_assoc_ok=True):
        """end index (inclusive) of the right operand of the binary operator at k, or None."""
        t = self.f.toks
        j = k + 1
        end = None
        while j < self.f.bclose:
            x = t[j]
            if x.k == "p" and x.v in ("(", "["):
                c = match_close(t, j)
                if c is None:
                    return None
                end = c
                j = c + 1
                continue
            if x.k == "p" and x.v in (")", "]", "{", "}", ",", ";", "?", ":") or x.v in ASSIGN:
                break
            if x.k == "p" and x.v in BINPREC:
                binary = self.f.is_operand_end(j - 1)
                if binary:
                    if BINPREC[x.v] <= prec:
                        break
                    end = j
                    j += 1
                    continue
                end = j
                j += 1
                continue
            if x.k == "p" and x.v in ("!", "~", "++", "--", ".", "->", "::"):
                end = j
                j += 1
                continue
            if x.k in ("id", "num", "str", "chr"):
                end = j
                j += 1
                continue
            return None
        if end is None or end < k + 1:
            return None
        return end

    def has_lower_op(self, a, b, prec):
        """does tokens a..b contain, at nesting 0, a binary operator binding looser than or equal to prec (or ?:)."""
        t = self.f.toks
        d = 0
        for j in range(a, b + 1):
            v = t[j].v
            if t[j].k != "p":
                continue
            if v in ("(", "["):
                d += 1
            elif v in (")", "]"):
                d -= 1
            elif d == 0 and (v in ("?", ":") or (v in BINPREC and self.f.is_operand_end(j - 1) and BINPREC[v] <= prec)):
                return True
        return False

    def expr_regions(self):
        """token ranges (inclusive) that hold expressions: initializers, expression statements, conditions,
        return values, for headers."""
        f = self.f
        regs = []
        for it in f.items:
            k = it["kind"]
            if k == "decl" and it["decl"].get("init"):
                regs.append(it["decl"]["init"])
            elif k == "expr":
                regs.append((it["s"], it["e"] - 1))
            elif k == "jump" and it.get("jump") == "return" and it["e"] - 1 > it["s"]:
                regs.append((it["s"] + 1, it["e"] - 1))
            elif k in ("if", "while", "switch", "do"):
                regs.append((it["hs"] + 1, it["he"] - 1))
            elif k == "for":
                semis = it.get("for_semis", [])
                if len(semis) == 2:
                    fd = it.get("for_decl")
                    if fd and fd.get("init"):
                        regs.append(fd["init"])
                    elif not fd:
                        regs.append((it["hs"] + 1, semis[0] - 1))
                    regs.append((semis[0] + 1, semis[1] - 1))
                    regs.append((semis[1] + 1, it["he"] - 1))
        return [r for r in regs if r[0] <= r[1]]

    def edits(self):
        out = []
        out += self.binop_edits()
        out += self.stmtswap_edits()
        out += self.decl_edits()
        out += self.mention_edits()
        out += self.if_edits()
        out += self.compound_edits()
        out += self.negfold_edits()
        # de-duplicate identical results
        seen, uniq = set(), []
        for e in out:
            k = (e.s, e.e, e.new, tuple(e.extra))
            if k not in seen:
                seen.add(k)
                uniq.append(e)
        return uniq

    # ----- families
    def binop_edits(self):
        f, t = self.f, self.f.toks
        out = []
        for a, b in self.expr_regions():
            if any(t[j].k == "id" and (t[j].v.endswith("_cast") or t[j].v == "template") for j in range(a, b + 1)):
                continue
            for k in range(a, b + 1):
                x = t[k]
                if x.k != "p" or x.v not in BINPREC or not f.is_operand_end(k - 1):
                    continue
                op = x.v
                fam = "comm" if op in COMM_OPS else "mirror" if op in MIRROR else "logswap" if op in ("&&", "||") else None
                if fam is None:
                    continue
                prec = BINPREC[op]
                ls = self.operand_bwd(k, prec)
                re_ = self.operand_fwd(k, prec)
                if ls is None or re_ is None or ls < a or re_ > b:
                    continue
                # `(T*) & x`, `(T) * p`: a cast followed by a unary operator, not a binary one
                if t[k - 1].v == ")" and self._is_cast_group(k - 1):
                    continue
                # both operands must hold an operand token and the right one must not end in an operator
                # (`Elem * *` inside a cast's type)
                if not any(t[j].k in ("id", "num", "str", "chr") for j in range(ls, k)) or \
                        not any(t[j].k in ("id", "num", "str", "chr") for j in range(k + 1, re_ + 1)) or \
                        not self.f.is_operand_end(re_):
                    continue
                if any(t[j].k == "id" and self.f.is_typeish(t[j]) and t[j].v not in ("const", "volatile")
                       and t[j - 1].v != "(" for j in (ls, k + 1)):
                    continue
                lp, lm = self.span_info(ls, k - 1)
                rp, rm = self.span_info(k + 1, re_)
                if not (lp and rp):
                    continue
                if fam == "logswap" and (lm or rm or self._may_trap(ls, re_)):
                    continue
                if fam == "comm" and op in ("&", "*") and t[ls].v in ("&", "*") and not f.is_operand_end(ls - 1):
                    pass
                L, R = self.tx(ls, k - 1), self.tx(k + 1, re_)
                if self.has_lower_op(ls, k - 1, prec):
                    L = "(" + L + ")"
                if self.has_lower_op(k + 1, re_, prec):
                    R = "(" + R + ")"
                nop = MIRROR.get(op, op)
                new = "%s %s %s" % (R, nop, L)
                out.append(Edit(fam, t[ls].s, t[re_].e, new, self.line_of(x.s),
                                "%s %s %s -> %s" % (self.tx(ls, k - 1), op, self.tx(k + 1, re_), new)))
        return out

    def _is_cast_group(self, close):
        """is the parenthesised group closed at `close` a cast's type, e.g. (T*), (unsigned int), (Foo**)?
        Conservative: only type-ish ids / * / & / :: inside, and either a known type keyword/name or a * / &."""
        t = self.f.toks
        o = match_open(t, close)
        if o is None or o + 1 > close - 1:
            return False
        inner = t[o + 1:close]
        if not all((x.k == "id" and x.v not in self.f.locals and x.v not in self.f.params) or x.v in ("*", "&", "::")
                   for x in inner):
            return False
        return any(x.v in ("*", "&") for x in inner) or any(self.f.is_typeish(x) for x in inner)

    def _stmt_effects(self, it):
        """(ok, writes_locals, reads, names, calls, writes_mem) for a simple/decl statement."""
        f, t = self.f, self.f.toks
        s, e = it["s"], it["e"] - 1
        names = {t[j].v for j in range(s, e + 1) if t[j].k == "id"}
        pure, mem = self.span_info(s, e)
        locals_ = set(f.locals) | set(f.params)
        writes, wmem = set(), False
        if it["kind"] == "decl":
            d = it["decl"]
            tv = [x.v for x in d["type"]]
            if d.get("complex") or not self._ptr_or_scalar(d) or "&" in tv or "static" in tv or "volatile" in tv \
                    or "__vector4" in tv:
                return None
            writes.add(d["name"])
            if d.get("init"):
                ip, _im = self.span_info(*d["init"])
                if not ip:
                    return None
                reads = {t[j].v for j in range(d["init"][0], d["init"][1] + 1) if t[j].k == "id"}
            else:
                reads = set()
            return writes, reads, names, False
        if it["kind"] != "expr":
            return None
        # find a top-level assignment
        d = 0
        asg = None
        for j in range(s, e + 1):
            v = t[j].v
            if v in ("(", "["):
                d += 1
            elif v in (")", "]"):
                d -= 1
            elif d == 0 and v in ASSIGN:
                if asg is not None:
                    return None
                asg = j
        if asg is None:
            # x++ / ++x on a local
            ids = [t[j] for j in range(s, e + 1)]
            if len(ids) == 2 and {ids[0].v, ids[1].v} & {"++", "--"}:
                v = ids[0].v if ids[0].k == "id" else ids[1].v
                if v in locals_ and v not in f.addr_taken:
                    return {v}, {v}, names, False
            return None
        lhs = list(range(s, asg))
        if len(lhs) != 1 or t[lhs[0]].k != "id" or t[lhs[0]].v not in locals_ or t[lhs[0]].v in f.addr_taken:
            return None
        rp, _rm = self.span_info(asg + 1, e)
        if not rp:
            return None
        reads = {t[j].v for j in range(asg + 1, e + 1) if t[j].k == "id"}
        if t[asg].v != "=":
            reads.add(t[lhs[0]].v)
        return {t[lhs[0]].v}, reads, names, False

    def _ptr_or_scalar(self, d):
        tv = [x.v for x in d["type"]]
        return tv and (tv[-1] == "*" or any(x in SCALAR_KW for x in tv))

    def stmtswap_edits(self):
        f, t = self.f, self.f.toks
        out = []
        for block in f.blocks:
            for i in range(len(block) - 1):
                a, b = block[i], block[i + 1]
                if a["kind"] not in ("decl", "expr") or b["kind"] not in ("decl", "expr"):
                    continue
                ea, eb = self._stmt_effects(a), self._stmt_effects(b)
                if not ea or not eb:
                    continue
                wa, ra, na, _ = ea
                wb, rb, nb, _ = eb
                if wa & (rb | wb) or wb & ra:
                    continue
                da = set(a.get("decl_names", []))
                db = set(b.get("decl_names", []))
                if da & nb or db & na:
                    continue
                if any(x in f.addr_taken for x in wa | wb):
                    continue
                ta = self.text[t[a["s"]].s:t[a["e"]].e]
                tb = self.text[t[b["s"]].s:t[b["e"]].e]
                gap = self.text[t[a["e"]].e:t[b["s"]].s]
                new = tb + gap + ta
                out.append(Edit("stmtswap", t[a["s"]].s, t[b["e"]].e, new, self.line_of(t[a["s"]].s),
                                "swap `%s` / `%s`" % (ta.strip()[:60], tb.strip()[:60])))
        return out

    def _unique_decl(self, name, item_s):
        f, t = self.f, self.f.toks
        if len(f.locals.get(name, [])) != 1 or name in f.params:
            return False
        # never mentioned before its declaration (inside or outside the function)
        for j in range(0, item_s):
            if t[j].k == "id" and t[j].v == name:
                return False
        return True

    def _mentioned_outside_scope(self, name, it):
        """is `name` mentioned after the end of the block that declares it (there it names something else)?"""
        f, t = self.f, self.f.toks
        p = it.get("parent")
        # the declaring scope: the enclosing { } block, or the controlling statement of an unbraced body
        # (a for-init's scope is the for statement); top level: the whole body
        end = f.bclose if p is None else p["e"]
        return any(t[j].k == "id" and t[j].v == name for j in range(end + 1, f.bclose))

    def decl_edits(self):
        f, t = self.f, self.f.toks
        out = []
        body_start = t[f.bopen].e
        # indentation of the first body statement
        first = f.blocks[0][0] if f.blocks and f.blocks[0] else None
        indent = "    "
        if first is not None:
            ls = self.text.rfind("\n", 0, t[first["s"]].s) + 1
            indent = self.text[ls:t[first["s"]].s] if self.text[ls:t[first["s"]].s].strip() == "" else "    "
        for it in f.items:
            if it["kind"] == "decl":
                d = it["decl"]
                if d.get("complex") or not d.get("scalar") or d.get("init") is None:
                    continue
                if "static" in [x.v for x in d["type"]]:
                    continue
                typ = self.tx(it["s"], d["name_i"] - 1)
                name = d["name"]
                init = self.tx(*d["init"])
                stmt_s, stmt_e = t[it["s"]].s, t[it["e"]].e
                out.append(Edit("splitinit", stmt_s, stmt_e, "%s %s; %s = %s;" % (typ, name, name, init),
                                self.line_of(stmt_s), "split `%s %s = ...`" % (typ, name)))
                if self._unique_decl(name, it["s"]) and not self._mentioned_outside_scope(name, it):
                        out.append(Edit("hoist", stmt_s, stmt_e, "%s = %s;" % (name, init), self.line_of(stmt_s),
                                        "hoist `%s %s` to the body start" % (typ, name),
                                        extra=[(body_start, body_start, "\n%s%s %s;" % (indent, typ, name))]))
            elif it["kind"] == "for" and it.get("for_decl"):
                d = it["for_decl"]
                if d.get("complex") or not d.get("scalar") or d.get("init") is None:
                    continue
                name = d["name"]
                if not self._unique_decl(name, it["s"]):
                    continue
                # the name must not be used after the loop (it would then refer to something else)
                if any(t[j].k == "id" and t[j].v == name for j in range(it["e"] + 1, f.bclose)):
                    continue
                typ = self.text[t[it["hs"] + 1].s:t[d["name_i"] - 1].e]
                s0 = t[it["hs"] + 1].s
                s1 = t[d["name_i"]].s
                out.append(Edit("hoist", s0, s1, "", self.line_of(s0), "hoist for-init `%s %s`" % (typ, name),
                                extra=[(body_start, body_start, "\n%s%s %s;" % (indent, typ, name))]))
        return out

    def mention_edits(self):
        f, t = self.f, self.f.toks
        out = []
        body_start = t[f.bopen].e
        for p in f.params:
            if p in f.locals:
                continue
            out.append(Edit("mention", body_start, body_start, " (void)%s;" % p, self.line_of(body_start),
                            "(void)%s at the body start" % p))
        for it in f.items:
            if it["kind"] == "decl" and not it["decl"].get("complex"):
                pos = t[it["e"]].e
                nm = it["decl"]["name"]
                out.append(Edit("mention", pos, pos, " (void)%s;" % nm, self.line_of(pos), "(void)%s after its declaration" % nm))
        return out

    def _sub_text(self, rng):
        t = self.f.toks
        s, e = rng
        txt = self.text[t[s].s:t[e].e]
        if t[s].v == "{":
            return txt
        return "{ " + txt + " }"

    def _only_locals(self, a, b):
        """pure, reads only locals/parameters/constants, and cannot trap (no / or %): safe to evaluate early or
        after something it used to be guarded by."""
        p, m = self.span_info(a, b)
        return p and not m and not self._may_trap(a, b)

    def _may_trap(self, a, b):
        t = self.f.toks
        return any(t[j].k == "p" and t[j].v in ("/", "%", "/=", "%=") for j in range(a, b + 1))

    def if_edits(self):
        f, t = self.f, self.f.toks
        out = []
        for it in f.items:
            if it["kind"] != "if":
                continue
            cond = self.tx(it["hs"] + 1, it["he"] - 1)
            s = t[it["s"]].s
            if it.get("else"):
                X, Y = self._sub_text(it["body"]), self._sub_text(it["else"])
                inner = self._negated(it["hs"] + 1, it["he"] - 1)
                if inner is not None:
                    # ifnorm: if (!(C)) X else Y -> if (C) Y else X
                    out.append(Edit("ifnorm", s, t[it["e"]].e, "if (%s) %s else %s" % (inner, Y, X), self.line_of(s),
                                    "if (!(C)) arms swapped, negation dropped"))
                else:
                    out.append(Edit("ifswap", s, t[it["e"]].e, "if (!(%s)) %s else %s" % (cond, Y, X), self.line_of(s),
                                    "if/else arms swapped, condition negated"))
                    folded = self._eq_flip(it["hs"] + 1, it["he"] - 1)
                    if folded is not None:
                        out.append(Edit("ifswap", s, t[it["e"]].e, "if (%s) %s else %s" % (folded, Y, X),
                                        self.line_of(s), "if/else arms swapped, ==/!= flipped"))
                continue
            # andnest: if (A && B) S  ->  if (A) { if (B) S }
            top = self._top_ops(it["hs"] + 1, it["he"] - 1)
            if top and all(t[k].v == "&&" for k in top):
                k = top[-1]
                A, B = self.tx(it["hs"] + 1, k - 1), self.tx(k + 1, it["he"] - 1)
                body = self.text[t[it["body"][0]].s:t[it["body"][1]].e]
                new = "if (%s) { if (%s) %s }" % (A, B, body)
                out.append(Edit("andnest", s, t[it["e"]].e, new, self.line_of(s), "if (A && B) nested"))
            # orsplit: if (A || B) return R;
            bi = it.get("body_items") or []
            if top and all(t[k].v == "||" for k in top) and len(bi) == 1 and bi[0]["kind"] == "jump" \
                    and it["body"][0] == bi[0]["s"]:
                j = bi[0]
                if j["e"] - 1 <= j["s"] or self.span_info(j["s"] + 1, j["e"] - 1)[0]:
                    k = top[-1]
                    A, B = self.tx(it["hs"] + 1, k - 1), self.tx(k + 1, it["he"] - 1)
                    J = self.tx(j["s"], j["e"])
                    # braced: the if may be the unbraced body of an outer statement
                    out.append(Edit("orsplit", s, t[it["e"]].e, "{ if (%s) %s if (%s) %s }" % (A, J, B, J), self.line_of(s),
                                    "if (A || B) jump split"))
        # pairs of adjacent guards
        for block in f.blocks:
            for i in range(len(block) - 1):
                a, b = block[i], block[i + 1]
                ga, gb = self._guard(a), self._guard(b)
                if not ga or not gb or ga[1] != gb[1]:
                    continue
                J = ga[1]
                ca, cb = self.tx(a["hs"] + 1, a["he"] - 1), self.tx(b["hs"] + 1, b["he"] - 1)
                s, e = t[a["s"]].s, t[b["e"]].e
                ta, tb = self.text[s:t[a["e"]].e], self.text[t[b["s"]].s:e]
                gap = self.text[t[a["e"]].e:t[b["s"]].s]
                out.append(Edit("ormerge", s, e, "if ((%s) || (%s)) %s" % (ca, cb, J), self.line_of(s),
                                "two guards merged with ||"))
                if self._only_locals(a["hs"] + 1, a["he"] - 1) and self._only_locals(b["hs"] + 1, b["he"] - 1):
                    out.append(Edit("guardswap", s, e, tb + gap + ta, self.line_of(s), "adjacent guards swapped"))
        return out

    def _negated(self, a, b):
        """text C if tokens a..b are exactly `!(C)` (or `!C` for one token C), else None."""
        t = self.f.toks
        if a >= b or t[a].v != "!" or t[a].k != "p":
            return None
        if t[a + 1].v == "(" and match_close(t, a + 1) == b:
            return self.tx(a + 2, b - 1)
        if a + 1 == b and t[b].k in ("id", "num"):
            return self.tx(b, b)
        return None

    def _eq_flip(self, a, b):
        """tokens a..b are `A == B` / `A != B` with that single operator at the top: the other one's text.  Exact
        for every type (also NaN: x != y is !(x == y) by definition)."""
        t = self.f.toks
        top = []
        d = 0
        for j in range(a, b + 1):
            v = t[j].v
            if t[j].k != "p":
                continue
            if v in ("(", "["):
                d += 1
            elif v in (")", "]"):
                d -= 1
            elif d == 0 and (v in ("?", ":", "&&", "||") or v in ASSIGN or v == ","):
                return None
            elif d == 0 and v in ("==", "!=") and self.f.is_operand_end(j - 1):
                top.append(j)
            elif d == 0 and v in BINPREC and self.f.is_operand_end(j - 1) and BINPREC[v] < BINPREC["=="]:
                return None      # & ^ | bind looser than ==
        if len(top) != 1:
            return None
        k = top[0]
        return "%s %s %s" % (self.tx(a, k - 1), "!=" if t[k].v == "==" else "==", self.tx(k + 1, b))

    def negfold_edits(self):
        """negfold: `!(A == B)` -> `A != B` and `!(A != B)` -> `A == B` anywhere in an expression (exact for every
        type, NaN included); the parentheses are kept around the result."""
        t = self.f.toks
        out = []
        for a, b in self.expr_regions():
            for j in range(a, b):
                if t[j].k == "p" and t[j].v == "!" and t[j + 1].v == "(" and not self.f.is_operand_end(j - 1):
                    c = match_close(t, j + 1)
                    if c is None or c > b:
                        continue
                    flipped = self._eq_flip(j + 2, c - 1)
                    if flipped is None:
                        continue
                    out.append(Edit("negfold", t[j].s, t[c].e, "(%s)" % flipped, self.line_of(t[j].s),
                                    "!(.. ==/!= ..) folded"))
        return out

    def _guard(self, it):
        """(cond range, jump text) for `if (C) return R;` / `if (C) { return R; }` with a pure R and no else."""
        if it["kind"] != "if" or it.get("else"):
            return None
        bi = it.get("body_items") or []
        if len(bi) == 1 and bi[0]["kind"] == "block":
            inner = [x for x in self.f.items if x.get("parent") is bi[0] and x["depth"] == bi[0]["depth"] + 1]
            bi = inner
        if len(bi) != 1 or bi[0]["kind"] != "jump":
            return None
        j = bi[0]
        if j["e"] - 1 > j["s"] and not self.span_info(j["s"] + 1, j["e"] - 1)[0]:
            return None
        return (it["hs"], it["he"]), re.sub(r"\s+", " ", self.tx(j["s"], j["e"]))

    def _top_ops(self, a, b):
        """indexes of binary && / || at nesting 0 in a..b, if the top level is one of them."""
        t = self.f.toks
        d = 0
        ops = []
        lowest = None
        for j in range(a, b + 1):
            v = t[j].v
            if t[j].k != "p":
                continue
            if v in ("(", "["):
                d += 1
            elif v in (")", "]"):
                d -= 1
            elif d == 0 and v in ("?", ":"):
                return []
            elif d == 0 and v in BINPREC and self.f.is_operand_end(j - 1):
                pr = BINPREC[v]
                if lowest is None or pr < lowest:
                    lowest, ops = pr, [j]
                elif pr == lowest:
                    ops.append(j)
        if lowest in (4, 5):
            return ops
        return []

    def compound_edits(self):
        f, t = self.f, self.f.toks
        out = []
        locals_ = set(f.locals) | set(f.params)
        for it in f.items:
            if it["kind"] != "expr":
                continue
            s, e = it["s"], it["e"] - 1
            if e - s < 2 or t[s].k != "id" or t[s].v not in locals_:
                continue
            x = t[s].v
            op = t[s + 1].v
            if op in ASSIGN and op != "=" and op not in ("<<=", ">>="):
                rhs = self.tx(s + 2, e)
                new = "%s = %s %s (%s);" % (x, x, op[:-1], rhs)
                out.append(Edit("compound", t[s].s, t[it["e"]].e, new, self.line_of(t[s].s), "expand %s" % op))
            elif op == "=" and e >= s + 4 and t[s + 2].v == x and t[s + 3].v in ("+", "-", "*", "&", "|", "^") \
                    and not self.has_lower_op(s + 4, e, BINPREC[t[s + 3].v]):
                rhs = self.tx(s + 4, e)
                new = "%s %s= %s;" % (x, t[s + 3].v, rhs)
                out.append(Edit("compound", t[s].s, t[it["e"]].e, new, self.line_of(t[s].s), "contract to %s=" % t[s + 3].v))
        return out


def func_name_of(symbol):
    if symbol.startswith("?"):
        return symbol[1:].split("@")[0]
    return symbol


def all_edits(text, symbol):
    return Gen(text, func_name_of(symbol)).edits()


def random_perturbation(text, symbol, rng: random.Random, families=None):
    """one random safe edit (for the pilot's perturbations); -> (new text, Edit) or (None, None)."""
    try:
        es = all_edits(text, symbol)
    except Exception:
        return None, None
    if families:
        es = [e for e in es if e.family in families]
    if not es:
        return None, None
    e = rng.choice(es)
    return e.apply(text), e
