#!/usr/bin/env python3
"""readable.py: the lifter's C++ as a person would write it (structs, fields, methods, few casts), with the same machine code.

    readable.py one FILE.cpp --flags "/O2 /MD .." [--c2 BUILD] [--out F]     one lifted file, printed (or written to F)
    readable.py run RUNDIR [--status MATCH,DIFF] [--jobs N] [--vas FILE]     every source of an lbench run: RUNDIR/readable/VA.cpp
                                                                             and RUNDIR/readable/results.jsonl

The lifter writes one statement per IL line and gives every address the type int:

    t1004 = (int)((int)(a4));
    *(float*)((char*)(t1004) + 152) = ((float)FUN_004e1c70((unsigned int)((int)(a12)), (unsigned int)((int)1), t9));
    ((il2c_vc2*)(t1004))->s5((int)(t1008));

Each step below rewrites the text; the result is compiled and kept only if the object is the one the text before it gave:
the same bytes in every code and exception-data section, the same relocations to the same names. So a match stays a match, and
a text that does not match yet stays exactly as far from it. A step that changes the code is tried again a half at a time
(variable by variable, line by line), so one bad spot does not cost the rest.

  casts     conversions that change nothing: (int)((int)(x)), (unsigned int)(int)5, a cast to the parameter's own type
  fold      a temporary set once and used once in the next statement goes where it is used
  structs   a variable used as an address becomes a pointer to a struct: *(float*)((char*)(t) + 152) is t->f_98. Variables copied
            to each other share one struct. A field that is read in two types keeps the first and is cast where it is the other
  methods   ((il2c_vc2*)(p))->s5(x) is p->v5(x) and ((C_004769b0*)(p))->FUN_004769b0(x) is p->FUN_004769b0(x): the methods of
            p's own struct, with the virtual functions it needs
  fields    a field, a result or a local that is only used as one struct's address gets that type
  decls     a local declared where it is first set
  names     p1, i, n, f1 .. for t1004, v_l28

Names and types are guesses from use: a struct is what this one function touches, its padding is `pad_`, and two structs may be one class.
"""
import argparse, collections, hashlib, json, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tidy64 as T

INT4 = {"int", "unsigned int", "long", "unsigned long"}
SIZE = {"bool": 1, "char": 1, "signed char": 1, "unsigned char": 1, "short": 2, "unsigned short": 2, "int": 4, "unsigned int": 4,
        "long": 4, "unsigned long": 4, "float": 4, "double": 8, "__int64": 8, "unsigned __int64": 8}
ID = re.compile(r"[A-Za-z_]\w*")
TY = r"(?:const )?(?:unsigned |signed )?[A-Za-z_]\w*(?: volatile)?(?: ?\*+)?(?: __restrict)?"


# ------------------------------------------------------------------------------------------------ the object: what must not change

def code_of(path):
    """What an object holds that ends in the program: [(section kind, bytes with relocated words, relocations)], names without decoration."""
    b = open(path, "rb").read()
    _m, ns, _t, ps, nsy, oh, _c = struct.unpack_from("<HHIIIHH", b)
    st = ps + nsy * 18

    def name(r):
        if b[r:r + 4] != b"\0\0\0\0":
            return b[r:r + 8].rstrip(b"\0").decode("latin1")
        o = st + struct.unpack_from("<I", b, r + 4)[0]
        return b[o:b.index(b"\0", o)].decode("latin1")
    syms, k = {}, 0
    while k < nsy:
        r = ps + k * 18
        v, sec, _ty, cl, na = struct.unpack_from("<IhHBB", b, r + 8)
        syms[k] = (name(r), v, sec, cl)
        k += 1 + na
    kind = {}
    for s in range(ns):
        r = 20 + oh + 40 * s
        kind[s + 1] = b[r:r + 8].rstrip(b"\0").decode("latin1")

    def plain(i):
        n, v, sec, cl = syms[i]
        m = re.search(r"(?:FUN|g|ga|vt)_[0-9a-f]{8}", n)
        if m:
            return m.group(0)
        if cl == 3 or n.startswith("$"):                    # a label or a section: its place, not its number
            return "%s+%x" % (kind.get(sec, "?"), v)
        return n
    out = []
    for s in range(ns):
        r = 20 + oh + 40 * s
        sz, po, pr, _l, nr, _nl, ch = struct.unpack_from("<IIIIHHI", b, r + 16)
        n = kind[s + 1]
        if n.startswith((".debug", ".drectve")) or ch & 0x80 and not sz:
            continue
        rel = sorted((struct.unpack_from("<IIH", b, pr + 10 * j)) for j in range(nr))
        data = b[po:po + sz] if po else sz
        out.append((n, data, [(a, plain(i), t) for a, i, t in rel]))
    return sorted(out, key=repr)


class Build:
    """Compiles texts under one set of flags and tells whether their object is the first one's."""

    def __init__(self, stem, flags, until=None):
        self.stem, self.flags, self.seen, self.n, self.until = stem, flags, {}, 0, until
        self.want = None

    def objs(self, texts):
        import clbatch
        todo = [t for t in dict.fromkeys(texts) if t not in self.seen]
        tasks = []
        for t in todo:
            tag = "rd_" + hashlib.md5((self.stem + self.flags + t).encode()).hexdigest()[:20]
            p = "%s.%s.cpp" % (self.stem, tag)
            with open(p, "w") as f:
                f.write(t + "\n")
            tasks.append((p, self.flags, tag))
        self.n += len(tasks)
        for t, k, got in zip(todo, tasks, clbatch.compile_many(tasks) if tasks else []):
            self.seen[t] = None
            if got and got[0]:
                try:
                    self.seen[t] = code_of(got[0])
                except (struct.error, ValueError, IndexError):
                    pass
                os.remove(got[0])
            os.remove(k[0])
        return [self.seen[t] for t in texts]

    def same(self, texts):
        return [o is not None and o == self.want for o in self.objs(texts)]


# ------------------------------------------------------------------------------------------------ the text: statements and what is declared

class Brackets(T.Parser):
    """The parser with every bracket round a + - * / kept as ("un", "()", e)."""

    def primary(self):
        b = self.peek()[1] == "("
        e = super().primary()
        return ("un", "()", e) if b and e[0] == "bin" and e[1] in ("+", "-", "*", "/") else e


class Fn:
    """One lifted file: what stands before the function, its head, its statements. A line is [indent, kind, parts]; a line the
    parser does not know is kept as it is ("raw") and its names are left alone."""

    def __init__(self, text):
        ls = re.sub(r"(?m)(FUN_[0-9a-f]{8}\(.*\)(?: throw\(\))?)\n\n\{$", r"\1\n{", text).rstrip("\n").split("\n")
        at = [i for i, l in enumerate(ls) if l == "{" and i and re.search(r"FUN_[0-9a-f]{8}\(.*\)(?: throw\(\))?$", ls[i - 1])]
        if not at:
            raise ValueError("no function body")
        self.pre, self.head = ls[:at[-1] - 1], ls[at[-1] - 1]
        end = next(i for i in range(at[-1], len(ls)) if ls[i] == "}")
        self.tail = ls[end + 1:]
        self.types = set(re.findall(r"(?m)^(?:struct|class) (\w+)", text))
        self.sigs, self.methods = {}, {}
        self.read_decls()
        m = re.match(r"^(.*?)((?:\w+::)?FUN_[0-9a-f]{8})\((.*)\)(?: throw\(\))?$", self.head)
        self.ret, self.name, self.env, self.params = m.group(1), m.group(2), {}, []
        self.rty = T.canon_ty(re.sub(r'extern "C"|__\w+call|static|inline', "", self.ret).replace("*", " ").split(), self.ret.count("*"))
        for a in [x.strip() for x in m.group(3).split(",") if x.strip() not in ("", "void", "...")]:
            q = re.match(r"^(.*?)(\w+)$", a)
            if q and q.group(1).strip():
                self.params.append(q.group(2))
                self.env[q.group(2)] = self.cty(q.group(1))
        if "::" in self.name:
            self.env["this"] = self.name.split("::")[0] + "*"
        self.arrays = {}
        self.layout = {}
        for m in re.finditer(r"(?ms)^struct (\w+) \{\n(.*?)^\};$", "\n".join(self.pre)):
            fs = {q.group(2): self.cty(q.group(1)) for q in re.finditer(r"(?m)^    (" + TY + r") (f_[0-9a-f]+);$", m.group(2))}
            if fs:
                self.layout[m.group(1)] = fs
        self.body = [self.line(l) for l in ls[at[-1] + 1:end]]
        self.frozen = set()
        for l in self.body:
            if l[1] == "raw":
                self.frozen |= set(ID.findall(l[2]))
        self.frozen |= set(ID.findall(" ".join(self.tail)))

    @staticmethod
    def cty(s):
        s = re.sub(r"\b(?:const|__restrict|volatile)\b", "", s)
        return T.canon_ty(s.replace("*", " ").split(), s.count("*"))

    def sig(self, line):
        m = re.match(r'^(?:extern "C" |virtual |static |__declspec\(\w+\) )*(' + TY + r")\s*(?:__cdecl |__stdcall |__fastcall |__thiscall )?(\w+)\((.*)\)(?: throw\(\))?;$", line)
        if not m:
            return None
        ps = [x.strip() for x in m.group(3).split(",") if x.strip() not in ("", "void")]
        return m.group(2), (self.cty(m.group(1)), None if "..." in ps else [self.cty(re.sub(r"(?<=[\w*] )\w+$", "", p) if " " in p and p not in SIZE else p) for p in ps])

    def read_decls(self):
        cur = None
        for l in self.pre:
            if cur and l.count("virtual ") > 1:
                continue
            m = re.match(r"^struct (\w+) \{ (.*;) \};$", l)
            if m:
                q = self.sig(m.group(2))
                if q:
                    self.methods.setdefault(m.group(1), {})[q[0]] = q[1]
                continue
            m = re.match(r"^struct (\w+)(?: : \w+)? \{$", l)
            if m:
                cur = m.group(1)
                continue
            if l.startswith("}"):
                cur = None
            q = self.sig(l.strip())
            if q:
                (self.methods.setdefault(cur, {}) if cur else self.sigs)[q[0]] = q[1]

    def parse(self, s):
        """The expression. Brackets that C does not need inside a float sum stay (`(a + b) + c`, `a + (b * b)`): cl's order of
        evaluation follows them (docs/c2/x87.md)."""
        p = Brackets(T.lex(s), self.types)
        e = p.expr()
        if p.i != len(p.t):
            raise ValueError("trailing %r" % (p.t[p.i:],))

        def go(x, up):
            if x[0] == "un" and x[1] == "()":
                k = go(x[2], up)
                return ("un", "()", k) if up and self.ty(k) in T.FLOATS and not (k[0] == "un" and k[1] == "()") else k
            up = x[0] == "bin" and x[1] in ("+", "-", "*", "/")
            if x[0] == "call":
                return ("call", go(x[1], False), [go(a, False) for a in x[2]])
            return tuple([x[0]] + [go(a, up) if isinstance(a, tuple) else a for a in x[1:]])
        return go(e, False)

    def line(self, raw):
        s = raw.strip()
        ind = len(raw) - len(raw.lstrip())
        try:
            m = re.match(r"^(" + TY + r") (\w+)((?:\[\d+\])*);$", s)
            if m and m.group(1) not in ("return", "goto", "else", "case"):
                t = self.cty(m.group(1))
                self.env[m.group(2)] = t + ("[]" if m.group(3) else "")
                if m.group(3):
                    self.arrays[m.group(2)] = m.group(3)
                return [ind, "decl", m.group(1), m.group(2), m.group(3)]
            if s in ("", "{", "}", "} else {", "return;", "break;", "continue;", "do {", "default:") or re.match(r"^(?:case -?\w+|\w+):$|^goto \w+;$", s):
                return [ind, "fix", s]
            m = re.match(r"^(" + TY + r") ?(\w+) = (.*);$", s)
            if m and m.group(1) not in ("return", "goto", "else", "case", "delete", "new") and (m.group(1).replace("__restrict", "").strip("* ") in self.types or m.group(1).split()[0] in T.BASE):
                e = self.parse(m.group(3))
                self.env[m.group(2)] = self.cty(m.group(1))
                return [ind, "init", m.group(1).replace(" *", "*"), m.group(2), e]
            for k, r in (("if", r"^if \((.*)\) \{$"), ("elif", r"^\} else if \((.*)\) \{$"), ("while", r"^while \((.*)\) \{$"),
                         ("until", r"^\} while \((.*)\);$"), ("switch", r"^switch \((.*)\) \{$"), ("ret", r"^return (.*);$")):
                m = re.match(r, s)
                if m:
                    return [ind, k, self.parse(m.group(1))]
            m = re.match(r"^for \(([^;]*); ([^;]*); ([^;]*)\) \{$", s)
            if m:
                return [ind, "for"] + [self.parse(x) if x.strip() else None for x in m.groups()]
            if s.endswith(";"):
                return [ind, "do", self.parse(s[:-1])]
        except (ValueError, KeyError):
            pass
        return [ind, "raw", s]

    FORM = {"if": "if (%s) {", "elif": "} else if (%s) {", "while": "while (%s) {", "until": "} while (%s);", "switch": "switch (%s) {",
            "ret": "return %s;", "do": "%s;", "init": None, "for": "for (%s; %s; %s) {"}

    def show(self, l):
        k = l[1]
        if k in ("fix", "raw"):
            s = l[2]
        elif k == "decl":
            s = "%s %s%s;" % (l[2], l[3], l[4])
        elif k == "init":
            s = "%s %s = %s;" % (l[2], l[3], T.show(l[4], 2))
        else:
            s = self.FORM[k] % tuple("" if e is None else T.show(e) for e in l[2:])
        return " " * l[0] + s if s else ""

    def text(self):
        return "\n".join(self.pre + [self.head, "{"] + [self.show(l) for l in self.body] + ["}"] + self.tail)

    def exprs(self, l):
        return [] if l[1] in ("fix", "raw", "decl") else [e for e in (l[4:] if l[1] == "init" else l[2:]) if e is not None]

    def on(self, f, lines=None):
        """Every expression e of the body becomes f(e, line)."""
        for n, l in enumerate(self.body):
            if l[1] in ("fix", "raw", "decl") or lines is not None and n not in lines:
                continue
            a = 4 if l[1] == "init" else 2
            self.body[n] = l[:a] + [None if e is None else f(e, l) for e in l[a:]]

    # -------- types
    def ty(self, e):
        k = e[0]
        if k == "num":
            n = e[1]
            if re.search(r"[.]|^\d+[eE]", n) and not n.lower().startswith("0x"):
                return "float" if n[-1] in "fF" else "double"
            if re.search(r"i64$", n):
                return "unsigned __int64" if "ui64" in n else "__int64"
            v = T.lit_value(n)
            return "float" if v is None else "unsigned int" if n[-1] in "uU" or v > 0x7FFFFFFF else "int"
        if k == "id":
            t = self.env.get(e[1])
            if t is None and re.match(r"^ga?_[0-9a-f]{8}$", e[1]):
                return "unsigned char*"
            return t[:-2] + "*" if t and t.endswith("[]") else t
        if k == "cast":
            return e[1]
        if k == "un":
            t = self.ty(e[2])
            if e[1] == "*":
                return t[:-1] if t and t.endswith("*") else None
            if e[1] == "&":
                if e[2][0] == "id" and str(self.env.get(e[2][1])).endswith("[]"):
                    return "?*"                                  # (a pointer to the array: no arithmetic on it)
                return t + "*" if t else None
            if e[1] == "!":
                return "bool"
            if e[1] == "()":
                return t
            return T.promote(t) if t else None
        if k == "bin":
            a, b = self.ty(e[2]), self.ty(e[3])
            if e[1] in T.ASSIGN:
                return a
            if e[1] in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"):
                return "bool"
            if e[1] in ("<<", ">>"):
                return T.promote(a) if a else None
            if e[1] in "+-" and a and a.endswith("*") and b and T.integral(b):
                return a
            return T.usual(a, b)
        if k == "tern":
            a, b = self.ty(e[2]), self.ty(e[3])
            return a if a == b else T.usual(a, b)
        if k == "call":
            s = self.callee(e)
            return s[0] if s else None
        if k == "idx":
            t = self.ty(e[1])
            return t[:-1] if t and t.endswith("*") else None
        if k == "mem":
            return self.field_type(e)
        return None

    def field_type(self, e):
        t = self.ty(e[1])
        s = self.layout.get((t or "").rstrip("*"))
        return s.get(e[3]) if s else None

    def callee(self, e):
        f = e[1]
        if f[0] == "id":
            return self.sigs.get(f[1])
        if f[0] == "mem":
            t = self.ty(f[1])
            return self.methods.get((t or "").rstrip("*"), {}).get(f[3])
        if f[0] == "cast":
            return (None, None)
        return None


# ------------------------------------------------------------------------------------------------ casts

NUM = lambda t: t is not None and (T.integral(t) or t in T.FLOATS)


def implicit(fn, e, want):
    """e where a value of type `want` is taken anyway: the outer cast that says so goes."""
    while e[0] == "cast" and NUM(e[1]) and NUM(want):
        i = fn.ty(e[2])
        if not NUM(i):
            break
        if e[1] == want or T.integral(e[1]) and T.integral(want) and T.integral(i) and T.RANK[e[1]] >= T.RANK[want] and want != "bool" and e[1] != "bool":
            if want == "bool" and i != "bool" or i in T.FLOATS and T.integral(want) and e[1] != want:
                break
            e = e[2]
            continue
        break
    if e[0] == "cast" and e[1] == want and str(want).endswith("*") and fn.ty(e[2]) == want:
        e = e[2]
    return e


def uncast(fn, e):
    def f(x):
        k = x[0]
        if k == "cast":
            t, a = x[1], x[2]
            i = fn.ty(a)
            if i == t:
                return a
            if t == "bool" and a in (("id", "true"), ("id", "false")):
                return a
            if t == "float" and a == ("num", "0"):
                return ("num", "0.0f")
            if a[0] == "num" and T.integral(t) and i in ("int", "unsigned int") and T.fits(T.lit_value(a[1]), t) and t in ("int", "unsigned int"):
                return a if t == "int" else x
            if a[0] == "cast" and T.integral(t) and T.integral(a[1]) and T.RANK[a[1]] >= T.RANK[t] and t != "bool" and T.integral(fn.ty(a[2]) or "?"):
                return f(("cast", t, a[2]))                      # (the inner conversion loses nothing the outer one keeps)
            if a[0] == "cast" and t.endswith("*") and a[1].endswith("*"):
                return f(("cast", t, a[2]))
            if a[0] == "cast" and t.endswith("*") and a[1] in INT4 and (fn.ty(a[2]) or "").endswith("*"):
                return f(("cast", t, a[2]))
            return x
        if k == "bin":
            op, a, b = x[1:]
            if op in T.ASSIGN:
                w = fn.ty(a)
                return ("bin", op, a, implicit(fn, b, w) if w and op == "=" else b)
            ta, tb = fn.ty(a), fn.ty(b)
            if op in ("==", "!=") and a[0] == b[0] == "cast" and a[1] in INT4 and b[1] in INT4 and (fn.ty(a[2]) or "").endswith("*") and fn.ty(a[2]) == fn.ty(b[2]):
                return ("bin", op, a[2], b[2])
            u = T.usual(ta, tb)
            if op in ("==", "!=") and b[0] == "cast" and b[2] == ("num", "0") and T.integral(b[1]) and ta and T.integral(ta):
                x, b = ("bin", op, a, ("num", "0")), ("num", "0")
            for side in (2, 3):
                c, o = x[side], x[5 - side]
                if c[0] == "cast" and T.integral(c[1]):
                    i = fn.ty(c[2])
                    if i and T.integral(i) and (T.promote(i) == c[1] or c[2][0] == "num" and T.fits(T.lit_value(c[2][1]), c[1])):
                        n = list(x)
                        n[side] = c[2]
                        if T.usual(fn.ty(n[2]), fn.ty(n[3])) == u or c[2][0] == "num" and op in ("==", "!=", "<", ">", "<=", ">=") and T.promote(fn.ty(o) or "?") == "int" and T.lit_value(c[2][1]) >= 0:
                            x = tuple(n)
            return x
        if k == "call":
            s = fn.callee(x)
            args = list(x[2])
            for q, a in enumerate(args):
                if s and s[1] is not None:
                    if q < len(s[1]):
                        args[q] = implicit(fn, a, s[1][q])
                elif s and s[0] is not None and a[0] == "cast" and a[1] in INT4 and (fn.ty(a[2]) in INT4 or (fn.ty(a[2]) or "").endswith("*")):
                    args[q] = a[2]                                # (`...`: four bytes are four bytes)
            return ("call", x[1], args)
        return x
    return T.remap(e, f)


def step_casts(fn, lines=None):
    for _ in range(3):
        fn.on(lambda e, l: implicit(fn, uncast(fn, e), fn.rty) if l[1] == "ret" else uncast(fn, e), lines)
        fn.on(lambda e, l: truth(fn, e) if l[1] in ("if", "elif", "while", "until") else e, lines)


def step_brackets(fn, only=None):
    """The kept brackets of a line go (tried line by line when the code follows them)."""
    fn.on(lambda e, l: T.remap(e, lambda x: x[2] if x[0] == "un" and x[1] == "()" else x), only)


def truth(fn, e):
    """The condition itself: `(int)(c) != 0` where c is already a truth value."""
    if e[0] == "bin" and e[1] == "!=" and e[3] == ("num", "0") and fn.ty(e[2]) == "bool":
        return e[2]
    return e


# ------------------------------------------------------------------------------------------------ fold

def uses(fn):
    rd, wr, ad = collections.Counter(), collections.Counter(), set()

    def go(e):
        if e[0] == "bin" and e[1] in T.ASSIGN and e[2][0] == "id":
            wr[e[2][1]] += 1
            if e[1] != "=":
                rd[e[2][1]] += 1
            go(e[3])
            return
        if e[0] == "un" and e[1] == "&":
            ad.update(T.ids(e[2]))
        if e[0] == "id":
            rd[e[1]] += 1
        for c in T.kids(e):
            go(c)
    for l in fn.body:
        for e in fn.exprs(l):
            go(e)
    return rd, wr, ad


def folds(fn):
    """[(line, the later line, variable)]: set at one, read once at the next statement and nowhere else."""
    rd, wr, ad = uses(fn)
    out, n = [], 0
    while n < len(fn.body) - 1:
        l = fn.body[n]
        if l[1] == "do" and l[2][0] == "bin" and l[2][1] == "=" and l[2][2][0] == "id":
            v = l[2][2][1]
            m = n + 1
            if v in fn.env and v not in fn.params and v not in fn.arrays and rd[v] == 1 and wr[v] == 1 and v not in ad and v not in fn.frozen:
                q = fn.body[m]
                if q[0] == l[0] and q[1] in ("do", "if", "ret", "switch") and sum(T.ids(e).count(v) for e in fn.exprs(q)) == 1:
                    out.append((n, m, v))
        n += 1
    return out


def step_fold(fn, only=None):
    did = 0
    for n, m, v in sorted(folds(fn), reverse=True):
        if only is not None and v not in only:
            continue
        l, q = fn.body[n], fn.body[m]
        if l[1] != "do" or q[1] == "gone":
            continue
        val, t = l[2][3], fn.env[v]
        if fn.ty(val) != t:
            val = ("cast", t, val)
        fn.body[m] = q[:2] + [T.remap(e, lambda x: val if x == ("id", v) else x) for e in q[2:]]
        fn.body[n] = [l[0], "gone"]
        did += 1
    fn.body = [l for l in fn.body if l[1] != "gone"]
    unused(fn)
    return did


def unused(fn):
    """Declarations nobody mentions."""
    rd, wr, _ = uses(fn)
    fn.body = [l for l in fn.body if not (l[1] == "decl" and not l[4] and not rd[l[3]] and not wr[l[3]] and l[3] not in fn.frozen)]


# ------------------------------------------------------------------------------------------------ structs

def deref(fn, e):
    """*(T*)((char*)(v) + 24) -> (type, v, 24); v an expression without its casts to an address type."""
    if e[0] != "un" or e[1] != "*":
        return None
    if e[2][0] == "bin" and fn.ty(e[2]) in ("char*", "unsigned char*"):
        t = fn.ty(e[2])[:-1]
        b, o = place(fn, e[2])
        return (t, b, o) if b is not None else None
    if e[2][0] != "cast" or not e[2][1].endswith("*"):
        return None
    t = e[2][1][:-1]
    b, o = place(fn, e[2][2])
    return (t, b, o) if b is not None and (t in SIZE or t.endswith("*") or t in fn.types) else None


def bare(e):
    while e[0] == "cast" and (e[1] in INT4 or e[1].endswith("*")):
        e = e[2]
    return e


def place(fn, e):
    """An address as (the variable it starts from, bytes), or (None, 0)."""
    e, o = bare(e), 0
    while e[0] == "bin" and e[1] in "+-" and e[3][0] == "num" and T.lit_value(e[3][1]) is not None:
        t = fn.ty(e[2])
        if t is None or t.endswith("*") and t not in ("char*", "unsigned char*"):
            return None, 0
        o += T.lit_value(e[3][1]) * (1 if e[1] == "+" else -1)
        e = bare(e[2])
    b = key(fn, e)
    return (b, o) if b else (None, 0)


def key(fn, e):
    """What holds an address: a variable's name, `S.f_8` for a field of a known struct, `NAME()` for a function's result; or None."""
    if e[0] == "id" and (e[1] == "this" or e[1] in fn.env and not str(fn.env[e[1]]).endswith("[]")):
        return e[1]
    if e[0] == "mem" and fn.ty(e[1]) and e[3] in getattr(fn, "layout", {}).get(fn.ty(e[1]).rstrip("*"), {}):
        return "%s.%s" % (fn.ty(e[1]).rstrip("*"), e[3])
    if e[0] == "call" and e[1][0] in ("id", "mem") and (fn.callee(e) or (None,))[0] in INT4 and e[1][-1].startswith("FUN_"):
        return e[1][-1] + "()"
    return None


def held(fn, k):
    """The type of what a key names."""
    if k.endswith("()"):
        return next((d[k[:-2]][0] for d in [fn.sigs] + list(fn.methods.values()) if k[:-2] in d), None)
    if "." in k:
        s, f = k.split(".")
        return fn.layout.get(s, {}).get(f)
    if ":" in k:
        f, n = k.split(":")
        ps = next((d[f][1] for d in [fn.sigs] + list(fn.methods.values()) if f in d), None)
        return ps[int(n)] if ps and int(n) < len(ps) else None
    return fn.env.get(k)


class Groups:
    """Variables that hold the same address: they get one struct."""

    def __init__(self):
        self.up = {}

    def top(self, v):
        self.up.setdefault(v, v)
        while self.up[v] != v:
            v = self.up[v]
        return v

    def join(self, a, b):
        self.up[self.top(a)] = self.top(b)


def pointers(fn):
    """{struct number: (variables, {offset: type counts}, {virtual slot: signature}, {method: signature})}"""
    g, seen = Groups(), collections.defaultdict(collections.Counter)
    virt, meth = collections.defaultdict(dict), collections.defaultdict(dict)
    bad = set()
    ok = lambda v: v == "this" and not fn.layout.get(fn.name.split("::")[0]) or v != "this" and v not in fn.frozen and v not in fn.arrays and held(
        fn, v) in ("int", "unsigned int", "char*", "int*")

    def go(e):
        d = deref(fn, e)
        if d and ok(d[1]) and 0 <= d[2] < 0x10000:
            seen[d[1]][d[2], d[0]] += 1
        if e[0] == "bin" and e[1] == "=" and key(fn, e[2]):
            b, o = place(fn, e[3])
            if b is not None and o == 0 and ok(b) and ok(key(fn, e[2])):
                g.join(key(fn, e[2]), b)
        if e[0] == "bin" and e[1] in ("==", "!=", "<", ">", "<=", ">="):
            (x, o), (y, o2) = place(fn, e[2]), place(fn, e[3])
            if x is not None and y is not None and o == o2 == 0 and ok(x) and ok(y):
                g.join(x, y)
        if e[0] == "call" and e[1][0] in ("id", "mem") and e[1][-1].startswith("FUN_"):
            sg = fn.callee(e)
            for q, a in enumerate(e[2]):
                if sg and sg[1] is not None and q < len(sg[1]):
                    b, o = place(fn, a)
                    k = "%s:%d" % (e[1][-1], q)
                    if b is not None and o == 0 and ok(b) and ok(k):
                        g.join(k, b)
                    elif bare(a)[0] == "num" and bare(a) != ("num", "0") or fn.ty(bare(a)) in T.FLOATS or o:
                        bad.add(k)
        if e[0] == "bin" and (e[1] in ("*", "/", "%", "&", "|", "^", "<<", ">>", "-") or e[1] in T.ASSIGN and e[1] not in ("=", "+=", "-=")):
            for q in (e[2], e[3]):
                q = key(fn, bare(q))
                if q:
                    bad.add(q)
        if e[0] == "un" and e[1] in ("-", "~", "&") and key(fn, bare(e[2])):
            bad.add(key(fn, bare(e[2])))
        if e[0] == "call" and e[1][0] == "mem" and e[1][1][0] == "cast":
            c, m = e[1][1][1].rstrip("*"), e[1][3]
            b, o = place(fn, e[1][1])
            sg = fn.methods.get(c, {}).get(m)
            if b is not None and ok(b) and o == 0 and sg:
                d = (virt if c.startswith("il2c_vc") else meth)[b]
                if m not in d or d[m][1][0] == "void":           # (the one whose result is read says what it returns)
                    d[m] = (c, sg)
        for q in T.kids(e):
            go(q)
    for l in fn.body:
        for e in fn.exprs(l):
            go(e)
        if l[1] == "init":
            b, o = place(fn, l[4])
            if b is not None and o == 0 and ok(b) and ok(l[3]):
                g.join(l[3], b)
    out = {}
    for v in list(seen) + list(virt) + list(meth):
        if v not in bad:
            out.setdefault(g.top(v), [set(), collections.Counter(), {}, {}])
    for v in list(g.up) + list(seen) + list(virt) + list(meth):
        r = out.get(g.top(v))
        if r is None:
            continue
        if v in bad:
            continue
        r[0].add(v)
        r[1].update(seen.get(v, {}))
        for d, have in ((virt, r[2]), (meth, r[3])):
            for m, s in d.get(v, {}).items():
                m = int(m[1:]) if d is virt else m
                if m not in have or have[m][1][0] == "void" and have[m][1][1] == s[1][1]:
                    have[m] = s
    return [r for r in out.values() if r[1] or r[2] or r[3]]


def struct_size(fn, t):
    """Bytes of a struct the text defines (its members, 4-byte aligned; a virtual function's pointer first), or None."""
    at = next((n for n, l in enumerate(fn.pre) if re.match(r"^struct %s(?: \{| :)" % re.escape(t), l)), None)
    if at is None or not fn.pre[at].endswith("{") or ":" in fn.pre[at]:
        return None
    n, big, virt = 0, 1, False
    for l in fn.pre[at + 1:]:
        l = l.strip()
        if l.startswith("}"):
            break
        if "virtual " in l:
            virt = True
            continue
        if re.search(r"\)(?: throw\(\))?(?: const)?;$|\)? ?(?::.*)?\{.*\}$", l):
            continue
        for m in re.findall(r"[^;]+;", l):
            q = re.match(r"^\s*(" + TY + r")\s+(\w+(?:\[\d+\])*(?:, \w+(?:\[\d+\])*)*);$", m)
            if not q:
                return None
            b = fn.cty(q.group(1))
            z = 4 if b.endswith("*") else SIZE.get(b) or (struct_size(fn, b) if b != t else None)
            if not z:
                return None
            a = min(z, 8) if b in SIZE or b.endswith("*") else 4
            big = max(big, a)
            for v in q.group(2).split(", "):
                k = 1
                for d in re.findall(r"\[(\d+)\]", v):
                    k *= int(d)
                n = (n + a - 1) // a * a + z * k
    if virt:
        n, big = n + 4, max(big, 4)
    return (max(n, 1) + big - 1) // big * big


def lay(fn, fields, virtual):
    """{offset: type}: no two fields overlap; at one offset the type used most (a float before an int)."""
    size = lambda t: 4 if t.endswith("*") else SIZE.get(t) or struct_size(fn, t)
    pick, end = {}, 4 if virtual else 0
    for o in sorted({k[0] for k in fields}):
        t = max((k[1] for k in fields if k[0] == o), key=lambda t: (t in fn.types, fields[o, t] + (0.5 if t == "float" else 0), t))
        if o < end or not size(t) or o % (4 if t in fn.types else min(size(t), 8)):
            continue
        pick[o] = t
        end = o + size(t)
    return pick, size


def step_structs(fn, only=None, methods=True):
    """Give each group of address variables its struct. only: numbers of the groups to do."""
    todo = [r for r in pointers(fn)]
    todo.sort(key=lambda r: min(r[0]))
    who, info, decls = {}, {}, []
    for k, (vs, fields, virt, meth) in enumerate(todo):
        if only is not None and k not in only:
            continue
        num = 1 + max([int(x) for x in re.findall(r"\bS(\d+)_%s\b" % fn.name[-8:], "\n".join(fn.pre))] + [len(decls)]) if not decls else num + 1
        name = "S%d_%s" % (num, fn.name[-8:]) if "this" not in vs else fn.name.split("::")[0]
        virtual = methods and bool(virt) and not any(o < 4 for o, _t in fields)
        pick, size = lay(fn, fields, virtual)
        info[name] = (pick, virtual, virt, meth if methods else {})
        for v in vs:
            who[v] = name
        fn.types.add(name)
        fn.layout[name] = {"f_%x" % o: t for o, t in pick.items()}
        own = ["struct %s {" % name]
        if virtual:
            free = []
            for s in range(max(virt) + 1):
                q = virt.get(s)
                if not q:
                    free.append("virtual void v%d();" % s)
                    continue
                if free:
                    own.append("    " + " ".join(free))
                    free = []
                own.append("    virtual %s v%d(%s);" % (q[1][0], s, ", ".join(q[1][1] or [])))
                fn.methods.setdefault(name, {})["v%d" % s] = q[1]
        if methods:
            for m, (_c, sg) in sorted(meth.items()):
                own.append("    %s %s(%s);" % (sg[0], m, "..." if sg[1] is None else ", ".join(sg[1])))
                fn.methods.setdefault(name, {})[m] = sg
        at, pads = 4 if virtual else 0, 0
        for o, t in sorted(pick.items()):
            if o > at:
                own.append("    char pad_%x[%d];" % (at, o - at))
            own.append("    %s f_%x;" % (t, o))
            at = o + size(t)
        own.append("};")
        decls.append((name, own))
    if not who:
        return 0

    def fits_sig(have, sg):
        """The same parameters; a result nobody reads may be left out."""
        return bool(have) and have[1] == sg[1] and (have[0] == sg[0] or sg[0] == "void")

    def field(p, b, o, t, store):
        have = info[who[b]][0].get(o)
        f = ("mem", p, "->", "f_%x" % o)
        if have == t:
            return f
        if have and T.integral(have) and T.integral(t) and SIZE[have] == SIZE[t]:
            return f if store else ("cast", t, f)
        if have and SIZE.get(have, 4) == SIZE.get(t, 4 if t.endswith("*") else 0):
            return ("un", "*", ("cast", t + "*", ("un", "&", f)))
        return ("un", "*", ("cast", t + "*", ("bin", "+", ("cast", "char*", p), ("num", str(o))) if o else p))

    def spot(e):
        """The expression a place starts from, itself rewritten, without a cast."""
        e = bare(e)
        while e[0] == "bin":
            e = bare(e[2])
        return parts(e)

    def parts(e):
        """A pointer of the new type stays one."""
        d = deref(fn, e)
        if d and d[1] in who:
            return field(spot(e[2]), d[1], d[2], d[0], False)
        if e[0] == "call":
            return call(e)
        return e if e[0] == "id" else T.remap1(e, rw)

    def call(e):
        nm = e[1][-1] if e[1][0] in ("id", "mem") else ""
        args = []
        for q, a in enumerate(e[2]):
            s = who.get("%s:%d" % (nm, q))
            b = key(fn, bare(a))
            args.append(parts(bare(a)) if s and b and who.get(b) == s else rw(a) if not s or bare(a) == ("num", "0") else ("cast", s + "*", rw(bare(a))))
        if e[1][0] == "mem" and e[1][1][0] == "cast":
            c, m = e[1][1][1].rstrip("*"), e[1][3]
            b, o = place(fn, e[1][1])
            if b in who and o == 0:
                _p, virtual, virt, meth = info[who[b]]
                sg = fn.methods.get(c, {}).get(m)
                if virtual and c.startswith("il2c_vc") and sg and fits_sig(
                        virt.get(int(m[1:]), (None, None))[1], sg):
                    return ("call", ("mem", spot(e[1][1]), "->", "v" + m[1:]), args)
                if m in meth and not c.startswith("il2c_vc"):
                    return ("call", ("mem", spot(e[1][1]), "->", m), args)
            return ("call", ("mem", ("cast", e[1][1][1], parts(bare(e[1][1])) if b in who and o == 0 else rw(e[1][1][2])), e[1][2], m), args)
        return ("call", T.remap1(e[1], rw) if e[1][0] != "id" else e[1], args)

    def value(name, r):
        """r as the new value of something that holds a `name*`."""
        b = bare(r)
        if key(fn, b) and who.get(key(fn, b)) == name:
            return parts(b)
        return b if b == ("num", "0") else ("cast", name + "*", rw(b if b[0] != "bin" else r))

    def rw(e):
        k = key(fn, e)
        if k in who and k != "this":
            return ("cast", "int", parts(e))
        d = deref(fn, e)
        if d and d[1] in who:
            return field(spot(e[2]), d[1], d[2], d[0], False)
        if e[0] == "call":
            return call(e)
        if e[0] == "bin" and e[1] == "=":
            d = deref(fn, e[2])
            if d and d[1] in who:
                return ("bin", "=", field(spot(e[2][2]), d[1], d[2], d[0], True), rw(e[3]))
            if key(fn, e[2]) in who:
                return ("bin", "=", parts(e[2]), value(who[key(fn, e[2])], e[3]))
        if e[0] == "bin" and e[1] in ("<", ">", "<=", ">=") and e[2][0] == e[3][0] == "cast" and e[2][1] == e[3][1] == "unsigned int":
            a, b = bare(e[2]), bare(e[3])
            if key(fn, a) in who and who[key(fn, a)] == who.get(key(fn, b)):
                return ("bin", e[1], parts(a), parts(b))
        if e[0] == "bin" and e[1] in ("==", "!="):
            a, b = bare(e[2]), bare(e[3])
            ka, kb = key(fn, a), key(fn, b)
            if ka in who and (b == ("num", "0") or kb in who and who[ka] == who[kb]):
                return ("bin", e[1], parts(a), b if b == ("num", "0") else parts(b))
        if e[0] == "cast" and e[1].endswith("*") and key(fn, bare(e)) in who:
            return ("cast", e[1], parts(bare(e)))
        return T.remap1(e, rw)
    for n, l in enumerate(fn.body):
        if l[1] == "init" and l[3] in who:
            fn.body[n] = l[:2] + [who[l[3]] + "*" + (" __restrict" if "__restrict" in l[2] else ""), l[3], ("cast", who[l[3]] + "*", value(who[l[3]], l[4]))]
    fn.on(lambda e, l: e if l[1] == "init" and l[3] in who else rw(e))
    for n, l in enumerate(fn.body):
        if l[1] == "decl" and l[3] in who:
            fn.body[n] = l[:2] + [who[l[3]] + "*" + (" __restrict" if "__restrict" in l[2] else "")] + l[3:]
    ps = {v: s for v, s in who.items() if v in fn.params}
    for v, s in ps.items():
        fn.head = re.sub(r"(?<=[(,])( ?)(?:unsigned )?(?:int|char\*|int\*) (?=%s\b)" % v, lambda m: "%s%s* " % (m.group(1), s), fn.head)
        # the function's own class declares it as well
        fn.pre = [re.sub(r"(\b%s\(.*?)(?:unsigned )?(?:int|char\*) (?=%s\b)" % (fn.name.split("::")[-1], v), r"\g<1>%s* " % s, l) for l in fn.pre]
    for v, s in who.items():
        if v.endswith("()"):
            fn.pre = [re.sub(r"\b(?:unsigned )?int (?=(?:__\w+call )?%s\()" % v[:-2], s + "* ", l) for l in fn.pre]
        elif "." in v:
            at = next(n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % v.split(".")[0]))
            n = next(n for n in range(at, len(fn.pre)) if fn.pre[n].endswith(" %s;" % v.split(".")[1]))
            fn.pre[n] = "    %s* %s;" % (s, v.split(".")[1])
        elif ":" in v:
            f, q = v.split(":")

            def par(m):
                ps = m.group(2).split(", ")
                ps[int(q)] = s + "*"
                return m.group(1) + ", ".join(ps) + ")"
            fn.pre = [re.sub(r"(\b%s\()([^()]*)\)" % f, par, l) for l in fn.pre]
        else:
            fn.env[v] = s + "*"
    # (the structs just made name each other's types too)
    for name, own in decls:
        for v, s in who.items():
            if v.endswith("()"):
                own[:] = [re.sub(r"^(    )(?:unsigned )?int (?=%s\()" % v[:-2], r"\g<1>%s* " % s, l) for l in own]
            elif ":" in v:
                f, q = v.split(":")
                for n, l in enumerate(own):
                    m = re.match(r"^(    .*\b%s\()([^()]*)(\);)$" % f, l)
                    if m:
                        ps = m.group(2).split(", ")
                        ps[int(q)] = s + "*"
                        own[n] = m.group(1) + ", ".join(ps) + m.group(3)
    ahead = ["struct %s;" % n for n, _d in decls]
    for name, own in decls:
        at = next((n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % name)), None)
        if at is not None:                                       # the function's own class: its method stays in it
            mine = re.match(r"^struct \w+ \{ (.*;) \};$", fn.pre[at])
            if mine:
                own[1:1] = ["    " + mine.group(1)]
                ahead.remove("struct %s;" % name)
            del fn.pre[at]
        fn.pre += own
    if any(re.search(r"\bS\d+_%s\b" % fn.name[-8:], l) for l in fn.pre + [fn.head]):
        at = next((n for n, l in enumerate(fn.pre) if l.startswith(("struct", "extern", "class"))), len(fn.pre))
        fn.pre[at:at] = ahead
    return len(decls)


def _remap1(e, f):
    """e with f applied to its parts."""
    k = e[0]
    if k in ("cast", "un"):
        return (k, e[1], f(e[2]))
    if k == "bin":
        return (k, e[1], f(e[2]), f(e[3]))
    if k == "tern":
        return (k, f(e[1]), f(e[2]), f(e[3]))
    if k == "call":
        return (k, f(e[1]), [f(a) for a in e[2]])
    if k == "idx":
        return (k, f(e[1]), f(e[2]))
    if k == "mem":
        return (k, f(e[1]), e[2], e[3])
    return e


T.remap1 = _remap1


# ------------------------------------------------------------------------------------------------ declarations and names

def step_decls(fn, only=None):
    """`int x;` at the top and `x = v;` as x's first mention, in a block that holds every other one: `int x = v;` there."""
    n = did = 0
    while n < len(fn.body):
        l = fn.body[n]
        if l[1] != "decl" or l[4] or l[3] in fn.frozen or only is not None and l[3] not in only:
            n += 1
            continue
        v = l[3]
        at = [k for k, q in enumerate(fn.body) if any(v in T.ids(e) for e in fn.exprs(q))]
        q = fn.body[at[0]] if at else None
        if not q or q[1] != "do" or q[2][0] != "bin" or q[2][1] != "=" or q[2][2] != ("id", v) or v in T.ids(q[2][3]):
            n += 1
            continue
        end = next((k for k in range(at[0], len(fn.body)) if fn.body[k][0] < q[0] and fn.body[k][2:3] != [""]), len(fn.body))
        # (no declaration may stand between a jump or a switch and its label)
        if at[-1] >= end or any(fn.body[k][1] == "fix" and fn.body[k][2].endswith(":") and fn.body[k][0] <= q[0] for k in range(at[0], end)):
            n += 1
            continue
        fn.body[at[0]] = [q[0], "init", l[2], v, q[2][3]]
        del fn.body[n]
        did += 1
    return did


def step_split(fn, only=None):
    """A variable set again for another purpose is another variable: t1005 after `t1005 = f();` where nothing later reads the old value.
    Judged by the place in the text (blocks and order); the object says whether it was right."""
    did, k0 = 0, 0
    names = [l[3] for l in fn.body if l[1] == "decl" and not l[4] and l[3] not in fn.frozen]
    if any(l[1] == "raw" and ("goto" in l[2] or l[2].endswith(":")) or l[1] == "fix" and (l[2].startswith("goto") or re.match(r"^\w+:$", l[2]) and l[2] != "default:") for l in fn.body):
        return 0
    loops = []                                                   # (first line, last line) of each loop
    st = []
    for n, l in enumerate(fn.body):
        s = fn.show(l).strip()
        if s.endswith("{") and s.startswith("}"):
            pass
        elif s.endswith("{"):
            st.append((n, s.startswith(("for", "while", "do"))))
        elif s.startswith("}") and st:
            a, loop = st.pop()
            if loop:
                loops.append((a, n))
    for v in names:
        if only is not None and v not in only:
            continue
        rd = lambda l: any(v in T.ids(e) for e in fn.exprs(l))
        at = [n for n, l in enumerate(fn.body) if rd(l)]
        sets = [n for n in at if fn.body[n][1] == "do" and fn.body[n][2][0] == "bin" and fn.body[n][2][1] == "=" and fn.body[n][2][2] == ("id", v)
                and v not in T.ids(fn.body[n][2][3])]
        if len(sets) < 2:
            continue
        own = []                                                 # (set, last line) of the ranges of their own
        for n in sets:
            ind = fn.body[n][0]
            end = next((k for k in range(n + 1, len(fn.body)) if fn.body[k][0] < ind and fn.show(fn.body[k])), len(fn.body))
            nxt = next((k for k in sets if k > n and k < end and fn.body[k][0] == ind), None)
            last = (nxt if nxt is not None else end) - 1
            after = [k for k in at if k > last]
            free = nxt is not None or not after or after[0] in sets
            for a, b in loops:                                   # (a loop comes back to its head)
                if a < n <= b and nxt is None:
                    first = next((k for k in at if a <= k <= b), None)
                    free = free and first in sets and (first == n or first < n)
            if free:
                own.append((n, last))
        if len(own) == len(sets):
            own = own[1:]
        t, new = next(l for l in fn.body if l[1] == "decl" and l[3] == v), []
        for n, last in sorted(own, key=lambda r: r[1] - r[0]):   # (the innermost range first: what it holds is no longer v)
            did += 1
            w = "%s%s" % (v, "bcdefghijklmnopqrstuvwxyz"[k0 % 25] * (1 + k0 // 25))
            k0 += 1
            while w in fn.env:
                w += "x"
            fn.env[w] = fn.env[v]
            for k in range(n, last + 1):
                l = fn.body[k]
                if l[1] not in ("fix", "raw", "decl"):
                    a = 4 if l[1] == "init" else 2
                    fn.body[k] = l[:a] + [None if e is None else T.remap(e, lambda x: ("id", w) if x == ("id", v) else x) for e in l[a:]]
            new.append(t[:3] + [w, ""])
        k = fn.body.index(t) + 1
        fn.body[k:k] = new
        loops = [(a + len(new), b + len(new)) for a, b in loops]
    return did


def splits(fn):
    return [l[3] for l in fn.body if l[1] == "decl" and not l[4]]


def step_alias(fn, only=None):
    """`p = this;` (or a parameter nobody changes), p set nowhere else: p is `this`."""
    rd, wr, ad = uses(fn)
    did = 0
    for n, l in enumerate(list(fn.body)):
        if l[1] == "do" and l[2][0] == "bin" and l[2][1] == "=" and l[2][2][0] == "id":
            v, e = l[2][2][1], bare(l[2][3])
            once = wr[v] == 1
        elif l[1] == "init":
            v, e, once = l[3], bare(l[4]), wr[l[3]] == 0
        else:
            continue
        if not once or v in ad or v in fn.frozen or v in fn.params or only is not None and v not in only or e[0] != "id":
            continue
        w = e[1]
        if w != "this" and (w not in fn.params or wr[w] or w in ad or w in fn.frozen):
            continue
        t = fn.env[v]
        fn.body[fn.body.index(l)] = [l[0], "gone"]
        new = e if fn.ty(e) == t else ("cast", t, e)
        fn.on(lambda x, _l: T.remap(x, lambda y: new if y == ("id", v) else y))
        did += 1
    fn.body = [l for l in fn.body if l[1] != "gone"]
    unused(fn)
    return did


def aliases(fn):
    return [l[3] if l[1] == "init" else l[2][2][1] for l in fn.body if l[1] == "init" or l[1] == "do" and l[2][0] == "bin" and l[2][1] == "=" and l[2][2][0] == "id"]


def step_inner(fn, only=None):
    """(int)p + 392 where p's struct has a field there is &p->f_188; with none there, a struct pointer made of it puts that struct inside."""
    spots = {}

    def go(e, made):
        """(e an address p + N, or its parts)"""
        if e[0] == "cast" and e[1].endswith("*") and e[1].rstrip("*") in fn.types and e[1].count("*") == 1:
            made = e[1][:-1]
        elif e[0] != "cast":
            q = inside(e)
            if q and made:
                spots.setdefault(q[1:], made)
            made = None
        for c in T.kids(e):
            go(c, made)

    def inside(e):
        """(p, struct, offset) of (int)p + N"""
        if e[0] == "bin" and e[1] in "+-" and e[3][0] == "num" and T.lit_value(e[3][1]):
            p = bare(e[2])
            t = fn.ty(p) or ""
            if e[2][0] == "cast" and (e[2][1] in INT4 or e[2][1] in ("char*", "unsigned char*")) and t.count("*") == 1 and t[:-1] in fn.layout:
                o = T.lit_value(e[3][1]) * (1 if e[1] == "+" else -1)
                return (p, t[:-1], o) if o > 0 else None
        return None
    for l in fn.body:
        for e in fn.exprs(l):
            go(e, None)
    names = {}
    for (st, o), made in sorted(spots.items()):
        z = struct_size(fn, made)
        if "f_%x" % o in fn.layout[st] or not z or made == st or o % 4:
            continue
        at = next(n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % st))
        end = next(n for n in range(at, len(fn.pre)) if fn.pre[n].startswith("}"))
        here = next((n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % made)), None)
        fs = sorted(int(f[2:], 16) for f in fn.layout[st])
        if any(o < f < o + z for f in fs) or here is None or any(f < o and f + sizeof(fn, fn.layout[st]["f_%x" % f]) > o for f in fs) or holds(fn, made, st):
            continue
        # rebuild the struct's fields with the new one
        fn.layout[st]["f_%x" % o] = made
        keep = [l for l in fn.pre[at + 1:end] if not re.match(r"^    (?:char pad_[0-9a-f]+\[\d+\]|" + TY + r" f_[0-9a-f]+);$", l)]
        pos, out = 4 if any("virtual " in l for l in keep) else 0, []
        for f in sorted(int(f[2:], 16) for f in fn.layout[st]):
            if f > pos:
                out.append("    char pad_%x[%d];" % (pos, f - pos))
            t = fn.layout[st]["f_%x" % f]
            out.append("    %s f_%x;" % (t, f))
            pos = f + sizeof(fn, t)
        fn.pre[at + 1:end] = keep + out
        a, e = next((n, m) for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % made) for m in [next(m for m in range(n, len(fn.pre)) if fn.pre[m].startswith("}"))])
        at = next(n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % st))
        if a > at:                                               # (a struct stands before the one that holds it)
            block = fn.pre[a:e + 1]
            del fn.pre[a:e + 1]
            fn.pre[at:at] = block

    def rw(e):
        q = inside(e)
        if q and "f_%x" % q[2] in fn.layout[q[1]]:
            names[1] = 1
            return ("cast", fn.ty(e) if fn.ty(e) in ("char*", "unsigned char*") else "int", ("un", "&", ("mem", rw(q[0]), "->", "f_%x" % q[2])))
        return T.remap1(e, rw)
    fn.on(lambda e, _l: rw(e))
    return len(names) + len(spots)


def sizeof(fn, t):
    return 4 if t.endswith("*") else SIZE.get(t) or struct_size(fn, t) or 1


def holds(fn, a, b, seen=()):
    """Does struct a hold b by value?"""
    return any(t == b or t in fn.layout and t not in seen and holds(fn, t, b, seen + (a,)) for t in fn.layout.get(a, {}).values())


def step_vectors(fn, only=None):
    """A variable only used as v + i * 4 is an `int*`: *(int*)((char*)v + i * 4) is v[i]."""
    kinds, other = collections.defaultdict(set), collections.Counter()

    def elem(e):
        """*(T*)((char*)(v) + i * size) -> (T, the expression v, i)"""
        if e[0] != "un" or e[1] != "*" or e[2][0] != "cast" or e[2][1][:-1] not in SIZE:
            return None
        t, a = e[2][1][:-1], bare(e[2][2])
        if a[0] != "bin" or a[1] != "+" or fn.ty(a[2]) not in ("int", "unsigned int", "char*"):
            return None
        for v, i in ((a[2], a[3]), (a[3], a[2])):
            if i[0] == "bin" and i[1] == "*" and i[3] == ("num", str(SIZE[t])) and key(fn, bare(v)) and SIZE[t] > 1:
                return t, bare(v), i[2]
        return None

    def go(e):
        q = elem(e)
        if q:
            kinds[key(fn, q[1])].add(q[0])
            go(q[2])
            for c in T.kids(q[1]):
                go(c)
            return
        k = key(fn, e)
        if k:
            other[k] += 1
        if e[0] == "bin" and e[1] in ("=", "==", "!=") and key(fn, bare(e[2])):
            other[key(fn, bare(e[2]))] -= 1
        for c in T.kids(e):
            go(c)
    for l in fn.body:
        for e in fn.exprs(l):
            go(e)
    who = {}
    for n, (k, ts) in enumerate(sorted(kinds.items())):
        if len(ts) == 1 and k != "this" and k not in fn.frozen and k not in fn.params and "()" not in k and (only is None or k in only) and held(fn, k) in INT4:
            who[k] = ts.pop()
    if not who:
        return 0

    def rw(e):
        q = elem(e)
        if q and key(fn, q[1]) in who:
            if who[key(fn, q[1])] == q[0]:
                return ("idx", low(q[1]), rw(q[2]))
        if e[0] == "bin" and e[1] == "=" and key(fn, e[2]) in who:
            r = bare(e[3])
            t = who[key(fn, e[2])]
            return ("bin", "=", low(e[2]), low(r) if key(fn, r) in who and who[key(fn, r)] == t else r if r == ("num", "0") else ("cast", t + "*", rw(e[3])))
        if key(fn, e) in who:
            return ("cast", "int", low(e))
        return T.remap1(e, rw)

    def low(e):
        return e if e[0] == "id" else T.remap1(e, rw)
    fn.on(lambda e, l: ("cast", who[l[3]] + "*", rw(e)) if l[1] == "init" and l[3] in who else rw(e))
    for l in fn.body:
        if l[1] in ("decl", "init") and l[3] in who:
            l[2] = who[l[3]] + "*"
    for k, t in who.items():
        if "." in k:
            st, f = k.split(".")
            at = next(n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % st))
            n = next(n for n in range(at, len(fn.pre)) if fn.pre[n].endswith(" %s;" % f))
            fn.pre[n] = "    %s* %s;" % (t, f)
            fn.layout[st][f] = t + "*"
        else:
            fn.env[k] = t + "*"
    return len(who)


def step_globals(fn, only=None):
    """`extern "C" unsigned char g_x[];` only read as *(float*)g_x is `extern "C" float g_x;`."""
    kinds, other = collections.defaultdict(set), set()
    G = re.compile(r"^g_[0-9a-f]{8}$")

    def val(e):
        if e[0] == "un" and e[1] == "*" and e[2][0] == "cast" and (e[2][1][:-1] in SIZE or e[2][1].endswith("**")):
            a = bare(e[2][2])
            if a[0] == "id" and G.match(a[1]):
                return e[2][1][:-1], a[1]
        return None

    def go(e):
        q = val(e)
        if q:
            kinds[q[1]].add(q[0])
            return
        if e[0] == "id" and G.match(e[1]):
            other.add(e[1])
        for c in T.kids(e):
            go(c)
    for l in fn.body:
        for e in fn.exprs(l):
            go(e)
    do = {g: next(iter(t)) for g, t in kinds.items() if len(t) == 1 and g not in other and g not in fn.frozen and (only is None or g in only) and
          'extern "C" unsigned char %s[];' % g in fn.pre}
    fn.pre = [next(('extern "C" %s %s;' % (t, g) for g, t in do.items() if l == 'extern "C" unsigned char %s[];' % g), l) for l in fn.pre]
    fn.env.update(do)

    def rw(e):
        q = val(e)
        return ("id", q[1]) if q and q[1] in do else T.remap1(e, rw)
    fn.on(lambda e, _l: rw(e))
    return len(do)


def step_steps(fn, only=None):
    """(S*)((int)p + 12) where S has 12 bytes is p + 1."""
    did = []

    def rw(e):
        if e[0] == "cast" and e[1].count("*") == 1 and e[2][0] == "bin" and e[2][1] in "+-" and e[2][3][0] == "num" and e[2][2][0] == "cast" and e[2][2][1] in INT4:
            p, n = e[2][2][2], T.lit_value(e[2][3][1])
            z = SIZE.get(e[1][:-1]) or struct_size(fn, e[1][:-1])
            if fn.ty(p) == e[1] and z and n and n % z == 0:
                did.append(1)
                return ("bin", e[2][1], rw(p), ("num", str(n // z)))
        return T.remap1(e, rw)
    fn.on(lambda e, _l: rw(e))
    return len(did)


def step_method(fn, only=None):
    """`T __fastcall FUN_x(S* self, int edx_unused, ..)` is how the lifter writes a method: `T S::FUN_x(..)`."""
    m = re.match(r'^(?:extern "C" )?(.*?) ?__fastcall (FUN_[0-9a-f]{8})\((S\d+_[0-9a-f]{8})\* self(?:, int edx_unused)?(?:, )?(.*)\)$', fn.head)
    if not m or "self" in fn.frozen or "edx_unused" in fn.frozen or any("edx_unused" in T.ids(e) for l in fn.body for e in fn.exprs(l)):
        return 0
    if any(e2 == ("id", "self") for l in fn.body for e in fn.exprs(l) for x in T.walk(e) if x[0] == "bin" and x[1] in T.ASSIGN for e2 in [x[2]]):
        return 0
    ret, f, s, ps = m.groups()
    fn.on(lambda e, l: T.remap(e, lambda x: ("id", "this") if x == ("id", "self") else x))
    at = next(n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % s))
    end = next(n for n in range(at, len(fn.pre)) if fn.pre[n].startswith("}"))
    k = next((n for n in range(at + 1, end) if not re.match(r"^    virtual ", fn.pre[n])), end)
    fn.pre.insert(k, "    %s %s(%s);" % (ret, f, ps))
    fn.head = "%s %s::%s(%s)" % (ret, s, f, ps)
    return 1


def step_results(fn, only=None):
    """A function whose result is only ever looked at as a byte returns one."""
    seen, wide = set(), set()

    def go(e, inside):
        if e[0] == "call" and e[1][0] in ("id", "mem") and e[1][-1].startswith("FUN_"):
            (seen if inside in ("unsigned char", "bool") else wide).add(e[1][-1])
        for c in T.kids(e):
            go(c, e[1] if e[0] == "cast" else None)
    for l in fn.body:
        for e in fn.exprs(l):
            go(e, None)
    do = [f for f in sorted(seen - wide) if only is None or f in only]
    for f in do:
        fn.pre = [re.sub(r"\bint (?=(?:__\w+call )?%s\()" % f, "bool ", l) for l in fn.pre]
        fn.on(lambda e, l: T.remap(e, lambda x: x[2] if x[0] == "cast" and x[1] in ("unsigned char", "bool") and x[2][0] == "call" and x[2][1][-1] == f else x))
        fn.on(lambda e, l: T.remap(e, lambda x: x[2] if x[0] == "bin" and x[1] == "!=" and x[3] == ("num", "0") and x[2][0] == "call" and x[2][1][-1] == f
                                   else ("un", "!", x[2]) if x[0] == "bin" and x[1] == "==" and x[3] == ("num", "0") and x[2][0] == "call" and x[2][1][-1] == f else x))
    return len(do)


def addresses(fn):
    """{place typed int that is mostly used as one struct's address: struct}. A place: (struct, field), ("()", function) or
    ("", local)."""
    made = {m.group(1) for l in fn.pre for m in [re.match(r"^struct (\w+) \{", l)] if m}
    use, off = collections.defaultdict(collections.Counter), collections.Counter()

    def go(e, up):
        q = _place(fn, e)
        if q:
            if up and up[0] == "cast" and up[1].endswith("*"):
                use[q][up[1][:-1]] += 1
            elif not (up and up[0] == "bin" and (up[1] in ("==", "!=") and up[3] == ("num", "0") or up[1] == "=" and up[2] is e)):
                off[q] += 1
        for c in T.kids(e):
            go(c, e)
    for l in fn.body:
        for e in fn.exprs(l):
            go(e, None)
    out = {}
    for q, c in use.items():
        t, n = c.most_common(1)[0]
        if t in made and n > off[q] + sum(c.values()) - n and (q[0] or q[1] not in fn.frozen):
            out[q] = t
    return out


def _place(fn, e):
    if fn.ty(e) != "int":
        return None
    if e[0] == "id" and any(l[1] in ("decl", "init") and l[3] == e[1] for l in fn.body):
        return "", e[1]
    if e[0] == "mem" and e[3].startswith("f_"):
        t = (fn.ty(e[1]) or "").rstrip("*")
        return (t, e[3]) if t in fn.layout else None
    if e[0] == "call" and e[1][0] in ("id", "mem") and e[1][-1].startswith("FUN_"):
        return "()", e[1][-1]
    return None


def step_fields(fn, only=None):
    """`int f_4c`, read as `(S2*)p->f_4c`, is `S2* f_4c`; the same for a function's result and a local."""
    do = {q: t for q, t in addresses(fn).items() if only is None or q in only}
    if not do:
        return 0

    def go(e):
        q = _place(fn, e) if e[0] in ("id", "mem", "call") else None
        if e[0] == "bin" and e[1] == "=" and _place(fn, e[2]) in do:
            t, v = do[_place(fn, e[2])] + "*", go(e[3])
            return ("bin", "=", T.remap1(e[2], go), as_(t, v))
        if e[0] == "bin" and e[1] in ("==", "!=") and e[3] == ("num", "0") and _place(fn, e[2]) in do:
            return ("bin", e[1], T.remap1(e[2], go), e[3])
        if e[0] == "cast" and e[1].endswith("*") and _place(fn, e[2]) in do:
            v = T.remap1(e[2], go)
            return v if do[_place(fn, e[2])] == e[1][:-1] else ("cast", e[1], v)
        if q in do:
            return ("cast", "int", T.remap1(e, go))
        return T.remap1(e, go)

    def as_(t, v):
        if v == ("num", "0"):
            return v
        while v[0] == "cast" and v[1] == "int" and str(fn.ty(v[2])).endswith("*"):
            v = v[2]
        return v[2] if v[0] == "cast" and v[1] == "int" and _place(fn, v[2]) in do and do[_place(fn, v[2])] + "*" == t else \
            v if fn.ty(v) == t else ("cast", t, v)
    for n, l in enumerate(fn.body):
        a = 4 if l[1] == "init" else 2
        if l[1] in ("fix", "raw", "decl"):
            if l[1] == "decl" and ("", l[3]) in do:
                l = l[:2] + [do["", l[3]] + "*"] + l[3:]
            fn.body[n] = l
            continue
        es = [None if e is None else go(e) for e in l[a:]]
        if l[1] == "init" and ("", l[3]) in do:
            l = l[:2] + [do["", l[3]] + "*"] + l[3:]
            es = [as_(l[2], es[0])]
        fn.body[n] = l[:a] + es
    ahead = []
    for (s, f), t in do.items():
        if s == "()":
            fn.pre = [re.sub(r"\b(?:unsigned )?int (?=(?:__\w+call )?%s\()" % f, t + "* ", l) for l in fn.pre]
        elif s:
            at = next(n for n, l in enumerate(fn.pre) if l.startswith("struct %s {" % s))
            n = next(n for n in range(at, len(fn.pre)) if fn.pre[n].endswith(" %s;" % f))
            fn.pre[n] = "    %s* %s;" % (t, f)
        if s and "struct %s;" % t not in fn.pre + ahead:
            ahead.append("struct %s;" % t)
    at = next((n for n, l in enumerate(fn.pre) if l.startswith(("struct", "extern", "class"))), len(fn.pre))
    fn.pre[at:at] = ahead
    return len(do)


def step_arrays(fn, only=None):
    """`int b[3]` that is only read and written as floats is `float b[3]`; `*(T*)&b` is b[0]."""
    did = 0
    for n, l in enumerate(fn.body):
        if l[1] != "decl" or not re.match(r"^\[\d+\]$", l[4]) or l[3] in fn.frozen or fn.env.get(l[3]) != "int[]" or only is not None and l[3] not in only:
            continue
        v, kinds = l[3], set()

        def elem(e):
            """*(T*)&v[2] -> (T, 2)"""
            if e[0] == "un" and e[1] == "*" and e[2][0] == "cast" and SIZE.get(e[2][1][:-1]) == 4:
                a = e[2][2]
                a = a[2] if a[0] == "un" and a[1] == "&" else a
                if a == ("id", v):
                    return e[2][1][:-1], ("num", "0")
                if a[0] == "idx" and a[1] == ("id", v):
                    return e[2][1][:-1], a[2]
            return None

        def go(e):
            q = elem(e)
            if q:
                kinds.add(q[0])
                return
            if e[0] == "idx" and e[1] == ("id", v):
                kinds.add("int")
            for c in T.kids(e):
                go(c)
        for q in fn.body:
            for e in fn.exprs(q):
                go(e)
        if len(kinds) != 1:
            continue
        t = kinds.pop()
        l[2] = t
        fn.env[v] = t + "[]"

        def re_(e):
            q = elem(e)
            return ("idx", ("id", v), q[1]) if q else T.remap1(e, re_)
        fn.on(lambda e, _l: re_(e))
        did += 1
    return did


def step_objects(fn, only=None):
    """A buffer whose methods are called is an object of a struct with those methods: ((C_0069d400*)&b)->FUN_0069d400() is b.FUN_0069d400()."""
    did, num = 0, 1 + max([0] + [int(x) for x in re.findall(r"\bB(\d+)_%s\b" % fn.name[-8:], "\n".join(fn.pre))])
    for l in list(fn.body):
        if l[1] != "decl" or not l[4] or l[3] in fn.frozen or only is not None and l[3] not in only or l[2] != "int":
            continue
        v, meth = l[3], {}
        isv = lambda e: e == ("id", v) or e[0] == "un" and e[1] == "&" and e[2] == ("id", v)
        hit = lambda e: e[0] == "call" and e[1][0] == "mem" and e[1][1][0] == "cast" and isv(bare(e[1][1])) and e[1][3].startswith("FUN_") and fn.methods.get(
            e[1][1][1].rstrip("*"), {}).get(e[1][3])
        for q in fn.body:
            for e in fn.exprs(q):
                for x in T.walk(e):
                    if hit(x):
                        meth[x[1][3]] = hit(x)
        if not meth:
            continue
        name = "B%d_%s" % (num, fn.name[-8:])
        num += 1

        def rw(e):
            if hit(e):
                return ("call", ("mem", ("id", v), ".", e[1][3]), [rw(a) for a in e[2]])
            if e[0] == "idx" and e[1] == ("id", v):
                return ("idx", ("mem", ("id", v), ".", "m"), rw(e[2]))
            if e == ("id", v):
                return ("mem", e, ".", "m")
            return T.remap1(e, rw)
        fn.on(lambda e, _l: rw(e))
        fn.pre += ["struct %s {" % name] + ["    %s %s(%s);" % (sg[0], m, "..." if sg[1] is None else ", ".join(sg[1])) for m, sg in sorted(meth.items())] + [
            "    int m%s;" % l[4], "};"]
        l[2], l[4] = name, ""
        did += 1
    return did


def step_twins(fn, only=None):
    """Two structs with the same members are one (not the function's own class)."""
    own, did = fn.name.split("::")[0], 0
    while True:
        seen, pair = {}, None
        for m in re.finditer(r"(?ms)^struct ([SB]\d+_[0-9a-f]{8}) \{\n(.*?)^\};$", "\n".join(fn.pre)):
            if m.group(1) == own:
                continue
            if m.group(2) in seen:
                pair = seen[m.group(2)], m.group(1)
                break
            seen[m.group(2)] = m.group(1)
        if not pair:
            return did
        keep, gone = pair
        at = next(n for n, l in enumerate(fn.pre) if l == "struct %s {" % gone)
        end = next(n for n in range(at, len(fn.pre)) if fn.pre[n].startswith("}"))
        del fn.pre[at:end + 1]
        fn.pre = [l for l in fn.pre if l != "struct %s;" % gone]
        w = re.compile(r"\b%s\b" % gone)
        t = [w.sub(keep, l) for l in fn.text().split("\n")]
        fn.__init__("\n".join(t))
        did += 1


def step_end(fn, only=None):
    """`return;` as the last line of a function says nothing."""
    if fn.body and fn.body[-1][1:] == ["fix", "return;"] and fn.rty == "void":
        del fn.body[-1]
        return 1
    return 0


def step_names(fn, only=None):
    """Short names by what a variable is; parameters by their place."""
    used = set(ID.findall("\n".join(fn.pre + [fn.head] + fn.tail))) | fn.frozen | T.BASE
    new, n = {}, collections.Counter()
    loop = {e[2][1] for l in fn.body if l[1] == "for" and l[4] for e in [l[4]] if e[0] == "bin" and e[2][0] == "id"}
    calls = {}
    for l in fn.body:
        e = l[4] if l[1] == "init" else l[2] if l[1] == "do" else None
        if l[1] == "init":
            calls.setdefault(l[3], bare(e))
        elif e and e[0] == "bin" and e[1] == "=" and e[2][0] == "id":
            calls.setdefault(e[2][1], bare(e[3]))
    order = []
    for l in fn.body:
        order += [l[3]] if l[1] in ("decl", "init") else []
    for v in dict.fromkeys(order):
        if only is not None and v not in only or v in fn.frozen or not re.match(r"^(?:t\d+[a-z]*|v_l\d+\w*|t\d+_\w+)$", v):
            continue
        t = fn.env.get(v, "")
        c = calls.get(v)
        stem = "buf" if v in fn.arrays else "i" if v in loop and t in INT4 else "obj" if t.endswith("*") else "f" if t in T.FLOATS else \
            "ok" if t == "bool" else "r" if c and c[0] == "call" else "n"
        while True:
            n[stem] += 1
            w = ("ijk"[n[stem] - 1] if n[stem] <= 3 else "i%d" % n[stem]) if stem == "i" else "%s%d" % (stem, n[stem])
            if w not in used:
                break
        new[v] = w
    for k, p in enumerate(fn.params):
        if (only is None or p in only) and re.match(r"^a\d+$", p) and p not in fn.frozen and "arg%d" % (k + 1) not in used:
            new[p] = "arg%d" % (k + 1)
    ren = lambda e: T.remap(e, lambda x: ("id", new[x[1]]) if x[0] == "id" and x[1] in new else x)
    fn.on(lambda e, l: ren(e))
    for l in fn.body:
        if l[1] in ("decl", "init") and l[3] in new:
            l[3] = new[l[3]]
    fn.head = re.sub(r"\ba\d+\b", lambda m: new.get(m.group(0), m.group(0)), fn.head)
    return len(new)


def strip_pre(text):
    """Structs and declarations nobody mentions any more; a run of unused virtual slots on one line."""
    text = re.sub(r"(?m)(?:^    virtual void s\d+\(\)(?: throw\(\))?;\n){2,}", lambda m: "    " + " ".join(l.strip() for l in m.group(0).splitlines()) + "\n", text)
    while True:
        ls, out, gone = text.split("\n"), [], False
        n = 0
        while n < len(ls):
            m = re.match(r"^struct (\w+)(?: \{.*\};| \{|;)$", ls[n]) or re.match(r'^extern "C" .*?\b((?:FUN|g|ga)_[0-9a-f]{8})\b.*;$', ls[n])
            end = n
            if m and ls[n].endswith("{"):
                end = next(k for k in range(n, len(ls)) if ls[k].startswith("}"))
            if m:
                block = "\n".join(ls[n:end + 1])
                w = r"\b%s\b" % m.group(1)
                rest = len(re.findall(w, text)) - len(re.findall(w, block))
                if rest <= 0 or ls[n].endswith(";") and "{" not in ls[n] and ls[n].startswith("struct") and not re.search(
                        w, "\n".join(ls[n + 1:next((k for k in range(n + 1, len(ls)) if re.match(r"^struct %s \{" % m.group(1), ls[k])), len(ls))])):
                    n, gone = end + 1, True
                    continue
            out += ls[n:end + 1]
            n = end + 1
        text = "\n".join(out)
        if not gone:
            return re.sub(r"\n{3,}", "\n\n", text)


# ------------------------------------------------------------------------------------------------ the whole

def halves(items, make, build, base, depth=7):
    """The largest part of items (by halving) whose text make(items) still gives the same object; [] if none."""
    good = []

    def go(part, d):
        if not part:
            return
        t = make(good + part)
        if t is not None and (t == base or build.same([t])[0]):
            good.extend(part)
        elif len(part) > 1 and d:
            go(part[:len(part) // 2], d - 1)
            go(part[len(part) // 2:], d - 1)
    go(list(items), depth)
    return good


def readable(text, flags, stem, build=None):
    """(the readable text, {step: what it did}): the same object as text's, or text itself."""
    b = build or Build(stem, flags)
    b.want = b.objs([text])[0]
    if b.want is None:
        return text, {"error": "does not compile"}
    did = {}

    def attempt(name, base, f):
        """f(Fn) changes the unit in place: kept if the object stays the same."""
        try:
            u = Fn(base)
            r = f(u)
            t = u.text()
        except (ValueError, KeyError, IndexError, StopIteration, TypeError, AttributeError) as ex:
            did.setdefault("raised", []).append("%s: %s" % (name, str(ex)[:80]))
            return None
        return None if t == base else t

    def step(name, base, f, items=None):
        t = attempt(name, base, lambda u: f(u, None))
        if t is None:
            did[name] = "nothing"
            return base
        if b.same([t])[0]:
            did[name] = "all"
            return t
        its = items(Fn(base)) if items else []
        got = halves(its, lambda part: attempt(name, base, lambda u: f(u, set(part))), b, base) if its else []
        did[name] = "%d of %d" % (len(got), len(its))
        t = attempt(name, base, lambda u: f(u, set(got))) if got else None
        return t if t and b.same([t])[0] else base

    cur = step("brackets", text, step_brackets, lambda u: [n for n, l in enumerate(u.body) if any(x[0] == "un" and x[1] == "()" for e in u.exprs(l) for x in T.walk(e))])
    cur = step("casts", cur, step_casts, lambda u: range(len(u.body)))
    cur = step("split", cur, step_split, splits)
    for k in range(4):
        was = cur
        cur = step("fold%d" % k, cur, step_fold, lambda u: [v for _n, _m, v in folds(u)])
        cur = step("casts", cur, step_casts, lambda u: range(len(u.body)))
        if was == cur:
            break
    cnt = lambda u: range(len(pointers(u)))
    every = lambda u: range(len(u.body))
    calls = lambda u: sorted({x[1][-1] for l in u.body for e in u.exprs(l) for x in T.walk(e) if x[0] == "call" and x[1][0] in ("id", "mem")})
    cur = step("results", cur, step_results, calls)
    cur = step("alias", cur, step_alias, aliases)
    cur = step("globals", cur, step_globals, lambda u: sorted(set(re.findall(r"\bg_[0-9a-f]{8}\b", cur))))
    cur = step("arrays", cur, step_arrays, lambda u: list(u.arrays))
    for k in range(4):                                           # (a field that holds an address is seen once its struct is there)
        was = cur
        cur = step("structs%d" % k, cur, step_structs, cnt)
        cur = step("casts2", cur, step_casts, every)
        if was == cur:
            break
    keys = lambda u: sorted({k for l in u.body for e in u.exprs(l) for x in T.walk(e) for k in [key(u, x)] if k})
    cur = step("vectors", cur, step_vectors, keys)
    cur = step("inner", cur, step_inner)
    cur = step("steps", cur, step_steps)
    cur = step("method", cur, step_method)
    cur = step("alias2", cur, step_alias, aliases)
    cur = step("objects", cur, step_objects, lambda u: list(u.arrays))
    cur = step("casts3", cur, step_casts, every)
    for k in range(2):
        cur = step("fold_%d" % k, cur, step_fold, lambda u: [v for _n, _m, v in folds(u)])
    cur = step("fields", cur, step_fields, lambda u: list(addresses(u)))
    cur = step("twins", cur, step_twins)
    cur = step("fields2", cur, step_fields, lambda u: list(addresses(u)))
    cur = step("casts4", cur, step_casts, every)
    cur = step("end", cur, step_end)
    cur = step("decls", cur, step_decls, lambda u: [l[3] for l in u.body if l[1] == "decl" and not l[4]])
    cur = step("names", cur, step_names, lambda u: u.params + [l[3] for l in u.body if l[1] in ("decl", "init")])
    t = strip_pre(cur)
    if t != cur and b.same([t])[0]:
        cur = t
    did["compiles"] = b.n
    return cur, did


def slop(t):
    """(casts, `(char*)` offsets) in a text's function."""
    return len(re.findall(r"\((?:unsigned |signed )?\w+ ?\**\)(?=[\w(*&-])", t)), len(re.findall(r"\(char\*\)", t))


def _one(a):
    va, path, flags, out = a
    text = open(path).read().rstrip("\n")
    try:
        new, did = readable(text, flags, os.path.join(out, va))
    except Exception as ex:                                      # (one function's trouble is not the run's)
        import traceback
        return dict(va=va, error=traceback.format_exc()[-600:])
    with open(os.path.join(out, va + ".cpp"), "w") as f:
        f.write(new + "\n")
    x, y = slop(text), slop(new)
    return dict(va=va, did=did, casts=[x[0], y[0]], offsets=[x[1], y[1]], lines=[text.count("\n") + 1, new.count("\n") + 1])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("one")
    o.add_argument("file"); o.add_argument("--flags", required=True); o.add_argument("--c2", default="15.00"); o.add_argument("--out")
    r = sub.add_parser("run")
    r.add_argument("rundir"); r.add_argument("--status", default="MATCH,DIFF,UNSUPPORTED"); r.add_argument("--jobs", type=int, default=4)
    r.add_argument("--vas"); r.add_argument("--c2", default="15.00")
    a = ap.parse_args()
    import lbench
    os.environ["C2_BUILD"] = lbench.c2_name(a.c2)
    if a.cmd == "one":
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            t, did = readable(open(a.file).read().rstrip("\n"), a.flags, os.path.join(d, "u"))
        print(json.dumps(did), file=sys.stderr)
        if a.out:
            open(a.out, "w").write(t + "\n")
        else:
            print(t)
        return
    out = os.path.join(a.rundir, "readable")
    os.makedirs(out, exist_ok=True)
    want = set(open(a.vas).read().split()) if a.vas else None
    rows = [json.loads(l) for l in open(os.path.join(a.rundir, "results.jsonl"))]
    W = [(x["va"], os.path.join(a.rundir, "src", x["va"] + ".cpp"), x["flags"], out) for x in rows
         if x["status"] in a.status.split(",") and x["c2"] == a.c2 and (want is None or x["va"] in want)]
    W = [w for w in W if os.path.exists(w[1])]
    W.sort(key=lambda w: -os.path.getsize(w[1]))
    import multiprocessing as mp
    tot, k = collections.Counter(), 0
    with mp.get_context("spawn").Pool(a.jobs) as pool, open(os.path.join(out, "results.jsonl"), "w") as f:
        for x in pool.imap_unordered(_one, W, chunksize=1):
            f.write(json.dumps(x) + "\n")
            f.flush()
            k += 1
            if "error" in x or "error" in x.get("did", {}):
                tot["failed"] += 1
                continue
            for q in ("casts", "offsets", "lines"):
                tot[q, 0] += x[q][0]
                tot[q, 1] += x[q][1]
    print("%d functions, %d not done; casts %d -> %d, (char*) offsets %d -> %d, lines %d -> %d" % (
        k, tot["failed"], tot["casts", 0], tot["casts", 1], tot["offsets", 0], tot["offsets", 1], tot["lines", 0], tot["lines", 1]))


if __name__ == "__main__":
    main()
