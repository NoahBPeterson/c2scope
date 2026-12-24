"""ehwrite.py: C++ for a function with exception handling, whatever its shape, from the IL ehlift.py gives.

il2c_lift.py has writers that give the source's own shape for the usual functions (objects with destructors, one try). This
one is for all the others: it keeps what the function does and not how it was written.

  * the frame is one array of bytes (eh_frame; `fr` is the address the IL's slot 0 has in it), because the handlers, the
    destructors' funclets and the filters all work in the function's frame: each is a function that takes `fr`;
  * the state is a variable in the frame, stored where the original stores it;
  * the body is in all the function's try blocks, the innermost first, with the original's own catch clauses. A clause
    whose try block does not hold the state the exception comes from passes it on (`throw;`; not written where all calls
    are in the try block). eh_unwind destroys the objects alive; a handler returns the number of the place where the
    function goes on, and the body starts again there (`goto eh_again`);
  * __try: the same, with one filter function that asks the levels from the inside out, and a __finally for the blocks
    that run when the exception goes past the function."""
import collections, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ehtables
from lift2il import Unsupported

BASE = {"H": "int", "I": "unsigned int", "J": "long", "K": "unsigned long", "D": "char", "E": "unsigned char", "C": "signed char",
        "F": "short", "G": "unsigned short", "M": "float", "N": "double", "O": "long double", "X": "void", "_N": "bool",
        "_J": "__int64", "_K": "unsigned __int64", "_W": "wchar_t"}
CV = {"A": "", "B": "const ", "C": "volatile ", "D": "const volatile "}


def type_name(d, declared):
    """The C++ type of a type descriptor's name (`.H`, `.PAD`, `.?AVexception@std@@`). declared: {(keyword, scopes, name): {type
    descriptors' names}} gets the classes it needs"""
    s = d.lstrip(".")
    if s[:1] in "PQ" and s[1:2] in CV:
        return CV[s[1]] + type_name(s[2:], declared) + "*"
    m = re.match(r"(?:\?A)?(V|U|T|W4)((?:[A-Za-z_]\w*@)+)@$", s)
    if m:
        parts = m[2].rstrip("@").split("@")
        word = {"V": "class", "U": "struct", "T": "union", "W4": "enum"}[m[1]]
        declared.setdefault((word, tuple(parts[:0:-1]), parts[0]), set()).add(d)
        return "::".join([""] + parts[::-1])
    if s in BASE:
        return BASE[s]
    raise Unsupported("EH: a caught type that has no plain name (%s)" % d)


def declare(declared, sizes):
    """stand-ins for the caught classes: the name is what the C runtime compares, the bytes are what is copied"""
    out = []
    for (word, scopes, name), ds in sorted(declared.items()):
        body = "%s %s { };" % (word, name) if word == "enum" else "%s %s { %schar m[%d]; };" % (
            word, name, "public: " if word == "class" else "", max([sizes.get(d) or 1 for d in ds]))
        if word == "enum":
            body = "enum %s { %s_0 };" % (name, name)
        out.append("".join("namespace %s { " % s for s in scopes) + body + " }" * len(scopes))
    return out


def parts(il):
    """(the body's lines, the frame's notes, [(kind, address, notes, lines)])"""
    k = next((k for k, l in enumerate(il) if " OPEHFRAME " in l), None)
    if k is None:
        return il, dict(kind="none", to="-", slot="0"), []
    notes = lambda l: dict(q.split("=", 1) for q in l.split(" ; ", 1)[-1].split() if "=" in q)
    out = []
    for l in il[k + 1:]:
        m = re.match(r"I (\w+) OPEH(CATCH|UNWIND|FILTER|FINALLY|EXCEPT) ", l)
        if m:
            out.append((m[2].lower(), int(m[1], 16), notes(l), []))
        else:
            out[-1][3].append(l)
    return il[:k], notes(il[k]), out


SLOT = re.compile(r"(?<![\w?@$.])_([al])(\d+|-\d+):([0-9a-f]{4})")


def framed(lines, slots):
    """the lines with the frame's slots as memory at `fr`; slots gets every offset"""
    out = []
    for l in lines:
        if l[:2] != "I " or not SLOT.search(l):
            out.append(l)
            continue
        code, _sep, note = l.partition(" ; ")

        def off(m):
            o = int(m[2]) if m[1] == "a" else -int(m[2])
            slots.append(o)
            return o
        if re.search(r"(^| )s0=&", note):
            m = re.match(r"(I \S+) OPASSIGN (\S+ \S+ \| \S+ <- )(\S+)\s*$", code)
            q = m and SLOT.fullmatch(m[3])
            if not q:
                raise Unsupported("EH: a slot's address in another tuple (%s)" % l.split()[1])
            note = " ".join(x for x in note.split() if x != "s0=&")
            code = "%s add %sfr:1004 %d:1004" % (m[1], m[2], off(q))
            if SLOT.search(code):
                a, b = code.split(" <- ")
                code = SLOT.sub(lambda m: "[fr:1004+%d]:%s" % (off(m), m[3]), a) + " <- " + b
        else:
            code = re.sub(r"\[[^\]]*\]", lambda b: SLOT.sub(lambda m: "\0%d,%s\0" % (off(m), m[3]), b[0]), code)
            code = SLOT.sub(lambda m: "[fr:1004+%d]:%s" % (off(m), m[3]), code)
            if "\0" in code:                               # a slot's value as the base of an address: loaded first
                a, made = code.split()[1], {}

                def load(m):
                    made.setdefault(m[0], "t%d" % (9000000 + 100 * len(out) + len(made)))
                    return made[m[0]] + ":" + m[2]
                code = re.sub(r"\0(-?\d+),(\w+)\0", load, code)
                for k, t in made.items():
                    o, ty = k.strip("\0").split(",")
                    out.append("I %s OPASSIGN 0 0 | %s:%s <- [fr:1004+%s]:%s" % (a, t, ty, o, ty))
        out.append(code + (" ; " + note if note else ""))
    return out


X87 = re.compile(r"(?<![\w?@$.\[])(t\d+):([54])004\b")


def wide(lines):
    """A value the code keeps on the x87 stack has not been rounded to a float: its temporary is a double here (the C
    runtime sets the unit to 53 bits), and only a store or an argument rounds it. (`a*a + b*b - c` with floats is another
    number where the terms cancel out: M&B 00409ac0.)"""
    out = []
    for l in lines:
        m = re.match(r"I \S+ (\S+) \S+ \S+ \| ", l)
        if m and m[1] in ("OPARG", "OPCALL", "OPRET", "OPASM", "OPASMBLK"):
            if m[1] == "OPCALL":                             # (its result: st0 as it is)
                a, s, b = l.partition(" <- ")
                l = X87.sub(r"\1:\g<2>008", a) + s + b
        elif m:
            l = X87.sub(r"\1:\g<2>008", l)
        out.append(l)
    return out


LIST = 16                 # how many words of an argument list are copied into the frame array


class Writer:
    def __init__(self, lf, img, va, params, emitter, tidy=lambda t: t):
        """emitter(lines, params, ret): a LiftEmitter that shares its declarations with the others of this unit"""
        self.lf, self.img, self.va, self.params, self.emitter, self.tidy = lf, img, va, params, emitter, tidy
        self.entry = []                            # what else is set at the start: values given in registers
        self.body, self.frame, self.parts = parts(lf.eh_il)
        self.seh = self.frame["kind"] == "seh"
        self.to = [max(-1, int(x)) for x in self.frame["to"].split(",") if x != "-"]
        self.st = "*(volatile int*)(fr + %s)" % self.frame["slot"]
        self.places, self.slots, self.declared, self.sizes = {}, [int(self.frame["slot"])], {}, {}
        self.own = {int(l[2:], 16): None for l in self.body if l[:2] == "L "}
        for _k, a, _n, lines in self.parts:
            for l in lines:
                if l[:2] == "L ":
                    self.own[int(l[2:], 16)] = a

    def place(self, a):
        """the number of a place where a handler goes on"""
        return self.places.setdefault(a, len(self.places) + 1)

    # ---- the code of one part -------------------------------------------------------------------------------------------
    def lines(self, il, who, seen=()):
        """the lines ready for the emitter: slots, states, throws, a handler's end"""
        have, out = {l[2:] for l in il if l[:2] == "L "}, []
        for l in il:
            w = l.split()
            op = w[2] if l[:2] == "I " else ""
            m = re.search(r"s0=L([0-9a-f]+)", l)
            if op == "OPGOTO" and who is not None and m and ("eh=resume" in l or "eh=into" in l) and m[1] not in have:
                a = int(m[1], 16)
                if "eh=into" in l:                         # code of another handler: a copy of it here
                    h = self.own.get(a)
                    more = next((x for k, q, _n, x in self.parts if q == h and k == "catch"), None)
                    if more is None and out and " noreturn=1" in out[-1]:
                        continue                           # (nothing goes on there: the call before it does not come back)
                    if more is None or h in seen:
                        raise Unsupported("EH: a handler that goes on in code of no handler (%s)" % w[1])
                    out.append(l)
                    out += self.lines(more, who, tuple(seen) + (h, who))
                    have |= {q[2:] for q in out if q[:2] == "L "}
                    continue
                l = "I %s OPRET 0 0 |  <- %d:1004" % (w[1], self.place(a))
            elif op == "OPEHSTATE":
                v = l.split(" <- ", 1)[1].split(" ; ")[0].strip()
                if "byte=1" in l and re.match(r"-?\d+:", v):
                    x = int(v.split(":")[0]) & 0xFF
                    v = "%d:1004" % (x - 256 if x > 127 else x)
                elif "byte=1" in l:
                    raise Unsupported("EH: a state from a byte variable (%s)" % w[1])
                l = "I %s OPASSIGN 0 0 | [fr:1004+%s]:1004 <- %s" % (w[1], self.frame["slot"], v)
            elif op in ("OPEHRESUME",) or op == "OPNONE":
                continue
            out.append(l)
        return wide(framed(out, self.slots))

    def text(self, il, who, ret, params=()):
        """(declarations, statements) of a part"""
        em = self.emitter(self.lines(il, who), list(params), ret)
        t = self.tidy(em.body().replace("/*nested*/", "")).split("\n")[1:-1]
        k = 0
        while k < len(t) and re.match(r"^    [\w ]+\*? \w+;$", t[k]) and not re.match(r"^    (return|goto|break|throw)\b", t[k]):
            k += 1
        t = [self.throws(l) for l in t]
        return [l for l in t[:k] if not re.match(r"^    int fr;$", l)], t[k:]

    def throws(self, l):
        """a rethrow is a call of _CxxThrowException(0, 0)"""
        m = re.match(r"^(\s*)FUN_([0-9a-f]{8})\(\(unsigned int\)\((?:\(int\))?0\), \(unsigned int\)\((?:\(int\))?0\)\);$", l) or re.match(
            r"^(\s*)FUN_([0-9a-f]{8})\(\(int\)0, \(int\)0\);$", l)
        return m[1] + "throw;" if m and self.lf.throws(int(m[2], 16)) else l

    # ---- C++ ------------------------------------------------------------------------------------------------------------
    def unwinders(self, kind):
        """[text] of eh_unwind and the funclets it calls; `to`: the state to stop at"""
        out, cases = [], []
        for k, a, n, il in self.parts:
            if k != kind:
                continue
            if kind == "finally":
                il = [re.sub(r" OPCALL 0 0 \| (\S+) <- \?FUN_([0-9a-f]{8})@@.*", lambda m: " OPASSIGN 0 0 | %s <- 1:1004" % m[1] if
                             ehtables.abnormal(self.img, int(m[2], 16)) else m[0], l) for l in il]
            d, s = self.text(il, a, "void")
            out += ["static void eh_%s_%08x(int fr)" % ("destroy" if kind == "unwind" else "finally", a), "{"] + d + s + ["}"]
            for q in n["state" if kind == "unwind" else "level"].split(","):
                cases.append("        case %s: eh_%s_%08x(fr); break;" % (q, "destroy" if kind == "unwind" else "finally", a))
        if not cases:
            return [], False
        return out + ["static void eh_unwind(int fr, int to)", "{", "    static const int up[] = { %s };" % ", ".join(map(str, self.to)),
                      "    while (%s != to && %s >= 0) {" % (self.st, self.st), "        int s = %s;" % self.st, "        %s = up[s];" % self.st,
                      "        switch (s) {"] + cases + ["        }", "    }", "}"], True

    def structured(self, il, who, ret, params, entries):
        """the code with jumps to `entries` in front, so that their labels stay"""
        first = next((l.split()[1] for l in il if l[:2] == "I "), "0")
        pre = []
        for a, n in sorted(entries, key=lambda x: x[1]):
            pre += ["I %s OPCMP 0 0 | t%d:9000 <- eh_to:1004 %d:1004" % (first, 9900000 + n, n),
                    "I %s OPBRANCH 0 0 |  <- s0:0 t%d:9000 -> ; cc=e s0=L%x" % (first, 9900000 + n, a)]
        d, s = self.text(pre + il, who, ret, params)
        return [l for l in d if l != "    int eh_to;"], s

    def throw_states(self, il, start, back):
        """the states the code can make a call in; None among them: not known. start: at its entry; back: {address: state}
        where a handler goes on"""
        L = [l.split() for l in il]
        at = {w[1]: k for k, w in enumerate(L) if w[0] == "L"}
        out, seen, todo = set(), set(), [(0, start)] + [(at["%x" % a], s) for a, s in back if "%x" % a in at]
        while todo:
            k, s = todo.pop()
            while k < len(L) and (k, s) not in seen:
                seen.add((k, s))
                op = L[k][2] if L[k][0] == "I" else ""
                if op == "OPEHSTATE":
                    v = re.match(r"-?\d+(?=:)", L[k][L[k].index("<-") + 1])
                    s = int(v[0]) if v else None
                    s = s - 256 if s is not None and s > 127 and "byte=1" in L[k] else s
                elif op == "OPCALL" and "?__lift_" not in il[k]:
                    out.add(s)
                elif op in ("OPGOTO", "OPBRANCH", "OPSWITCH"):
                    todo += [(at[t], s) for t in re.findall(r"[=:]L([0-9a-f]+)", il[k]) if t in at]
                    if op != "OPBRANCH":
                        break
                elif op == "OPRET":
                    break
                k += 1
        return out

    def cxx(self, sig, ret):
        tries = collections.OrderedDict()
        for k, a, n, il in self.parts:
            if k == "catch":
                tries.setdefault(int(n["try"]), dict(low=int(n["low"]), high=int(n["high"]), chigh=int(n["chigh"]), catches=[]))["catches"].append((a, n, il))
        unwind, objects = self.unwinders("unwind")

        def region(t):
            """the innermost try block whose handlers hold try block t; None: it is in the body"""
            up = [(u["chigh"] - u["high"], k) for k, u in tries.items() if u["high"] < t["low"] and t["chigh"] <= u["chigh"]]
            return min(up)[1] if up else None
        inside = collections.defaultdict(list)
        for k in sorted(tries):
            inside[region(tries[k])].append(k)
        back = []
        for t in tries.values():
            for _a, _n, il in t["catches"]:
                for m in filter(None, (re.search(r"s0=L([0-9a-f]+) eh=resume", l) for l in il)):
                    self.place(int(m[1], 16))
                    back.append((int(m[1], 16), t["high"] + 1))
        for a in self.places:
            if a not in self.own:
                raise Unsupported("EH: a handler goes on at %x, which is not lifted" % a)
        entries = lambda who: [(a, n) for a, n in self.places.items() if self.own[a] == who]

        def clauses(k, code, start, others):
            """the catch clauses of try block k, around `code`, which starts in state `start`; others: the try blocks beside it"""
            t, out = tries[k], []
            inner = lambda s: s is not None and t["low"] <= s <= t["high"]
            calls = self.throw_states(code, start, back)
            for q in others:
                if not inner(tries[q]["low"]):
                    calls |= {-9 for _a, _n, il in tries[q]["catches"] if any(" OPCALL " in l for l in il)} if q < k else set()
            other = any(not inner(s) for s in calls)       # an exception can come from outside this try block: passed on
            for a, n, _il in t["catches"]:
                adj, ty, c = int(n["adj"], 16), n["type"], []
                decl, obj, ref = "...", "(fr + %s)" % n.get("obj"), adj & 8
                klass = ty.startswith(".?A")
                if ty != "...":
                    if "obj" in n and not ref:
                        self.sizes[ty] = ehtables.type_size(self.img, ty)
                    decl = ("const " if adj & 1 else "") + ("volatile " if adj & 2 else "") + type_name(ty, self.declared)
                pass_on = ["    if (%s < %d || %s > %d) throw;" % (self.st, t["low"], self.st, t["high"])] if other else []
                run = (["    eh_unwind(fr, %d);" % t["low"]] if objects else []) + ["    %s = %d;" % (self.st, t["high"] + 1),
                                                                                "    eh_to = eh_catch_%08x(fr);" % a]
                if "obj" in n:
                    self.slots.append(int(n["obj"]))
                    self.slots.append(int(n["obj"]) + (self.sizes.get(ty) or 4))
                if "obj" not in n:
                    c = ["} catch (%s) {" % (decl + "&" * (ty != "...")) if klass else "} catch (%s) {" % decl] + pass_on + run
                elif ref:
                    c = ["} catch (%s& e) {" % decl] + pass_on + ["    *(int*)%s = (int)&e;" % obj] + run
                elif not klass:
                    c = ["} catch (%s e) {" % decl] + pass_on + ["    *(%s*)%s = e;" % (decl, obj)] + run
                else:                                      # (a class by value: its copy is made for this handler alone)
                    c = ["    memcpy((void*)%s, (const void*)&e, sizeof(e));" % obj] + run
                    if pass_on:
                        c = ["} catch (%s&) {" % decl] + pass_on + ["    try { throw; } catch (%s e) {" % decl] + ["    " + l for l in c] + ["    }"]
                    else:
                        c = ["} catch (%s e) {" % decl] + c
                out += c
            return out + ["}"]

        def nest(stmts, ks, code, start):
            for k in ks:
                stmts = ["try {"] + ["    " + l for l in stmts] + clauses(k, code, start, [q for q in ks if q != k])
            return stmts
        funcs, protos = [], []
        for k in tries:
            for a, n, il in tries[k]["catches"]:
                mine = inside.get(k, [])
                d, s = self.structured(il, a, "int", (), entries(a) if mine else [])
                protos.append("static int eh_catch_%08x(int fr);" % a)
                funcs += ["static int eh_catch_%08x(int fr)" % a, "{"] + d
                if mine:
                    own = [n_ for _a, n_ in entries(a)]
                    funcs += ["    int eh_to = 0;", "eh_again:"] + ["    " + l for l in nest([l[4:] for l in s], mine, il, tries[k]["high"] + 1)]
                    funcs += ["    if (%s) goto eh_again;" % " || ".join("eh_to == %d" % q for q in own)] if own else []
                    funcs += ["    return eh_to;", "}"]
                else:
                    funcs += s + ["    return 0;", "}"]
        top = inside.get(None, [])
        d, s = self.structured(self.body, None, ret, self.params, entries(None))
        if self.frame["kind"] == "none":
            return [], sig, d, s
        s = nest([l[4:] if l[:4] == "    " else l for l in s], top, self.body, -1)
        if objects:
            s = ["try {"] + ["    " + l for l in s] + ["} catch (...) {", "    eh_unwind(fr, -1);", "    throw;", "}"]
        b = ["    int eh_to = 0;"] * bool(top) + ["    %s = -1;" % self.st] + ["eh_again:"] * bool(top) + ["    " + l for l in s]
        b += ["    goto eh_again;"] * bool(top)
        return ["#include <string.h>"] * ("memcpy(" in "\n".join(b + funcs)) + declare(self.declared, self.sizes) + protos + unwind + funcs, sig, d, b

    def sehs(self, sig, ret):
        fin, objects = self.unwinders("finally")
        cases, out = [], []
        for k, a, n, il in self.parts:
            if k == "filter":
                d, s = self.text(il, a, "int")
                out += ["static int eh_filter_%08x(int fr)" % a, "{"] + d + s + ["}"]
                cases += ["        case %s: r = eh_filter_%08x(fr); break;" % (q, a) for q in n["level"].split(",")]
        excepts = [(a, int(n["level"])) for k, a, n, _il in self.parts if k == "except"]
        for a, _lv in excepts:
            if self.own.get(a, 0) is not None:
                raise Unsupported("EH: an __except block that is not in the body (%x)" % a)
        if excepts:
            self.slots.append(int(self.frame["info"]))
            out += ["static int eh_filter(int fr, void* info, int* level)", "{", "    static const int up[] = { %s };" % ", ".join(map(str, self.to)),
                    "    int s, r;", "    *(int*)(fr + %s) = (int)info;" % self.frame["info"], "    for (s = %s; s >= 0; s = up[s]) {" % self.st,
                    "        r = 0;", "        switch (s) {"] + cases + ["        }", "        *level = s;", "        if (r) return r > 0 ? 1 : -1;", "    }",
                                                                          "    return 0;", "}"]
        d, s = self.structured(self.body, None, ret, self.params, [(a, lv + 1) for a, lv in excepts])
        b = ["    int eh_to = 0;"] * bool(excepts) + ["    %s = -1;" % self.st]
        if objects:                                # (a return inside __try .. __finally calls __local_unwind2; the original's code
            v = ret != "void"                      # runs its __finally blocks itself on the way there)
            b += ["    %s eh_ret;" % ret] * v + ["    int eh_done = 0;"] * bool(excepts)
            s = [re.sub(r"\breturn\b([^;]*);", lambda m: "{ %s%s__leave; }" % (
                "eh_ret =%s; " % (m[1] or " 0") if v else "", "eh_done = 1; " if excepts else ""), l) for l in s]
        core = ["    " + l for l in s]
        if excepts:
            core = ["eh_again:", "    __try {"] + core + ["    } __except (eh_filter(fr, _exception_info(), &eh_to)) { }"]
            core += ["    if (eh_done) __leave;"] * objects
            core += ["    eh_unwind(fr, eh_to);"] * objects
            core += ["    switch (eh_to) {"] + ["    case %d: %s = %d; break;" % (lv, self.st, self.to[lv]) for _a, lv in excepts] + ["    }", "    eh_to++;", "    goto eh_again;"]
        if objects:
            if not excepts:
                core = [l[4:] for l in core]
            core = ["    __try {"] + ["    " + l if not l.startswith("eh_again") else l for l in core] + ["    } __finally {", "        eh_unwind(fr, -1);", "    }"]
        if ret != "void":
            core.append("    return %s;" % ("eh_ret" if objects else "0"))
        return (["#include <excpt.h>"] if excepts else []) + fin + out, sig, d, b + core

    def write(self, sig, ret, types):
        """types: the parameters' C types -> (declarations before the function, the function's text)"""
        head, sig, d, b = (self.sehs if self.seh else self.cxx)(sig, ret)
        # (the whole frame: a local reached from another one's address has no slot of its own here: M&B 0054675e)
        deep = [e for e, _b in getattr(self.lf, "at", {}).values() if isinstance(e, int) and -0x100000 < e < 0]
        low = -min(self.slots + deep + [0]) + 16
        low += -low % 16
        high = max([o + 16 for o in self.slots] + [8 + 4 * len(self.params) + 16])
        # (aligned only for vectors: cl 13.10 loses the frame register of an aligned function that ends in a tail call)
        big = any("__m128" in l for l in d + b)
        # an address of the last parameter, or of what is behind it: a list of arguments (`...`), whose words come along
        more, last = [], self.params[-1] if self.params else None
        if last and not self.lf.ret_pop and re.fullmatch(r"a\d+", last) and any(
                int(m[1]) >= int(last[1:]) for l in self.lf.eh_il if "s0=&" in l for m in re.finditer(r"\b_a(\d+):", l)):
            top = int(last[1:]) + 4
            high = max(high, top + 4 * LIST + 16)
            more = ["    for (int eh_k = 0; eh_k < %d; ++eh_k) ((int*)(fr + %d))[eh_k] = ((volatile int*)&%s)[eh_k + 1];" % (LIST, top, last)]
        t = ["    %schar eh_frame[%d];" % ("__declspec(align(16)) " if big else "", low + high), "    int fr = (int)eh_frame + %d;" % low] + d
        k = next((k for k, l in enumerate(b) if not re.match(r"^    int \w+ = ", l)), 0)
        homes = ["    *(%s*)(fr + %s) = %s;" % (types[p], p[1:], p) for p in self.params] + more + self.entry
        return head, sig + "{\n" + "\n".join(t + b[:k] + homes + b[k:]) + "\n}\n"
