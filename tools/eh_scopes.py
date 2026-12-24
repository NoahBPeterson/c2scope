"""EH states written as C++ scopes: what eh_unit's fixed shapes (il2c_lift.py) do not cover.  Doc: docs/c2/lift2il.md,
"EH scopes".

A function with a C++ EH frame comes out of the emitter as plain statements with `__EH(n);` at each state store. Every
state names what its unwind funclet destroys. Here a state on a frame object becomes a stand-in class whose members
are the object's slots: the code before the state's store that fills those slots is its inline constructor, the code
after the store that leaves the state is its inline destructor, and the statements between are the object's scope. A
state on a `delete` becomes a `new` expression whose constructor is the code under the null test. The stores then come
back from cl's own state numbering. What the original's classes were called, or where their inline code really began,
is not recovered: only code, order and scope.

    scopes(lf, em, va, params, typed, head, body) -> the C++ unit (raises Unsupported)
"""
import os
import textre as re

TOK = re.compile(r"\bt\d+\b")
DECL = re.compile(r"^    ((?:unsigned |signed )?(?:int|char|short|float|double|bool|__int64|__m128[id]?|__m64)\*?) "
                  r"(t\d+|v_l\d+)((?:\[\d+\])?);$")
WIDTH = {"char": 1, "bool": 1, "short": 2, "int": 4, "float": 4, "double": 8, "__int64": 8, "__m128": 16, "__m128i": 16, "__m128d": 16, "__m64": 8}
MARK = re.compile(r"^\s*__EH\((-?\d+)\);$")
PRIM = re.compile(r"^\s*__(EN|LV)\((-?\d+)\);$")
MAX_BACK = 24                    # how many statements before a state's store may belong to the object's constructor


class Fail(Exception):
    pass


def ind(l):
    return len(l) - len(l.lstrip(" "))


def units(lines):
    """Statements of one block: each a list of raw lines, the nested ones under the line that opens them."""
    if not lines:
        return []
    at = [len(l) - len(l.lstrip(" ")) for l in lines]
    d = min(at)
    out = []
    for i, l in zip(at, lines):
        if out and (i > d or l.strip().startswith("}")):
            out[-1].append(l)
        else:
            out.append([l])
    return out


def segments(u):
    """A compound statement's own lines and its nested blocks, in order: [("line", l) | ("block", lines)]."""
    d, out = ind(u[0]), []
    if len(u) == 1:
        return [("line", u[0])]
    for l in u:
        if len(l) - len(l.lstrip(" ")) == d:
            out.append(("line", l))
        elif out and out[-1][0] == "block":
            out[-1][1].append(l)
        else:
            out.append(("block", [l]))
    return out


def flat(us):
    return [l for u in us for l in u]


def shift(lines, n):
    return [" " * n + l if l.strip() else l for l in lines]


def ends(u):
    """Does the statement leave its block (return / goto / break / continue / throw)?"""
    return bool(re.match(r"^\s*(return\b|goto |break;|continue;|throw\b)", u[0]))


def has_ctl(lines):
    return any(re.match(r"^\s*(return\b|goto |break;|continue;|throw\b|\w+:;?$|case .*:|default:)", l) for l in lines)


class Scopes:
    _of = _text = _defs = None

    def __init__(self, lf, em, va, params, typed, head, body, helpers, force_guard=False):
        self.force_guard = force_guard
        self.lf, self.em, self.va, self.params, self.typed = lf, em, va, list(params), list(typed)
        self.head, self.h = head, helpers
        self.states = lf.eh["states"]
        lines = body.split("\n")
        lines = [l for l in lines if l.strip()]
        if lines[0] != "{" or lines[-1] != "}":
            raise Fail("EH: body text")
        lines = lines[1:-1]
        self.decls = [l for l in lines if DECL.match(l)]
        self.lines = [l for l in lines if not DECL.match(l)]
        self.dtype = {DECL.match(l).group(2): DECL.match(l).group(1) for l in self.decls}
        self.ddim = {DECL.match(l).group(2): DECL.match(l).group(3) for l in self.decls}
        self.classes = []
        self.byval, self.foreign, self.nothrow, self.uses_release = {}, set(), set(), False
        self.guards, self.cur, self.dlocal = [], None, set()

    def parent(self, s):
        return self.states[s]["to"] if 0 <= s < len(self.states) else -2

    def chain(self, s):
        out = [s]
        while s >= 0:
            s = self.parent(s)
            if s in out or len(out) > 200:
                raise Fail("EH: unwind map is not a tree")
            out.append(s)
        return out

    def path(self, a, b):
        """(states left, innermost first; states entered, outermost first) from state a to b."""
        ca, cb = self.chain(a), self.chain(b)
        common = next(x for x in ca if x in cb)
        return ca[:ca.index(common)], cb[:cb.index(common)][::-1]

    # ---- 1. state stores to enter / leave marks
    def prims(self, lines, cur):
        """(lines with __EN / __LV in place of __EH, state at the end, or None when the block's end is not reached)."""
        out, done = [], False
        pad = " " * ind(lines[0]) if lines else ""
        entry = cur
        for u in units(lines):
            m = MARK.match(u[0])
            if m:
                n = int(m.group(1))
                if n >= len(self.states) or n < -1:
                    raise Fail("EH: state %d of %d" % (n, len(self.states)))
                lv, en = self.path(cur, n)
                out += [pad + "__LV(%d);" % s for s in lv] + [pad + "__EN(%d);" % s for s in en]
                cur = n
                continue
            if re.match(r"^\s*\w+:;?$", u[0]):
                done = False                                   # a label: reached by a jump
            segs = segments(u)
            if len(segs) == 1:
                out += u
                done = done or ends(u)
                continue
            outs = []
            for k, (kind, x) in enumerate(segs):
                if kind == "line":
                    out.append(x)
                    continue
                inner, end = self.prims(x, cur)
                out += inner
                outs.append(end)
            live = {e for e in outs if e is not None and e != cur}
            if live:
                raise Fail("EH: a state change inside a branch")
            if outs and len(outs) >= 2 and all(e is None for e in outs) and "else" in " ".join(
                    x for k_, x in segs if k_ == "line"):
                done = True
        if done:
            return out, None
        if cur != entry and cur in self.below(entry):          # the store that leaves was dropped (nothing after it
            lv, _en = self.path(cur, entry)                    # can throw): the scopes end with the block
            out += [pad + "__LV(%d);" % s for s in lv]
            cur = entry
        return out, cur

    def below(self, s):
        return {x for x in range(len(self.states)) if s in self.chain(x)}

    # ---- temporaries
    def text(self):
        if self._of is not self.lines:             # (self.lines is replaced, never changed)
            self._of, self._text, self._defs = self.lines, "\n".join(self.lines), None
        return self._text

    def defs_of(self, t):
        """What t is set to, each time."""
        tx = self.text()
        if self._defs is None:
            self._defs = {}
            for v, e in re.findall(r"(?m)^\s+(\w+) = (.*);$", tx):
                self._defs.setdefault(v, []).append(e)
        return list(self._defs.get(t, ()))

    def zero(self, e):
        """Is this expression the constant 0 (a zeroed register)?"""
        e = e.strip()
        if re.fullmatch(r"(?:\(int\))?\(?(?:\(int\))?\(?0\)?\)?", e):
            return True
        m = re.fullmatch(r"\(?(t\d+)\)?", e)
        if m:
            ds = self.defs_of(m.group(1))
            return bool(ds) and all(self.zero(re.sub(r"^\(int\)\((.*)\)$", r"\1", d)) for d in ds)
        return False

    def const_temps(self):
        """Temporaries that are one constant, one global's or one frame slot's address: written out."""
        for _ in range(4):
            changed = False
            tx = self.text()
            for m in list(re.finditer(r"(?m)^\s+(t\d+) = (\((?:int|unsigned short|unsigned char)\)\(\(int\)(?:-?\d+|"
                                      r"\(-?\d+\)|g_[0-9a-f]{8}%s)\));$" % (
                                          "" if self.force_guard else r"|&v_l\d+"), tx)):
                t = m.group(1)
                if len(set(self.defs_of(t))) != 1 or re.search(r"&\(?%s\b" % t, self.text()):
                    continue
                self.lines = [re.sub(r"\b%s\b" % t, lambda _m: m.group(2), l) for l in self.lines
                              if not re.match(r"^\s+%s = " % t, l)]
                changed = True
            if not changed:
                return

    # ---- an object's slots
    def extent(self, name):
        dim = self.ddim.get(name, "")
        w = WIDTH.get(self.dtype.get(name, "int").split()[-1].rstrip("*"), 4)
        return w * (int(dim[1:-1]) if dim else 1)

    def slots(self, s, near):
        """The declared slots of state s's object: from its offset up, contiguous, to the last one the code around
        its scope (near) writes."""
        off = self.states[s]["off"]
        first = "v_l%d" % -off
        others = {x["off"] for x in self.states if x["kind"] == "local" and x["off"] > off}
        if first not in self.dtype:
            self.dtype[first], self.ddim[first] = "int", ""
            self.decls.append("    int %s;" % first)
        run, at = [first], off + self.extent(first)
        while True:
            nx = next((n for n in self.dtype if n.startswith("v_l") and
                       at <= -int(n[3:]) < at + 4 and -int(n[3:]) not in others and
                       -int(n[3:]) % 4 in (0, at % 4)), None)
            if nx is None or nx in run:
                break
            run.append(nx)
            at = -int(nx[3:]) + self.extent(nx)
        last = 0
        for k, n in enumerate(run):
            if any(re.search(r"(?:\b%s = |\(&?%s\b[^=;]*\)? = |&%s\b)" % (n, n, n), l) for l in near):
                last = k
        run = run[:last + 1]
        hi = self.reach(s)                                     # what its destructor reaches is the object's too
        more = [n for n in self.dtype if n.startswith("v_l") and off < -int(n[3:]) < hi and n not in run and
                all(not off < o <= -int(n[3:]) for o in others)]
        return sorted(set(run + more), key=lambda n: -int(n[3:]))

    def reach(self, s):
        """The frame offset just past state s's object, as its destructor's code shows it (dtor_info.py)."""
        st = self.states[s]
        if st["kind"] != "local" or not st.get("dtor") or getattr(self.em, "img", None) is None:
            return st["off"]
        import dtor_info
        try:
            n = dtor_info.extent(self.em.img, st["dtor"], cache=self.__dict__.setdefault("_reach", {}))[0]
        except Exception:
            return st["off"]
        top = min([x["off"] for x in self.states if x["kind"] == "local" and x["off"] > st["off"]] +
                  [self.lf.eh["node"]])
        return min(st["off"] + st.get("add", 0) + (n + 3) // 4 * 4, max(top, st["off"]))

    def cls_members(self, sl, s=None):
        """Member declarations at the slots' own distances (a gap is padded)."""
        out, at = [], -int(sl[0][3:])
        for n in sl:
            o = -int(n[3:])
            if o - at >= 4:
                out.append("int p%d[%d];" % (-at, (o - at) // 4))
            out.append("%s %s%s;" % (self.dtype[n], n, self.ddim[n]))
            at = o + self.extent(n)
        # up to the next thing in the frame: the object's own room (cl packs the frame)
        top = min([o for o in list(self.lf.frame_offsets()) + [-int(x[3:]) for x in self.dtype if x.startswith("v_l")] +
                   [self.lf.eh["node"]] if o >= at], default=at)
        if int(sl[0][3:]) >= 4000:                             # (in an argument's home, arg_slots: no frame room)
            top = at
        if s is not None:
            top = max(top, self.reach(s))
        if top - at >= 4:
            out.append("int pz[%d];" % ((top - at) // 4))
        return " ".join(out)

    # ---- 2. scopes, innermost first
    def find(self, lines, path=()):
        """Every block of the function as (path, lines)."""
        yield path, lines
        n = 0
        for u in units(lines):
            for kind, x in segments(u):
                if kind == "block":
                    for r in self.find(x, path + (n,)):
                        yield r
                    n += 1

    def replace_block(self, lines, path, new):
        if not path:
            return new
        out, n = [], 0
        for u in units(lines):
            for kind, x in segments(u):
                if kind == "block":
                    out += self.replace_block(x, path[1:], new) if n == path[0] else x
                    n += 1
                else:
                    out.append(x)
        return out

    def step(self):
        """Rewrite one innermost scope; False when none is left."""
        best = None
        for path, lines in self.find(self.lines):
            us = units(lines)
            en = [k for k, u in enumerate(us) if PRIM.match(u[0]) and PRIM.match(u[0]).group(1) == "EN"]
            if en and (best is None or len(path) > len(best[0])):
                best = (path, lines, us, en[-1])
        if best is None:
            return False
        path, lines, us, k = best
        s = int(PRIM.match(us[k][0]).group(2))
        kind = self.states[s]["kind"]
        self.cur = s
        end = next((q for q in range(k + 1, len(us)) if us[q][0].strip() == "__LV(%d);" % s), None)
        try:
            if self.force_guard:
                raise Fail("guards only")
            keep = (list(self.classes), dict(self.byval), set(self.nothrow), list(self.pending), list(self.decls))
            if kind in ("delete", "pdelete"):
                new = self.new_expr(us, k, end, s)
            elif kind == "local":
                new = self.scope(us, k, end, s)
            else:
                raise Fail("EH: a state on a %s in a scope" % kind)
            if any(c.startswith("struct %s " % x.split()[1]) for c in keep[0] for x in self.classes[len(keep[0]):]):
                raise Fail("EH: one object's two scopes")
            if kind == "local":                                # the object named where it is out of scope
                lines = flat(new)
                at = next((q for q, l in enumerate(lines) if re.match(r"^\s+G\d+_\w+ o%d\b" % s, l)), None)
                if at is not None:
                    d = ind(lines[at])
                    to = next((q for q in range(at + 1, len(lines)) if ind(lines[q]) < d and lines[q].strip()), len(lines))
                    out = lines[:at] + lines[to:] + self.replace_block(self.lines, path, [])
                    if any(re.search(r"\bo%d\." % s, l) for l in out) or any(
                            re.search(r"\b%s\b" % t, l) and r.startswith(("o%d." % s, "(int)(&o%d." % s))
                            for t, r in self.pending for l in out if not re.match(r"^\s+%s = " % t, l)):
                        raise Fail("EH: an object read out of its scope")
        except Fail:
            if self.force_guard:
                keep = (self.classes, self.byval, self.nothrow, self.pending, self.decls)
            self.classes, self.byval, self.nothrow, self.pending, self.decls = keep
            new = self.guard(us, k, end, s)
        self.lines = self.replace_block(self.lines, path, flat(new))
        return True

    def guard(self, us, k, end, s):
        """A state whose object cannot be told from the code around it: a stand-in object with nothing in it, whose
        destructor makes one call that never runs (inlined, it leaves nothing behind but the state). What the
        original's destructor does stays where it is, after the scope."""
        self.uses_release = True
        obj, pad = "e%d_%d" % (s, len(self.guards)), " " * ind(us[k][0])
        this = self.states[s]["kind"] == "slot" and not self.guards and (
            any(re.search(r"\bself\b", x) for x in self.typed) or os.environ.get("L2C_EHTHIS", "1") == "1" and any(
                v.split(":")[0] == "_this" or v.split(":")[0] in self.em.this_alias
                for v in getattr(self.lf, "eh_slot_vals", {}).get(self.states[s].get("off"), [])))
        self.guards.append(s)
        decl = "il2c_Et %s((int)(self));" % obj if this else "il2c_E %s;" % obj
        drop = lambda ls: [l for l in ls if l.strip() != "__LV(%d);" % s]
        if end is None:
            return us[:k] + [[pad + decl]] + [drop(u) for u in us[k + 1:] if drop(u)]
        inner, post = flat(us[k + 1:end]), us[end + 1:]
        if not post or (all(ends(u) for u in post)):
            return us[:k] + [[pad + decl]] + [[l] for l in drop(inner)] + post
        return us[:k] + [[pad + "{"]] + [[l] for l in shift([pad + decl] + drop(inner), 4)] + [[pad + "}"]] + post

    # ---- what a destructor or constructor may read
    def resolve(self, t, sl, depth=0, seen=()):
        """t's value as an expression of the object's slots, constants and globals, or None."""
        if depth > 8 or t in seen:
            return None
        tx = self.text()
        for n in sl if ") = (int)(%s);" % t in tx or " = (int)(%s);" % t in tx else ():
            if re.search(r"(?m)^\s+(?:%s|\(\*\(int\*\)&%s\[0\]\)) = \(int\)\(%s\);$" % (n, n, t), tx):
                return n if not self.ddim[n] else "(*(int*)&%s[0])" % n
            m = re.search(r"(?m)^\s+(\(\*\(int\*\)&%s\[\d+\]\)) = \(int\)\(%s\);$" % (n, t), tx)
            if m:
                return m.group(1)
        ds = set(self.defs_of(t))
        if len(ds) != 1:
            # several definitions, one of them a load of the slot (a reload after a call): the slot
            for d in sorted(ds):
                for n in sl:
                    if d in ("(int)(%s)" % n, "(int)((*(int*)&%s[0]))" % n):
                        return n if not self.ddim[n] else "(*(int*)&%s[0])" % n
            return None
        d = ds.pop()
        if not self.h["pure"](d):
            return None
        return self.expr(d, sl, depth + 1, seen + (t,), set())

    def expr(self, e, sl, depth, seen, own):
        """e with its temporaries resolved (own: temporaries defined where it goes), or None."""
        if re.search(r"\b(?:a\d+|self)\b", e):
            return None
        bad = [x for x in re.findall(r"\bv_l\d+\b", e) if x not in sl and x not in self.dlocal]
        if bad:
            self.foreign.update(bad)
            return None
        for t in sorted(set(TOK.findall(e))):
            if t in own:
                continue
            if self.zero(t) or t in self.zeros:                # (0 in a register shared with the slots' own zeros)
                e = re.sub(r"\b%s\b" % t, "(int)(0)", e)
                continue
            r = self.resolve(t, sl, depth, seen)
            if r is None:
                return None
            e = re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % r, e)
        return e

    def touches(self, u, sl, extra=()):
        return any(re.search(r"(?<!\.)\b%s\b" % re.escape(x), l) for l in u for x in list(sl) + list(extra))

    def own_slots(self, us, sl):
        """Frame slots only these statements (and the pure loads around them) use: the destructor's own locals."""
        tx = "\n".join(flat(us[:12]))
        whole = self.text()
        occ = lambda n, s: len(re.findall(r"(?<!\.)\b%s\b" % n, s))
        taken = {"v_l%d" % -x["off"] for x in self.states if x.get("off") is not None and x["off"] < 0}
        return {n for n in set(re.findall(r"(?<!\.)\bv_l\d+\b", tx)) if n not in sl and n not in taken and
                occ(n, tx) == occ(n, whole)}

    def take_dtor(self, us, sl):
        """(how many leading statements of us are the object's destructor, their lines as a member's body)."""
        own, out, n, last_ok, res = set(), [], 0, 0, []
        self.dlocal, self.zeros = self.own_slots(us, sl), self.zeros_at(us)
        al = [t for t in sorted(set(TOK.findall("\n".join(flat(us[:12]))))) if
              (self.resolve(t, sl) or "") and re.search(r"\bv_l\d+", self.resolve(t, sl) or "")]
        for u in us:
            if PRIM.match(u[0]) or ends(u) or re.match(r"^\s*\w+:;?$", u[0]):
                break
            if any(re.match(r"^\s*(return\b|\w+:;?$)", l) or re.search(r"\bgoto ", l) or PRIM.match(l) for l in u):
                break
            if not self.own_call(u):
                break
            hit = self.touches(u, sl, al) or any(t in own for t in TOK.findall("\n".join(u)))
            lhs = [m.group(1) for l in u for m in [re.match(r"^\s+(t\d+) = ", l)] if m]
            if not hit and not (len(u) == 1 and lhs and self.h["pure"](u[0].split("=", 1)[1].rstrip(";"))):
                break
            own2 = own | set(lhs)
            lines = []
            for l in u:
                m = re.match(r"^(\s+t\d+ = )(.*)$", l)
                e = self.expr(m.group(2) if m else l, sl, 0, (), own2)
                if e is None:
                    lines = None
                    break
                lines.append((m.group(1) if m else "") + e)
            if lines is None:
                break
            own = own2
            out += lines
            n += 1
            if hit:
                last_ok, res = n, list(out)
        return last_ok, res

    def zeros_at(self, us):
        """The temporaries with other values elsewhere that are 0 where us starts: `t = 0;` is the last statement before it
        that sets them, in the same block or one around it (a zero register cl made again for the destructor's tests)."""
        first = "\n".join(flat(us[:1]))
        tx = self.text()
        if not first or tx.count(first) != 1:
            return set()
        before = tx[:tx.index(first)].split("\n")[:-1]

        def last(ls, t):
            """t after these lines: True it is 0, False something else (or not known), None they do not set it"""
            k = len(ls) - 1
            while k >= 0:
                l = ls[k]
                m = re.match(r"^\s+%s = (.*);$" % t, l)
                if m:
                    return self.zero(re.sub(r"^\(int\)\((.*)\)$", r"\1", m.group(1)))
                if re.search(r"(?<!\w)%s = |&%s\b" % (t, t), l) or re.match(r"^\s*\w+:;?$", l):
                    return False
                if l.strip().startswith("}"):                  # a block: what it leaves, and what comes before it
                    q = next((q for q in range(k - 1, -1, -1) if ls[q].strip() and ind(ls[q]) == ind(l)), None)
                    if q is None:
                        return False
                    body = [x for x in ls[q + 1:k] if x.strip()]
                    if not body or not re.match(r"^\s*(?:return\b|goto |break;|continue;)", body[-1]):
                        if last(body, t) is False:
                            return False
                    k = q if ls[q].strip().startswith("}") else q - 1
                    continue
                if re.match(r"^\s*(?:do|for|while)\b.*\{$", l):
                    return False
                k -= 1
            return None
        return {t for t in set(TOK.findall("\n".join(flat(us[:12])))) if last(before, t)}

    def grow(self, sl, s):
        """The object's slots with those its destructor read beyond them (self.foreign), the gap between filled in."""
        off = self.states[s]["off"]
        top = min([x["off"] for x in self.states if x["kind"] == "local" and x["off"] > off] + [off + 256])
        want = [-int(x[3:]) for x in self.foreign if x.startswith("v_l") and off < -int(x[3:]) < top]
        hi = max(want, default=None)
        hi = hi if hi is None else hi // 4 * 4 + 3           # (its whole dword: two shorts)
        if hi is None or any(x not in self.dtype for x in self.foreign if off < -int(x[3:]) < top):
            return None
        out = sorted({x for x in self.dtype if x.startswith("v_l") and off <= -int(x[3:]) <= hi}, key=lambda x: -int(x[3:]))
        return out if set(out) > set(sl) else None

    def own_call(self, u):
        """Are all of u's calls ones the state's destructor makes (dtor_info.calls: the class's real one)? The
        destructor may be inlined to any depth. True when nothing is known of it."""
        st = self.states[self.cur] if self.cur is not None else None
        if not st or not st.get("dtor") or getattr(self.em, "img", None) is None:
            return True
        memo = self.__dict__.setdefault("_calls", {})
        if st["dtor"] not in memo:
            import dtor_info
            try:
                memo[st["dtor"]] = dtor_info.calls(self.em.img, st["dtor"])
            except Exception:
                memo[st["dtor"]] = None
        if memo[st["dtor"]] is None:
            return True
        fs, vs = memo[st["dtor"]]
        tx = "\n".join(u)
        return all(int(f, 16) in fs for f in re.findall(r"(?<!C_)\bFUN_([0-9a-f]{8})\(", tx)) and \
            all(int(n) in vs for n in re.findall(r"->s(\d+)\(", tx))

    def find_dtor(self, us, sl, first=False, tail=14):
        """The object's destructor among us: (its first statement's index, how many, its lines), or None. first: in
        the first statements (after the leaving store), else among the last."""
        idx = range(0, min(10, len(us))) if first else range(max(0, len(us) - tail), len(us))
        for k in idx:
            n, dt = self.take_dtor(us[k:], sl)
            if n and any(not (len(u) == 1 and "=" in u[0] and self.h["pure"](u[0].split("=", 1)[1].rstrip(";")))
                         for u in us[k:k + n]) and (
                             (first and re.search(r"\bFUN_[0-9a-f]{8}\(|->s\d+\(", "\n".join(dt))) or
                             not any(self.touches(u, sl) for u in us[k + n:])):
                return k, n, dt
        return None

    def scope(self, us, k, end, s):
        off = self.states[s]["off"]
        if off >= 0:
            return self.scope_arg(us, k, end, s)
        lo = k
        while lo and k - lo < MAX_BACK and not PRIM.match(us[lo - 1][0]) and not re.match(r"^\s*\w+:;?$", us[lo - 1][0]):
            lo -= 1
        after = flat(us[end + 1:end + 8]) if end is not None else []
        sl = self.slots(s, flat(us[lo:k]) + after)
        region_end = end if end is not None else len(us)
        inner, post = us[k + 1:region_end], us[region_end + 1:] if end is not None else []
        for _try in range(4):
            self.foreign = set()
            got = None
            f = self.find_dtor(post, sl, first=True) if end is not None else None
            if f:
                q, n, dt = f                                 # what comes before it (another object's end) stays in
                got = inner + post[:q], dt, post[q + n:], False
            else:
                f = self.find_dtor(inner, sl)
                if f:                                        # the leaving store dropped, or merged with a later one
                    q, n, dt = f
                    got = inner[:q], dt, inner[q + n:] + ([["__LVX"]] if end is not None else []) + post, True
            early = self.early(flat(got[0] if got else inner), s, sl)
            if got or early[1]:
                break
            sl2 = self.grow(sl, s)
            if sl2 is None:
                break
            sl = sl2
        if got:
            blines, (dt, post, dropped) = early[0], got[1:]
            post = [u for u in post if u[0] != "__LVX"]
        elif early[1]:
            blines, dt, post, dropped = early[0], early[1], post, False
            # destroyed on the early exits only: at the end it holds nothing (`*out = p.detach();`), and the store
            # that empties it is dead once its destructor is gone
            null = re.search(r"if \(+(?:\(int\)\()?(v_l\d+|\(\*\(int\*\)&v_l\d+\[\d+\]\))\)* != ", "\n".join(dt)) or \
                re.search(r"(?m)^\s+(?:t\d+) = \(int\)\((v_l\d+)\);\n\s+if \(t\d+ != ", "\n".join(dt))
            if null and null.group(1) in sl:
                if end is None:
                    bu = units(blines)
                    at = len(bu) - 1 if bu and ends(bu[-1]) else len(bu)
                    blines = flat(bu[:at]) + [" " * ind(us[k][0]) + "%s = (int)(0);" % null.group(1)] + flat(bu[at:])
                else:
                    blines = blines + [" " * ind(us[k][0]) + "%s = (int)(0);" % null.group(1)]
        else:
            dt = self.null_dtor(s, sl, flat(us[lo:k]))
            blines, dropped = flat(inner), False
        if dropped:                                          # no store: nothing the destructor calls can throw
            self.nothrow |= set(re.findall(r"\bFUN_[0-9a-f]{8}\b", "\n".join(x for x in dt if "->FUN_" not in x)))
        pre, decl, cls = self.ctor(us[:k], lo, sl, s, dt)
        obj = "o%d" % s
        pad = " " * ind(us[k][0])
        rest = [u for u in post if u[0].strip()]
        ren = lambda ls: [re.sub(r"(?<!\.)\b(%s)\b" % "|".join(sl), r"%s.\1" % obj, l) for l in ls]
        pre_l = flat(pre[0]) + ren(flat(pre[1]))
        blines = ren(flat(pre[2]) + blines)
        if rest and not all(ends(u) for u in rest):
            out = [pad + "{"] + shift([pad + decl] + blines, 4) + [pad + "}"] + flat(post)
        else:
            out = [pad + decl] + blines + flat(post)
        self.classes.append(cls)
        return [[l] for l in pre_l + out]

    def null_dtor(self, s, sl, near):
        """A destructor cl removed whole (a member known to be 0, say): one whose only call never runs. Its state
        stays, and nothing of it is left in the function's own code."""
        self.uses_release = True
        return ["    il2c_gone(0);"]

    def early(self, lines, s, sl):
        """The destructor copies on the scope's early exits (a nested block that leaves: after its leaving mark, or
        before its return when the store was dropped) taken out: (lines, a destructor found there)."""
        dt = []

        def walk(ls, top):
            nonlocal dt
            out, us, k = [], units(ls), 0
            if not top and us and re.match(r"^\s*return\b", us[-1][0]) and \
                    not any(u[0].strip() == "__LV(%d);" % s for u in us):
                f = self.find_dtor(us[:-1], sl)
                if f and all(len(u) == 1 and "=" in u[0] and (self.h["pure"](u[0].split("=", 1)[1].rstrip(";")))
                             for u in us[f[0] + f[1]:-1]):
                    dt = dt or f[2]
                    us = us[:f[0]] + us[f[0] + f[1]:]
            while k < len(us):
                u = us[k]
                if u[0].strip() == "__LV(%d);" % s:
                    f = self.find_dtor(us[k + 1:], sl, first=True)
                    if f:
                        dt = dt or f[2]
                        us = us[:k] + us[k + 1:k + 1 + f[0]] + us[k + 1 + f[0] + f[1]:]
                    else:
                        us = us[:k] + us[k + 1:]
                    continue
                for kind, x in segments(u):
                    out += walk(x, False) if kind == "block" else [x]
                k += 1
            return out
        r = walk(lines, True)
        return r, dt

    def ctor(self, us, lo, sl, s, dt):
        """Statements before the state's store: ((kept before), (), (kept after the declaration)), the object's
        declaration, its class."""
        obj, cname = "o%d" % s, "G%d_%08x" % (s, self.va)
        members = self.cls_members(sl, s)
        own = sorted({m for l in dt for m in re.findall(r"^\s+(t\d+) = ", l)})
        dbody = ["    %s %s;" % (self.dtype.get(t, "int"), t) for t in own] + \
            [l for l in dt]
        dpad = min((ind(l) for l in dt), default=4)
        loc = sorted({x for l in dt for x in re.findall(r"(?<!\.)\bv_l\d+\b", l)} - set(sl))
        dbody = ["        %s %s;" % (self.dtype.get(t, "int"), t) for t in own] + \
            ["        %s %s%s;" % (self.dtype.get(x, "int"), x, self.ddim.get(x, "")) for x in loc if x in self.dtype] + \
            [" " * (8 + ind(l) - dpad) + l.lstrip() for l in dt]
        dtor = "    __forceinline ~%s() {\n%s\n    }" % (cname, "\n".join(dbody))
        first = next((q for q in range(lo, len(us)) if self.touches(us[q], sl)), None)
        plain = "struct %s {\n    %s\n%s\n};" % (cname, members, dtor)
        if first is None:
            return (us, [], []), "%s %s;" % (cname, obj), plain
        before, zone = us[:first], us[first:]
        inn, hoist, tdef = [], [], set()
        lhs = lambda u: {m.group(1) for l in u for m in [re.match(r"^\s+(t\d+) = ", l)] if m}
        zdef = [lhs(u) for u in zone]
        # a pure address of the object used later (`t = &v_l56;`): written out
        for q, u in enumerate(zone):
            uses = set(TOK.findall("\n".join(u)))
            # `if (p) p->AddRef();` on a value just stored into the object: the constructor's too
            held = {m.group(1) for x in inn for l in x for m in [re.match(
                r"^\s+(?:v_l\d+|\(\*\(\w+\*\)&v_l\d+\[\d+\]\)) = \(int\)\((t\d+)\);$", l)] if m}
            # (or an argument stored there, the AddRef reading the argument: L2C_EHREFARG)
            held_a = {m.group(1) for x in inn for l in x for m in [re.match(
                r"^\s+(?:v_l\d+|\(\*\(\w+\*\)&v_l\d+\[\d+\]\)) = \(int\)\(\(int\)\((a\d+)\)\);$", l)] if m} \
                if os.environ.get("L2C_EHREFARG", "1") == "1" else set()
            uses_a = set(re.findall(r"\ba\d+\b", "\n".join(u)))
            # a copy of the stored value (`t2 = t; slot = t; t2->Lock(..);`), and a call on it alone: the
            # constructor's too (L2C_EHREFCALL)
            one = False
            if os.environ.get("L2C_EHREFCALL", "1") == "1":
                alias = {x: h for x in uses - held for h in held if set(self.defs_of(x)) == {"(int)(%s)" % h}}
                one = len(u) == 1 and bool(re.search(r"\bFUN_[0-9a-f]{8}\(|->s\d+\(", u[0])) and not lhs(u) and \
                    bool(alias or uses & held) and all(x in held or x in alias or self.zero(x) for x in uses) and \
                    uses_a <= held_a and not re.search(r"\b(?:self|v_l\d+)\b", u[0])
                if one:
                    for x, h in alias.items():
                        u[0] = re.sub(r"\b%s\b" % x, h, u[0])
                    uses = set(TOK.findall(u[0]))
            ref = one or bool(uses & held or uses_a & held_a) and len(u) > 1 and all(
                x in held or x in lhs(u) or self.zero(x) for x in uses) and uses_a <= held_a and not re.search(
                    r"\b(?:self|v_l\d+)\b", "\n".join(u)) and not any(
                        re.search(r"\b%s\b" % x, "\n".join(l for l in self.lines if l not in set(u)))
                        for x in lhs(u))
            if self.touches(u, sl) or uses & tdef or ref:
                inn.append(u)
                tdef |= lhs(u)
            else:
                hoist.append(u)
        # a store between a call of the constructor's and the state's store stays after the call: what follows is not the
        # constructor's (cl moved the state's store down)
        call = next((q for q, u in enumerate(zone) if any(u is x for x in inn) and re.search(
            r"\bFUN_[0-9a-f]{8}\(|->\w+\(", "\n".join(u))), None)
        cut = next((q for q, u in enumerate(zone) if call is not None and q > call and any(u is x for x in hoist) and not (
            len(u) == 1 and re.match(r"^\s+t\d+ = ", u[0]) and self.h["pure"](u[0].split(" = ", 1)[1].rstrip(";")))
            and not has_ctl(u) and not any(PRIM.match(l) for l in u) and not re.search(
                r"\bFUN_[0-9a-f]{8}\(|->\w+\(", "\n".join(u))), None)
        if cut is not None:
            (a_, b_, c_), decl, cls = self.ctor(us[:first + cut], lo, sl, s, dt)
            return (a_, b_, c_ + zone[cut:]), decl, cls
        ctl = has_ctl(flat(inn)) or any(PRIM.match(l) for l in flat(inn))
        foreign = {x for x in re.findall(r"\bv_l\d+\b", "\n".join(flat(inn))) if x not in sl}
        itext = "\n".join(flat(inn))
        outside = "\n".join(l for l in self.lines if l not in set(flat(inn)))
        if ctl or foreign:
            out = max([q + 1 for q, u in enumerate(zone) if any(re.match(r"^\s*return\b", l) for l in u)], default=0)
            if any(self.touches(u, sl) for u in zone[:out]):       # a return before the state's store: nothing to destroy yet
                raise Fail("EH: a return inside the construction")
            return (before + zone[:out], [], zone[out:]), "%s %s;" % (cname, obj), plain
        free = [t for t in sorted(set(re.findall(r"\b(t\d+|a\d+|self)\b", itext))) if t not in tdef]
        byref = []
        for t in sorted(tdef):
            if re.search(r"\b%s\b" % t, outside):
                r = None
                if len(self.defs_of(t)) == 1:
                    for n in sl:                                # `t = x; slot = t;`: later reads are the member
                        if re.search(r"(?m)^    +%s = \(int\)\(%s\);$" % (n, t), itext):
                            r = "%s.%s" % (obj, n)
                    m = re.search(r"(?m)^\s+%s = \(int\)\(\(int\)&(%s)\);$" % (t, "|".join(sl)), itext)
                    if m:
                        r = "(int)(&%s.%s)" % (obj, m.group(1))
                if r:
                    self._sub_later(t, r)
                    continue
                byref.append(t)
        ps = []
        for t in free:
            ty = "char*" if t == "self" else self.ptype(t) if t.startswith("a") else self.dtype.get(t, "int")
            # written inside (`*(int*)&(a8) = ..`): by reference
            wr = t.startswith("a") and re.search(r"&\(?%s\b" % t, itext)
            ps.append("%s%s %s" % (ty, "&" if wr else "", t))
        ps += ["%s& %s" % (self.dtype.get(t, "int"), t) for t in byref]
        loc = [t for t in sorted(tdef) if t not in byref]
        d0 = min(ind(l) for l in flat(inn))
        cb = ["        %s %s;" % (self.dtype.get(t, "int"), t) for t in loc] + \
            [" " * (8 + ind(l) - d0) + l.lstrip() for l in flat(inn)]
        cls = "struct %s {\n    %s\n    __forceinline %s(%s) {\n%s\n    }\n%s\n};" % (
            cname, members, cname, ", ".join(ps), "\n".join(cb), dtor)
        args = free + byref
        decl = "%s %s%s;" % (cname, obj, "(%s)" % ", ".join(args) if args else "")
        # what is neither the constructor's nor read by it: a pure statement cl scheduled above the state's store
        # (the source's comes after the object); a call, and what it or the constructor reads, stays before
        need, early, late = set(re.findall(r"\b(?:t\d+|v_l\d+)\b", " ".join(args))), [], []
        stuck = False                                          # past a call or a store: nothing moves over it
        for u in reversed(zone):
            m = re.match(r"^\s+(t\d+) = (.*);$", u[0]) if len(u) == 1 else None
            calm = bool(m) and self.h["pure"](m.group(2))
            if any(u is x for x in inn):
                stuck = stuck or not (len(u) == 1 and (calm or re.match(r"^\s+(\(\*\(\w+\*\)&)?v_l\d+[^=]* = ", u[0]) and
                                                       self.h["pure"](u[0].split(" = ", 1)[1].rstrip(";"))))
            elif calm and not stuck and m.group(1) not in need and \
                    len(re.findall(r"(?m)^\s+%s = " % m.group(1), self.text())) == 1:
                late.insert(0, u)
            else:
                stuck = stuck or not calm
                early.insert(0, u)
                need |= set(re.findall(r"\b(?:t\d+|v_l\d+)\b", " ".join(u)))
        return (before + early, [], late), decl, cls

    def ptype(self, a):
        for t in self.typed:
            if t.split()[-1] == a:
                return t.rsplit(" ", 1)[0]
        return "int"

    def _sub_later(self, t, r):
        self.pending.append((t, r))

    def scope_arg(self, us, k, end, s):
        """An object in an argument's slot: the argument itself, passed by value (its state entered before any
        store to it), destroyed by the callee."""
        off = self.states[s]["off"]
        a = "a%d" % off
        if a not in self.params:
            raise Fail("EH: an object above the arguments")
        if any(re.search(r"&\(%s\)\) = |&%s\b" % (a, a), l) for l in flat(us[:k])):
            raise Fail("EH: an object built in an argument's slot")
        if re.search(r"&\(%s\)\)? = |\b%s = " % (a, a), self.text()):
            raise Fail("EH: a by-value argument assigned")
        sl = [a]
        self.dtype[a], self.ddim[a] = "int", ""
        n, dt = self.take_arg_dtor(us[end + 1:] if end is not None else [], a)
        if not n:
            raise Fail("EH: a by-value argument's destructor not found")
        self.byval[a] = (s, dt)
        return us[:k] + us[k + 1:end] + us[end + 1 + n:]

    def take_arg_dtor(self, us, a):
        al = {m.group(1) for m in re.finditer(r"(?m)^\s+(t\d+) = \(int\)\(\(int\)\(%s\)\);$" % a, self.text())}
        fake = []
        for u in us:
            fake.append([re.sub(r"\(int\)\(%s\)|\b%s\b" % (a, a), "v_l0", l) for l in u])
        keep = self.lines
        self.lines = [re.sub(r"\(int\)\(%s\)|\b%s\b" % (a, a), "v_l0", l) for l in keep]
        self.dtype["v_l0"], self.ddim["v_l0"] = "int", ""
        try:
            n, dt = self.take_dtor(fake, ["v_l0"])
        finally:
            self.lines = keep
        return n, dt

    # ---- new expressions
    def new_expr(self, us, k, end, s):
        st = self.states[s]
        q = k + 1
        mid = []
        while q < len(us) and len(us[q]) == 1 and re.match(r"^\s+t\d+ = ", us[q][0]) and \
                self.h["pure"](us[q][0].split("=", 1)[1].rstrip(";")):
            mid.append(us[q])
            q += 1
        m = re.match(r"^(\s*)if \((t\d+|a\d+) != ([^{]*)\) \{$", us[q][0]) if q < len(us) else None
        if not m or not self.zero(m.group(3)):
            raise Fail("EH: new region shape")
        pad, p = m.group(1), m.group(2)
        segs = segments(us[q])
        blocks = [x for kd, x in segs if kd == "block"]
        hdrs = [x.strip() for kd, x in segs if kd == "line"]
        if hdrs[1:] not in (["}"], ["} else {", "}"]):
            raise Fail("EH: new region shape")
        then = list(blocks[0])
        res = None
        if len(blocks) == 2:
            els = [x.strip() for x in blocks[1]]
            me = re.match(r"^(t\d+) = \(int\)\((.*)\);$", els[0]) if len(els) == 1 else None
            if not me or not self.zero(me.group(2)):
                raise Fail("EH: new result")
            res = me.group(1)
        else:
            # `r = 0; if (p) { .. r = p; }`
            mz = re.match(r"^\s+(t\d+) = \(int\)\((.*)\);$", then[-1])
            if mz and mid and re.match(r"^\s+%s = " % mz.group(1), mid[-1][0]) and \
                    self.zero(re.match(r"^\s+t\d+ = \(int\)\((.*)\);$", mid[-1][0]).group(1)):
                res = mz.group(1)
                mid = mid[:-1]
        pid, called = [p], False
        if res:
            # the block's last statement gives the result: p itself, or a constructor call's
            ml = re.match(r"^\s+%s = (.*);$" % res, then[-1])
            mlv = re.match(r"^\(int\)\((t\d+)\)$", ml.group(1)) if ml else None
            cc = r"^\s+%s = \(int\)(\(\(C_\w+\*\)\((?:%s|t\d+)\)\)->.*;)$"
            if mlv:
                r = mlv.group(1)
                if r != p:
                    cd = next((x for x in then if re.match(cc % (r, p), x)), None)
                    cp = next((x for x in then if re.match(r"^\s+%s = \(int\)\(%s\);$" % (r, p), x)), None)
                    if not cd and not cp:
                        raise Fail("EH: new result")
                    called = bool(cd) and os.environ.get("L2C_W2STRUCT", "1") == "1"     # (eax of the constructor itself)
                    pid.append(r)
                then = then[:-1]
            elif re.match(cc % (res, p), then[-1]):
                then[-1] = re.sub(r"^(\s+)%s = \(int\)" % res, r"\1", then[-1])
                called = os.environ.get("L2C_W2STRUCT", "1") == "1"      # (eax of the constructor itself)
            else:
                raise Fail("EH: new result")
        if has_ctl(then) or any(PRIM.match(l) for l in then):
            raise Fail("EH: new constructor shape")
        # `t = a8;` read back after the constructor's call where t is a8 at all times (each `t = ..` is this load or is
        # stored to a8 next, and nothing else is): cl's reload of a variable the call took, not a statement
        for l in list(then):
            q_ = re.match(r"^\s+(t\d+) = \(int\)\(\(int\)\((a\d+)\)\);$", l)
            if q_ and self.same_var(*q_.groups()):
                then.remove(l)
        # the constructor: p is `this`
        tdef = {m2.group(1) for l in then for m2 in [re.match(r"^\s+(t\d+) = ", l)] if m2}
        for r in pid[1:]:
            then = [re.sub(r"^(\s+)%s = \(int\)(\(\(C_)" % r, r"\1\2", l) for l in then
                    if not re.match(r"^\s+%s = \(int\)\(%s\);$" % (r, p), l)]
        then = [re.sub(r"\b(%s)\b" % "|".join(pid), "(int)this", l) for l in then]
        ttext = "\n".join(then)
        tdef -= set(pid)
        if re.search(r"\bv_l\d+\b", ttext):
            raise Fail("EH: a new constructor uses the frame")
        for t in tdef:                                         # read before it is set there: a value from outside
            if re.search(r"\b%s\b" % t, re.split(r"(?m)^\s+%s = " % t, ttext, maxsplit=1)[0]):
                raise Fail("EH: a new constructor changes a variable")
        free = [t for t in sorted(set(re.findall(r"\b(t\d+|a\d+|self)\b", ttext))) if t not in tdef]
        rest = "\n".join(l for l in self.lines if l not in set(blocks[0]))
        if any(re.search(r"\b%s\b" % t, rest) for t in tdef):
            outs = [t for t in tdef if re.search(r"\b%s\b" % t, rest) and
                    not all(re.match(r"^\s+%s = " % t, x) or True for x in then)]
            if outs:
                raise Fail("EH: a new constructor's value used after it")
        cname = "N%d_%08x" % (s, self.va)
        ps = ["%s %s" % ("char*" if t == "self" else self.ptype(t) if t.startswith("a") else self.dtype.get(t, "int"),
                         t) for t in free]
        d0 = min((ind(l) for l in then), default=0)
        cb = ["        %s %s;" % (self.dtype.get(t, "int"), t) for t in sorted(tdef) if re.search(r"\b%s\b" % t, ttext)] + \
            [" " * (8 + ind(l) - d0) + l.lstrip() for l in then]
        ctor = "__forceinline %s(%s) {\n%s\n    }" % (cname, ", ".join(ps), "\n".join(cb))
        args = "(%s)" % ", ".join(free)
        mc = re.match(r"^\s+\(\(C_\w+\*\)\(+int\)this\)+->\w+\((.*)\);$", then[0]) if called and len(then) == 1 else None
        if mc and free:                          # `p = new T(a4)` with T's constructor out of line (00688dd0)
            ctor = "%s(%s);" % (cname, ", ".join("unsigned int" for _x in self.h["split"](mc.group(1))))
            args = "(%s)" % mc.group(1)
        # the pointer saved for the funclet (its frame or argument slot): cl's own store
        slot = {("v_l%d" % -o) if o < 0 else r"\*\(int\*\)&\(a%d\)" % o for o in (st.get("off"), st.get("off2"))
                if o is not None}
        pre = us[:k]
        pre = [u for q_, u in enumerate(pre) if not (len(pre) - q_ <= 4 and any(
            re.match(r"^\s+%s = \(int\)\(%s\);$" % (x, p), u[0]) for x in slot))]
        if st["kind"] == "pdelete":
            cls = ("struct %s {\n    int pad[1];\n    %s\n    __forceinline static void* operator new(unsigned int, void* "
                   "w) throw() { return w; }\n    static void operator delete(void*, void*);\n};" % (cname, ctor))
            e = "new ((void*)(%s)) %s%s" % (p, cname, args)
        else:
            a = next((x for x in range(len(pre) - 1, max(-1, len(pre) - 8), -1) if re.match(
                r"^\s+%s = \(int\)" % p, pre[x][0]) and len(pre[x]) == 1), None)
            if a is None:
                raise Fail("EH: new without its allocation")
            mf = re.match(r"^\s+%s = \(int\)FUN_([0-9a-f]{8})\((.*)\);$" % p, pre[a][0])
            mh = re.match(r"^\s+%s = \(int\)(\(\((?:C_|il2c_vc)\w+\*\)\(.*?\)\)->\w+)\((.*)\);$" % p, pre[a][0])
            al = mf or mh
            if not al:
                raise Fail("EH: new without its allocation")
            argv = self.h["split"](al.group(2))
            ms = re.fullmatch(r"(?:\(unsigned int\)|\(int\))?\(*(?:\(int\))?\(?(\d+)\)*", argv[0]) if argv else None
            if not ms:
                raise Fail("EH: new of an unknown size")
            size = int(ms.group(1))
            ex = argv[1:]
            xp = "".join(", unsigned int x%d" % n for n in range(len(ex)))
            xa = "".join(", x%d" % n for n in range(len(ex)))
            if mf:
                call = "FUN_%s(n%s)" % (mf.group(1), xa)
            else:
                g = re.search(r"\((\(int\)g_[0-9a-f]{8})\)\)->(\w+)$", mh.group(1))
                if not g:
                    raise Fail("EH: new through a pointer")
                call = "%s(n%s)" % (mh.group(1), xa)
            cls = ("struct %s {\n    char pad[%d];\n    %s\n    __forceinline static void* operator new(unsigned int n%s) "
                   "{ return (void*)%s; }\n    static void operator delete(void*%s);\n};" % (
                       cname, size, ctor, xp, call, ", unsigned int" * len(ex)))
            if ex:
                cls = cls.replace("    static void operator delete(", "    static void operator delete(void*);\n"
                                  "    static void operator delete(", 1)
            e = "new %s%s%s" % ("(%s) " % ", ".join(ex) if ex else "", cname, args)
            pre = pre[:a] + pre[a + 1:]
        self.classes.append(cls)
        line = "%s%s(int)(%s);" % (pad, "%s = " % res if res else "", e)
        after = us[q + 1:]
        # the leaving store, wherever it is in this block
        after = [u for u in after if u[0].strip() != "__LV(%d);" % s]
        return pre + mid + [[line]] + after

    def same_var(self, t, a):
        """Is t the parameter a's value wherever it is set?"""
        ls = [l.strip() for l in self.lines]
        load, store = "%s = (int)((int)(%s));" % (t, a), {"*(int*)&(%s) = (int)(%s);" % (a, t), "%s = (int)(%s);" % (a, t)}
        if any(re.search(r"&\(?%s\b" % a, l) and l not in store for l in ls):
            return False
        return all(ls[k + 1] in store if k + 1 < len(ls) else False for k, l in enumerate(ls)
                   if l.startswith("%s = " % t) and l != load) and all(
                       l in store and k and ls[k - 1].startswith("%s = " % t) for k, l in enumerate(ls)
                       if re.match(r"^(?:\*\(\w+\*\)&\(%s\)|%s) [-+*/|&^]?= " % (a, a), l))

    # ---- the unit
    def arg_slots(self):
        """A local object cl built in a dead argument's home (the argument read only before the object's first store
        there): from that store on the slot is a frame local of its own, v_l<4000+off>, so the object's scope and
        class are found as for any local; cl puts the local back in the dead argument's slot itself."""
        import os
        if os.environ.get("L2C_EHARGSLOT", "1") != "1":
            return
        for s, st in enumerate(self.states):
            off = st.get("off")
            a = "a%d" % off if off is not None and off >= 0 else None
            if st["kind"] != "local" or a not in self.params:
                continue
            use = re.compile(r"\b%s\b" % a)
            W = next((k for k, l in enumerate(self.lines) if re.match(
                r"^\s+(?:\*\(int\*\)&\(%s\)|%s) = " % (a, a), l)), None)
            mark = next((k for k, l in enumerate(self.lines) if MARK.match(l) and int(MARK.match(l).group(1)) == s), None)
            if W is None or mark is None or W > mark or any(MARK.match(l) for l in self.lines[W:mark]):
                continue
            d = ind(self.lines[W])                             # (the store, the mark and every later use in one block)
            close = next((k for k in range(W + 1, len(self.lines)) if self.lines[k].strip() and
                          ind(self.lines[k]) < d), len(self.lines))
            if mark > close or any(use.search(l) for l in self.lines[close:]) or \
                    any(ind(l) < d for l in self.lines[W:mark] if l.strip()):
                continue
            if any(re.search(r"&\(?%s\b" % a, l) or re.match(r"^\s+(?:\*\(\w+\*\)&\(%s\)|%s) = " % (a, a), l)
                   for l in self.lines[:W]):
                continue
            if any(re.match(r"^\s*(?:do|while|for)\b", l) or l.strip().startswith("} while") or
                   re.match(r"^\s*\w+:;?$", l) for l in self.lines[:W]):
                continue                                       # (a loop or label: an earlier read may come later)
            n = "v_l%d" % (4000 + off)
            if n in self.dtype:
                continue
            sub = lambda l: use.sub(n, re.sub(r"\*\(int\*\)&\(%s\)" % a, n, l))
            self.lines = self.lines[:W] + [sub(l) for l in self.lines[W:]]
            self.states = [dict(x) for x in self.states]
            self.states[s]["off"] = -(4000 + off)
            self.dtype[n], self.ddim[n] = "int", ""
            self.decls.append("    int %s;" % n)

    def run(self):
        self.pending, self.zeros = [], set()
        self.arg_slots()
        self.const_temps()
        self.lines, _end = self.prims(self.lines, -1)
        # drop every leaving mark of a delete state not in its own block (an allocation's state never needs code)
        guard = 0
        while self.step():
            for t, r in self.pending:
                self.lines = [re.sub(r"\b%s\b" % t, lambda _m: r, l) if not re.match(r"^\s+%s = " % t, l) else l
                              for l in self.lines]
            self.pending = []
            guard += 1
            if guard > 80:
                raise Fail("EH: scopes do not end")
        self.lines = [l for l in self.lines if not (PRIM.match(l) and PRIM.match(l).group(1) == "LV")]
        if any(PRIM.match(l) for l in self.lines):
            raise Fail("EH: a scope left where it was not entered")
        for a, (s, dt) in self.byval.items():
            cname = "G%d_%08x" % (s, self.va)
            own = sorted({m for l in dt for m in re.findall(r"^\s+(t\d+) = ", l)})
            dpad = min((ind(l) for l in dt), default=4)
            self.classes.append("struct %s {\n    int v_l0;\n    %s(const %s&);\n    __forceinline ~%s() {\n%s\n    }\n};" % (
                cname, cname, cname, cname, "\n".join(
                    ["        %s %s;" % (self.dtype.get(t, "int"), t) for t in own] +
                    [" " * (8 + ind(l) - dpad) + l.lstrip() for l in dt])))
            self.lines = [re.sub(r"(?<!&)\b%s\b(?!\.)" % a, "%s.v_l0" % a, l) for l in self.lines]
            self.typed = ["%s %s" % (cname, a) if t.split()[-1] == a else t for t in self.typed]
        tx = self.text() + "\n"
        keep = [d for d in self.decls if re.search(r"(?<!\.)\b%s\b" % DECL.match(d).group(2), tx)]
        sig = self.h["sig"](self.lf, self.va, self.typed)
        body = self.h["drop_dead"]("\n".join(["{"] + keep + self.lines + ["}"]))
        head = self.head(self.em)
        for st in self.states:                                 # a delete state's funclet: an operator delete
            if st["kind"] == "delete":
                self.nothrow.add("FUN_%08x" % st["dtor"])
        for f in self.nothrow:
            head = [re.sub(r"^(\w[^;]*\b__\w+ %s\([^;]*\));$" % f, r"\1 throw();", h) for h in head]
        if self.uses_release:
            head.append("void il2c_release();\n__forceinline void il2c_gone(int x) { if (x) il2c_release(); }")
        if self.guards:
            head.append("struct il2c_E { __forceinline ~il2c_E() { il2c_gone(0); } };\n"
                        "struct il2c_Et { int p; __forceinline il2c_Et(int x) { p = x; } __forceinline ~il2c_Et() "
                        "{ il2c_gone(0); } };")
        return "\n".join(head + self.classes) + "\n\n" + sig + body + "\n"


def two_places(t):
    """Is an object's slot also a plain local of the function where it should be the object's? A stand-in object whose
    slots the code fills before the object's declaration (with a call or a state of its own in between), or reaches
    in code outside the object's scope that jumps back into it: two variables, and the object's one is never set."""
    m = re.search(r"(?m)^\{$", t)
    if not m or not re.search(r"\bG\d+_\w+ o\d+\b", t):
        return False
    mem = {c.group(1): set(re.findall(r"\b(v_l\d+)(?:\[\d+\])?;", c.group(2).split("__forceinline")[0]))
           for c in re.finditer(r"(?ms)^struct (G\d+_\w+) \{\n(.*?)^\};", t[:m.start()])}
    ls = [l for l in t[m.end():].split("\n") if not DECL.match(l.replace("        ", "    ")) and
          not re.match(r"^\s+[\w ]+\*? v_l\d+(?:\[\d+\])?;$", l)]
    for i, l in enumerate(ls):
        o = re.match(r"^(\s*)(G\d+_\w+) o\d+(\(?)", l)
        if not o:
            continue
        end = next((q for q in range(i + 1, len(ls)) if ls[q].strip() and ind(ls[q]) < len(o.group(1))), len(ls))
        labels = {x.group(1) for y in ls[i:end] for x in [re.match(r"^\s*(\w+):;?$", y)] if x}
        back = any(re.search(r"\bgoto (?:%s);" % ("|".join(labels) or "-"), y) for y in ls[:i] + ls[end:])
        for v in mem.get(o.group(2), ()):
            at = [q for q, y in enumerate(ls) if re.search(r"(?<!\.)\b%s\b" % v, y)]
            w = re.compile(r"^\s*(?:%s|\(?\*\([\w ]+\*\)&\(?%s(?:\[\d+\])?\)?|\*\(\w+\*\)\(\(int\*\)&%s \+ \d+\)) = (?!.*\b%s\b)" % (v, v, v, v))
            if any(i <= q < end for q in at) or back and at or not o.group(3) and any(q < i for q in at) and any(w.match(ls[q]) for q in at) and all(
                    w.match(ls[q]) or re.match(r"^\s*[^=()]*(?:\([^=]*\))? = [(int) ]*&%s\)*;$" % v, ls[q]) for q in at):
                return True
    return False


def scopes(lf, em, va, params, typed, head, body, helpers, guards=False):
    if guards:
        return Scopes(lf, em, va, params, typed, head, body, helpers, True).run()
    try:
        t = Scopes(lf, em, va, params, typed, head, body, helpers).run()
        if set(re.findall(r"\bgoto (\w+);", t)) <= set(re.findall(r"(?m)^\s*(\w+):;?$", t)) and not two_places(t):
            return t
    except Fail:
        pass
    return Scopes(lf, em, va, params, typed, head, body, helpers, True).run()
