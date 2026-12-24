"""second.py: the lifter's readings on top of the version that came closest.

il2c_lift.unit writes each reading (a load written in its use, a pointer that aliases nothing, an inlined method ..) on
its first few versions. The choice of control flow (degoto's rewrites) and of readings multiply, so a function that needs
the seventh rewrite and a reading is never written. lbench compiles every version; climb() then writes every reading on
the closest ones, compiles those, and goes on from a closer one. Only the lifter's own readings (text -> text) are used.
"""
import os, re, time


def _on(x):
    """minmax matched nothing so far (it only brings 00854300 and 0085a3e0 closer): off unless L2C_MINMAX=1."""
    return os.environ.get("L2C_" + x.upper(), "0" if x == "minmax" else "1") == "1"


def readings(text, va, only=None):
    """[(name, function)] of the readings that take a unit's text alone."""
    import il2c_lift as L, l2c_nest, foldtmp, callfold, sinkstep, inplace, memberptr, framecopy, nearmiss, class_forms, \
        ilcopy, ilshape, condcall, reloads, structcopy, whileloop, joinret, retforms, layout, grown, reread, unfold, found
    vs = "%08x" % va

    def one(tag, fn):
        return [(tag, fn)]
    fs = []
    for mode in (None, "args", "cond", "loads", "fcall"):
        fs += one("nest" + ("-" + mode if mode else ""), lambda t, m=mode: l2c_nest.nest(t, m))
    fs += [("fold", lambda t: foldtmp.fold(t, "all")), ("tests", lambda t: foldtmp.fold(t, "call")),
           ("carg", callfold.fold), ("gread", callfold.globals_read),
           ("restrict", L.restrict_calls), ("rsall", lambda t: L.restrict_params(t, va)), ("ptrload", L.ptr_loads),
           ("leabar", L.lea_barriers), ("newbar", L.new_barriers), ("oneret", L.one_return),
           ("addr", lambda t: l2c_nest.spread(t, "addr")), ("read", lambda t: l2c_nest.spread(t, "read")),
           ("copy", lambda t: l2c_nest.spread(t, "copy")), ("reuse", l2c_nest.reuse),
           ("frame", l2c_nest.frame_struct), ("frametop", lambda t: l2c_nest.frame_struct(t, True)),
           ("scopy", l2c_nest.struct_copies), ("vtbar", l2c_nest.vtable_barrier), ("stbar", l2c_nest.store_barrier),
           ("vtvol", lambda t: l2c_nest.vtable_barrier(t, True)), ("vtptr", L.vt_ptrs),
           ("sink", sinkstep.sink), ("callin", lambda t: sinkstep.sink_all(t, plain=True, calls=True)),
           ("inplace", inplace.in_place), ("reread", inplace.reread), ("inplace2", lambda t: inplace.in_place(t, True)),
           ("mrun", lambda t: memberptr.runs(t, vs)), ("vsize", lambda t: memberptr.vsize(t, vs)),
           ("shr", L.vsize), ("struct", framecopy.rewrite), ("sc", structcopy.copies), ("while", whileloop.whiles),
           ("size", reloads.sizes), ("param", lambda t: reloads.params(t, va)), ("args", L.arg_loads),
           ("meth", lambda t: class_forms.methods(t, va, "sd")), ("condcall", condcall.rewrite),
           ("condcall2", lambda t: condcall.rewrite(t, False)), ("sq", L.squares_in_place), ("biref", L.bi_ref),
           ("void", lambda t: L.void_alt(t, va)), ("blocks", L.block_locals), ("subst", L.in_place_sub),
           ("join", joinret.join), ("nullarm", joinret.null_arm), ("tail", layout.common_tail),
           ("growth", grown.growth), ("plain", reread.plain), ("early", lambda t: retforms.ftou(t)),
           ("late", late), ("slotbyte", slot_bytes), ("minmax", minmax),
           ("retsplit", retsplit), ("keptzero", kept_zero), ("dupcase", dupcases), ("bump", bump), ("index", index), ("armcall", arm_calls), ("byval", lambda t: L.by_value(t, va))]
    off = {x for x in SHAPES if not _on(x)}
    fs = [x for x in fs if x[0] not in off and (only is None or x[0] in only)]
    out, seen = [], {text.strip()}

    def add(n, x):
        if x and isinstance(x, str) and x.strip() not in seen:
            seen.add(x.strip())
            out.append((n, x))
    for n, fn in fs:
        try:
            add(n, fn(text))
        except Exception:
            pass
    if only is not None:
        return out
    for fn in (ilcopy.variants, L.o2_chains) + ((bump_each,) if "bump" not in off else ()) + \
            ((index_each,) if "index" not in off else ()) + \
            ((arm_call_each,) if "armcall" not in off else ()):
        try:
            for n, x in fn(text):
                add(n.lstrip("+"), x)
        except Exception:
            pass
    try:
        import structfix
        for n, x in structfix.shared_names(text):
            add(n, x)
    except Exception:
        pass
    try:
        for n, x in ilshape.variants([("", text)]) + ilshape.shapes([("", text)], lambda t: foldtmp.fold(t, "all")):
            add(n.lstrip("+") or "shape", x)
    except Exception:
        pass
    return out


_SET = re.compile(r"^( +)(t\d+) = (.*);$")


def late(text):
    """`t = M; if (t != E) { .. t .. }` (M a memory read) is `if (M != E) { t = M; .. }`: the test reads the place, the
    variable is set where it is first needed (c2 loads once, where the compare needs it: Spore 009cb460)."""
    L, done = text.split("\n"), False
    k = 0
    while k + 1 < len(L):
        m = _SET.match(L[k])
        j = L[k + 1]
        if not m or not re.match(r"^%s(?:if|\} else if) \(.*\) \{$" % m.group(1), j):
            k += 1
            continue
        t, e = m.group(2), m.group(3)
        if "*(" not in e and "*)&" not in e or re.search(r"\b%s\b|->|\bFUN_|__cdecl|\+\+|\w = " % t, e) or \
                len(re.findall(r"\b%s\b" % t, j)) != 1 or re.search(r"->|\bFUN_|[^=!<>]=[^=]", j):
            k += 1
            continue
        n = len(m.group(1))
        c = next((c for c in range(k + 2, len(L)) if L[c].startswith(" " * n + "}")), None)
        if c is None or L[c].strip() != "}":
            k += 1
            continue
        use = lambda a, b: any(re.search(r"\b%s\b" % t, l) for l in L[a:b])
        x = re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, j)
        leaves = re.match(r"^ +(?:return\b|break;|continue;)", L[c - 1])
        if use(k + 2, c) and not leaves and not use(c + 1, len(L)):
            L[k:k + 2] = [x, "%s    %s = %s;" % (m.group(1), t, e)]
        elif leaves and not use(k + 2, c) and use(c + 1, len(L)):
            L[k:c + 1] = [x] + L[k + 2:c + 1] + ["%s%s = %s;" % (m.group(1), t, e)]
        else:
            k += 1
            continue
        done = True
        k += 2
    return "\n".join(L) if done else None


def dupcases(text):
    """`case 0: case 1: B; break;` with B written in both cases: cl tests the two values one by one and merges the
    equal bodies (`sub eax, 0; je L; sub eax, 1; je L`), one body for both is a range test (Spore 007e06b0)."""
    L, done, k = text.split("\n"), False, 0
    while k < len(L):
        m = re.match(r"^( +)case -?\w+:$", L[k])
        if not m:
            k += 1
            continue
        ind, e = len(m.group(1)), k + 1
        while e < len(L) and re.match(r"^ {%d}case -?\w+:$" % ind, L[e]):
            e += 1
        b = e
        while b < len(L) and L[b].strip() and len(L[b]) - len(L[b].lstrip()) > ind:
            b += 1
        B = L[e:b]
        if 2 <= e - k <= 3 and 1 < len(B) <= 60 and not any(re.search(r"\b(?:case|default)\b", x) for x in B):
            if not re.match(r"^ {%d}(?:break|return|continue)\b" % (ind + 2), B[-1]):
                B = B + [" " * (ind + 2) + "break;"]
            new = [x for c in L[k:e] for x in [c] + B]
            L[k:b] = new
            k += len(new)
            done = True
        else:
            k = e
    return "\n".join(L) if done else None


def _bump_pairs(text):
    """(start of the body, [(x, y)]): `y = x + k;` where x's life ends and y's begins, both the function's own temps."""
    h = re.search(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text)
    if not h:
        return 0, []
    body = text[h.end():]
    if re.search(r"\bgoto\b|^\w+:$", body, re.M):
        return 0, []
    L = body.split("\n")
    ty, occ, loops, stack = {}, {}, [], []
    for k, l in enumerate(L):
        d = re.match(r"^    ((?:unsigned )?int|float) (t\d+);$", l)
        if d:
            ty[d.group(2)] = d.group(1)
            continue
        for t in set(re.findall(r"\bt\d+\b", l)):
            occ.setdefault(t, []).append(k)
        if l.strip().startswith("}") and stack:
            a, lp = stack.pop()
            if lp:
                loops.append((a, k))
        if l.rstrip().endswith("{"):
            stack.append((k, bool(re.match(r"\s*(?:do|for|while)\b", l))))
    out, used = [], set()
    for k, l in enumerate(L):
        m = _SET.match(l)
        if not m or m.group(2) not in ty or re.search(r"\bFUN_|->|__cdecl|\w = ", m.group(3)):
            continue
        y, e = m.group(2), m.group(3)
        for x in dict.fromkeys(re.findall(r"\bt\d+\b", e)):
            if x == y or ty.get(x) != ty[y] or x in used or y in used or not re.search(r"[-+*&|^]|<<|>>", e.split(")", 1)[-1]):
                continue
            if re.search(r"\*\(", e) or occ[x][-1] != k or occ[y][0] < k or \
                    not re.match(r"^\s*%s = " % x, L[occ[x][0]]) or re.search(r"&\(?(?:%s|%s)\b" % (x, y), body):
                continue
            a, b = occ[x][0], occ[y][-1]
            # a loop holds both lives or lies inside one of them without cutting it
            if any(s < b and a < t_ and not (s < a and b <= t_) and not (a < s and t_ <= b and not (s < k < t_))
                   for s, t_ in loops):
                continue
            out.append((x, y))
            used |= {x, y}
            break
    return h.end(), out


def _bump(text, at, pairs):
    b = text[at:]
    for x, y in pairs:
        b = re.sub(r"(?m)^    (?:unsigned )?(?:int|float) %s;\n" % y, "", b, count=1)
        b = re.sub(r"\b%s\b" % y, x, b)
    return text[:at] + b


def bump(text):
    """`y = x + 8;` after which x is dead is `x += 8;` on one variable in the source: c2 adds in place, two variables
    give `lea y, [x + 8]` (Spore 0074eb70, 008e3230)."""
    at, ps = _bump_pairs(text)
    return _bump(text, at, ps) if ps else None


def bump_each(text):
    at, ps = _bump_pairs(text)
    return [("bump-" + y, _bump(text, at, [(x, y)])) for x, y in ps[:8]] if len(ps) > 1 else []


_STEP = re.compile(r"^( +)(t\d+) = (?:\(int\))?\(\2 \+ (?:\(int\))?(\d+)\);$")


def _walks(text):
    """[(loop's line, its step's line, p, i, S)]: `p = B; i = 0; do { .. p += S; i += 1; } while (..);`, p only read in the loop."""
    L, out = text.split("\n"), []
    for e, l in enumerate(L):
        if not re.match(r"^ +\} while \(.*\);$", l):
            continue
        ind = len(l) - len(l.lstrip())
        b = next((k for k in range(e - 1, -1, -1) if len(L[k]) - len(L[k].lstrip()) == ind and L[k].strip()), None)
        if b is None or L[b].strip() != "do {" or any(re.search(r"\bcontinue;", x) for x in L[b:e]):
            continue
        st, k = [], e - 1
        while k > b and _STEP.match(L[k]):
            st.append((k,) + _STEP.match(L[k]).groups()[1:])
            k -= 1
        i = next((t for _k, t, n in st if n == "1" and any(
            re.match(r"^ +%s = [(int) ]*0\)*;$" % t, x) for x in L[max(0, b - 12):b])), None)
        if i is None or re.search(r"\b%s = " % i, "\n".join(L[b:e - len(st)])):
            continue
        for q, p, n in st:
            if p == i or n == "1":
                continue
            pat = re.compile(r"\b%s\b" % p)
            sets = [j for j, x in enumerate(L) if re.match(r"^ +%s = " % p, x)]
            at = [j for j, x in enumerate(L) if pat.search(x) and not re.match(r"^ +(?:unsigned )?int %s;$" % p, x)]
            if len(sets) != 2 or sets[1] != q or not sets[0] < b or any(j > e or (sets[0] < j < b) or j == e for j in at) or \
                    any(re.search(r"&\(?%s\b" % p, L[j]) for j in at):
                continue
            out.append((sets[0], b, q, p, i, n))
    return out


def _index(text, ws):
    L, drop = text.split("\n"), set()
    for a, b, q, p, i, n in ws:
        e = re.match(r"^ +%s = (.*);$" % p, L[a]).group(1)
        ts = re.findall(r"\bt\d+\b", e)
        fixed = not re.search(r"\*\(|\bFUN_|->|\w = ", e) and re.match(r"^[\w() +\-]*$", e) and all(
            len(re.findall(r"(?m)^ +%s = " % t, text)) == 1 for t in ts)
        new = "(%s*%s)" % (i, n) if fixed and re.match(r"^[(int) ]*0\)*$", e) else \
            "((%s) + %s*%s)" % (e if fixed else p, i, n)
        for j in range(b, q):
            L[j] = re.sub(r"\b%s\b" % p, lambda _m: new, L[j])
        drop |= {q} | ({a} if fixed else set())
    return "\n".join(x for j, x in enumerate(L) if j not in drop)


def index(text):
    """A pointer stepped beside a counter (`p = b + 4; i = 0; do { *p ..; i++; p += 472; } while (i < n);`) is the
    array read by its index in the source (`b[i].key`): c2 makes the pointer itself, in a register of its own."""
    ws = _walks(text)
    return _index(text, ws) if ws else None


def index_each(text):
    ws = _walks(text)
    return [("index-" + w[3], _index(text, [w])) for w in ws[:6]] if len(ws) > 1 else []


_SLOTBYTE = re.compile(r"\(unsigned char\)\(\(\*\(int\*\)&(\w+(?:\[\d+\])?)\)\)")


def slot_bytes(text):
    """The low byte of a local array's element read as a byte, as the code's `movzx r, byte ptr [esp+N]` does: as an
    int's low byte c2 loads the int and takes al and ah from it (Spore 00874d20, 00874c00)."""
    return _SLOTBYTE.sub(r"(*(unsigned char*)&\1)", text)


_NOT = {"<=": ">", ">=": "<", "<": ">=", ">": "<="}


def minmax(text):
    """`a = A; b = B; if (a <= b) { a = b; }` is `a = A > B ? A : B;` (a MAX macro on two places): c2 keeps the jump
    where the arms read memory, and makes the copy of a variable a cmov (Spore 00854300, 0085a3e0)."""
    L, k, done = text.split("\n"), 0, False
    while k + 2 < len(L):
        c = re.match(r"^( +)if \((?:\((?:unsigned )?int\)\()?(t\d+)\)? (<=|>=|<|>) (?:\((?:unsigned )?int\)\()?(t\d+)\)?\) \{$", L[k])
        m = c and re.match(r"^ +%s = (?:\(\w+\))?\(?%s\)?;$" % (c.group(2), c.group(4)), L[k + 1])
        if not m or L[k + 2].strip() != "}":
            k += 1
            continue
        a, b, ind = c.group(2), c.group(4), c.group(1)
        sets = {}
        q = k - 1
        while q >= 0 and k - q <= 3 and len(sets) < 2:
            m = _SET.match(L[q])
            if not m or m.group(1) != ind or m.group(2) in sets:
                break
            if m.group(2) in (a, b) and "*(" in m.group(3) and not re.search(r"->|\bFUN_|\w = ", m.group(3)):
                sets[m.group(2)] = q
            elif re.search(r"\b(?:%s|%s)\b" % (a, b), L[q]):
                break
            q -= 1
        if a not in sets:
            k += 1
            continue
        A = _SET.match(L[sets[a]]).group(3)
        B = _SET.match(L[sets[b]]).group(3) if b in sets else b
        if b in sets and any(re.search(r"\b%s\b" % b, l) for l in L[k + 3:]) and not any(
                re.match(r"^ +%s = " % b, l) for l in L[k + 3:]):
            k += 1
            continue
        u = "(unsigned int)" if "(unsigned int)" in L[k] else ""
        new = "%s%s = %s(%s) %s %s(%s) ? %s : %s;" % (ind, a, u, A, _NOT[c.group(3)], u, B, A, B)
        L[k:k + 3] = [new]
        for q in sorted((sets[x] for x in sets if x == a or b in sets), reverse=True):
            del L[q]
            k -= 1
        done = True
        k += 1
    return "\n".join(L) if done else None


def retsplit(text):
    """`if (c) { t = X; } return t;` is `if (c) { return X; } return t;`: two returns are a jump, one a cmov
    (Spore 00ebfd50)."""
    f = lambda m: "%s%s    return %s;\n%s}\n%sreturn %s;" % (m.group(1), m.group(2), m.group(4), m.group(2), m.group(2),
                                                          m.group(5))
    x = re.sub(r"(?m)^(( +)if \(.*\) \{\n) +(t\d+) = (.*);\n\2\}\n\2return ((?:\(\w[\w ]*\))?\(?\3\)?);$", f, text)
    return x


def kept_zero(text):
    """`if (a) { x = 2; } else { if (b) { x = 1; } else { return r; } } REST` is `x = 0; if (a) { x = 2; } else if (b)
    { x = 1; } if (x == 0) { return r; } REST`: c2 sends the arm that leaves x zero past the test to the return
    (Spore 00ebfd50). Every arm that falls on must set the same variable to a constant that is not 0."""
    import degoto as D
    lines = text.split("\n")
    out, done = list(lines), False

    def leaves(lst, acc):
        """The ends of an if's arms: (list, its last statement)."""
        n = lst[-1] if lst else None
        if n is not None and n.kind == "if" and n.els is not None:
            leaves(n.then, acc)
            leaves(n.els, acc)
        else:
            acc.append(lst)
        return acc

    def walk(lst):
        for i, n in enumerate(lst):
            for _r, sub in D.children(n):
                if walk(sub):
                    return True
            if n.kind != "if" or n.els is None or i + 1 >= len(lst):
                continue
            ls = leaves([n], [])
            rets = [x for x in ls if x and x[-1].kind == "ret" and len(x) <= 2 and all(y.kind == "stmt" for y in x[:-1])]
            falls = [x for x in ls if not any(x is y for y in rets)]
            if len(rets) != 1 or len(falls) < 2:
                continue
            ms = [x and x[-1].kind == "stmt" and re.match(r"^(t\d+) = (?:\(int\)|\()*(-?\d+)\)*;$", x[-1].text.strip())
                  for x in falls]
            if not all(ms) or len({m.group(1) for m in ms}) != 1 or any(int(m.group(2)) == 0 for m in ms):
                continue
            x, r = ms[0].group(1), rets[0]
            R = list(r)
            del r[:]
            lst[i + 1:i + 1] = [D.N("if", cond="%s == (int)0" % x, then=R, els=None)]
            lst.insert(i, D.N("stmt", text="%s = (int)((int)0);" % x))
            return True
        return False

    def clean(lst):
        for n in lst:
            for _r, sub in D.children(n):
                clean(sub)
            if n.kind == "if" and n.els is not None:
                if not n.then and n.els:
                    n.cond, n.then, n.els = D.negate(n.cond), n.els, None
                elif not n.els:
                    n.els = None
    try:
        for s, a, e in reversed(D._bodies(lines)):
            decl, rest = D._decls_split(lines[a:e])
            body = D.parse(rest)
            if walk(body):
                clean(body)
                out[a:e] = decl + D.emit(body)
                done = True
    except D.Fail:
        return None
    return "\n".join(out) if done else None


def arm_calls(text, which=None):
    """`if (a) { v = X; } else { v = Y; } F(v);` is the call written in each arm (`if (a) { F(X); } else { F(Y); }`):
    c2 merges the arms' equal ends afterwards, as far as they are equal (Spore 0096bb80: `old->Release()` in both arms)."""
    import degoto as D
    lines = text.split("\n")
    out, seen = list(lines), [0]

    def falls(lst, v, acc):
        """The arms' ends that fall on, each with v set in its own list. False: not this shape."""
        n = lst[-1] if lst else None
        if n is not None and n.kind in ("ret", "break", "continue", "goto"):
            return True
        if n is not None and n.kind == "if" and n.els is not None:
            return falls(n.then, v, acc) and falls(n.els, v, acc)
        if not any(x.kind == "stmt" and re.match(r"^%s = " % v, x.text.strip()) for x in lst):
            return False
        acc.append(lst)
        return True

    def walk(lst, body_text):
        ch = False
        for i, n in enumerate(list(lst)):
            for _r, sub in D.children(n):
                ch |= walk(sub, body_text)
        i = 0
        while i + 1 < len(lst):
            n, c = lst[i], lst[i + 1]
            i += 1
            if n.kind != "if" or not n.els or c.kind != "stmt" or not re.search(r"\)->\w+\(|\bFUN_\w+\(", c.text):
                continue
            for v in dict.fromkeys(re.findall(r"\bt\d+\b", re.sub(r"^t\d+ = ", "", c.text.strip()))):
                uses = len(re.findall(r"\b%s\b(?! = )" % v, body_text))
                if uses != 1 + len(re.findall(r"(?m)^ *(?:unsigned )?\w+ %s;$" % v, body_text)) + sum(
                        len(re.findall(r"\b%s\b(?! = )" % v, "\n".join(D.emit([n])))) for _ in (0,)):
                    continue
                acc = []
                if not falls([n], v, acc) or not 2 <= len(acc) <= 4:
                    continue
                seen[0] += 1
                if which is not None and seen[0] != which:
                    break
                for x in acc:
                    x.append(D.N("stmt", text=c.text))
                del lst[i]
                ch = True
                break
        return ch
    done = False
    try:
        for _s, a, e in reversed(D._bodies(lines)):
            decl, rest = D._decls_split(lines[a:e])
            body = D.parse(rest)
            if walk(body, "\n".join(decl + rest)):
                out[a:e] = decl + D.emit(body)
                done = True
    except D.Fail:
        return None
    arm_calls.count = seen[0]
    return "\n".join(out) if done else None


def arm_call_each(text):
    if not arm_calls(text) or arm_calls.count < 2:
        return []
    return [("armcall-%d" % k, x) for k in range(1, min(arm_calls.count, 6) + 1) for x in [arm_calls(text, k)] if x]


def rank(sc):
    """Closer first: instructions that align, then bytes that differ."""
    return (sc.get("status") != "MATCH", -(sc.get("ins") or 0), sc.get("bdiff") if sc.get("bdiff") is not None else 1 << 30)


SHAPES = ("late", "dupcase", "slotbyte", "minmax", "retsplit", "keptzero", "index", "bump", "armcall")      # readings of a place or a switch: on every version, the far ones too


def _distinct(pool, done, n):
    """The closest n versions not yet read, one for each result (two with the same figures have the same code)."""
    out, seen = [], set()
    for x in pool:
        k = (x[0].get("ins"), x[0].get("bdiff"), x[0].get("osz"))
        if k in seen:
            continue
        seen.add(k)
        out.append(x)
        if len(out) >= n:
            break
    return [x for x in out if x[2].strip() not in done]


def climb(tried, va, comp, budget, width=5, rounds=5, extra=None):
    """tried: [(score, name, text)] so far; comp(text) -> score or None. -> (score, name, text) of a match or None,
    how many were compiled, and all of them, the closest first. extra(text) -> [(name, text)]: readings that need the
    original's code (schedfix2.forms). comp may have ahead() and has() (clbatch.Texts: the texts are compiled in groups)."""
    from clbatch import now
    ahead, has = getattr(comp, "ahead", lambda items, *_a: items), getattr(comp, "has", lambda _t: False)
    t0, n, seen, done = now(), 0, {t.strip() for _s, _n, t in tried}, set()
    pool = sorted(tried, key=lambda x: rank(x[0]))
    only = [x for x in SHAPES if _on(x)]
    for r in range(rounds):
        todo = _distinct(pool, done, width if r else 20)
        if r and not todo:
            break

        def versions():
            for sc, name, text in todo:
                if r:
                    done.add(text.strip())
                rs = readings(text, va, only if not r else None)
                if extra:
                    try:
                        rs = extra(text) + rs
                    except Exception:
                        pass
                n_sh = sum(1 for x in rs if x[0] in only)
                if not r and n_sh > 1:            # every shape that applies, at once
                    x, tags = text, []
                    for tag in only:
                        got = readings(x, va, (tag,))
                        if got:
                            x, tags = got[0][1], tags + [tag]
                    if len(tags) > 1:
                        rs.append(("+".join(tags), x))
                for tag, x in rs:
                    yield sc, name, tag, x
        for sc, name, tag, x in ahead(versions(), t0 + budget, seen):
            if x.strip() in seen:
                continue
            if now() - t0 > budget and not has(x):
                return None, n, pool
            seen.add(x.strip())
            got = comp(x)
            n += 1
            if not got:
                continue
            y = (got, "%s>%s" % (name, tag), x)
            if got.get("status") == "MATCH":
                return y, n, pool
            if got.get("status") == "DIFF" and (r or rank(got) < rank(sc)):     # a shape that brought nothing
                pool.append(y)                                              # takes no place in the next round
        pool.sort(key=lambda x: rank(x[0]))
    return None, n, pool
