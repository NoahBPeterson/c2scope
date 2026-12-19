"""Which values the source named, read off the registers (docs/c2/regalloc.md 6).

c2 colours a named variable: it gets the first register free over its life (eax, ecx, edx). A value written where it is
used is a scratch temporary: at /O2 it gets the next free register of eax -> ecx -> edx after the last temporary's, one
cursor for the whole function. decide(lf) walks a lifted function's code with that cursor and finds the assignment of
named / in place that explains the registers with the fewest named values:

  {web name: (cost if in place, cost if named)}      for each value computed once and read once in eax / ecx / edx
  {web name: "chain"}                                for one the next instruction turns into its result in the same
                                                     register (`mov eax, [p]; add eax, 8`): no evidence
"""
import collections, os

ROT = ("eax", "ecx", "edx")


def _plain_calls(lf):
    """The calls that take nothing in ecx: lift2il's facts list ecx read by every call."""
    if os.environ.get("L2C_ROTCALLS", "1") != "1":
        return set()
    this = set()
    for x in lf.lines:
        if x.startswith("I ") and " OPCALL " in x and ("thiscall=1" in x or "fastcall" in x):
            this.add(int(x.split()[1], 16))
    return {k for k, i in enumerate(lf.ins) if i.mnemonic == "call" and i.address not in this}


def _live(lf):
    """live[k]: the registers of ROT whose value is read after instruction k (before being written)."""
    n, plain = len(lf.bl), _plain_calls(lf)
    out, inn = [set() for _ in range(n)], [set() for _ in range(n)]

    def back(bn, live, rec=None):
        for k in reversed(lf.bl[bn]):
            if rec is not None:
                rec[k] = set(live)
            rd, wr = lf.acc[k]
            live = (live - set(wr)) | {r for r in rd if r in ROT and not (r == "ecx" and k in plain)}
        return live
    ch = True
    while ch:
        ch = False
        for bn in range(n - 1, -1, -1):
            o = set().union(*[inn[s] for s in lf.succ.get(bn, ())])
            i = back(bn, o)
            if o != out[bn] or i != inn[bn]:
                out[bn], inn[bn], ch = o, i, True
    rec = {}
    for bn in range(n):
        back(bn, out[bn], rec)
    return rec


RMW = ("add", "sub", "and", "or", "xor", "imul", "shl", "sar", "shr", "lea", "mov", "neg", "not", "inc", "dec")


def _bits():
    return int(os.environ.get("L2C_ROTIL", "31"))


def _under_this(lf):
    """The instructions that compute a method call's target: the IL puts its object in ecx first."""
    out, plain = set(), _plain_calls(lf)
    for ks in lf.bl:
        run = []
        for k in ks:
            if lf.ins[k].mnemonic != "call":
                run.append(k)
                continue
            o = lf.ins[k].operands[0]
            if k not in plain and o.type != 2:
                want = {lf.md.reg_name(q) for q in ((o.reg,) if o.type == 1 else (o.mem.base,)) if q}
                for j in reversed(run):
                    w = set(lf.acc[j][1]) & want
                    if w and lf.ins[j].mnemonic == "mov":
                        want -= w
                        out.add(j)
                        want |= {r for r in lf.acc[j][0] if r in ("eax", "edx") and "[" + r in lf.ins[j].op_str}
            run = []
    return out


def _il_order(lf, got):
    """The picks in the order of the IL: c2 gives the registers before its scheduler moves anything (regalloc.md 6).
    Between two calls the arguments come first and the call's object and target last, wherever their loads stand."""
    at = {g[0]: g for g in got}
    out, plain = [], _plain_calls(lf)
    for ks in lf.bl:
        run = []
        for k in ks:
            if lf.ins[k].mnemonic == "call":
                out += _region(lf, run, k, at, k in plain)
                run = []
            else:
                run.append(k)
        out += [at[k] for k in run if k in at]
    return out


def _region(lf, run, call, at, plain):
    inside = set(run)
    use = collections.defaultdict(set)            # instruction -> the instructions of the region that read its value
    for k in run + [call]:
        rd = set(lf.acc[k][0])
        if k == call:
            rd = {r for r in rd if r != "ecx" or not plain}
            for o in lf.ins[k].operands:
                for q in (o.reg,) if o.type == 1 else (o.mem.base, o.mem.index) if o.type == 3 else ():
                    if q:
                        rd.add(lf.md.reg_name(q))
        for r in rd:
            for j in reversed([x for x in run if x < k]):
                if r in lf.acc[j][1]:
                    use[j].add(k)
                    break
    late = set()
    for k in reversed(run):                       # only the call itself reads it, at the end
        if use[k] and all(u == call or u in late for u in use[k]) and lf.ins[k].mnemonic in ("mov", "lea", "add"):
            late.add(k)
    if not any(lf.ins[k].mnemonic == "push" for k in run):
        return [at[k] for k in run if k in at]
    return [at[k] for k in run if k in at and k not in late] + [at[k] for k in run if k in at and k in late]


def picks(lf, chains=None):
    got = _picks(lf, chains)
    return _il_order(lf, got) if _bits() & 4 else got


def _picks(lf, chains=None):
    """[(instruction, register, web name, last reader, one def and one reader?)] of the values picked in ROT."""
    uses, defs = collections.defaultdict(set), collections.defaultdict(set)
    plain = _plain_calls(lf)
    for (k, r), _d in lf.reach.items():
        if r in ROT and not (r == "ecx" and k in plain):
            uses[lf.var_read(k, r)].add(k)
    got = []
    for k, i in enumerate(lf.ins):
        for r in lf.acc[k][1]:
            if r in ROT:
                defs[lf.var_written(k, r)].add(k)
    for k, i in enumerate(lf.ins):
        m = i.mnemonic
        if m in ("call", "cdq", "idiv", "div", "mul", "ret", "cwde") or m.startswith(("rep", "cmps", "scas", "stos", "movs ")):
            continue
        wr = [r for r in lf.acc[k][1] if r in ROT]
        if len(wr) != 1:
            continue
        r = wr[0]
        if r in lf.acc[k][0] and not (m in ("mov", "movzx", "movsx", "lea") or m == "xor"):
            continue                                  # `add eax, 4`: keeps its register
        w = lf.var_written(k, r)
        u = sorted(uses.get(w, ()))
        if not u:
            continue
        if all(lf.ins[x].mnemonic == "call" for x in u) and r == "ecx":
            continue                                  # a call's `this`
        if _bits() & 8 and (r == "ecx" and all(lf.ins[x].mnemonic in ("call", "jmp") for x in u) or
                            r == "eax" and all(lf.ins[x].mnemonic in ("ret", "cdq", "idiv", "div") for x in u) or
                            r == "edx" and all(lf.ins[x].mnemonic in ("idiv", "div") for x in u)):
            continue                                  # copied into a fixed register: it takes that one, the cursor stays
        one = len(defs[w]) == 1 and len(u) == 1 and u[0] > k
        if one and r in lf.acc[u[0]][1] and lf.ins[u[0]].mnemonic in RMW and \
                lf.var_written(u[0], r) != w and chains is not None:
            load = lf.ins[u[0]].mnemonic in ("mov", "movzx", "movsx") and "[" in lf.ins[u[0]].op_str
            if load and _bits() & 1:
                got.append((k, r, w, u[-1], one))     # `mov ecx, [esi]; mov ecx, [ecx + 8]`: two values
                continue
            if not load and _bits() & 2:
                got.append((k, r, w, u[-1], None))    # (a pick, or a named value's first: it tells nothing)
            chains.add(w)                             # `mov eax, [p]; add eax, 8`: the register is the sum's, no pick
            continue
        got.append((k, r, w, u[-1], one))
    return got


def decide(lf):
    chains = set()
    live, P = _live(lf), picks(lf, chains)
    bl_of = {k: b for b, ks in enumerate(lf.bl) for k in ks}
    late = _under_this(lf) if _bits() & 8 else set()

    def free(q, k, u):
        """Could a temporary made at k and last read at u sit in q?"""
        if q == "ecx" and k in late:
            return False
        if q in live[k] and not (q in lf.acc[k][1]):
            return False
        if bl_of[k] != bl_of.get(u):
            return True
        return not any(q in lf.acc[x][1] for x in range(k + 1, u)) and not any(
            lf.ins[x].mnemonic == "call" for x in range(k + 1, u))

    def nxt(c, k, r, u):
        """The register rotation gives from cursor c; r is free by construction."""
        for s in range(3):
            q = ROT[(c + s) % 3]
            if q == r or free(q, k, u):
                return q
        return None
    n = len(P)
    INF = 10 ** 6

    def named(k, r, u):
        """Could c2's colouring have given a named value r here: none of the registers before it is free."""
        return os.environ.get("L2C_ROTFIRST", "1") != "1" or not any(
            free(q, k, u) for q in ROT[:ROT.index(r)])
    F = [[INF] * 3 for _ in range(n + 1)]
    F[0][0] = 0
    steps = []
    for j, (k, r, w, u, one) in enumerate(P):
        st = []
        for c in range(3):
            opts = [("var", c, (1 if named(k, r, u) else 2) if one or one is None and _bits() & 16 else 0)]   # named: the cursor stays
            if nxt(c, k, r, u) == r:
                opts.append(("tmp", (ROT.index(r) + 1) % 3, 1 if one is False else 0))
            st.append(opts)
            for _t, c2, cost in opts:
                F[j + 1][c2] = min(F[j + 1][c2], F[j][c] + cost)
        steps.append(st)
    B = [[INF] * 3 for _ in range(n)] + [[0] * 3]
    for j in range(n - 1, -1, -1):
        for c in range(3):
            B[j][c] = min(cost + B[j + 1][c2] for _t, c2, cost in steps[j][c])
    out = {}
    for j, (k, r, w, u, one) in enumerate(P):
        if one:
            best = {"tmp": INF, "var": INF}
            for c in range(3):
                for t, c2, cost in steps[j][c]:
                    best[t] = min(best[t], F[j][c] + cost + B[j + 1][c2])
            out[w] = (best["tmp"], best["var"])
    for w in chains:
        out[w] = "chain"
    if os.environ.get("L2C_ROTCHAIN") == "1":
        for j, (k, r, w, u, one) in enumerate(P):
            if one is None and w in chains:
                best = {"tmp": INF, "var": INF}
                for c in range(3):
                    for t, c2, cost in steps[j][c]:
                        best[t] = min(best[t], F[j][c] + cost + B[j + 1][c2])
                if best["var"] < best["tmp"]:
                    out[w] = (best["tmp"], best["var"])
    return out


def sums(lf):
    """The webs that are a call's object computed as `lea ecx, [r + K]` from another register: the sum is the call's own
    expression and r the value that has a name (`p = *it; p->m.f()`)."""
    return {lf.var_written(k, "ecx") for k, i in enumerate(lf.ins)
            if i.mnemonic == "lea" and _re.match(r"^ecx, \[e[acd]x \+ \w+\]$", i.op_str)}


def early(lf):
    """The webs that are a call's object, computed (`add ecx, 28`, `lea ecx, [esi + 28]`) ahead of the last argument's
    push. Both wait for the call alone, so the scheduler keeps their order in the source (sched.md 7: ties): the
    address was taken before the arguments, into a pointer (`T* p = &g->m; p->f(x)`)."""
    out = set()
    for k, i in enumerate(lf.ins):
        if i.mnemonic not in ("add", "lea") or not i.op_str.startswith("ecx, "):
            continue
        push = False
        for j in range(k + 1, min(k + 12, len(lf.ins))):
            m = lf.ins[j].mnemonic
            if m == "push":
                push = True
            elif m == "call":
                if push:
                    out.add(lf.var_written(k, "ecx"))
                break
            elif m.startswith(("j", "ret")) or "ecx" in lf.acc[j][1] or "[ecx" in lf.ins[j].op_str:
                break                                 # (its vtable's load waits for it: no tie)
    return out


# ---- applying it to a lifted unit's text

import re as _re
_CAST = _re.compile(r"\((?:unsigned |signed )?(?:int|char|short|bool|float)\)")


WIDE = os.environ.get("L2C_ROTWIDE", "pir")       # p parameters, i conditions, r returns: where the model is sure


def in_place(text, lf, how=None):
    """The unit with the values its registers show were written in place put there (l2c_nest.nest), or None."""
    import l2c_nest
    how = how or {}
    D, named = decide(lf), early(lf)
    import unsched
    summed = sums(lf)
    bases = {lf.var_read(k, r) for k, i in enumerate(lf.ins) if i.mnemonic == "lea" and
             _re.match(r"^ecx, \[e[acd]x \+ \w+\]$", i.op_str) for r in ("eax", "ecx", "edx") if "[" + r in i.op_str}
    placed, ahead = unsched.argument_order(lf)

    def take(t, e, s, ty):
        bare = _CAST.sub("", e).strip("() ")
        q = D.get(t)
        sure = bool(q and q != "chain" and q[0] < q[1]) and WIDE
        if sure and "p" in WIDE and _re.match(r"^a\d+$", bare) and not _re.search(r"&\(?%s\b" % bare, text):
            return not s.startswith(("} while", "while", "switch"))
        if ty in ("float", "double") or bare in ("true", "false") or _re.match(r"^(-?[\d.]+f?|a\d+|self|t\d+)$", bare):
            return False
        if s.startswith(("} while", "while", "switch")) or s.startswith("if") and not (
                sure and "i" in WIDE and not _re.search(r"&&|\|\||, ", s)) or s.startswith("return") and not (
                sure and "r" in WIDE):
            return False
        load = bool(_re.search(r"\*\([\w ]+\*\)", e))
        if t in placed and l2c_nest.has_call(s) and not load:
            return how.get("placed", True)
        if (t in ahead or t in bases) and not (t in ahead and load):
            return False
        if _re.search(r"\*\)\(%s\)\)->" % t, s):          # a call's object
            if t in summed and not load and t not in named:
                return True
            return load and how.get("this", True) and t not in named
        q = D.get(t)
        if _re.search(r"= \(int\)\(%s \+ \(int\)\(-\d+\)\);$" % t, s):
            return False                                 # `add r, -1`: in place it is `sub r, 1` (an update of memory)
        if q == "chain":
            return load and how.get("rmw", True)
        if q and q[0] < q[1]:
            return True
        m = _re.match(r"^(t\d+) = \(int\)\(%s \+ \(int\)\(?-?\d+\)?\);$" % t, s)
        if m and load and how.get("chain") and _re.search(r"\*\)\(%s\)\)->" % m.group(1), text):
            return True                                  # `mov ecx, [p]; add ecx, 8; call`
        return bool(q and q[0] == q[1] and how.get("tie") and load)
    return l2c_nest.nest(text, None, take)


# ---- the order of two definitions, read off the callee-saved registers

RANK = {"esi": 0, "edi": 1, "ebx": 2, "ebp": 3}
_ST = _re.compile(r"^( +)(t\d+) = (\(int\)\((.*)\));$")


def _saved(lf):
    out = {}
    for k, i in enumerate(lf.ins):
        for r in lf.acc[k][1]:
            if r in RANK:
                out.setdefault(lf.var_written(k, r), set()).add(r)
    return {w: RANK[next(iter(s))] for w, s in out.items() if len(s) == 1}


def defined_first(text, lf):
    """`e = this->mpEnd; q = p + 32; f(a, e, q)` with q in the earlier of two callee-saved registers: of two values c2
    ranks the same the one defined first is coloured first (regalloc.md 3.4), so q was, and the scheduler moved the
    load up (Spore 006535b0: `++q; f(a, mpEnd, q)`)."""
    W, ls, ch = _saved(lf), text.split("\n"), False
    for k in range(len(ls) - 1):
        a, b = _ST.match(ls[k]), _ST.match(ls[k + 1])
        if not a or not b or a.group(1) != b.group(1):
            continue
        x, y = a.group(2), b.group(2)
        if x not in W or y not in W or W[x] <= W[y] or _re.search(r"\b%s\b" % x, b.group(3)):
            continue
        if not _re.match(r"^\*\(int\*\)\(\(char\*\)\(t\d+\)(?: \+ \d+)?\)$", a.group(4)) or not _re.match(
                r"^t\d+ [-+] \(int\)\(?-?\d+\)?$", b.group(4)):
            continue
        ls[k], ls[k + 1] = ls[k + 1], ls[k]
        ch = True
    return "\n".join(ls) if ch else None
