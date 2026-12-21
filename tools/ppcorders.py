#!/usr/bin/env python3
"""Which operand and call orders of a draft are right or wrong against the original, and what a key edit does to them
(Xbox 360 builds).  Doc: docs/c2/symkeys.md section 14.7

usage: symkeys.py sites  SRC --func F (--image GAME.pe --va VA | --asm-vs ORIG) --c2 6251 [-- <cl args>]
       symkeys.py whatif SRC --func F (--image .. --va .. | --asm-vs ORIG) EDIT [EDIT..] | --batch FILE [--compact]
       symkeys.py levers SRC --func F (--image .. --va .. | --asm-vs ORIG) [--classes frame,tmp,hash,move,name]
                         [--n ..|--max N] [--depth 1|2] [--pool K] [--top N] [--site LINE:A>B ..]
       (symkeys.py hands these over when the build is PowerPC and an original is given)

sites    every pass-2 sort and evaluation-order row with its verdict:
           right   our instruction and the instructions that make its two operands are the original's
           WRONG   the original has the two operands (or the two calls) the other way round
           unread  neither can be said (the word differs in another way, or no instruction shows the order)
whatif   the orders an edit set flips, as FIX (wrong now), BREAK (right now) or unread, and the wrong ones left.
levers   searches edits that flip every WRONG order and break no right one: add / sub of keys (as levers --site), a
         declaration moved (move:V,W), an optimiser temporary kept in a named local (name:$oN@W); singles, then pairs
         of the best.  Ranked by wrong orders left + right ones broken, then unread flips.  A --site adds a wanted
         order the words do not show.

The verdict compares instructions, not whole functions, so it needs both columns aligned: word for word when the draft
has the original's length (most near misses), else equal runs of masked mnemonics.  An operand is identified by the
instruction that last wrote its register, a call by its target and its `this`.
"""
import collections, os, re, struct, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import c2trace   # noqa: E402

# three-register instructions whose two sources a commutative sort orders: (mnemonic, index of the first source)
COMM = re.compile(r"(add|addo|and|or|xor|nand|nor|eqv|mullw|mulld|mulhw|mulhwu|fadd|fadds|fmul|fmuls|vaddfp|vmulfp|"
                  r"vadd\w+|vand|vor|vxor|fmadd|fmadds|fmsub|fmsubs|fnmadd|fnmadds|fnmsub|fnmsubs|vmaddfp|vmaddcfp|"
                  r"vnmsubfp)(128)?\.?$")
NODEST = re.compile(r"(st|cmp|fcmp|b|mt|dcb|icb|tw|td|sync|isync|eieio|lwsync|nop|vcmp\w+\.)")


class Col:
    """One column (ours or the original's): decoded words, the writer of a register before an instruction, calls."""

    def __init__(self, texts):
        self.t = []
        for x in texts:
            p = x.split(None, 1)
            self.t.append((p[0].lower() if p else "", [o.strip() for o in p[1].split(",")] if len(p) > 1 else []))
        self.calls = [k for k, (m, _o) in enumerate(self.t) if m in ("bl", "bctrl", "blrl")]

    def writer(self, k, reg):
        """Index of the last instruction before k that writes reg (a call writes r3 / f1), or None."""
        for i in range(k - 1, -1, -1):
            m, o = self.t[i]
            if m in ("bl", "bctrl", "blrl"):
                if reg in ("r3", "f1", "fr1", "fp1", "v1", "vr1", "v2", "vr2"):
                    return i
            elif o and o[0] == reg and not NODEST.match(m):
                return i
        return None

    def body(self, i):
        """An instruction without the register it writes."""
        m, o = self.t[i]
        return (m,) + tuple(o[1:]) if not NODEST.match(m) else (m,) + tuple(o)

    def callsig(self, k):
        """What a call is of: its target and its first argument (`this`), each written out through the instructions
        since the previous call that compute it.  Other registers written there may belong to the statement before."""
        n = self.calls.index(k)
        lo = self.calls[n - 1] + 1 if n else 0

        def chain(at, reg, depth):
            i = next((i for i in range(at - 1, lo - 1, -1) if self.t[i][1][:1] == [reg] and not NODEST.match(self.t[i][0])),
                     None)
            if i is None or depth > 5:
                return reg
            m, o = self.t[i]
            return "%s(%s)" % (m, ",".join(re.sub(r"\b[rf]\d+\b", lambda x: chain(i, x.group(0), depth + 1), y) for y in o[1:]))
        m, o = self.t[k]
        tgt = (m,) + tuple(o)
        if m == "bctrl":
            at = next((i for i in range(k - 1, lo - 1, -1) if self.t[i][0] == "mtctr"), None)
            tgt = (m, chain(at, self.t[at][1][0], 0) if at is not None else "?")
        return tgt + (chain(k, "r3", 0),)


def _pair(col, k, first):
    """[(identity, writer index)] of the two sources of col's instruction k."""
    out = []
    for r_ in col.t[k][1][first:first + 2]:
        i = col.writer(k, r_)
        if i is None:
            out.append((("arg", r_), None))
        elif i in col.calls:
            out.append((("call",) + col.callsig(i), i))
        else:
            m, o = col.t[i]
            if m in ("mr", "fmr", "vmr") and len(o) > 1:       # a call's result (or a value) kept in another register
                j = col.writer(i, o[1])
                if j is not None and j in col.calls:
                    out.append((("call",) + col.callsig(j), j))
                    continue
            out.append((col.body(i), i))
    return out


def _judge(a, b):
    """'right' / 'wrong' / None from the two operands' identities in our order (a) and the original's (b)."""
    ia, ib = [x[0] for x in a], [x[0] for x in b]
    if ia[0] == ia[1]:                      # the same text twice: only the place tells them apart
        ia, ib = [x[1] for x in a], [x[1] for x in b]
    if None in ia + ib and ia != ib:
        return None
    return "right" if ia == ib else "wrong" if ia == ib[::-1] else None


class Orders:
    """The verdict of every pass-2 order of one traced function: self.v {event index: (verdict, our word index, why)}."""

    def __init__(self, src, func, cl, image=None, va=None, size=None, asm_vs=None, keep=None):
        import addrwhy, opsites, symkeys, x360check
        sys.path.insert(0, os.path.join(HERE, "x360"))
        import ppcalign
        self.S = symkeys
        keep = keep or tempfile.mkdtemp(prefix="ppcorders_")
        os.makedirs(keep, exist_ok=True)
        funcs, bundle = opsites.trace_bundle(os.path.abspath(src), cl, keep=keep, func=func)
        self.f = f = next((x for x in funcs if x.name and c2trace.func_match(func, x.name)), None)
        if f is None:
            sys.exit("symkeys: %s not compiled" % func)
        b = bundle["funcs"][f.name]
        obj = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".obj")
        words, rel = ppcalign.coff(obj, f.name)
        fin = [x for x in b.get("final") or [] if x.startswith("I ")]
        n = len(fin) if 0 < len(fin) <= len(words) else len(words)
        words = list(words[:n])
        try:
            ow, base = ppcalign.orig_words(asm_vs, f.name, image, va, size or 4 * n)
        except (OSError, ValueError) as x:
            sys.exit("symkeys: the original: %s" % x)
        dis = x360check.dis_word
        ours = [dis(struct.pack(">I", w), 4 * k) for k, w in enumerate(words)]
        orig = [dis(struct.pack(">I", w), base + 4 * k) for k, w in enumerate(ow)]
        self.al = al = addrwhy.ppc_align(ours, orig)
        # a relocated word that fits is the same instruction: give both columns our text with the symbol
        self.same = set()
        for k in range(len(words)):
            if k not in al:
                continue
            j = al[k]
            if (words[k] ^ ow[j]) & ppcalign.mask(rel.get(k)) == 0:
                self.same.add(k)
                if k in rel:
                    ok = ppcalign.target_ok(ow[j], j, rel[k], base) if rel[k][0] == 6 else None
                    if ok is False:
                        self.same.discard(k)
                        orig[j] = "bl %08x" % (base + 4 * j)
                        ours[k] = "bl %s" % rel[k][1]
                        continue
                    ours[k] = orig[j] = "%s %s" % (ours[k].rsplit(",", 1)[0] if "," in ours[k] else ours[k].split()[0],
                                                   "" if rel[k][0] != 6 else rel[k][1])
        self.ours, self.orig, self.nwords, self.norig = ours, orig, len(words), len(ow)
        self.A, self.B = Col(ours), Col(orig)
        self.fin = fin if len(fin) == len(words) else []
        self.line = [int(x.split()[3]) if len(x.split()) > 3 and x.split()[3].isdigit() else -1 for x in self.fin]
        self.byptr = {int(x.split()[1], 16): k for k, x in enumerate(self.fin)}
        low = {q: t for q, _m, t in opsites.il_instrs(b.get("lowered") or [])}
        cg = {q: t for q, _m, t in opsites.il_instrs(b.get("codegen") or [])}
        # X-form addresses: which sort each belongs to (addrwhy's pairing)
        xsort = {}
        srt = addrwhy.ppc_sorts(f, b, symkeys)
        ordk = symkeys.sort_ordinals(f)
        ev_of = {k: i for i, k in ordk.items()}
        for k, t in enumerate(ours):
            if self.fin and addrwhy.ppc_xform(t) and addrwhy.ppc_xform(t)[0] != "0":
                hit, rev, _how = addrwhy.ppc_pair(addrwhy.ppc_names(int(self.fin[k].split()[1], 16), self.fin[k], low), srt)
                for x in hit + rev:
                    xsort.setdefault(ev_of[x[0]], []).append(k)
        self.v = {}
        sorts = [i for i, e in enumerate(f.events) if symkeys.is_sort(e)]
        ptr = dict(zip(sorts, b.get("ptrs") or []))
        self.consts = 0             # a constant sorts last whatever the keys: such sorts are only counted
        for i, e in enumerate(f.events):
            if e[0] == "sort" and e[1] == 2 and len(e[4]) >= 2:
                if len([o for o in e[4] if o["kind"] not in (3, 4, 7, 8, 9)]) < 2:
                    self.consts += 1
                    continue
                self.v[i] = self._verdict(i, e, ptr.get(i), cg, xsort.get(i, []))

    def _names(self, k):
        """[(IL name, position)] of our instruction k's register sources."""
        body = self.fin[k].split("|", 1)[-1].split(";")[0]
        return re.findall(r"(?:^|\s)\w+=([\w$.@?]+):", body.split("<-", 1)[1]) if "<-" in body else []

    def _verdict(self, i, e, p, cg, xs):
        S = self.S
        if not self.fin:
            return None, None, "the encoder's IL and our words do not pair"
        why = []
        if S.is_eval(e):
            return self._line(e, "the order its operands are evaluated in shows in no single instruction")
        cand = [(k, len(self.A.t[k][1]) - 2) for k in xs]
        k = self.byptr.get(p)
        if k is not None and COMM.match(self.A.t[k][0]):
            cand.append((k, 1))
        if not cand and p in cg:
            # an OPMUL folded into fmadds, or an instruction lowered into a new tuple: by both operands' names
            import opsites
            nm = [x for x in opsites.il_srcs(cg[p])[:2]]
            if len(nm) == 2:
                cand = [(q, 1) for q in range(len(self.fin)) if self.line[q] == e[3] and COMM.match(self.A.t[q][0])
                        and self._names(q)[:2] in (nm, nm[::-1])]
        for k, first in cand:
            if k not in self.al:
                why.append("+0x%x has no counterpart" % (4 * k))
                continue
            j = self.al[k]
            (ma, oa), (mb, ob) = self.A.t[k], self.B.t[j]
            if ma != mb or len(oa) != len(ob):
                why.append("+0x%x: another instruction there" % (4 * k))
                continue
            got = _judge(_pair(self.A, k, first), _pair(self.B, j, first))
            if got is None and oa[first:first + 2] == ob[first:first + 2][::-1] and oa[first] != oa[first + 1]:
                # the registers are exchanged; their writers are the same instructions, or tell nothing against it
                wa = [self.A.writer(k, r) for r in oa[first:first + 2]]
                if all(w is None or w in self.same for w in wa):
                    got = "wrong"
            if got:
                return got, k, "+0x%x %s | %s" % (4 * k, self.ours[k], self.orig[j])
            why.append("+0x%x differs otherwise" % (4 * k))
        return self._line(e, "; ".join(why) or "no instruction shows its order")

    def _line(self, e, why):
        """No single instruction shows the order: two calls by what is called first, else right when every word of
        the source line is the original's."""
        ks = [k for k in range(len(self.fin)) if self.line[k] == e[3]]
        cs = [k for k in ks if k in self.A.calls]
        if all((o["w"] or 0) >> 24 >= 7 for o in e[4][:2]) and len(cs) == 2 and all(k in self.al for k in cs):
            a, b = [(self.A.callsig(k), k) for k in cs], [(self.B.callsig(self.al[k]), self.al[k]) for k in cs
                                                          if self.al[k] in self.B.calls]
            got = _judge(a, b) if len(b) == 2 and a[0][0] != a[1][0] else None
            if got:
                return got, cs[0], "calls at +0x%x and +0x%x" % (4 * cs[0], 4 * cs[1])
        if ks and all(k in self.same for k in ks):
            return "right", ks[0], "every word of line %d is the original's" % e[3]
        return None, None, why

    # ------------------------------------------------------------------------------------------------ reports

    def text(self, i):
        S, e = self.S, self.f.events[i]
        return "line %d %s: %s" % (e[3], e[2], " > ".join(S.opname(o) for o in e[4]))

    def count(self):
        c = collections.Counter(v[0] for v in self.v.values())
        return c["right"], c["wrong"], c[None]

    def header(self):
        r_, w, u = self.count()
        print("#### %s: %d pass-2 orders against the original: %d right, %d WRONG, %d unread (%d of %d words equal; %d sorts "
              "against a constant left out)" % (self.f.name, len(self.v), r_, w, u, len(self.same), self.norig, self.consts))

    def effect(self, newkey):
        """An edit's effect: dict(fix, brk, unread, left): event indices."""
        S, f = self.S, self.f
        fl = {id(e): how for e, how in S.flips(f, newkey, 2)}
        out = dict(fix=[], brk=[], unread=[], left=[], tie=[])
        for i, (v, _k, _why) in self.v.items():
            how = fl.get(id(f.events[i]))
            if how == "tie":
                out["tie"].append(i)
            if how is None or how == "tie" and v == "wrong":
                if v == "wrong":
                    out["left"].append(i)
            else:
                out["fix" if v == "wrong" else "brk" if v == "right" else "unread"].append(i)
        return out

    def print_effect(self, ef, newkey):
        S, f = self.S, self.f
        for k, tag in (("fix", "FIX   "), ("brk", "BREAK "), ("unread", "unread"), ("left", "still wrong")):
            for i in ef[k]:
                e = f.events[i]
                t = self.text(i)
                if k != "left":
                    r_ = S.nary_order(e[4], newkey)
                    t += "  ->  " + (" > ".join(S.opname(e[4][j]) for j in r_[0]) if r_ else "?")
                    if i in ef["tie"]:
                        t += "  (equal weights: the source order decides)"
                print("    %s %s" % (tag, t))


def keys_of(S, f, edits):
    return S.keys_after(f, S.apply_edits(f, edits))


def cmd_sites(o, a):
    S = o.S
    o.header()
    print(S.line_note(o.f))
    ordk = S.sort_ordinals(o.f)
    for i, (v, _k, why) in sorted(o.v.items(), key=lambda t: ({"wrong": 0, None: 1, "right": 2}[t[1][0]], t[0])):
        if v == "right" and not a.asm_all:
            continue
        print("%-6s K %4s %s\n         %s" % ({"wrong": "WRONG", None: "unread"}.get(v, v), ordk.get(i, "-"), o.text(i), why))
    if not a.asm_all:
        print("# the right ones: --asm-all")


def one_whatif(o, edits, compact, show=None):
    S, f = o.S, o.f
    nk = keys_of(S, f, edits)
    ef = o.effect(nk)
    tail = "%d fixed, %d BROKEN, %d unread flip, %d still wrong" % tuple(len(ef[k]) for k in ("fix", "brk", "unread", "left"))
    if compact:
        print("%s | %s" % (" ".join(edits), tail))
        return
    print("## edits: %s\n# %s" % (" ".join(edits), tail))
    o.print_effect(ef, nk)
    mv = [(s, k0, k1) for s, k0, k1 in S.whatif(f, edits, show) if k0 != k1]
    print("# %d keys move%s" % (len(mv), ": " + ", ".join("%s %d->%d" % (S.label(s), k0, k1) for s, k0, k1 in mv[:8]) +
                                (" .." if len(mv) > 8 else "") if mv else ""))


def cmd_whatif(o, a):
    o.header()
    sets = [a.edits] if not a.batch else [x.split() for x in (sys.stdin if a.batch == "-" else open(a.batch))
                                          if x.strip() and not x.startswith("#")]
    for ed in sets:
        try:
            one_whatif(o, ed, a.compact, a.show)
        except SystemExit as x:
            print("%s | error: %s" % (" ".join(ed), x))
        sys.stdout.flush()


def candidates(o, a, target, classes, ns):
    """The single edits levers tries: (edit, how much of a change it is)."""
    S, f = o.S, o.f
    deps = [s for i in target for x in f.events[i][4] for s in S.op_syms(x)]
    last = max(deps, key=lambda s: s.idx, default=None)
    if last is None:
        return []
    keep = deps
    out = []
    pts = S.candidate_points(f, last, not a.no_inline, "hash" in classes, a.per_expansion)
    for cls in classes:
        if cls in ("move", "name"):
            continue
        for anchor, _w, _at in S.prune_points(f, pts, cls)[0]:
            for sign in ("add", "sub"):
                for n in ns:
                    e = "%s:%s%s:%d" % (sign, cls, anchor, n)
                    e = e if a.per_expansion else S.expand_inline(f, e)
                    if sign == "add" or S.realizable(f, [e], keep):
                        out.append((e, n))
    locs = [s for s in f.syms if s.user and s.cls == "frame" and s.kind == 4 and s.inl is None and s.phase == "reader"
            and s.name and not s.name.startswith("$")]
    if "move" in classes:
        for v in locs:
            for w in locs:
                if w.line < v.line:
                    out.append(("move:%s,%s" % (S.anchor_of(f, v), S.anchor_of(f, w)), 1))
    if "name" in classes:
        for s in {id(s): s for s in deps if s.phase == "opt" and s.cls == "hash"}.values():
            for w in locs:
                out.append(("name:%s@%s" % (S.label(s), S.anchor_of(f, w)), 1))
    return list(dict.fromkeys(out))


def cmd_levers(o, a):
    import time
    t0 = time.time()
    S, f = o.S, o.f
    o.header()
    for t in a.site or []:
        st = S.parse_site(t)
        hits = S.site_events(f, st, 2)
        if not hits:
            sys.exit("--site %s: no pass-2 order with those operands (see sites)" % t)
        for e, ia, ib in hits:
            i = next(j for j, x in enumerate(f.events) if x is e)
            o.v[i] = ("right" if ia < ib else "wrong", None, "--site")
    wrong = [i for i, v in o.v.items() if v[0] == "wrong"]
    if not wrong:
        print("# no wrong order: nothing for keys to do")
        return
    stuck = []
    for i in wrong:
        ops = f.events[i][4]
        comp, _s, reach = S.decide(ops, 1, 0)
        print("  WRONG %s%s" % (o.text(i), "" if reach or len(ops) > 2 else "   (decided by %s: no key edit flips it; "
                                "tools/sulever.py)" % comp))
        if not reach and len(ops) == 2:
            stuck.append(i)
    target = [i for i in wrong if i not in stuck]
    if not target:
        print("# nothing left for keys to do")
        return
    classes = (a.classes or "frame,tmp,hash,move,name").split(",")
    ns = [int(x) for x in a.n.split(",")] if a.n else list(range(1, a.max + 1))
    # only sorts whose operands move with a key need weighing, and only their symbols a replay
    dep = [i for i in o.v if any(S.key_dependent(x) for x in f.events[i][4])]
    fk = S.FastKeys(f, {id(s) for i in dep for x in f.events[i][4] for s in S.op_syms(x)})

    def score(edits):
        try:
            nk = fk.keys(edits)
        except (SystemExit, KeyError, IndexError, ValueError, StopIteration):
            return None
        c = dict(fix=0, brk=0, unread=0)
        for i in dep:
            ops = f.events[i][4]
            how = pair_change(S, ops, nk)
            v = o.v[i][0]
            if how is None or how == "tie" and v == "wrong":
                continue
            c["fix" if v == "wrong" else "brk" if v == "right" else "unread"] += 1
        return c["fix"], c["brk"], c["unread"]
    cand = candidates(o, a, target, classes, ns)
    res = []
    for e, n in cand:
        r_ = score([e])
        if r_:
            res.append((len(target) - r_[0] + r_[1], r_[2], n, [e], r_))
    res.sort(key=lambda x: x[:3])
    singles = len(res)
    if a.depth >= 2:
        # pairs of edits that each fix something, and of a fixing edit with any that breaks nothing
        pool = [x for x in res if x[4][0]][:a.pool]
        for i, x in enumerate(pool):
            for y in pool[i + 1:]:
                ex, ey = x[3][0], y[3][0]
                if ex.rsplit(":", 1)[0] == ey.rsplit(":", 1)[0] and not ex.startswith(S.PY_EDITS):
                    continue
                if ex.startswith("name:") and ey.startswith(ex.split("@")[0] + "@"):
                    continue            # one temporary, two places
                r_ = score([ex, ey])
                if r_:
                    res.append((len(target) - r_[0] + r_[1], r_[2], x[2] + y[2] + 1, [ex, ey], r_))
    res.sort(key=lambda x: x[:3])
    full = [x for x in res if x[0] == 0]
    print("# %d single edits (%s; n %s), %d pairs in %.1f s: %d fix all %d and break none" % (
        singles, ",".join(classes), ",".join(map(str, ns)), len(res) - singles, time.time() - t0, len(full), len(target)))
    seen, shown = set(), 0
    for _c, _u, _n, ed, _r in res:
        if tuple(sorted(ed)) in seen or shown >= a.top or not _r[0]:
            continue
        seen.add(tuple(sorted(ed)))
        nk = keys_of(S, f, ed)
        ef = o.effect(nk)
        print("%s\n    %d of %d fixed, %d BROKEN, %d unread flip" % (" ".join(ed), len(ef["fix"]), len(wrong), len(ef["brk"]),
                                                                  len(ef["unread"])))
        gone = S.named_drops(f, [x for x in ed if x.startswith("sub:")])
        if gone:
            print("    removes: %s (each must be an unread local in the source)" % ", ".join(S.label(x) for x in gone))
        o.print_effect(dict(ef, fix=[], left=[]), nk)
        shown += 1


def pair_change(S, ops, nk):
    """flips()' answer for one sort: 'flip', 'tie' or None."""
    if len(ops) > 2:
        return S.nary_change(ops, nk)
    a, b = ops
    if a["w"] is None or b["w"] is None:
        return None
    wa, wb = S.op_weight(a, nk), S.op_weight(b, nk)
    if wa == a["w"] and wb == b["w"]:
        return None
    return "flip" if wa < wb else "tie" if wa == wb and a["w"] != b["w"] else None


def run(a, cl):
    """symkeys.py's hand-over: sites / whatif / levers with an original on a PowerPC build."""
    if a.from_ or not a.src:
        sys.exit("symkeys: --image / --asm-vs on this build needs the source (the verdicts need our compiled words)")
    if a.image and a.va is None:
        sys.exit("symkeys: --image needs --va")
    o = Orders(a.src, a.func, cl or ["/O2"], image=a.image, va=a.va, size=a.size, asm_vs=a.asm_vs)
    if a.cmd == "whatif" and not a.edits and not a.batch:
        sys.exit("symkeys: whatif needs an EDIT")
    {"sites": cmd_sites, "whatif": cmd_whatif, "levers": cmd_levers}[a.cmd](o, a)
    return 0
