#!/usr/bin/env python3
"""The register allocator run backwards: from the original's registers to what its input must have been.
Doc: docs/c2/regback.md

usage: regback.py SRC --func F --asm-vs ORIG.s [--c2 BUILD] [--reg VAR=REG ...] [--all] [--keep DIR] [-- <cl args>]

SRC is a draft that has the original's instructions but not all of its registers. The tool compiles it with the traced c2,
reads the original's register of every value (regmap), and for each value Color would have to give another register
prints

  needs     the exact condition at the moment the value is coloured, as inequalities over the weights: the register the
            original has is chosen if and only if they hold (ChoosePhysReg's inverse, proved against the machine code by
            tools/regsm/lockstep.py)
  ways      every single fact that satisfies an unmet inequality, in terms of what the source controls: which value is
            coloured first (and by how many priority points it is short), which values interfere, which copies exist
  order     the colouring order the original's registers imply, taken over all values together
  no web    whether the value can have been a scratch temporary instead: the pick RegAssign's rotation would make at that
            place, and whether every later scratch pick then agrees with the original better or worse than now

"no way that shows in the code" means: the register is free over the value's whole life in the original too, so nothing the
listing shows can have kept c2 from taking it. Then either a copy or a value that left no instruction was there, or the value
was no variable: the source reads the memory again and a late pass (LateGlobalOptimize, MscClean) reused the register.
"""
import argparse, collections, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

ORDER = ["eax", "ecx", "edx", "esi", "edi", "ebx", "ebp"]          # _RegOrders[0]: ties go to the earlier one
NUM = {"eax": 1, "ecx": 2, "edx": 3, "ebx": 4, "ebp": 6, "esi": 7, "edi": 8}
NAME = {v: k for k, v in NUM.items()}
ROT = ["eax", "ecx", "edx"]                                          # RegAssign's rotation


# ---------------------------------------------------------------- one step, forwards and backwards

def choose(avail, w):
    """ChoosePhysReg: the available register of least weight, ties to the earlier in ORDER."""
    best = None
    for r in ORDER:
        if r in avail and (best is None or w.get(r, 0) < w.get(best, 0)):
            best = r
    return best


def condition(avail, w, want):
    """choose(avail, w) == want if and only if want is available and every row here has slack >= 0.
    [(rival, slack)]: slack = weight(rival) - weight(want), less 1 when the rival comes first in ORDER (it wins ties)."""
    k = ORDER.index(want)
    return [(r, w.get(r, 0) - w.get(want, 0) - (1 if i < k else 0)) for i, r in enumerate(ORDER) if r in avail and r != want]


# ---------------------------------------------------------------- the values Color coloured

class Web:
    def __init__(s, p):
        c = p["choice"]
        s.pop, s.name, s.id, s.prio, s.ours = p["pop"], p["name"], (p["gr"], p["num"]), p["prio"], p["reg"]
        s.defo, s.ben, s.npass, s.kind = p["defOrd"], p["ben"], p["npass"], p["kind"]
        s.nrefs, s.single = p["x"]["nrefs"], p["x"]["single"]
        s.avail = {NAME[r] for r in c["avail"] if r in NAME}
        s.prefs = collections.Counter({NAME[r]: n for r, n in c["prefs"] if r in NAME})
        s.nbrs = [dict(id=(n["gr"], n["num"]), name=n["name"], ben=n["ben"], avail={NAME[r] for r in n["avail"] if r in NAME},
                       prefs={NAME[r]: k for r, k in n["prefs"] if r in NAME}) for n in c["nbrs"]]
        s.orig, s.took, s.label = None, {}, s.name

    def contrib(s):
        """{register: [(amount, who, why)]}: the terms of each weight at this value's turn"""
        t = collections.defaultdict(list)
        for n in s.nbrs:
            if n["ben"] > 0:
                for r, k in n["prefs"].items():
                    if r in n["avail"]:
                        t[r].append((k, n["name"], "prefers it"))
                if len(n["avail"]) == 1:
                    t[next(iter(n["avail"]))].append((100 * n["ben"], n["name"], "has only this register left (100 x benefit %d)" % n["ben"]))
        for r, k in s.prefs.items():
            t[r].append((-k, s.name, "its own copies with it"))
        return t

    def weights(s):
        return {r: sum(a for a, _, _ in v) for r, v in s.contrib().items()}


def webs_of(snap):
    out, npop = [], collections.Counter()
    for p in snap["pops"]:
        if p["cls"] == 0 and p.get("choice") and p.get("reg") in NUM:
            out.append(Web(p))
    # a record is used again for the pieces of a split: a value's life as a neighbour starts at the pass that made it
    for w in out:
        w.born = max([r["npass"] + 1 for r in snap.get("split_rounds") or [] if w.id[0] in r["removed"] and r["npass"] < w.npass], default=0)
    names = collections.Counter(w.name for w in out)
    for i, w in enumerate(out):
        if names[w.name] > 1:
            w.label = "%s@p%d" % (w.name, w.pop)
        # the registers it lost to values coloured before it (they had it on their neighbour lists)
        for x in out[:i]:
            if x.npass >= w.born and any(n["id"] == w.id for n in x.nbrs):
                w.took.setdefault(x.ours, []).append(x)
    return out


# ---------------------------------------------------------------- the original's registers

def trace_all(src, func, asm_vs, cl, keep):
    import c2force, c2trace, regmap, c2scratch, tsweep
    os.makedirs(keep, exist_ok=True)
    exe = [sys.executable, os.path.join(HERE, "c2trace.py")]
    f = lambda n: os.path.join(keep, n)
    r = subprocess.run(exe + ["regs", src, "--func", func, "--export", f("regs.json"), "--"] + cl, capture_output=True, text=True, cwd=ROOT)
    if not os.path.exists(f("regs.json")):
        sys.exit("regback: no register snapshot for %s\n%s" % (func, (r.stdout + r.stderr)[-600:]))
    snap = json.load(open(f("regs.json")))
    full = snap["func"]
    subprocess.run(exe + ["scratch", src, "--func", full, "--export", f("scratch.json"), "--"] + cl, capture_output=True, text=True, cwd=ROOT)
    scr = json.load(open(f("scratch.json"))) if os.path.exists(f("scratch.json")) else None
    d = f("regmap")
    hooks = c2scratch.HOOKS + c2scratch._color_hooks() + [h for _, h in c2scratch.origin_hooks()]
    _, _, rc, out, log = c2trace.run_trace(src, hooks, cl, keep=d, quiet=True)
    srcs, final = regmap.sources(log, full, len(c2scratch.HOOKS))
    asm = os.path.join(d, os.path.splitext(os.path.basename(src))[0] + ".asm")
    have, votes, where, agree, order, notes = regmap.analyse(final, asm, full, tsweep.orig_instrs(asm_vs))
    ops = regmap.final_ops(regmap.name_constants(final))
    want, seen = {}, collections.defaultdict(list)
    for key in have:
        if key[1] != "int":
            continue
        by = collections.defaultdict(collections.Counter)                # {our register: votes for the original's}
        for o, _a, _b, mine, theirs in where[key]:
            by[mine][theirs] += 1
        for mine, n in have[key].items():
            other = sum(by[mine].values())
            tot = sum(c for r, c in votes[key].items()) if len(have[key]) == 1 else n
            if other and other * 2 >= min(tot, n):
                want[regmap.regs_name(key[0]), mine] = by[mine].most_common(1)[0][0]
    for o in sorted(ops):
        for reg, var in ops[o]:
            seen[regmap.regs_name(var), reg].append(o)
    return snap, scr, want, seen


# ---------------------------------------------------------------- the scratch rotation with some values taken out of Color

def replay(scr, webs, seen, want, out, late={}):
    """RegAssign's picks again, with the values `out` no webs but picks of their own at their first instruction.
    late: {value: k}: its pick comes k picks later (the source computes those values before it reads this one).
    (picks, [(value, register it gets)]): picks = [(pick, new register, the original's)] for integer picks."""
    run = max((r for r in scr["runs"] if r["body"]), key=lambda r: len(r["picks"]))
    todo, res, mine = [], [], []
    for w in out:
        o = seen.get((w.name, w.ours)) or []
        if o:
            todo.append((o[0], o[-1], w))
    todo.sort(key=lambda t: t[0])
    cur, now, held, regof = "eax", {}, [], {}                       # held: (first, last, old register, new register) of each removed web

    def rotate(cur, free):
        i = ROT.index(cur)
        for k in range(3):
            r = ROT[(i + k) % 3]
            if r in free:
                return r, ROT[(ROT.index(r) + 1) % 3]
        return None, cur
    picks = [p for p in run["picks"] if p["cls"] == "int"]
    order = [("p", p) for p in picks]
    for a, z, w in todo:                                 # placed before the first pick whose instruction comes later
        i = next((k for k, (t, p) in enumerate(order) if t == "p" and isinstance(p["off"], int) and p["off"] >= a), len(order))
        uses = re.compile(r"\b_?%s:" % re.escape(w.name))
        dep = []                                         # picks computed from it stay behind it
        for _ in range(late.get(w, 0)):
            while i < len(order) and order[i][0] == "p" and uses.search(order[i][1]["instr"].split("<-")[-1]):
                dep.append(order.pop(i))
            i += i < len(order)
        order[i:i] = [("w", (a, z, w))] + dep
    for t, p in order:
        if t == "w":
            a, z, w = p
            free = {r for r in ROT if r in w.avail or r == w.ours}
            r, cur = rotate(cur, free)
            held.append((a, z, w.ours, r)); mine.append((w, r)); regof[w.name] = r
            continue
        old, off = p["reg"], p["off"]
        cand = set(p["cand"])
        for a, z, o, n in held:                          # the removed web's register is free now, its new one busy
            if isinstance(off, int) and a <= off <= z:
                cand |= {o} & set(ROT)
                cand.discard(n)
        for r, h in (p["busy"] or {}).items():           # a register an earlier pick held
            if h in now and now[h][0] == r != now[h][1]:
                if r in ROT and r not in p["conf"]:
                    cand.add(r)
                cand.discard(now[h][1])
        src = [n for n in regof if re.search(r"\b_?%s:" % re.escape(n), p["instr"].split("<-")[-1])]
        if src and p["reg"] == next(w.ours for w, _ in mine if w.name == src[0]) and regof[src[0]]:
            r = regof[src[0]]                            # `lea t, [v*2]`, `add t, v`: written over the value it is computed from
        elif p["how"] == "ROT":
            r, cur = rotate(cur, cand)
            r = r or old
        else:
            r = old
            if p["pref_src"] in now:
                r = now[p["pref_src"]][1]
        now[p["tmp"]] = (old, r)
        orig = want.get((p["tmp"], old))
        if orig is None:
            m = re.match(r"\s*(t\d+):", p["instr"])
            orig = want.get((m.group(1), old)) if m else None
        res.append((p, r, orig or old))
    return res, mine


def misses(scr, webs, seen, want, out, late={}):
    res, mine = replay(scr, webs, seen, want, out, late)
    return sum(1 for _, a, b in res if a != b) + sum(1 for w, r in mine if r != w.orig)


def search(scr, webs, seen, want, hidden, width=6, most=8):
    """The smallest set of values to take out of Color that leaves the fewest registers different from the original's: the
    values with no visible way, and others that agree now only by luck (a short-lived value in eax, ecx or edx)."""
    can = [w for w in webs if w in hidden or w.ours in ROT and w.orig in ROT and w.single and w.nrefs <= 3 and w.kind == "local"]
    beam, best = [(sum(1 for h in hidden) + misses(scr, webs, seen, want, []), 0, [])], None
    for _ in range(min(most, len(can))):
        nxt = {}
        for _n, _k, hs in beam:
            for c in can:
                if c not in hs:
                    new = sorted(hs + [c], key=lambda w: w.pop)
                    key = tuple(w.pop for w in new)
                    if key not in nxt:
                        nxt[key] = (misses(scr, webs, seen, want, new) + sum(1 for h in hidden if h not in new), len(new), new)
        beam = sorted(nxt.values(), key=lambda t: t[:2])[:width]
        if beam and (best is None or beam[0][:2] < best[:2]):
            best = beam[0]
        if best and best[0] == 0:
            break
    return best[2] if best and best[0] < len(hidden) + misses(scr, webs, seen, want, []) else None


# ---------------------------------------------------------------- the report

def analyse(snap, scr, want, seen, only=None):
    webs = webs_of(snap)
    for w in webs:
        w.orig = (only or {}).get(w.label) or (only or {}).get(w.name) or want.get((w.name, w.ours)) or w.ours
    adj = collections.defaultdict(set)
    byid = collections.defaultdict(list)
    for w in webs:
        byid[w.id].append(w)
    for i, x in enumerate(webs):
        for n in x.nbrs:
            for v in byid[n["id"]]:
                if v.pop > x.pop and x.npass >= v.born:
                    adj[x].add(v); adj[v].add(x)
    rows, need, hidden = [], [], []
    for v in webs:
        R = v.orig
        init = v.avail | set(v.took)
        w = v.weights()
        row = dict(web=v, want=R, init=init, unmet=[], kept=[], clash=[])
        if R not in init:
            row["clash"].append(("clobbered", None))
        for x in adj[v]:
            if x.orig == R:
                row["clash"].append(("shares", x))
        for r, slack in condition(init, w, R):
            blockers = sorted((x for x in adj[v] if x.orig == r), key=lambda x: x.pop)
            if any(x.pop < v.pop for x in blockers):
                row["kept"].append((r, "taken by " + ", ".join(x.label for x in blockers if x.pop < v.pop)))
            elif slack >= 0:
                row["kept"].append((r, "weight %+d against %+d" % (w.get(r, 0), w.get(R, 0))))
            else:
                row["unmet"].append((r, slack, blockers))
                need += [(x, v) for x in blockers[:1]]
        if row["unmet"] and any(not b for _, _, b in row["unmet"]):
            hidden.append(v)
        rows.append(row)
    return webs, rows, need, hidden


def show(webs, rows, need, hidden, scr, seen, want, func, verbose=False):
    p = print
    bad = [r for r in rows if r["want"] != r["web"].ours]
    p("%s: %d values coloured by Color, %d in another register than the original's" % (func, len(webs), len(bad)))
    for r in rows:
        v, R = r["web"], r["want"]
        if not (R != v.ours or r["unmet"] or r["clash"] or verbose):
            continue
        w = v.weights(); t = v.contrib()
        p("\n%s: ours %s, the original's %s   (pop %d, priority %d, benefit %d, %d references%s)" % (
            v.label, v.ours, R, v.pop, v.prio, v.ben, v.nrefs, ", one block" if v.single else ""))
        for k, x in r["clash"]:
            p("  must not hold: " + ("%s is overwritten while %s lives (it was never available)" % (R, v.label) if k == "clobbered" else
              "%s and %s live at once; the original has both in %s" % (v.label, x.label, R)))
        p("  needs, at its turn: " + ("; ".join("%s gone or weight(%s) %s weight(%s)" % (
            a, a, ">" if ORDER.index(a) < ORDER.index(R) else ">=", R) for a, _ in condition(r["init"], w, R)) or "nothing: its only register"))
        for a, how in r["kept"]:
            p("    %s  holds   %s" % (a, how))
        for a, slack, blk in r["unmet"]:
            p("    %s  FAILS   weight %d against %d, %d short" % (a, w.get(a, 0), w.get(R, 0), -slack))
            for x in blk:
                p("         way: colour %s (the original's %s) first: priority %d against %d, %d short" % (
                    x.label, a, x.prio, v.prio, v.prio - x.prio + (0 if x.defo >= v.defo else 1)))
            if not blk:
                p("         no way that shows in the code: nothing the original keeps in %s lives with %s" % (a, v.label))
                p("         hidden ways: %s overwritten or held by a value that left no instruction; %d more copies of %s with %s; "
                  "%d preference(s) for %s in values that live with it" % (a, -slack, v.label, R, -slack, a))
            for amt, who, why in t.get(R, []):
                if amt > 0:
                    p("         way: %s no longer lives with %s (+%d on %s: %s)" % (who, v.label, amt, R, why))
    if need:
        p("\norder the original's registers imply (first before second):")
        for x, v in need:
            p("  %s > %s   rasim need SNAP '%s>%s'" % (x.label, v.label, x.label, v.label))
    base = replay(scr, webs, seen, want, [])[0] if scr else []
    nb = sum(1 for _, a, b in base if a != b)
    if nb:
        p("\nscratch picks (RegAssign) in another register than the original's: " + ", ".join(
            "%d (%s: %s, the original %s)" % (q["n"], q["tmp"], a, b) for q, a, b in base if a != b))
    if scr and (hidden or nb):
        p("\nno web? values taken out of Color and picked by RegAssign's rotation instead (hidden: those with no visible way):")
        late = {}
        tries = [[h] for h in hidden] + ([hidden] if len(hidden) > 1 else [])
        best = search(scr, webs, seen, want, hidden)
        if best and best not in tries:
            tries.append(best)
        if not tries:
            p("  no such set brings them closer")
        if verbose:
            for q, a, b in base:
                p("  now %3s +%s %s ours %s original %s cand %s %s" % (q["n"], q["off"], q["tmp"], a, b, ",".join(q["cand"]), q["how"]))
        if hidden:                                           # the same, read a few picks later than our source reads them
            some = max(tries, key=len)
            for h in hidden:
                k = min(range(4), key=lambda k: misses(scr, webs, seen, want, some, {**late, h: k}))
                if k:
                    late[h] = k
            if late and all(r == w.orig for w, r in replay(scr, webs, seen, want, some, late)[1]):
                tries.append(some)
            else:
                late = {}
        for i, hs in enumerate(tries):
            lt = late if late and i == len(tries) - 1 else {}
            res, mine = replay(scr, webs, seen, want, hs, lt)
            n = sum(1 for _, a, b in res if a != b)
            good = all(r == w.orig for w, r in mine)
            p("  %s: %s; scratch picks that differ from the original %d -> %d   %s" % (
                " + ".join(h.label + (" (read %d pick(s) later)" % lt[h] if h in lt else "") for h in hs), ", ".join("%s gets %s (%s)" % (w.label, r, "the original's" if r == w.orig else
                "the original's is " + w.orig) for w, r in mine) or "no instruction found", nb, n,
                "FITS: read the memory again at each use instead of keeping a variable" if good and n <= nb and mine else "does not fit"))
    return bad


def main(argv):
    ap = argparse.ArgumentParser(usage=__doc__.split("usage: ")[1].split("\n\n")[0], description=__doc__.split("\n\n", 2)[2],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src"); ap.add_argument("--func", required=True); ap.add_argument("--asm-vs", required=True)
    ap.add_argument("--reg", action="append", default=[], help="VAR=REG or VAR@pN=REG: the original's register, over regmap's reading")
    ap.add_argument("--all", action="store_true", help="every value, also those that agree"); ap.add_argument("--keep")
    ap.add_argument("--allow-local", action="store_true", help=argparse.SUPPRESS)
    cl = []
    if "--" in argv:
        i = argv.index("--"); argv, cl = argv[:i], argv[i + 1:]
    a = ap.parse_args(argv)
    if re.match(r"17|6251|8153|xbox|14\.00\.6251|15\.00\.8153", os.environ.get("C2_BUILD", "")):
        sys.exit("regback: this compiler has another register allocator or no scratch rotation (cl 17.00: tools/c2ncol.py, "
                 "tools/ncolsim.py; Xbox 360: rasim)")
    keep = a.keep or tempfile.mkdtemp(prefix="regback_")
    snap, scr, want, seen = trace_all(os.path.abspath(a.src), a.func, os.path.abspath(a.asm_vs), cl, keep)
    webs, rows, need, hidden = analyse(snap, scr, want, seen, dict(x.split("=") for x in a.reg))
    show(webs, rows, need, hidden, scr, seen, want, snap["func"], a.all)
    print("# snapshots: %s" % keep)


if __name__ == "__main__":
    if "--c2" in sys.argv:
        i = sys.argv.index("--c2"); os.environ["C2_BUILD"] = sys.argv[i + 1]; del sys.argv[i:i + 2]
    main(sys.argv[1:])
