#!/usr/bin/env python3
"""How much of a program the lifter covers: machine code -> IL -> C++ that compiles -> C++ that matches.

  liftprogress.py                          the numbers, as tables
  liftprogress.py --plot [out.png]         the chart (default work/liftprogress.png; needs matplotlib), and today's
                                           point saved in work/liftcover/history.json
  liftprogress.py --measure IL.out.. --cpp RUNDIR.. 
                                           join a measurement into work/liftcover/now.json first: IL verdicts
                                           (ilcheck.py's output) and lbench run directories of the same functions

Each function stops at one of these, the first that applies:
  match      the first C++ the lifter writes compiles to the original's bytes (inline asm and gotos do not count)
  differs    the IL does what the code does (which does not mean MSVC can turn it back into that code); its C++ compiles, to other bytes
  nocompile  the IL does what the code does; no C++ is written from it, or it does not compile
  untested   the IL agrees wherever it was run, but under 95% of the instructions were, or it could not be judged
  wrong      the IL does something the code does not (ilcheck.py: both run from the same state, down the same branches)
  nolift     the lifter refuses the function

Every function Spore has not matched is measured; of the matched ones a random sample, weighted up. "The IL does what
the code does" is a test, not a proof.
"""
import collections, datetime, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
W = lambda *p: os.path.join(ROOT, *p)
DIR = W("work", "liftcover")
MODMAP = os.environ.get("LIFT_MODMAP", os.path.join(os.path.dirname(ROOT), "spore-decomp", "work", "migrate", "modmap.json"))
STAGES = [("match", "Lifted C++ compiles to the original ASM", "#257de0"), ("differs", "Lifted C++ compiles to different ASM", "#f47230"),
          ("nocompile", "Lifted C++ does not compile", "#00b894"), ("nolift", "No lifted IL (the lifter gave up)", "#8a8a8a")]
KEYS = [k for k, _l, _c in STAGES]
FULL = 0.95


def join(il_files, dirs, corpus):
    sys.path.insert(0, W("tools"))
    import corpus as cm
    rows = {r["va"]: r for r in cm.Corpus(corpus).rows}
    il, cpp = {}, {}
    for f in il_files:
        for l in open(f):
            r = json.loads(l)
            il[r["va"]] = r
    for d in dirs:
        for l in open(os.path.join(d, "results.jsonl")):
            r = json.loads(l)
            src = os.path.join(d, "src", r["va"] + ".cpp")
            st = r["status"]
            if st == "MATCH" and os.path.exists(src):
                t = open(src).read()
                body = t[t.rfind("\n{"):]
                if "__asm" in body or re.search(r"\bgoto\b", body):
                    st = "MATCH-ASM"
            cpp[r["va"]] = (st, r.get("why") or r.get("error") or r.get("reason") or "")
    out, nfrag = [], 0
    for va, x in il.items():
        r, c = rows[va], cpp.get(va)
        if c is None:
            continue
        if c[0] == "FRAGMENT":          # an exception handler's piece listed as a function
            nfrag += 1
            continue
        v = x["verdict"]
        cov = min(1.0, x.get("ins_run", 0) / max(1, x["nins"]))
        if c[0] == "MATCH":
            s = "match"
        elif v in ("refused", "error"):
            s = "nolift"
        elif v == "wrong":
            s = "wrong"
        elif v != "agrees" or cov < FULL:
            s = "untested"
        else:
            s = "differs" if c[0] in ("DIFF", "MATCH-ASM") else "nocompile"
        out.append(dict(va=va, size=r["size"], nins=x["nins"], solved=r["status"] == "matched", c2=str(r["c2"]), stage=s,
                        verdict=v, kind=x.get("kind"), msg=x.get("msg"), cov=round(cov, 3), cpp=c[0], why=c[1]))
    pop = [r for r in rows.values()]
    head = dict(when=datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                solved=sum(r["status"] == "matched" for r in pop), unsolved=sum(r["status"] != "matched" for r in pop),
                solved_bytes=sum(r["size"] for r in pop if r["status"] == "matched"),
                unsolved_bytes=sum(r["size"] for r in pop if r["status"] != "matched"))
    head["fragments"] = nfrag
    os.makedirs(DIR, exist_ok=True)
    with open(os.path.join(DIR, "now.json"), "w") as f:
        json.dump(dict(head=head, rows=out), f)


def load():
    d = json.load(open(os.path.join(DIR, "now.json")))
    h, rs = d["head"], d["rows"]
    for r in rs:      # (exact results only: ilcheck.py's verdicts are a list of bugs, not progress)
        r["acts"] = r["stage"]
        r["stage"] = "match" if r["cpp"] == "MATCH" else "nolift" if r["verdict"] in ("refused", "error") else \
            "differs" if r["cpp"] in ("DIFF", "MATCH-ASM") else "nocompile"
    n = {s: sum(r["solved"] == s for r in rs) for s in (True, False)}
    b = {s: sum(r["size"] for r in rs if r["solved"] == s) for s in (True, False)}
    for r in rs:      # (what one measured function stands for)
        s = r["solved"]
        r["w"] = h["solved" if s else "unsolved"] / max(1, n[s])
        r["wb"] = r["size"] * h["solved_bytes" if s else "unsolved_bytes"] / max(1, b[s])
    return h, rs


def shares(rs, key):
    """{stage: percent} of rows, by functions (w) or by code (wb)."""
    c = collections.Counter()
    for r in rs:
        c[r["stage"]] += r[key]
    t = sum(c.values()) or 1
    return {k: 100.0 * c[k] / t for k in KEYS}


def steps(rs):
    """The two lifts on their own: counts over the measured rows (unweighted)."""
    n = len(rs)
    il = collections.Counter("nolift" if r["verdict"] in ("refused", "error") else "wrong" if r["verdict"] == "wrong" else
                             "right" if r["verdict"] == "agrees" and r["cov"] >= FULL else "untested" for r in rs)
    ins = collections.Counter()
    for r in rs:
        k = "nolift" if r["verdict"] in ("refused", "error") else "wrong" if r["verdict"] == "wrong" else None
        if k:
            ins[k] += r["nins"]
        else:
            a = round(r["cov"] * r["nins"]) if r["verdict"].startswith("agrees") else 0
            ins["right"] += a
            ins["untested"] += r["nins"] - a
    lifted = [r for r in rs if r["verdict"] not in ("refused", "error")]
    cpp = lambda q: collections.Counter("match" if r["cpp"] == "MATCH" else "differs" if r["cpp"] in ("DIFF", "MATCH-ASM")
                                        else "nocompile" for r in q)
    right = [r for r in lifted if r["verdict"] == "agrees" and r["cov"] >= FULL]
    bad = [r for r in lifted if r["verdict"] == "wrong"]
    return n, il, ins, cpp(lifted), len(lifted), cpp(right), len(right), cpp(bad), len(bad)


def pc(a, b):
    return "%s of %s (%.1f%%)" % ("{:,}".format(a), "{:,}".format(b), 100.0 * a / max(b, 1))


def report(h, rs):
    for name, q in (("UNSOLVED (all measured)", [r for r in rs if not r["solved"]]),
                    ("SOLVED (random sample)", [r for r in rs if r["solved"]])):
        n, il, ins, cp, nl, cr, nr, cb, nb = steps(q)
        ti = sum(ins.values())
        print("\n%s: %s functions, %s instructions" % (name, "{:,}".format(n), "{:,}".format(ti)))
        print("  assembly -> IL                 by function                 by instruction")
        for k, l in (("right", "behaves the same"), ("untested", "not fully tested"), ("wrong", "wrong"), ("nolift", "cannot be lifted")):
            print("    %-18s %28s %34s" % (l, pc(il[k], n), pc(ins[k], ti)))
        print("  IL -> C++                      all lifted IL               IL behaves the same            IL that is wrong")
        for k, l in (("match", "matches"), ("differs", "compiles, differs"), ("nocompile", "does not compile")):
            print("    %-18s %28s %28s %26s" % (l, pc(cp[k], nl), pc(cr[k], nr), pc(cb[k], nb)))
    print("\nALL OF SPORE (estimated): " + ", ".join("%s %.1f%%" % (l, shares(rs, "w")[k]) for k, l, _c in STAGES))
    print("  by code size:           " + ", ".join("%s %.1f%%" % (l, shares(rs, "wb")[k]) for k, l, _c in STAGES))
    print("left out: %d pieces of exception handlers listed as functions" % h.get("fragments", 0))
    print("\nwhy not lifted (unsolved):")
    for k, v in collections.Counter(re.sub(r"[0-9a-f]{6,8}", "..", r["msg"] or "")[:70] for r in rs
                                    if r["stage"] == "nolift" and not r["solved"]).most_common(12):
        print("  %5d  %s" % (v, k))
    print("how the IL is wrong (unsolved):")
    for k, v in collections.Counter(r["kind"] for r in rs if r["acts"] == "wrong" and not r["solved"]).most_common():
        print("  %5d  %s" % (v, k))


def modules(rs):
    try:
        mm = json.load(open(MODMAP))["functions"]
    except (OSError, ValueError, KeyError):
        return {}
    mm = {int(k, 16): (v or {}).get("module") or "" for k, v in mm.items()}
    out = collections.defaultdict(list)
    for r in rs:
        mod = mm.get(int(r["va"], 16), "")
        out[(mod.split("/")[0] if "/" in mod else mod) or "(no module)"].append(r)
    return out


def point(h, rs):
    """Today's history entry."""
    e = dict(when=h["when"])
    for name, q in (("all", rs), ("unsolved", [r for r in rs if not r["solved"]]), ("solved", [r for r in rs if r["solved"]])):
        for key, sfx in (("w", ""), ("wb", "_sz")):
            e[name + sfx] = {k: round(v, 3) for k, v in shares(q, key).items()}
    return e


def plot(path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.dates as mdates
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    from matplotlib.ticker import PercentFormatter
    h, rs = load()
    hp = os.path.join(DIR, "history.json")
    try:
        hist = json.load(open(hp))
    except (OSError, ValueError):
        hist = {}
    e = point(h, rs)
    hist[e["when"][:10]] = e
    with open(hp, "w") as f:
        json.dump(dict(sorted(hist.items())), f, indent=1)
        f.write("\n")
    pts = [hist[d] for d in sorted(hist)]
    ts = [datetime.datetime.fromisoformat(p["when"]) for p in pts]

    INK, MUTED, GRID = "#191919", "#666666", "#e7e7e7"
    unsolved, solved = [r for r in rs if not r["solved"]], [r for r in rs if r["solved"]]
    mods = modules(unsolved)
    small = [m for m in mods if len(mods[m]) < 40 and m != "(no module)"]
    if small:
        mods["(other modules)"] = [r for m in small for r in mods.pop(m)]
    order = sorted(mods, key=lambda m: (m.startswith("("), -len(mods[m])))
    H = 11.4 + 0.3 * len(order)
    fig = plt.figure(figsize=(13, H), dpi=150)
    fig.patch.set_facecolor("white")

    def axes(x, top, w, height):      # inches from the top left
        return fig.add_axes([x / 13.0, 1 - (top + height) / H, w / 13.0, height / H])

    def clean(ax):
        for s in ("top", "right", "left"):
            ax.spines[s].set_visible(False)
        ax.spines["bottom"].set_color("#c2c2c2")
        ax.tick_params(colors=MUTED, labelsize=9, length=0)
        ax.set_axisbelow(True)
    fig.text(0.25 / 13, 1 - 0.42 / H, "How much of Spore the lifter covers", fontsize=15, color=INK, weight="bold")
    fig.text(0.25 / 13, 1 - 0.72 / H, "Where each function stops: ASM → lifted IL → lifted C++ that compiles → the original ASM again."
             "  Measured %s." % h["when"][:10], fontsize=9.5, color=MUTED)

    # 1. over time, all of Spore
    LINES = [("Lifted C++ compiles", ("match", "differs"), "#f47230"), ("... to the original ASM", ("match",), "#257de0")]
    for col, (title, key) in enumerate((("Unsolved functions, over time", "unsolved"), ("... by code size", "unsolved_sz"))):
        ax = axes(0.75 + col * 6.2, 1.35, 4.6, 2.2)
        for label, ks, color in LINES:
            ys = [sum(p[key][k] for k in ks) for p in pts]
            ax.plot(ts, ys, color=color, lw=2, marker="o", ms=8, label=label, clip_on=False, zorder=3, mec="white", mew=1.5)
            ax.annotate("%s  %.1f%%" % (label, ys[-1]), (ts[-1], ys[-1]), xytext=(9, 0),
                        textcoords="offset points", va="center", fontsize=8.5, color=INK, annotation_clip=False)
        ax.set_title(title, loc="left", fontsize=11, color=INK)
        ax.set_ylim(0, 100)
        ax.yaxis.set_major_formatter(PercentFormatter(decimals=0))
        ax.grid(axis="y", color=GRID, lw=0.8)
        pad = max((ts[-1] - ts[0]) * 0.08, datetime.timedelta(days=3))
        ax.set_xlim(ts[0] - pad, ts[-1] + pad * 1.6)
        ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks=3, maxticks=6))
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %-d"))
        clean(ax)

    def bars(ax, names, sets, notes, hh=0.7):
        y = list(range(len(names)))[::-1]
        left = [0.0] * len(names)
        for k, _l, color in STAGES:
            w = [s[k] for s in sets]
            ax.barh(y, w, left=left, color=color, height=hh, edgecolor="white", linewidth=1.2)
            for yy, l, v in zip(y, left, w):
                if v >= 5:
                    ax.text(l + v / 2, yy, "%.0f%%" % v, ha="center", va="center", fontsize=8,
                            color="#0b0b0b" if k in ("differs", "nocompile") else "white")
            left = [l + v for l, v in zip(left, w)]
        for yy, t in zip(y, notes):
            ax.text(101, yy, t, va="center", fontsize=8.5, color=MUTED)
        ax.set_yticks(y)
        ax.set_yticklabels(names, fontsize=9, color=INK)
        ax.set_xlim(0, 100)
        ax.set_xticks([0, 25, 50, 75, 100])
        ax.xaxis.set_major_formatter(PercentFormatter(decimals=0))
        clean(ax)

    # legend, once, above the bars it keys
    fig.legend(handles=[Patch(fc=c, label=l) for _k, l, c in STAGES], loc="upper left",
               bbox_to_anchor=(0.2 / 13, 1 - 3.95 / H), ncol=2, frameon=False, fontsize=9, labelcolor=INK)
    # 2. now
    ax = axes(2.6, 5.15, 7.0, 2.35)
    fmt = "{:,}".format
    rows = [("Unsolved functions", unsolved, "w", "%s measured of %s" % (fmt(len(unsolved)), fmt(h["unsolved"]))),
            ("  by code size", unsolved, "wb", "%.1f MB in all" % (h["unsolved_bytes"] / 1e6)),
            ("Solved functions", solved, "w", "%s sampled of %s" % (fmt(len(solved)), fmt(h["solved"]))),
            ("  by code size", solved, "wb", "%.1f MB in all" % (h["solved_bytes"] / 1e6)),
            ("All of Spore", rs, "w", "%s functions (estimate)" % fmt(h["solved"] + h["unsolved"])),
            ("  by code size", rs, "wb", "%.1f MB (estimate)" % ((h["solved_bytes"] + h["unsolved_bytes"]) / 1e6))]
    bars(ax, [r[0] for r in rows], [shares(r[1], r[2]) for r in rows], [r[3] for r in rows])
    ax.set_title("Where functions stop, now", loc="left", fontsize=11, color=INK)
    # 3. modules
    top = 8.2
    ax = axes(2.6, top, 7.0, 0.3 * len(order))
    bars(ax, order, [shares(mods[m], "w") for m in order],
         ["%s functions, %.0f%% match" % (fmt(len(mods[m])), shares(mods[m], "w")["match"]) for m in order])
    ax.set_ylim(-0.6, len(order) - 0.4)
    ax.set_title("Unsolved functions by module, now", loc="left", fontsize=11, color=INK)
    # 4. the biggest reasons
    t = top + 0.3 * len(order) + 0.95
    NAMES = {"unset": "uses a register nothing set", "argument": "wrong argument to a call", "argument count": "wrong number of arguments",
             "thunk argument": "a thunk loses its argument", "store": "stores the wrong value or place", "branch": "a condition comes out wrong",
             "call": "calls the wrong thing", "flow": "goes another way", "return": "returns the wrong value"}

    def top_list(x, title, items, color):
        ax = axes(x + 2.35, t, 2.6, 1.45)
        y = list(range(len(items)))[::-1]
        ax.barh(y, [n for _k, n in items], color=color, height=0.62)
        ax.set_yticks(y)
        ax.set_yticklabels([k for k, _n in items], fontsize=8.5, color=INK)
        mx = max([n for _k, n in items] + [1])
        for yy, (_k, n) in zip(y, items):
            ax.text(n + mx * 0.02, yy, fmt(n), va="center", fontsize=8.5, color=MUTED)
        ax.set_xlim(0, mx * 1.18)
        ax.set_xticks([])
        clean(ax)
        ax.spines["bottom"].set_visible(False)
        fig.text(x / 13 + 0.02, 1 - (t - 0.14) / H, title, fontsize=11, color=INK)
    wr = collections.Counter(NAMES.get(r["kind"], r["kind"]) for r in unsolved if r["acts"] == "wrong").most_common(6)
    nl = collections.Counter(short(r["msg"]) for r in unsolved if r["stage"] == "nolift").most_common(6)
    top_list(0.0, "Known lifter bugs: lifted IL does something else", wr, "#f47230")
    top_list(6.4, "Why the lifter gave up (unsolved)", nl, "#8a8a8a")
    import textwrap
    note = ("Lifted C++ is the first version written: no search, and one with inline asm or goto does not count as the original ASM. The known bugs "
            "are functions whose lifted IL did something the ASM does not when both were run (tools/ilcheck.py).")
    fig.text(0.25 / 13, 0.14 / H, "\n".join(textwrap.wrap(note, 170)), fontsize=8, color=MUTED, va="bottom", linespacing=1.4)
    fig.savefig(path)
    print("wrote %s (%d points)" % (os.path.relpath(path, ROOT), len(pts)))


def short(m):
    m = m or "error"
    g = re.match(r"instruction (\w+)", m)
    if g:
        return "instruction: " + g.group(1)
    for k, v in (("an argument slot", "an argument never written"), ("EH", "exception handling"), ("indirect jmp", "a computed jump"),
                 ("the stack does", "the stack does not add up"), ("fs:", "fs: segment (EH / TLS)"), ("x87 stack", "x87 stack empty"),
                 ("EH:", "exception handling")):
        if m.startswith(k):
            return v
    m = re.sub(r"\([^)]*\)|\b[0-9a-f]{6,8}\b|[:,].*", "", m).strip()
    return m[:38]


def main(argv):
    if "--measure" in argv:
        il, cpp, cur, corpus = [], [], None, W("work", "corpus", "spore_hand.jsonl")
        k = 0
        while k < len(argv):
            a = argv[k]
            if a == "--corpus":
                corpus = argv[k + 1]
                k += 1
            elif a.startswith("--"):
                cur = {"--measure": il, "--cpp": cpp}.get(a)
            elif cur is not None:
                cur.append(a)
            k += 1
        join(il, cpp, corpus)
    h, rs = load()
    report(h, rs)
    if "--plot" in argv:
        i = argv.index("--plot")
        plot(argv[i + 1] if i + 1 < len(argv) and not argv[i + 1].startswith("-") else W("work", "liftprogress.png"))


if __name__ == "__main__":
    main(sys.argv[1:])
