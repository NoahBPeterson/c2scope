#!/usr/bin/env python3
"""Judge c2.dll drafts against the original with tools/judge.py, many functions at once, locally.

usage: c2judge.py [--vas VA ...] [--sample N] [--tier A] [--status diff] [--jobs 3] [--timeout 300] [--out FILE]

Each module named by the chosen functions is compiled once (our draft, /O2 /MD /Gy /Gr /TC /FAsc, not /LTCG, the
traced c2 as judge.py does), the original function is disassembled from c2.dll, and judge.py compares the two with
JUDGE_CONV set to tools/ltcgconv.py's table (work/ltcgconv/c2.dll.json), so callees' and the function's own /LTCG
conventions count as the original's. One subprocess per function, with a timeout.

Functions come from work/decomp/progress/c2_functions.txt (the last whole-binary score): --vas, or --sample N
spread evenly over the aligned-diff buckets (<=10%, 10-33%, 33-66%, >66% of the function's bytes) of the chosen
status. --tier A restricts to the decision-algorithm modules (TIER_A below; docs/c2/decision_drivers.md), B to the
LTCG/PGO-only decisions, C to infrastructure.

A MISMATCH on a frame store (every local is memory once one local's address escapes, so a spilled parameter is
a store) is judged again with --frame-objects (only the escaped objects are memory; judge.md section 4, not proven
sound): EQUIVALENT-FO when that passes, counted apart.

Output: one TSV line per function (va, module, symbol, bucket, verdict, reason), and a count per verdict and bucket.
A non-/LTCG listing cannot inline callees from other modules, which the original could: a MISMATCH that is a call
on our side where the original has code may be that and not a wrong draft (the reason shows it).
"""
import argparse, collections, json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jumptables
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FLAGS = ["/O2", "/MD", "/Gy", "/Gr", "/TC"]
TIER_A = set("""color colormd interf globregs regasg fpreg stack fpo sched schedmd dag lower lowerw lowerflt finlower
mdmisc mdmiscw mdlist mdlistw peeps fppeeps ssapeeps ssapeepscommon sizeopt sizemd sizeext mulshift switch switchmd
inline ptinl globopt globlopt lglobopt lglobmd optimize lur loop lg factor opeq half question addr cgintrin riscify
sse fgopt fgweight bp sdsu fpmodel ssa_alias globdf""".split())
TIER_B = set("""wpautl wpatd wpabu ltcg cg pogo pogosb pogofg pogoprepass pogomd pogovalop pogoinline pogoopt pogocg
pogolayout pogolur outline""".split())                 # decisions made only under /LTCG or PGO
TIER_C = set("""tuple fg sym bitvect hash mod graph type ssa_core ssa_seh reader p2symtab getattr memallo
misc""".split())                                         # infrastructure: IL, data structures, input
TIERS = {"A": TIER_A, "B": TIER_B, "C": TIER_C}


def rows():
    out = []
    for l in open(os.path.join(ROOT, "work", "decomp", "progress", "c2_functions.txt")):
        p = l.split()
        if len(p) < 3 or not re.fullmatch(r"[0-9a-f]{8}", p[0]) or p[1] == "absent":
            continue
        r = dict(va=p[0], size=int(p[1]), status="MATCH" if p[2] == "MATCH" else "diff")
        if r["status"] == "diff":
            f = int(p[p.index("aligned") + 1]) / max(r["size"], 1)
            r["bucket"] = "<=10%" if f <= .10 else "10-33%" if f <= .33 else "33-66%" if f <= .66 else ">66%"
            r["sym"] = re.search(r"insns\)\s+(\S+)", l).group(1)
        else:
            r["bucket"], r["sym"] = "MATCH", p[3]
        out.append(r)
    return out


def base(sym):
    return re.sub(r"^[@_]|@\d+$", "", sym)


def module_of(img, va):
    f = img.by_va.get(int(va, 16))
    return re.split(r"[\\/]", (f or {}).get("obj") or "?")[-1].replace(".obj", "")


def orig_listing(img, md, f, x64=False):
    """The original function as `VA  mnemonic  operands` lines, its jump tables cut off the code and written as
    `#table ADDR T1 T2 ..` (dword case targets) / `#btable ADDR B1 B2 ..` (a byte index table) lines for judge.py.
    Code behind the tables stays when it is the function's (a cold part, jumptables.strip). f["cold"], [(va, size)]:
    the function's parts elsewhere in the image, listed behind it."""
    lo, hi = f["va"], f["va"] + f["size"]
    parts = list(f.get("cold") or ())
    data = img.read(lo, f["size"])
    ins = list(md.disasm_lite(data, lo))
    jt, bt = set(), set()
    for va, n, mn, op in ins:
        m = re.search(r"\[(?:e\w\w\*4 \+ )?0x([0-9a-f]+)(?: \+ e\w\w\*4)?\]", op)
        if mn == "jmp" and m and "*4" in op and lo <= int(m.group(1), 16) < hi:
            jt.add(int(m.group(1), 16))
        m = re.search(r"byte ptr \[e\w\w \+ 0x([0-9a-f]+)\]", op)
        if mn == "movzx" and m and lo - 0x1000 <= int(m.group(1), 16) < hi:
            bt.add(int(m.group(1), 16))
    us = jumptables.uses([(va, mn, op) for va, _n, mn, op in ins], x64)
    if x64:
        us = [u for u in us if u.base is not None and lo <= u.jt < hi]
        jt, bt = {u.jt for u in us}, {u.bt for u in us if u.bt is not None and lo <= u.bt < hi}
    base = us[0].base if x64 and us else 0
    # A byte table indexed by an unreduced value (`switch` from 0x5e7) has its base before the dword table it follows,
    # among the instructions or before the function: it does not end the code.
    if jt:
        biased = {t for t in bt if t < min(jt)}
    else:
        biased, bt = set(), {t for t in bt if t >= lo}
    cut = min(jt | (bt - biased)) if jt | bt else hi
    out = []
    for va, n, mn, op in md.disasm_lite(data[:cut - lo], lo):
        out.append("%08x  %s  %s" % (va, mn, op))
    starts = sorted(jt | (bt - biased)) + [hi]
    size = {u.bt: u.first + u.n for u in us if u.bt is not None and u.n and lo <= u.bt < u.bt + u.first + u.n <= hi}
    full = {}                                              # where each dword table whose size the code tells ends
    for u in us:
        n = u.first + u.n if u.n and u.bt is None else \
            max(data[u.bt + u.first - lo:u.bt + size[u.bt] - lo]) + 1 if u.bt in size else 0
        full[u.jt] = max(full.get(u.jt, 0), u.jt + 4 * n)
    tabs, entries = [], set()
    for t in sorted(jt):
        end = starts[starts.index(t) + 1]
        vals = []
        for a in range(t, min(end, hi - 3), 4):            # (a byte table is indexed from 1: its base lies in the last
            v = base + int.from_bytes(data[a - lo:a - lo + 4], "little")   # entry of the table before it)
            if not lo <= v < (hi if a < full.get(t, 0) else cut) and not any(x <= v < x + n for x, n in parts):
                if a != t:
                    break
                v = 0                                      # indexed from 1 itself: the entry before the table
            vals.append(v)
        tabs.append((t, t + 4 * len(vals)))
        entries.update(vals)
        out.append("#table %08x %s" % (t, " ".join("%08x" % v for v in vals)))
    after = []
    if tabs and not biased and bt <= set(size):             # what lies between and behind the tables
        spans = sorted(tabs + [(t, t + size[t]) for t in bt]) + [(hi, hi)]
        rows = [(va, mn, op) for va, _n, mn, op in ins if va < cut]
        n = len(rows)
        for (_a, b), (a, _b) in zip(spans, spans[1:]):
            if a - b >= 4:
                rows += [(va, mn, op) for va, _n, mn, op in md.disasm_lite(data[b - lo:a - lo], b)]
        after = [rows[k] for k in jumptables.strip(rows, [], entries - {0}, first=n).keep if k >= n]
        while after and jumptables.is_fill(*after[-1][1:]):
            after.pop()
        out += ["%08x  %s  %s" % r for r in after]
    for t in sorted(bt):
        end = hi if t in biased else starts[starts.index(t) + 1]
        if after and t in size:
            end = min(end, t + size[t])
        out.append("#btable %08x %s" % (t, " ".join(str(b) for b in img.read(t, end - t))))
    text = "\n".join(out) + "\n"
    for k, (va, n) in enumerate(parts if not f.get("part") else ()):
        rest = [(lo, f["size"])] + parts[:k] + parts[k + 1:]
        text += orig_listing(img, md, dict(va=va, size=n, cold=rest, part=True), x64)
    return text


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("--vas", nargs="*")
    ap.add_argument("--sample", type=int)
    ap.add_argument("--tier")
    ap.add_argument("--status", default="diff")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--out")
    ap.add_argument("--linked", action="store_true",
                    help="our side from the whole-c2 link (tools/linkside.py writes work/c2judge/link), not per module")
    a = ap.parse_args()
    import capstone
    from image import Image
    img = Image("c2.dll")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    rs = rows()
    for r in rs:
        r["mod"] = module_of(img, r["va"])
    if a.vas:
        want = {v.lower().replace("0x", "") for v in a.vas}
        sel = [r for r in rs if r["va"] in want]
    else:
        pool = [r for r in rs if r["status"] == a.status and (not a.tier or r["mod"] in TIERS[a.tier])
                and os.path.exists(os.path.join(ROOT, "src", "c2", r["mod"] + ".c"))]
        by = collections.defaultdict(list)
        for r in pool:
            by[r["bucket"]].append(r)
        sel = []
        if a.sample:
            per = max(1, a.sample // max(len(by), 1))
            for b in sorted(by):
                lst = sorted(by[b], key=lambda r: r["va"])
                step = max(1, len(lst) // per)
                sel += lst[::step][:per]
        else:
            sel = pool
    work = os.path.join(ROOT, "work", "c2judge")
    os.makedirs(os.path.join(work, "orig"), exist_ok=True)
    # one listing per module
    listings = {}
    import judge
    for mod in sorted({r["mod"] for r in sel} if not a.linked else ()):
        src = os.path.join(ROOT, "src", "c2", mod + ".c")
        try:
            listings[mod] = judge.compile_listing(src, None, FLAGS, os.path.join(work, "lst", mod))
        except SystemExit as e:
            print("# %s: %s" % (mod, str(e)[:200]), file=sys.stderr)
    for r in sel:
        f = img.by_va[int(r["va"], 16)]
        r["orig"] = os.path.join(work, "orig", r["va"] + ".s")
        with open(r["orig"], "w") as o:
            o.write(orig_listing(img, md, f))
    env = dict(os.environ, JUDGE_CONV=os.path.join(ROOT, "work", "ltcgconv", "c2.dll.json"), JUDGE_LTCG="1")
    pubs = os.path.join(ROOT, "work", "port1500", "pubs14.txt")      # c2.dll 14.00's public names (as dsfix.py)
    if os.path.exists(pubs) and "JUDGE_SYMBOLS" not in env:
        env["JUDGE_SYMBOLS"] = pubs
    am = os.path.join(ROOT, "work", "c2judge", "argmap.json")   # callees' proven register order (argmap.py)
    if os.path.exists(am) and "JUDGE_ARGMAP" not in env:
        env["JUDGE_ARGMAP"] = am
    pf = os.path.join(ROOT, "work", "c2judge", "pure.json")        # callees that write no memory (purefn.py)
    if os.path.exists(pf) and "JUDGE_PURE" not in env:
        env["JUDGE_PURE"] = pf
    link = os.path.join(ROOT, "work", "c2judge", "link")
    env.setdefault("JUDGE_LINK", link)
    env.setdefault("JUDGE_LINKMAP", os.path.join(ROOT, "work", "c2judge", "linkmap.json"))
    # return types: a C name (@f@8) has none; 15.00's PDB names are C++ (?f@@YIX...), same base name
    sig15 = {}
    for l in open(os.path.join(ROOT, "work", "index", "15.00.30729.1", "c2.dll.csv"), encoding="latin-1"):
        sym = l.rstrip("\n").rsplit(",", 1)[-1]
        if sym.startswith("?") and "@@Y" in sym:
            sig15.setdefault(sym[1:sym.index("@")], sym)

    def one(r):
        if r["mod"] not in listings and not a.linked:
            return r, "NOBUILD", "module does not compile"
        cmd = [sys.executable, os.environ.get("JUDGE_PY") or os.path.join(ROOT, "tools", "judge.py"), "--listing",
               listings.get(r["mod"], "-"),
               "--func", r["sym"], "--asm-vs", r["orig"]]
        if a.linked:
            cmd[2:4] = ["--linked"]
        rt = judge.returns(sig15.get(base(r["sym"]), ""))
        env1 = dict(env, JUDGE_RETURNS=rt) if rt else env
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=a.timeout, env=env1, cwd=ROOT)
            last = (p.stdout.strip().splitlines() or p.stderr.strip().splitlines() or ["ERROR: no output"])[-1]
        except subprocess.TimeoutExpired:
            return r, "TIMEOUT", "over %d s" % a.timeout
        v, _, why = last.partition(": ")
        if v not in ("EQUIVALENT", "MISMATCH", "UNKNOWN"):
            v, why = "ERROR", last
        if not a.linked and v in ("MISMATCH", "UNKNOWN") and ("fa(" in why or "after merging" in why):     # every local as memory: a spilled parameter is a store. Again
            try:                                    # with only the escaped frame objects as memory (judge.md 4)
                p = subprocess.run(cmd + ["--frame-objects"], capture_output=True, text=True, timeout=a.timeout,
                                   env=env1, cwd=ROOT)
                l2 = (p.stdout.strip().splitlines() or ["ERROR: no output"])[-1]
                if l2.startswith("EQUIVALENT"):
                    return r, "EQUIVALENT-FO", l2.partition(": ")[2] + " (--frame-objects)"
                why += "  | --frame-objects: " + l2[:200]
            except subprocess.TimeoutExpired:
                pass
        return r, v, why

    out = open(a.out, "w") if a.out else None
    tally = collections.Counter()
    with ThreadPoolExecutor(a.jobs) as ex:
        for r, v, why in ex.map(one, sel):
            line = "\t".join([r["va"], r["mod"], r["sym"], r["bucket"], v, why[:2000]])
            print(line, flush=True)
            if out:
                out.write(line + "\n")
                out.flush()
            tally[(r["bucket"], v)] += 1
    print("\n# verdicts by bucket")
    for b in sorted({k[0] for k in tally}):
        print("# %-7s %s" % (b, "  ".join("%s %d" % (v, tally[(b, v)]) for v in
                                          ("EQUIVALENT", "EQUIVALENT-FO", "MISMATCH", "UNKNOWN", "TIMEOUT", "NOBUILD", "ERROR")
                                          if tally[(b, v)])))


if __name__ == "__main__":
    main()
