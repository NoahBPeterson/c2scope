#!/usr/bin/env python3
"""Per-function attempt tracking (the spore-decomp / mountandblade-decomp nonmatching.txt scheme).

  nonmatch.py init BIN [--force]      write src/BIN/<mod>.nonmatching.txt from the last whole-binary score
                                      (work/decomp/progress/BIN_functions.txt), one line per differing function
  nonmatch.py update BIN              after a new score: drop rows that now MATCH, refresh bytes-off, add new rows;
                                      notes are kept
  nonmatch.py list BIN [--max-size N] [--category C] [--tier T] [--n N]
                                      differing functions in pick order: fewest tries, then tier, then size
  nonmatch.py tries BIN VA            the function's note history (every committed version of its line)

Line format (one per function, as long as it needs):
  <va> <bytes-off> <category>: <what was tried, what worked, what still differs> [prior N]

bytes-off: the aligned differing-byte count from the score. category, the first word, says why it still differs:
  regalloc   a value in another register          schedule   the same instructions in another order
  frame      stack slots or frame size            inline     inlined (or not) differently
  layout     a record's member offset or type     structure  different instructions: control flow, calls, a
  data       the score's data looks wrong                    missing or extra computation
  nearmiss   same instruction count, cause not yet known     other
  ltcg       source matched and is unchanged; differs only because the link decides differently with changed
             functions around it (counts as source-matched; gets no tries)
`[tries N]`: every try so far, counted by whoever makes it (a session adds 1 per build of a changed function).
`[prior N]` (older lines): versions of the body committed before tracking (tools/attempts.py); for those lines
tries = prior + the number of commits that rewrote the line.

Tries per function are made depth-first: up to 10 in a row on one function, stopping at a match, then the next. Every attempt on a function rewrites its line, also
when it fails, so the next attempt starts from what was learnt (the harvest gate checks this).
Tiers (how much is left): A same instruction count; B within 10%; C within 30%; D the rest (the long tail).
"""
import argparse, collections, glob, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROW = re.compile(r"^([0-9a-f]{8})\s+(\d+)\s+(\d+)\s+diff\s+aligned\s+(\d+)\s+\(ours (\d+) bytes, (\d+) vs (\d+) insns\)\s+(\S+)")
LINE = re.compile(r"^([0-9a-f]{8}) (\d+) (\w+): (.*)$")


def score_rows(b):
    """va -> dict(size, aligned, n_orig, n_ours, sym, notes) from the last whole-binary score."""
    rows, last = {}, None
    for l in open(os.path.join(ROOT, "work", "decomp", "progress", "%s_functions.txt" % b)):
        m = ROW.match(l)
        if m:
            va = m.group(1)
            rows[va] = dict(size=int(m.group(2)), aligned=int(m.group(4)), n_ours=int(m.group(6)),
                            n_orig=int(m.group(7)), sym=m.group(8), notes=[])
            last = va
        elif re.match(r"^[0-9a-f]{8}\s", l):
            last = None
        elif last and l.startswith("    "):
            rows[last]["notes"].append(" ".join(l.split()))
    return rows


def modules(b):
    """va -> module, from the index (obj of each function)."""
    import csv
    mods = {}
    for r in csv.DictReader(open(os.path.join(ROOT, "work", "index", "%s.csv" % {"c2": "c2.dll", "c1": "c1.dll",
                                                                                    "link": "link.exe", "cl": "cl.exe"}[b]))):
        if r["flags"] == "function":
            mods.setdefault(r["va"].lower().zfill(8), r["obj"].replace("\\", "/").split("/")[-1].rsplit(".", 1)[0])
    return mods


def tier(r):
    a, o = r["n_ours"], r["n_orig"]
    d = abs(a - o) / max(o, 1)
    return "A" if a == o else "B" if d <= 0.10 else "C" if d <= 0.30 else "D"


def first_note(r):
    n = r["notes"]
    callees = [x for x in n if x.startswith("wrong callee")]
    if r["n_ours"] == r["n_orig"] and not callees:
        cat, txt = "nearmiss", "same instruction count (%d), %d bytes off aligned; cause not yet known" % (r["n_orig"], r["aligned"])
    else:
        cat = "structure"
        txt = "%d instructions, original %d" % (r["n_ours"], r["n_orig"])
        if callees:
            txt += "; " + "; ".join(callees[:4]) + ("; ..." if len(callees) > 4 else "")
    return cat, txt


def path(b, mod):
    return os.path.join(ROOT, "src", b, mod + ".nonmatching.txt")


def read(p):
    out = collections.OrderedDict()
    if os.path.exists(p):
        for l in open(p):
            m = LINE.match(l.rstrip("\n"))
            if m:
                out[m.group(1)] = (int(m.group(2)), m.group(3), m.group(4))
    return out


def write(p, rows):
    with open(p, "w") as f:
        f.write("# va bytes-off category: what was tried, what still differs [prior N]  (tools/nonmatch.py)\n")
        for va in sorted(rows):
            f.write("%s %d %s: %s\n" % ((va,) + rows[va]))


def prior_versions(b):
    p = os.path.join(ROOT, "work", "decomp", "progress", "%s_attempts.tsv" % b)
    if not os.path.exists(p):
        return {}
    return {l.split("\t")[0]: int(l.split("\t")[2]) for l in list(open(p))[1:]}


def init(b, force=False, update=False):
    sc, mods, prior = score_rows(b), modules(b), prior_versions(b)
    by = collections.defaultdict(dict)
    for va, r in sc.items():
        by[mods.get(va, "unknown")][va] = r
    n = 0
    for p in glob.glob(os.path.join(ROOT, "src", b, "*.nonmatching.txt")):
        mod = os.path.basename(p)[:-len(".nonmatching.txt")]
        if mod not in by and update:
            write(p, {})                               # every function of the module matches now
    for mod, rs in by.items():
        p = path(b, mod)
        old = read(p)
        if os.path.exists(p) and not (force or update):
            continue
        new = {}
        for va, r in rs.items():
            if va in old and update:
                _, cat, note = old[va]
                if cat == "match":                     # matched in a module build, not in the whole-binary link
                    cat, note = "other", note + " (still differs in the whole-binary link)"
                new[va] = (r["aligned"], cat, note)
            else:
                cat, txt = first_note(r)
                k = prior.get(va, 0)
                new[va] = (r["aligned"], cat, txt + (" [prior %d]" % k if k else ""))
        write(p, new)
        n += len(new)
    print("%d differing functions in %d modules" % (n, len(by)))


def rewrites(b):
    """va -> number of commits that changed its line (after the one that created it)."""
    cnt = collections.Counter()
    log = subprocess.run(["git", "-C", ROOT, "log", "--format=@@commit", "-p", "--unified=0", "--",
                          "src/%s/*.nonmatching.txt" % b], capture_output=True, text=True).stdout
    seen = set()
    for chunk in log.split("@@commit")[::-1]:
        added = set(re.findall(r"^\+([0-9a-f]{8}) ", chunk, re.M))
        for va in added:
            if va in seen:
                cnt[va] += 1
            seen.add(va)
    return cnt


def all_rows(b):
    rw, sc = rewrites(b), score_rows(b)
    for p in sorted(glob.glob(os.path.join(ROOT, "src", b, "*.nonmatching.txt"))):
        mod = os.path.basename(p)[:-len(".nonmatching.txt")]
        for va, (off, cat, note) in read(p).items():
            m = re.search(r"\[prior (\d+)\]", note)
            t = re.search(r"\[tries (\d+)\]", note)
            r = sc.get(va)
            yield dict(va=va, mod=mod, off=off, cat=cat, note=note, size=r["size"] if r else 0,
                       tier=tier(r) if r else "D",
                       tries=int(t.group(1)) if t else (int(m.group(1)) if m else 0) + rw[va],
                       sym=r["sym"] if r else "")


def list_(a):
    rows = [r for r in all_rows(a.bin) if (not a.max_size or r["size"] <= a.max_size)
            and (not a.category or r["cat"] == a.category) and (not a.tier or r["tier"] in a.tier)]
    rows.sort(key=lambda r: (r["tries"], r["tier"], r["size"]))
    c = collections.Counter((r["tier"], min(r["tries"], 3)) for r in rows)
    print("%d functions; by tier and tries (0/1/2/3+): %s" % (len(rows), "  ".join(
        "%s %s" % (t, "/".join(str(c[(t, k)]) for k in range(4))) for t in "ABCD")))
    for r in rows[:a.n]:
        print("%s %-10s %5d bytes  off %-5d tier %s  tries %d  %s  %s: %s" % (
            r["va"], r["mod"], r["size"], r["off"], r["tier"], r["tries"], r["sym"], r["cat"], r["note"][:160]))


def tries(b, va):
    log = subprocess.run(["git", "-C", ROOT, "log", "--format=@@%h %cs %s", "-p", "--unified=0", "--",
                          "src/%s/*.nonmatching.txt" % b], capture_output=True, text=True).stdout
    for chunk in log.split("@@")[1:]:
        head = chunk.split("\n", 1)[0]
        for l in re.findall(r"^\+(%s .*)$" % va, chunk, re.M):
            print(head[:80], "\n   ", l)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("init", "update", "list", "tries"))
    ap.add_argument("bin")
    ap.add_argument("va", nargs="?")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--max-size", type=int)
    ap.add_argument("--category")
    ap.add_argument("--tier")
    ap.add_argument("--n", type=int, default=30)
    a = ap.parse_args()
    if a.cmd in ("init", "update"):
        init(a.bin, a.force, a.cmd == "update")
    elif a.cmd == "list":
        list_(a)
    else:
        tries(a.bin, a.va)


if __name__ == "__main__":
    main()
