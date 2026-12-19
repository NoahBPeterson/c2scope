"""work/c2judge/c2_globals.txt: `VA _Name` for each c2 global whose declaration or definition in src/c2 carries its
c2.dll address as a comment (`extern int LineNumber;  // 0x10d0d6f4`), for judge.py's JUDGE_SYMBOLS (a known
address anchors a symbol pairing instead of assuming it). Names declared with two different addresses are left out."""
import re, glob, os, collections
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DECL = re.compile(r"^\s*(?:extern\s+|static\s+)?(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+)*[A-Za-z_]\w*"
                  r"[\s\*]+(?:\(\s*\*\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])*\s*\)?(?:\s*\([^)]*\))?\s*(?:=[^;]*)?;"
                  r"\s*//\s*(?:at\s+)?(?:0x)?(10[0-9a-f]{6})\b", re.I)
seen = collections.defaultdict(set)
for f in glob.glob(os.path.join(ROOT, "src", "c2", "*.[ch]")):
    if os.path.basename(f).startswith("probe_"):
        continue
    for ln in open(f, encoding="latin-1"):
        if "(" in ln.split(";")[0] and "(*" not in ln:
            continue                                       # a function prototype, not a variable
        m = DECL.match(ln)
        if m:
            seen[m.group(1)].add(int(m.group(2), 16))
out = sorted((min(v), "_" + n) for n, v in seen.items() if len(v) == 1)
os.makedirs(os.path.join(ROOT, "work", "c2judge"), exist_ok=True)
with open(os.path.join(ROOT, "work", "c2judge", "c2_globals.txt"), "w") as fo:
    for va, n in out:
        fo.write("%08x %s\n" % (va, n))
print(len(out), "globals;", sum(1 for v in seen.values() if len(v) > 1), "names with conflicting addresses left out")
