#!/usr/bin/env python3
"""Per-function try counts from git history: distinct committed bodies of each `// @ 0x<va>` function.
usage: attempts.py BIN_DIR(src/c2) STATUS_FILE(work/decomp/progress/c2_functions.txt) [OUT.tsv]"""
import collections, hashlib, re, subprocess, sys
src, stf = sys.argv[1], sys.argv[2]
out = sys.argv[3] if len(sys.argv) > 3 else None
commits = subprocess.run(["git", "log", "--format=%H %cs", "--", src], capture_output=True, text=True).stdout.split("\n")
bodies, first = collections.defaultdict(set), {}
for line in reversed([c for c in commits if c]):
    h, date = line.split()
    files = subprocess.run(["git", "ls-tree", "--name-only", h, src + "/"], capture_output=True, text=True).stdout.split()
    for f in files:
        if not re.search(r"\.(c|cpp)$", f) or "/probe_" in f:
            continue
        t = subprocess.run(["git", "show", "%s:%s" % (h, f)], capture_output=True, text=True, errors="replace").stdout
        parts = re.split(r"^(?://|/\*) (?:@ )?(?:0x)?([0-9a-fA-F]{8})\b[^\n]*\n", t, flags=re.M)
        for va, body in zip(parts[1::2], parts[2::2]):
            va = va.lower().zfill(8)
            key = hashlib.md5(" ".join(body.split()).encode()).hexdigest()
            bodies[va].add(key)
            first.setdefault(va, date)
st = {}
for l in open(stf):
    m = re.match(r"\s*([0-9a-f]{8})\s+\d+\s+(?:\d+ )?(MATCH|diff)", l)
    if m:
        st[m.group(1)] = m.group(2)
tries = collections.Counter()
rows = []
for va, s in st.items():
    n = len(bodies.get(va, ()))
    rows.append((va, s, n, first.get(va, "")))
    tries[(s, min(n, 5))] += 1
for s in ("MATCH", "diff"):
    print(s, " ".join("%s%d: %d" % ("" if k < 5 else ">=", k, tries[(s, k)]) for k in range(6)))
if out:
    open(out, "w").write("va\tstatus\tversions\tfirst\n" + "".join("%s\t%s\t%d\t%s\n" % r for r in sorted(rows)))
