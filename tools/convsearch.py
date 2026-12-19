#!/usr/bin/env python3
"""Find the /LTCG callee conventions (c2force `conv` lines, T41) that make a c2 module's build closest to the original.

usage: convsearch.py MODULE [--jobs 4] [--max-cand 24] [--out work/conv/<module>.force] [--only CALLEE ...]
                            [--min-sites 1] [--keep-going]

In a one-module tools/ltcg.py build, a callee from another module (and one c2 gave another convention than the
original's) is called with the wrong convention, whatever the caller's C says. `conv CALLEE ...` (docs/c2/c2force.md
"Callee conventions under /LTCG") gives it the original's. What the original's convention is comes from
tools/ltcgconv.py (work/ltcgconv/c2.dll.json): the registers the callee takes, the stack bytes it pops. What it does
not say is which parameter is which. So for every callee the module's functions call (in the original:
work/ltcg/xref_c2.dll.json) whose convention is not the plain one of its decoration, the candidates are:

  n parameters (the decoration's bytes / 4), R the registers it reads, s = pops / 4 parameters left on the stack,
  d = n - |R| - s dead ones; every choice of the d dead, of the s stack ones among the rest, and every order of R
  over the remaining ones (capped at --max-cand; a callee with d < 0 reads a register that is not an argument and is
  skipped; cdecl callees, whose stack part the caller pops, are skipped).

Greedy, callee by callee (most call sites in the module's not-yet-matching functions first): every candidate is
built together with the lines accepted so far (--jobs builds at a time, traced toolchain, locally), scored by the
module's MATCH count, then by the bytes that differ once the two instruction sequences are aligned
(ltcg.py's `aligned`: an extra instruction costs its own bytes, not everything after it); the best is kept if it beats the current lines. The result is a
directive file for C2FORCE. A match it gives is a match with callee conventions forced: the caller's C is right,
what is left is in the callees (their drafts must make LTCG choose that convention by themselves).
"""
import argparse, itertools, json, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from image import Image, ROOT

TRACE = os.path.join(ROOT, "work", "toolchain", "vs2005-trace")
ROW = re.compile(r"^([0-9a-f]{8})\s+(\d+)\s+(MATCH|\d+\s+diff\s+aligned\s+(\d+))\b")


def winpath(p):
    return "Z:" + os.path.abspath(p).replace("/", "\\")


def build(mod, lines, tag, work):
    """Build src/c2/<mod>.c with these conv lines; -> (matches, bytes off, {va: off}) or None on failure."""
    os.makedirs(work, exist_ok=True)
    ff, log = os.path.join(work, tag + ".force"), os.path.join(work, tag + ".log")
    open(ff, "w").write("".join(l + "\n" for l in lines))
    env = dict(os.environ, VS8_ROOT=TRACE, C2_BOX="0", MSVC_REMOTE="0", CCACHE="refresh",
               C2TRACE_CFG=winpath(os.path.join(work, "conv.cfg")), C2FORCE=winpath(ff), C2TRACE_LOG=winpath(log))
    if not lines:
        env.pop("C2FORCE")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "ltcg.py"), "c2.dll", "src/c2/%s.c" % mod,
                        "--all-internal", "--tag", "cs_" + tag], cwd=ROOT, env=env, capture_output=True, text=True)
    rows = {}
    for l in r.stdout.splitlines():
        m = ROW.match(l)
        if m:
            rows[m.group(1)] = 0 if m.group(3) == "MATCH" else int(m.group(4))
    if not rows or "C1001" in r.stdout + r.stderr:
        return None
    return sum(1 for v in rows.values() if v == 0), sum(rows.values()), rows


def better(a, b):
    """Is score a better than score b? (more MATCH, then fewer bytes off)"""
    return b is None or (a is not None and (a[0], -a[1]) > (b[0], -b[1]))


def declared(sym):
    """(convention, parameter count) from a decorated name, or None (cdecl, odd sizes)."""
    m = re.match(r"^@.*@(\d+)$", sym)
    if m and int(m.group(1)) % 4 == 0:
        return "fastcall", int(m.group(1)) // 4
    m = re.match(r"^_.*@(\d+)$", sym)
    if m and int(m.group(1)) % 4 == 0:
        return "stdcall", int(m.group(1)) // 4
    return None


def candidates(sym, conv, cap):
    """conv lines for a callee, plainest first; [] if none differs from the plain convention."""
    d = declared(sym)
    if not d:
        return []
    kind, n = d
    regs = conv["args"]
    s = conv["pops"] // 4
    dead = n - len(regs) - s
    if dead < 0 or conv["pops"] % 4:
        return []
    out = []
    for D in itertools.combinations(range(n), dead):
        live = [k for k in range(n) if k not in D]            # declared numbers of the live parameters
        for S in sorted(itertools.combinations(range(len(live)), s), key=lambda c: [-x for x in c]):
            rp = [i for i in range(len(live)) if i not in S]  # live positions (c2's numbering) given registers
            for perm in itertools.permutations(regs):
                words = ["dead=" + ",".join(map(str, D))] if D else []
                words += ["p%d=%s" % (i, r) for i, r in zip(rp, perm)]
                if not perm:
                    words.append("flex")
                # the plain convention: fastcall p0 ecx, p1 edx, nothing dead, the rest on the stack
                plain = kind == "fastcall" and not D and list(perm) == ["ecx", "edx"][:len(perm)] and \
                    rp == list(range(len(perm))) and len(perm) == min(2, n)
                if not plain:
                    out.append("conv %s %s" % (sym, " ".join(words)))
                if len(out) >= cap:
                    return out
    return out


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("module")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--max-cand", type=int, default=24)
    ap.add_argument("--out")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--min-sites", type=int, default=1)
    a = ap.parse_args()
    mod = a.module
    img = Image("c2.dll")
    conv = json.load(open(os.path.join(ROOT, "work", "ltcgconv", "c2.dll.json")))
    xref = json.load(open(os.path.join(ROOT, "work", "ltcg", "xref_c2.dll.json")))["calls"]
    work = tempfile.mkdtemp(prefix="convsearch_%s_" % mod)
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "c2trace.py"), "ltcgcfg", os.path.join(work, "conv.cfg")],
                   cwd=ROOT, check=True, capture_output=True)
    os.environ["C2_WINE_SLOTS"] = str(max(a.jobs, int(os.environ.get("C2_WINE_SLOTS", "2"))))
    base = build(mod, [], "base", work)
    if not base:
        sys.exit("convsearch: the plain build of %s failed" % mod)
    print("%s: plain build %d MATCH, %d bytes off" % (mod, base[0], base[1]), flush=True)
    ours = {va for va in base[2]}
    # callees of the module's functions that do not match yet, by call sites
    sites = {}
    for callee, callers in xref.items():
        k = "%08x" % int(callee)
        n = sum(1 for c in callers if "%08x" % c in ours and base[2]["%08x" % c] != 0)
        if n >= a.min_sites and k in conv:
            sites[k] = n
    order = sorted(sites, key=lambda k: -sites[k])
    if a.only:
        order = [k for k in order if conv[k]["sym"] in a.only]
    lines, cur = [], base
    with ThreadPoolExecutor(a.jobs) as ex:
        for k in order:
            sym = conv[k]["sym"]
            cands = candidates(sym, conv[k], a.max_cand)
            if not cands:
                continue
            res = list(ex.map(lambda ic: (ic[1], build(mod, lines + [ic[1]], "%s_%d" % (k, ic[0]), work)),
                              enumerate(cands)))
            best = None
            for line, sc in res:
                if better(sc, best[1] if best else None):
                    best = (line, sc)
            if best and better(best[1], cur):
                lines.append(best[0])
                gained = [va for va, v in best[1][2].items() if v == 0 and cur[2].get(va, 1) != 0]
                lost = [va for va, v in cur[2].items() if v == 0 and best[1][2].get(va, 1) != 0]
                cur = best[1]
                print("  + %-60s %d MATCH, %d bytes off%s%s" % (best[0], cur[0], cur[1],
                      " (+%s)" % ",".join(gained) if gained else "", " (-%s)" % ",".join(lost) if lost else ""),
                      flush=True)
            else:
                print("  . %s: %d candidates, none better" % (sym, len(cands)), flush=True)
    out = a.out or os.path.join(ROOT, "work", "conv", mod + ".force")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    open(out, "w").write("".join(l + "\n" for l in lines))
    print("%s: %d -> %d MATCH, %d -> %d bytes off with %d conv lines -> %s" % (mod, base[0], cur[0], base[1], cur[1],
          len(lines), os.path.relpath(out, ROOT)))
    m = [va for va, v in cur[2].items() if v == 0 and base[2].get(va, 1) != 0]
    if m:
        print("matched under forced conventions:", " ".join("%s %s" % (va, img.by_va[int(va, 16)]["symbol"])
                                                          for va in m if int(va, 16) in img.by_va))


if __name__ == "__main__":
    main()
