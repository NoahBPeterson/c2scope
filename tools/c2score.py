#!/usr/bin/env python3
"""Score the whole c2.dll decompilation in ONE /LTCG link: every src/c2/*.c module (not probe_*.c) together.

usage: c2score.py [--bin c2.dll|link.exe|cl.exe] [--modules globlopt,color,...] [--flags "/O2 /MD /Gy /Gr /TC"]
                  [--disasm SYM] [-v] [--tag NAME] [--no-probes] [--no-json]

--bin picks the binary and its source tree (BINS below): c2.dll (src/c2/*.c, the default), link.exe
(src/link/*.cpp, C++ under /LTCG: roots from mangled names, tools/ltcgcpp.py), c1.dll (src/c1/*.cpp, C++ /Gr
under /LTCG, docs/c1/decomp.md) or cl.exe (src/cl/*.cpp, built
without LTCG: plain objects, every function exported). The summary goes to work/decomp/progress/<c2|link|cl>_summary.json.

c2.dll inlines other modules' helpers (Sbv*, TupAlloc, TupMake*, SymKeyToSym...) and gives them custom register
conventions, which only show when callers and callees are in the same /LTCG link; a per-module ltcg.py run
understates matches. This builds every module the way `ltcg.py --all-internal` does (see there: standard-convention
functions exported, the rest reached through generated forwarders), plus the hand-written stand-in files
(probe_*.c, linked last, never scored: probe_<module>*.c with its module, one naming no module with every full run),
links them all into one probe DLL, and scores every function against the original.

Modules repeat shared types in their own <obj>_decls.h. Each is compiled as its own /GL object, so type copies don't
clash; a function or global defined in two modules does, and is reported (CLASH lines: the link runs with
/FORCE:MULTIPLE and keeps the first definition, so the other module's copy is not scored). A module that declares
another module's function with different parameter or result types (by class: pointer, 1/2/4/8-byte integer,
float, struct; argument order counts) is a SIGNATURE CLASH: /LTCG across it can crash c2 (C1001), so that module
calls a renamed external instead (/D<name>=<name>__sigclash_<module>) and those calls are not linked across.
Fix the declaration (tools/c2sigs.py) to link them.

Prints per module and in total: functions in the original obj, written (defined in the source; `orig`: of those, the
ones the original has), bound (in the probe and bound to an original function), MATCH, bytes matched, absent
(original functions written but inlined away or dropped). Writes work/decomp/progress/c2_summary.json (the same
numbers plus a status per function) and work/decomp/progress/c2_functions.txt (ltcg.py's per-function lines).
"""
import argparse, datetime, glob, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ltcg
from image import Image, ROOT

PROGRESS = os.path.join(ROOT, "work", "decomp", "progress")

# binary -> source tree, source extension, default flags, LTCG or not, summary stem
BINS = {
    "c2.dll": dict(src="src/c2", ext=".c", flags=ltcg.DEFAULT_FLAGS + " /DC2_WHOLE", lto=True, stem="c2"),
    "link.exe": dict(src="src/link", ext=".cpp", flags="/O2 /MD /Gy /Gz /TP /Zc:wchar_t-", lto=True, stem="link"),
    "c1.dll": dict(src="src/c1", ext=".cpp", flags="/O2 /MD /Gy /Gr /TP", lto=True, stem="c1"),   # docs/c1/decomp.md
    "cl.exe": dict(src="src/cl", ext=".cpp", flags="/O1 /MD /Gy /TP /Zc:wchar_t-", lto=False, stem="cl"),
}
CFG = BINS["c2.dll"]


def sources(only=None, probes=True):
    """Module sources, then the hand-written stand-in files (probe_*.c) that belong to the chosen modules: a probe
    file goes with the module whose name it carries after probe_ (probe_tuple_ext.c -> tuple), or with every run
    when it names no module."""
    mods, extra = [], []
    for p in sorted(glob.glob(os.path.join(ROOT, CFG["src"], "*" + CFG["ext"]))):
        m = ltcg.module_of(p)
        if m.startswith("probe_"):
            extra.append(p)
        elif not only or m in only:
            mods.append(p)
    names = {ltcg.module_of(p) for p in mods}
    keep = []
    for p in extra:
        owner = [n for n in names if ltcg.module_of(p)[len("probe_"):].startswith(n)]
        known = any(ltcg.module_of(p)[len("probe_"):].startswith(ltcg.module_of(q))
                    for q in glob.glob(os.path.join(ROOT, CFG["src"], "*" + CFG["ext"]))
                    if not ltcg.module_of(q).startswith("probe_"))
        if probes and (owner or (not known and not only)):
            keep.append(p)
    # a stand-in file whose functions another kept one already defines (probe_tuple.c holds probe_tuple_ext.c)
    have, out = set(), []
    for p in sorted(keep, key=lambda q: -os.path.getsize(q)):
        names = {d["name"] for d in ltcg.parse_defs(p) if not d["static"]}
        if names and names <= have:
            continue
        have |= names
        out.append(p)
    # link the objects in the original's order (<src>/objorder.txt, read off the public symbols' addresses: each module's
    # functions are one run): /LTCG reads modules in link order, so the order decides ties between them
    order = os.path.join(ROOT, CFG["src"], "objorder.txt")
    if os.path.exists(order):
        rank = {m: i for i, m in enumerate(open(order).read().split())}
        mods.sort(key=lambda p: (rank.get(ltcg.module_of(p), len(rank)), p))
    return mods, sorted(out)


def main():
    global CFG
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="c2.dll", choices=sorted(BINS))
    ap.add_argument("--modules", help="comma-separated module names (default: every src/c2/*.c but probe_*)")
    ap.add_argument("--flags")
    ap.add_argument("--disasm", metavar="SYM")
    ap.add_argument("--tag")
    ap.add_argument("-v", action="store_true", help="also print the per-function lines")
    ap.add_argument("--no-json", action="store_true", help="don't write work/decomp/progress (a partial run)")
    ap.add_argument("--no-probes", action="store_true", help="leave out the hand-written stand-ins (probe_*.c)")
    ap.add_argument("--roots", metavar="FILE", help="force in only the functions named here (decorated names, one per "
                    "line; '#' comments) and the DLL's real exports, as the original link did. Without it every function "
                    "gets an outside caller, which keeps its constant and unused parameters, stops single-caller inlining "
                    "and fixes the convention of exported ones. Implies --no-probes")
    a = ap.parse_args()
    a.no_probes = a.no_probes or bool(a.roots)
    CFG = BINS[a.bin]
    a.flags = a.flags or CFG["flags"]
    a.tag = a.tag or ("c2all" if a.bin == "c2.dll" else CFG["stem"] + "all")
    import ltcgcpp
    only = set(a.modules.split(",")) if a.modules else None
    msrcs, psrcs = sources(only, not a.no_probes)
    if not msrcs:
        sys.exit("no modules")
    srcs = msrcs + psrcs                        # stand-ins last: a duplicate definition keeps the module's copy
    img = Image(a.bin)
    defs = {s: ltcg.parse_defs(s) for s in srcs}
    cpp = [s for s in srcs if ltcgcpp.is_cpp(s)]
    mods = [ltcg.module_of(s) for s in msrcs]

    # functions (not static, not our forceinline helpers) defined in two modules: only one survives the link
    owner, dup = {}, []
    for s in msrcs:
        for d in {d["name"]: d for d in defs[s]}.values():
            if d["static"] or d["forceinline"] or ltcg.ignored(d["name"]):
                continue
            if d["name"] in owner:
                dup.append((d["name"], owner[d["name"]], ltcg.module_of(s)))
            else:
                owner[d["name"]] = ltcg.module_of(s)

    binder = ltcg.Binder(img, srcs)
    if CFG["lto"]:
        roots = ltcg.plan_roots(img, binder, {s: d for s, d in defs.items() if s not in cpp})
        if cpp:                          # C++: plan and the defs to score come from our mangled names
            r2, pseudo = ltcgcpp.plan_roots(img, binder, cpp, defs, a.flags, a.tag)
            roots.update(r2)
            defs.update(pseudo)
        if a.roots:
            want = {ln.split("#")[0].strip() for ln in open(a.roots)} - {""}
            base = {ltcg.base_ident(n) for n in want}
            real = ltcg.exported_vas(img)
            for s, r in roots.items():
                keep = []
                for d, kind, why in r:
                    row = binder.row(d["name"], ltcg.module_of(s), d.get("decorated"))[0]
                    if (d.get("decorated") or d["name"]) in want or d["name"] in base or (row and row["va"] in real):
                        keep.append((d, kind, why))
                roots[s] = keep
    else:
        roots = {}
    print("modules: %s; stand-in files: %s; roots: %d exported, %d forwarders, %d by address"
          % (" ".join(mods), " ".join(ltcg.module_of(p) for p in psrcs) or "none",
             *[sum(1 for r in roots.values() for _d, k, _w in r if k == kind) for kind in ("export", "call", "addr")]))
    sigs = ltcg.signature_clashes([s for s in srcs if s not in cpp], defs)
    for mod, name, sa, o, sb in sigs:
        print("SIGNATURE CLASH %s: %s declares %s, %s defines %s (%s calls it as an unresolved external)"
              % (name, mod, ltcg.fmt_sig(sa), o, ltcg.fmt_sig(sb), mod))
    dll, mp, unresolved, clashes, _t = ltcg.build(srcs, a.flags, set(), a.tag, roots if CFG["lto"] else None,
                                                  force_multiple=True, defines=ltcg.clash_defines(sigs, srcs),
                                                  lto=CFG["lto"])
    if not CFG["lto"] and cpp:             # no plan: the defs to score are the names link's (build wrote it)
        by_obj = {}
        for n, _va, o in ltcg.read_map(os.path.join(ROOT, "work", "ltcg", a.tag, "names.map")):
            by_obj.setdefault(o.lower(), []).append(n)
        for s in cpp:
            names = by_obj.get(ltcg.module_of(s).lower() + ".obj", [])
            defs[s] = [{"name": ltcg.base_ident(n), "decorated": n, "static": False, "inline": False, "head": "",
                        "forceinline": not binder.row(ltcg.base_ident(n), ltcg.module_of(s), n)[0], "params": [],
                        "variadic": False} for n in names if not n.startswith(("__", "??_C@"))]
    os.makedirs(PROGRESS, exist_ok=True)
    listing = os.path.join(PROGRESS, CFG["stem"] + "_functions.txt") if not a.no_json else os.devnull
    with open(listing, "w") as f:
        class Tee:
            def write(self, x):
                f.write(x)
                if a.v:
                    sys.stdout.write(x)
        recs = ltcg.score(img, dll, mp, binder, defs, out=Tee(), disasm=a.disasm)

    # per module
    objrows = {}
    for r in ltcg.func_rows(img):
        objrows.setdefault(ltcg.obj_base(r)[:-4] if ltcg.obj_base(r).endswith(".obj") else ltcg.obj_base(r), []).append(r)
    table, tot = {}, {}
    keys = ("obj_functions", "obj_bytes", "written", "orig", "bound", "match", "match_bytes", "bound_bytes",
            "absent", "unbound")
    for s in msrcs:
        m = ltcg.module_of(s)
        rows = objrows.get(m, [])
        named = {d.get("decorated") or d["name"]: d for d in defs[s] if not ltcg.ignored(d["name"])
                 and not (d.get("decorated") and d["forceinline"])}
        mine = [r for r in recs if r["module"] == m]
        orig = sum(1 for d in named.values() if binder.row(d["name"], m, d.get("decorated"))[0])
        b = [r for r in mine if r["status"] in ("MATCH", "diff")]
        e = {"obj_functions": len(rows), "obj_bytes": sum(r["size"] for r in rows), "written": len(named),
             "orig": orig, "bound": len(b), "match": sum(1 for r in b if r["status"] == "MATCH"),
             "match_bytes": sum(r["size"] for r in b if r["status"] == "MATCH"),
             "bound_bytes": sum(r["size"] for r in b),
             "absent": sum(1 for r in mine if r["status"] == "absent" and r.get("orig")),
             "unbound": sum(1 for r in mine if r["status"] == "unbound")}
        e["functions"] = [{k: r.get(k) for k in ("name", "orig", "va", "size", "status", "diff", "aligned", "how")
                           if r.get(k) is not None} for r in mine]
        for r in e["functions"]:
            if "va" in r:
                r["va"] = "%08x" % r["va"]
        table[m] = e
        for k in keys:
            tot[k] = tot.get(k, 0) + e[k]

    hdr = "%-12s %6s %8s %7s %6s %6s %6s %9s %7s %7s" % ("module", "objfn", "objbytes", "written", "orig", "bound",
                                                         "MATCH", "matchB", "absent", "unbound")
    print(hdr)
    for m in mods:
        e = table[m]
        print("%-12s %6d %8d %7d %6d %6d %6d %9d %7d %7d" % (m, e["obj_functions"], e["obj_bytes"], e["written"],
              e["orig"], e["bound"], e["match"], e["match_bytes"], e["absent"], e["unbound"]))
    print("%-12s %6d %8d %7d %6d %6d %6d %9d %7d %7d" % ("TOTAL", tot["obj_functions"], tot["obj_bytes"],
          tot["written"], tot["orig"], tot["bound"], tot["match"], tot["match_bytes"], tot["absent"], tot["unbound"]))
    allfn = len(ltcg.func_rows(img))
    allb = sum(r["size"] for r in ltcg.func_rows(img))
    print("%s: %d of %d functions MATCH (%.1f%%), %d of %d bytes (%.1f%%); flags %s"
          % (img.name, tot["match"], allfn, 100.0 * tot["match"] / allfn, tot["match_bytes"], allb,
             100.0 * tot["match_bytes"] / allb, a.flags))
    for n, m1, m2 in dup:
        print("CLASH function %s defined in %s and %s" % (n, m1, m2))
    for sym, o1, o2 in clashes:
        print("CLASH link: %s defined in %s and %s (kept %s's)" % (sym, o2, o1, o2))
    if unresolved:
        print("unresolved externals: %d (fine for a probe)" % len(unresolved))
    if not a.no_json:
        summ = {"date": datetime.datetime.now().isoformat(timespec="seconds"), "flags": a.flags, "bin": img.name,
                "%s_functions" % CFG["stem"]: allfn, "%s_bytes" % CFG["stem"]: allb, "total": tot, "modules": table,
                "clashes": [{"symbol": n, "modules": [m1, m2]} for n, m1, m2 in dup] +
                           [{"symbol": sym, "objs": [o2, o1], "kept": o2} for sym, o1, o2 in clashes],
                "signature_clashes": [{"function": n, "caller": m, "declared": ltcg.fmt_sig(sa), "definer": o,
                                       "defined": ltcg.fmt_sig(sb)} for m, n, sa, o, sb in sigs],
                "unresolved": len(unresolved), "unresolved_names": unresolved}
        path = os.path.join(PROGRESS, CFG["stem"] + "_summary.json")
        json.dump(summ, open(path, "w"), indent=1)
        print("wrote %s and %s" % (os.path.relpath(path, ROOT), os.path.relpath(listing, ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
