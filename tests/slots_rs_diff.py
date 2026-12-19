#!/usr/bin/env python3
"""Differential test: tools/c2slots.py / tools/slotwant.py's packer (pure Python) against the Rust engine
(`c2scope slots`, tools/c2rs/crates/slots) on every snapshot and slots trace on disk; the outputs must be equal.

usage: uv run python tests/slots_rs_diff.py [--quick | --smoke] [--scan] [-v]

Inputs:
  snapshots   every c2slots snapshot under tests/data and work/ (JSON with elems / fn / obs), and the snapshots made
              here from the slots traces under work/slotwant/*/base and work/effectmine/runs/*/*/slots (their build
              from the run's name, `@13.10.3077`; slotwant's are 13.10.3077: Mount & Blade)
  originals   work/slotwant/*/orig.s with the base listing, tests/data/slots17orig/NAME.{json,lst,s} (cl 17.00)
Cases:
  what        c2slots.what for generated edit sets (uses / size with and without ^, pos, conf+ / conf-, add with
              conflicts and a position, listing names and L<line> names, combinations, unknown names and edits:
              the sys.exit message and code) against `c2scope slots what`
  search      c2slots.search (the `## search` section) against `c2scope slots search --target`
  wantsearch  slotwant.search (depth 1, 2, 3) with the wants derived from the original against the Rust loop
  commands    a few whole `c2slots.py what` / `c2slots.py search` runs with and without C2SCOPE_PY=1
--quick: at most 25 snapshots and 6 edit sets each, the wantsearch depths 1 and 2; --smoke (run_tests): about 8
snapshots, 3 with wants, 3 edit sets each. Exit 1 on any difference."""
import contextlib, glob, io, json, os, re, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv
SMOKE = "--smoke" in sys.argv          # run_tests: a few snapshots of each kind
QUICK = "--quick" in sys.argv or SMOKE


def gen_main(argv):
    """--gen OUT LOGDIR..: snapshots of the slots traces in LOGDIR (C2_BUILD set by the caller), with om / wants."""
    import c2slots as CS, slotwant as SW
    out = argv[0]
    rows = []
    for k, d in enumerate(argv[1:]):
        log = os.path.join(d, "c2trace.log")
        asms = sorted(glob.glob(os.path.join(d, "*.asm")))
        try:
            info = CS.build_info()
            funcs = CS.parse(open(log, errors="replace").read(), info)
        except Exception as e:
            print("  skip %s: %s" % (d, e))
            continue
        orig = os.path.join(os.path.dirname(d), "orig.s")
        for j, F in enumerate(funcs[:3]):
            lst = {}
            if asms:
                try:
                    lst = CS.attach_listing(F, CS.listing_slots(asms[0], F["name"]))
                except KeyError:
                    pass
            try:
                s = CS.snapshot(F, info, lst)
                json.dumps(s)
            except Exception as e:
                print("  skip %s %s: %s" % (d, F["name"], e))
                continue
            p = os.path.join(out, "g%03d_%d.json" % (k, j))
            json.dump(s, open(p, "w"))
            row = dict(snap=p, src=d, func=F["name"])
            if os.path.exists(orig) and asms and j == 0:
                ins = CS.read_orig(orig)
                om, oi = CS.orig_map(s, asms[0], ins)
                row["target"] = [[i, o] for i, (o, n, t) in om.items()]
                res = CS.model_of(s).run(CS.base_order(s), record=True)
                om2, _ = SW.orig_keys(s, asms[0], ins)
                if not CS.is_x64() and not s["fn"].get("ebp"):
                    om2 = SW.merge_orig(om2, SW.orig_keys_ourdepth(s, asms[0], ins))
                frame0 = SW.our_frame(asms[0], F["name"])
                ofr = SW.frame_alloc([(mn, ops) for _, mn, ops in ins])
                wants = ([SW.Want("frame", val=ofr, w=4)] if ofr is not None and ofr != frame0 else []) + \
                        [SW.Want(kk, x, y, w=wt) for kk, x, y, wt in SW.derive_wants(s, res, om2, 8)]
                focus = set()
                for w in wants:
                    sz0 = {i: x["size"] for i, x in s["elems"].items()}
                    if w.kind == "with" and not w.met(res["offs"], frame0, sz0):
                        txt, X, Y, bl = SW.why_with(s, res, w.a, w.b)
                        focus.update([X, Y] + list(bl or []))
                        cy = (res["log"].get(Y) or {}).get("res")
                        if cy is not None:
                            focus.update(res["created"][cy]["members"])
                    elif w.kind in ("apart", "at"):
                        focus.add(w.a)
                        if w.b is not None:
                            focus.add(w.b)
                if not focus:
                    for C in sorted(res["cols"], key=lambda C: -C["size"])[:6]:
                        focus.update(C["members"])
                part = {i: o for i, (o, n, tt) in om2.items() if n >= 2 and 2 * n > tt and s["elems"][i]["size"] >= 8
                        and not s["elems"][i]["param"]}
                row["want"] = dict(wants=[dict(kind=w.kind, a=w.a, b=w.b, val=w.val, w=w.w) for w in wants],
                                   frame0=frame0, ofr=ofr, focus=sorted(focus), orig_part=[[i, o] for i, o in part.items()])
            rows.append(row)
    json.dump(rows, open(os.path.join(out, "index.json"), "w"))


if sys.argv[1:2] == ["--gen"]:
    gen_main(sys.argv[2:])
    sys.exit(0)

import c2slots as CS     # noqa: E402
import slotwant as SW    # noqa: E402


# where the snapshots live (`--scan`: search all of tests/ and work/ instead, ~30 s)
SNAP_DIRS = ["tests/data", "work/scratch/slots", "work/scratch/homes", "work/scratch/realize2", "work/match", "work/inv",
             "work/port1300/runs"]


def snapshots_on_disk():
    dirs = ["tests", "work"] if "--scan" in sys.argv else [d for d in SNAP_DIRS if os.path.isdir(os.path.join(HERE, d))]
    r = subprocess.run(["rg", "-l", "--no-ignore", "-g", "*.json", '"obs"'] + dirs, capture_output=True, text=True, cwd=HERE)
    out = []
    for p in sorted(os.path.join(HERE, x) for x in r.stdout.split()):
        try:
            s = json.load(open(p))
        except Exception:
            continue
        if isinstance(s, dict) and isinstance(s.get("elems"), dict) and "fn" in s and "obs" in s:
            out.append(dict(snap=p, src=os.path.relpath(p, HERE)))
    return out


def generated(tmp):
    """Snapshots of the slots traces, one subprocess per build."""
    by = {}
    for d in sorted(glob.glob(os.path.join(HERE, "work", "slotwant", "*", "base"))):
        if os.path.exists(os.path.join(d, "c2trace.log")):
            by.setdefault("13.10.3077", []).append(d)
    for d in sorted(glob.glob(os.path.join(HERE, "work", "effectmine", "runs", "*", "*", "*", "slots")) +
                    glob.glob(os.path.join(HERE, "work", "effectmine", "runs", "*", "*", "slots"))):
        m = re.search(r"@(\d+\.\d+\.\d+)", d)
        if m and os.path.exists(os.path.join(d, "c2trace.log")):
            by.setdefault(m.group(1), []).append(d)
    rows = []
    for k, (b, ds) in enumerate(sorted(by.items())):
        o = os.path.join(tmp, "b%d" % k)
        os.makedirs(o)
        subprocess.run([sys.executable, os.path.abspath(__file__), "--gen", o] + ds, cwd=HERE,
                       env=dict(os.environ, C2_BUILD=b, C2SCOPE_PY="1"), check=True)
        rows += json.load(open(os.path.join(o, "index.json")))
    return rows


def edit_sets(s, cap):
    E = s["elems"]
    idx = sorted(E)
    loc = [i for i in idx if not E[i]["param"]]
    step = max(1, len(loc) // cap)
    pick = loc[::step][:cap]
    sets = []
    for k, i in enumerate(pick):
        x = E[i]
        sets.append(["uses:#%d=%d" % (i, x["uses"] + 1 + k % 3)])
        sets.append(["uses:#%d=%d^" % (i, max(1, x["uses"] - 1))])
        sets.append(["size:#%d=%d" % (i, max(1, x["size"] * 2))])
        sets.append(["size:#%d=%d^" % (i, max(1, x["size"] // 2))])
        sets.append(["pos:#%d=%d" % (i, k % 5)])
        other = pick[(k + 1) % len(pick)]
        if other != i:
            sets.append(["conf+:#%d,#%d" % (i, other)])
        lod = x.get("lod") or []
        if lod:
            sets.append(["conf-:#%d,#%d" % (i, lod[0])])
        sets.append(["add:extra%d,%d,%d,conf=#%d" % (k, 4 << (k % 3), 1 + k % 2, i)])
    if pick:
        a = pick[0]
        sets.append(["add:pz,8,2,0,conf=#%d;#%d" % (a, pick[-1]), "uses:#%d=7" % a])
        sets.append(["pos:#%d=-1" % a, "conf-:#%d,#%d" % (a, pick[-1])])
        sets.append(["add:b1,12,1", "add:b2,24,3,conf=#%d" % a])
        nm = CS.ename(s, a)
        if nm and " " not in nm:
            sets.append(["uses:%s=3" % nm])
            sets.append(["uses:%s=3" % nm.split("$")[0]])
        ln = CS.eline(s, a)
        if ln:
            sets.append(["uses:%s=2" % ln])
    sets += [["uses:no_such_name_xyz=2"], ["bogus:#0"], ["conf+:$T999999,#0"]]
    return sets


def py_what(s, ed):
    buf, err = io.StringIO(), ""
    code = 0
    try:
        CS.what(dict(s, listing=dict(s["listing"])), ed, out=buf)
    except SystemExit as e:
        code, err = 1, (str(e.code) + "\n") if e.code is not None else ""
    except Exception as e:     # a Python exception: Rust reports it in its own words
        return None
    return buf.getvalue(), err, code


def rs(args, stdin=None):
    r = subprocess.run([RS, "slots"] + args, capture_output=True, text=True, input=stdin)
    return r.stdout, r.stderr, r.returncode


class Tally:
    def __init__(self):
        self.n = self.ok = 0
        self.tpy = self.trs = 0.0
        self.bad = []
        self.skipped = 0

    def add(self, name, same, tpy, trs, detail=None):
        self.n += 1
        self.ok += same
        self.tpy += tpy
        self.trs += trs
        if not same:
            self.bad.append(name)
            print("  DIFF %s" % name, flush=True)
            if VERBOSE and detail:
                print(detail)


def main():
    if not os.path.isfile(RS):
        print("slots_rs_diff: no %s (cargo build --release --manifest-path tools/c2rs/Cargo.toml)" % RS)
        return 1
    os.environ["C2SCOPE_PY"] = "1"          # the in-process Python side
    tmp = tempfile.mkdtemp(prefix="slots_rs_diff_")
    t0 = time.time()
    rows = snapshots_on_disk() + generated(tmp)
    for n in ("gen_use_f46", "inftrees_pad", "gf_padarr_f76", "gzprintf_id"):
        D = os.path.join(HERE, "tests", "data", "slots17orig")
        os.environ["C2_BUILD"] = "17.00"
        s = CS.load(os.path.join(D, n + ".json"))
        om, oi = CS.orig_map(s, os.path.join(D, n + ".lst"), CS.read_orig(os.path.join(D, n + ".s")))
        del os.environ["C2_BUILD"]
        rows.append(dict(snap=os.path.join(D, n + ".json"), src="slots17orig/" + n, target=[[i, o] for i, (o, _n, t) in om.items()]))
    if SMOKE:
        wl = [r for r in rows if r.get("want")]
        rows = [r for r in rows if not r.get("want")][:: max(1, len(rows) // 8)] + wl[:: max(1, len(wl) // 3)]
    elif QUICK:
        rows = rows[:: max(1, len(rows) // 25)]
    print("slots_rs_diff: %d snapshots (%d with an original), %.1f s to load" % (
        len(rows), sum(1 for r in rows if "target" in r), time.time() - t0))
    W, S_, X = Tally(), Tally(), Tally()
    for r in rows:
        s = CS.load(r["snap"])
        if not s["elems"]:
            continue
        name = os.path.relpath(r["snap"], HERE) if r["snap"].startswith(HERE) and "slots_rs_diff_" not in r["snap"] else r["src"]
        # ---- what
        for ed in edit_sets(s, 3 if SMOKE else 6 if QUICK else 14):
            t = time.time()
            py = py_what(s, ed)
            tp = time.time() - t
            if py is None:
                W.skipped += 1
                continue
            t = time.time()
            got = rs(["what", r["snap"]] + ed)
            tr = time.time() - t
            W.add("what %s %s" % (name, " ".join(ed)), got == py, tp, tr, "python %r\nrust   %r" % (py, got))
        # ---- search
        if r.get("target"):
            om = {i: (o, 0, 0) for i, o in r["target"]}
            buf = io.StringIO()
            t = time.time()
            CS.search(s, om, 15, 800, out=buf)
            tp = time.time() - t
            tf = os.path.join(tmp, "target.json")
            json.dump(r["target"], open(tf, "w"))
            t = time.time()
            got = rs(["search", r["snap"], "--target", tf])
            tr = time.time() - t
            S_.add("search %s" % name, got == (buf.getvalue(), "", 0), tp, tr,
                   "python %s\nrust %s" % (buf.getvalue()[:2000], got[0][:2000]))
        # ---- slotwant.search
        if r.get("want"):
            w = r["want"]
            wants = [SW.Want(x["kind"], x["a"], x["b"], x["val"], x["w"]) for x in w["wants"]]
            SW.ORIG_PART.clear()
            SW.ORIG_PART.update({i: o for i, o in w["orig_part"]})
            res = CS.model_of(s).run(CS.base_order(s), record=True)
            for depth in ((1, 2) if QUICK else (1, 2, 3)):
                t = time.time()
                b0, rows0 = SW.search(s, res, wants, w["frame0"], w["ofr"], set(w["focus"]), depth)
                tp = time.time() - t
                t = time.time()
                os.environ["C2SCOPE_PY"] = "0"
                try:
                    got = SW.search_rust(s, wants, SW.model_edits(s, res, wants, set(w["focus"])), w["frame0"], w["ofr"],
                                         depth, 40, 12)
                finally:
                    os.environ["C2SCOPE_PY"] = "1"
                tr = time.time() - t
                want = (tuple(b0), [(tuple(sc), list(ed), fr) for sc, ed, _r, fr in rows0])
                have = None if got is None else (got[0], [(sc, list(ed), fr) for sc, ed, _r, fr in got[1]])
                X.add("wantsearch depth %d %s" % (depth, name), have == want, tp, tr, "python %r\nrust   %r" % (want, have))
    # ---- whole commands (the delegation in c2slots.py)
    C = Tally()
    cmds = []
    snap0 = next((r["snap"] for r in rows if "slots17orig" not in r["src"]), None)
    if snap0:
        cmds.append(["what", snap0, "uses:#1=5", "conf+:#1,#2"])
        cmds.append(["what", snap0, "uses:nosuch=1"])
    D = os.path.join(HERE, "tests", "data", "slots17orig")
    cmds.append(["search", os.path.join(D, "gen_use_f46.json"), "--asm", os.path.join(D, "gen_use_f46.lst"), "--orig",
                 os.path.join(D, "gen_use_f46.s")])
    for c in cmds:
        out = []
        for py in ("1", "0"):
            t = time.time()
            p = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2slots.py")] + c, capture_output=True,
                               text=True, cwd=HERE, env=dict(os.environ, C2SCOPE_PY=py, C2_BUILD="17.00"))
            out.append(((p.stdout, p.stderr, p.returncode), time.time() - t))
        C.add("c2slots.py %s" % " ".join(os.path.basename(x) for x in c), out[0][0] == out[1][0], out[0][1], out[1][1],
              "python %r\nrust   %r" % (out[0][0], out[1][0]))
    for nm, T in (("what", W), ("search", S_), ("wantsearch", X), ("commands", C)):
        print("  %-10s %4d/%-4d cases agree   python %7.2f s  rust %7.2f s  (x%.1f)%s" % (
            nm, T.ok, T.n, T.tpy, T.trs, T.tpy / T.trs if T.trs else 0,
            ("   %d edit sets skipped (a Python exception)" % T.skipped) if T.skipped else ""))
    tot = sum(T.n for T in (W, S_, X, C))
    ok = sum(T.ok for T in (W, S_, X, C))
    print("%d/%d cases agree" % (ok, tot))
    return 0 if ok == tot else 1


if __name__ == "__main__":
    sys.exit(main())
