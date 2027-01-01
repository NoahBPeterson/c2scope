#!/usr/bin/env python3
"""What c2force runs when a derive ends on a dead end (--follow, on under a derive).

A derive leaves two kinds of dead end that used to end in a hint:

  slot moves skipped as a conflict. The original has two elements in one slot that ours keeps live at the same time
  (derive_slots' `cjoin is refused conflict; slotwant --want with:A,B`). slotwant answers it: why our packer keeps them
  apart and which source edits (narrow, share, widen, size) make the original's sharing. The wants are collected as the
  derive meets them (note_conflict), and slotwant runs on the first few.

  a residual that includes icount: instructions only one side has. No forced choice adds or removes one. icount names,
  for each extra and missing instruction, the c2 pass that made or dropped it, with the source line. With region
  scoring (tools/c2fregions.py) the report lists the structural regions with the original's address ranges; the
  icount runs are sorted into them, so each structural region says what is extra and what is missing there.

Both are bounded: at most --follow-cap slotwant wants (3), --follow-time seconds in all (600), each tool a subprocess
killed at the time that is left, and a failure of either is a printed line, never the run's failure.
"""
import json, os, re, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
WANTS = []            # [dict(want, a, b, why)]: slotwant wants from skipped slot moves, in the order met


def reset():
    del WANTS[:]


def note_conflict(a, b, offset=None, extra=None):
    """A slot move skipped as a conflict: the original has `a` and `b` in one slot (offset), ours keeps them live at
    the same time. extra: other --want arguments to give slotwant with it (`frame=N`)."""
    key = (a, b)
    if any((w["a"], w["b"]) == key or (w["b"], w["a"]) == key for w in WANTS):
        return
    WANTS.append(dict(a=a, b=b, offset=offset, wants=["with:%s,%s" % (a, b)] + list(extra or ())))


def _run(cmd, timeout, env=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=max(5, int(timeout)), env=env or os.environ.copy(),
                           stdin=subprocess.DEVNULL, errors="replace")
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -9, "", "did not finish in %d s" % timeout


def clean_env():
    return {k: v for k, v in os.environ.items() if k not in ("C2FORCE", "C2FORCE_MORE")}


def slotwant_levers(text, cap=14):
    """The `## levers` and `## verified` sections of slotwant's output (the source edits and what each did), at most
    `cap` lines."""
    out, on = [], False
    for ln in text.splitlines():
        if ln.startswith("## "):
            on = ln.startswith(("## levers", "## verified", "## wants"))
        if on and ln.strip():
            out.append(ln.rstrip())
    return out[:cap]


def run_slotwant(want, src, cl, func, asm_vs, c2name, keep, timeout, jobs):
    """slotwant for one want -> (lines to print, record)."""
    cmd = [sys.executable, os.path.join(HERE, "slotwant.py"), "--c2", c2name, src, "--func", func, "--asm-vs", asm_vs]
    for w in want["wants"]:
        cmd += ["--want", w]
    cmd += ["--max-compiles", "8", "--jobs", str(max(1, jobs)), "--keep", keep, "--"] + list(cl)
    t0 = time.time()
    rc, out, err = _run(cmd, timeout, clean_env())
    rec = dict(want=" ".join("--want " + w for w in want["wants"]), rc=rc, secs=round(time.time() - t0, 1))
    if rc != 0:
        why = (err or out).strip().splitlines()[-1:] or ["no output"]
        return ["#   slotwant --want %s: not run to the end (exit %s: %s)" % (want["wants"][0], rc, why[0][:160])], rec
    lv = slotwant_levers(out)
    rec["lines"] = lv
    return ["#   slotwant %s (%.0f s):" % (" ".join("--want " + w for w in want["wants"]), time.time() - t0)] + \
        ["#     " + x for x in lv] if lv else ["#   slotwant %s: no lever printed" % want["wants"][0]], rec


def run_icount(src, cl, func, asm_vs, c2name, keep, timeout, suggest=0):
    """icount's report as a dict (its --json), or a string saying why there is none."""
    jf = os.path.join(keep, "icount.json")
    os.makedirs(keep, exist_ok=True)
    if os.path.exists(jf):
        os.remove(jf)
    cmd = [sys.executable, os.path.join(HERE, "icount.py"), "--c2", c2name, src, "--func", func, "--asm-vs", asm_vs,
           "--json", jf, "--allow-local", "--keep", os.path.join(keep, "icount")]
    if suggest:
        cmd += ["--suggest", "--suggest-cap", str(suggest), "--suggest-compiles", str(max(6, 3 * suggest))]
    cmd += ["--"] + list(cl)
    rc, out, err = _run(cmd, timeout, clean_env())
    if rc != 0 or not os.path.exists(jf):
        return "icount failed (exit %s): %s" % (rc, ((err or out).strip().splitlines() or ["no output"])[-1][:160])
    try:
        return json.load(open(jf))
    except (OSError, ValueError) as e:
        return "icount's report is unreadable: %s" % e


def runs_in_spans(rep, spans):
    """{span index: [icount run]}: an extra run sits in the span whose our-offset range holds its listing offset, a
    missing run in the span whose original address range holds its address. -> (dict, [runs in no structural span])."""
    out, rest = {}, []
    for r in rep.get("runs", []):
        hit = None
        for k, sp in enumerate(spans):
            if r["kind"] == "extra" and r.get("off") is not None and sp.get("olo") is not None and \
                    sp["olo"] <= r["off"] <= sp["ohi"]:
                hit = k
            elif r["kind"] == "missing" and r.get("va") is not None and sp["lo"] <= r["va"] <= sp["hi"]:
                hit = k
            if hit is not None:
                break
        if hit is None:
            rest.append(r)
        else:
            out.setdefault(hit, []).append(r)
    return out, rest


def describe(r):
    ins = "; ".join(it["ins"][:40] for it in r["items"][:3]) + (" ..." if len(r["items"]) > 3 else "")
    where = ("ours @%x" % r["off"]) if r["kind"] == "extra" and r.get("off") is not None else \
        ("orig %08x" % r["va"]) if r.get("va") is not None else ""
    return "%s %s `%s` -> %s%s%s" % (
        "extra  " if r["kind"] == "extra" else "missing", where, ins, r["verdict"],
        " (line %s: `%s`)" % (r["line"], r["src"][:60]) if r.get("line") is not None and r.get("src") else "",
        "; lever: " + r["lever"][:90] if r.get("lever") else "")


def icount_lines(rep, spans, cap_spans=10, cap_runs=4):
    """The report's lines: the icount runs per structural span (original address range), largest span first (the
    original's instruction count), then the runs in none. cap_spans=None: every span, every run (the full file)."""
    if isinstance(rep, str):
        return ["# icount: not read (%s)" % rep]
    lines = ["# icount (%d extra, %d missing instruction(s) in %d + %d run(s); classes: %s):" % (
        sum(len(r["items"]) for r in rep["runs"] if r["kind"] == "extra"),
        sum(len(r["items"]) for r in rep["runs"] if r["kind"] == "missing"),
        sum(1 for r in rep["runs"] if r["kind"] == "extra"), sum(1 for r in rep["runs"] if r["kind"] == "missing"),
        ", ".join("%s %d" % kv for kv in sorted(rep.get("classes", {}).items(), key=lambda kv: -kv[1])[:6]) or "-")]
    if spans:
        by, rest = runs_in_spans(rep, spans)
        order = sorted(by, key=lambda k: (-max(spans[k]["orig"], spans[k]["ours"]), spans[k]["lo"]))
        if cap_runs is None:
            cap_runs = 10 ** 9
        shown = 0
        for k in order:
            sp, rs = spans[k], by[k]
            if cap_spans is not None and shown == cap_spans:
                left_ = order[shown:]
                lines.append("#   ... %d more structural span(s) with icount runs (smaller: %s); all of them: %s" % (
                    len(left_), ", ".join("%s %d" % (hex(spans[q]["lo"]), spans[q]["orig"]) for q in left_[:8]),
                    "{full}"))
                break
            shown += 1
            lines.append("#   structural %s-%s (the original %d instruction(s), ours %d): %d extra, %d missing" % (
                hex(sp["lo"]), hex(sp["hi"]), sp["orig"], sp["ours"], sum(1 for r in rs if r["kind"] == "extra"),
                sum(1 for r in rs if r["kind"] == "missing")))
            for r in rs[:cap_runs]:
                lines.append("#     " + describe(r))
            if len(rs) > cap_runs:
                lines.append("#     (%d more run(s) there)" % (len(rs) - cap_runs))
        if rest:
            lines.append("#   %d run(s) in no structural span (in a scored region: an instruction the shape test "
                         "counts as the same, or one the alignment placed elsewhere); first: %s" % (
                             len(rest), describe(rest[0])))
    else:
        for r in rep["runs"][:cap_spans and cap_spans * 2]:
            lines.append("#   " + describe(r))
    return lines


def suggest_lines(rep):
    """icount --suggest's edits that helped (YES / BETTER / PARTLY), one line each"""
    sg = rep.get("suggest") or {}
    out = []
    for r in sg.get("runs", []):
        for c in r.get("candidates", []):
            if c.get("verdict") in ("yes", "better", "partly") and c.get("what"):
                out.append("#   suggest run %d (line %s, %s): %s %s L%s: insns %s, bdiff %s, runs fixed %s" % (
                    r["run"], r["line"], r["verdict"], c["verdict"].upper(), c["name"], c["line"], c.get("ours"),
                    c.get("bdiff"), len(c.get("fixed_runs", []))))
    return (["# icount --suggest (edits compiled and judged; the full text is in follow-icount/icount.json):"] + out) if out else []


def follow(a, src, cl, fname, asm_vs, c2name, keep, residual, summary, t0, say=print):
    """Run the follow-ups within the caps; -> the record for --json. `residual`: the classes left (c2force's
    residual_class), `summary`: c2fregions' summary of the forced listing, or None (whole-function scoring)."""
    left = lambda: a.follow_time - (time.time() - t0)
    rec = dict(slotwant=[], icount=None, wants=[dict(a=w["a"], b=w["b"]) for w in WANTS])
    done = []
    if WANTS:
        say("# follow: %d slot move(s) skipped as a conflict (the original shares a slot that ours keeps live at the "
            "same time); slotwant on the first %d:" % (len(WANTS), min(len(WANTS), a.follow_cap)))
    for w in WANTS[:a.follow_cap]:
        if left() < 20:
            say("# follow: no time left (--follow-time %d s) for slotwant --want %s" % (a.follow_time, w["wants"][0]))
            break
        lines, r = run_slotwant(w, src, cl, fname, asm_vs, c2name, os.path.join(keep, "follow-slotwant-%d" % len(done)),
                                left(), getattr(a, "jobs", 2))
        for ln in lines:
            say(ln)
        rec["slotwant"].append(r)
        done.append(w)
    if len(WANTS) > len(done):
        say("# follow: %d more skipped slot move(s) not run (--follow-cap %d): %s" % (
            len(WANTS) - len(done), a.follow_cap, "; ".join("--want %s" % w["wants"][0] for w in WANTS[len(done):][:6])))
    if "icount" in (residual or ()):
        if left() < 60:
            say("# follow: no time left (--follow-time %d s) for icount" % a.follow_time)
        else:
            rep = run_icount(src, cl, fname, asm_vs, c2name, os.path.join(keep, "follow-icount"), left(),
                             getattr(a, "follow_suggest", 0))
            spans_ = (summary or {}).get("spans") or []
            full = os.path.join(keep, "follow-icount", "spans.txt")
            if not isinstance(rep, str):
                try:
                    os.makedirs(os.path.dirname(full), exist_ok=True)
                    with open(full, "w") as f:
                        f.write("\n".join(icount_lines(rep, spans_, cap_spans=None, cap_runs=None)) + "\n")
                except OSError:
                    full = "(not written)"
            for ln in icount_lines(rep, spans_):
                say(ln.replace("{full}", full))
            if not isinstance(rep, str):
                for ln in suggest_lines(rep):
                    say(ln)
            rec["icount"] = rep if isinstance(rep, str) else dict(
                ours=rep.get("ours"), orig=rep.get("orig"), classes=rep.get("classes"), runs=len(rep.get("runs", [])))
    return rec


# ------------------------------------------------------------- what the engine asks for (crates/forcerun, after.rs)
def parse_levers(text):
    """{region: [WANTED label]} from schedwant's report (`-- region K ...` headers, `WANTED a + b` lines)."""
    out, reg = {}, None
    for ln in text.splitlines():
        m = re.match(r"-- region (\d+) ", ln)
        if m:
            reg = int(m.group(1))
            continue
        m = re.match(r"\s+WANTED (\S.*?)\s*$", ln)
        if m and reg is not None:
            out.setdefault(reg, []).append(m.group(1))
    return out


def source_levers(src, cl, func, asm_vs, asm_func=None, timeout=None, keep=None):
    """schedwant on the STOCK compile (no directive file, no inline / flow lines: its levers are edits to the stock
    source) against the original: {region: [WANTED label]}, or a string saying why there is none (a failure, the
    deadline). Same source, flags and c2 build as the derive (--c2 passed explicitly)."""
    import c2build
    cmd = [sys.executable, os.path.join(HERE, "schedwant.py"),
           "--c2", c2build.cli_name(), src, "--func", func, "--asm-vs", asm_vs]
    if asm_func:
        cmd += ["--asm-func", asm_func]
    if keep:
        cmd += ["--keep", keep]
    try:
        r = subprocess.run(cmd + ["--"] + list(cl), capture_output=True, text=True, env=clean_env(), timeout=timeout)
    except subprocess.TimeoutExpired:
        return "schedwant did not finish in %d s" % timeout
    if r.returncode:
        return "schedwant failed (exit %d): %s" % (r.returncode, (r.stderr or r.stdout).strip().splitlines()[-1:])
    return parse_levers(r.stdout)


def meaning(label):
    """What one perturbation of the DAG is in the source."""
    import c2trace                                  # (loads the engine)
    return json.loads(sys.modules["c2scope_py"].c2force("text", json.dumps({"op": "lever_meaning", "label": label})))


def report_levers(levers, cap=4, regions=8):
    """The verdict block's lines for source_levers' result."""
    if isinstance(levers, str):
        print("# source levers for the issue order: not read (%s)" % levers)
        return
    if not levers:
        print("# source levers for the issue order: schedwant finds no single perturbation (or pair) of the stock "
              "compile's DAG that gives the original's order in any region (an operand sort or the statement order "
              "itself: `schedwant.py SRC --func F --asm-vs ORIG`)")
        return
    print("# source levers for the issue order (schedwant on the STOCK compile; region and lex numbers are the stock "
          "compile's, not those of the forced compile's order lines): each WANTED change, made in the source, gives the "
          "original's order there with stock cl")
    for r in sorted(levers)[:regions]:
        for lab in levers[r][:cap]:
            print("#   region %d: %-28s %s" % (r, lab, meaning(lab)))
        if len(levers[r]) > cap:
            print("#   region %d: (%d more: `schedwant.py SRC --func F --asm-vs ORIG`)" % (r, len(levers[r]) - cap))
    if len(levers) > regions:
        print("#   (%d more region(s) with levers)" % (len(levers) - regions))


def main(argv):
    """c2ffollow.py ASK.json ANSWER.json: one step after a derive that ends short of the original; its report on stdout.
    regions: c2fregions' summary of the forced listing (null: a small function); levers: schedwant's source changes;
    follow: slotwant and icount."""
    import argparse
    sys.stdout.reconfigure(line_buffering=True)
    with open(argv[0]) as f:
        q = json.load(f)
    a = argparse.Namespace(**q)
    if a.op == "regions":
        import c2fregions, tsweep
        orig, res = tsweep.orig_instrs(a.asm_vs), None
        if a.by_regions or (a.score != "whole" and len(orig) >= c2fregions.MIN):
            lines, res = c2fregions.Regions(tsweep.listing_instrs(a.base, a.func), orig).lines(
                tsweep.listing_instrs(a.forced, a.func))
            print("\n".join(lines))
            res = dict(res, scored_by_searches=a.by_regions)
    elif a.op == "levers":
        lv = source_levers(a.src, a.cl, a.func, a.asm_vs, a.asm_func, keep=os.path.join(a.keep, "schedwant"),
                           timeout=1800 if a.left is None else max(30, int(a.left)))
        report_levers(lv)
        res = lv if isinstance(lv, str) else [dict(region=r, lever=x, meaning=meaning(x)) for r in sorted(lv) for x in lv[r]]
    else:
        import c2build
        WANTS[:] = a.wants
        res = follow(a, a.src, a.cl, a.func, a.asm_vs, c2build.cli_name(), a.keep, a.classes, a.summary, time.time())
    with open(argv[1], "w") as f:
        json.dump(res, f)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
