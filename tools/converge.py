#!/usr/bin/env python3
"""The convergence driver: written sources that miss only in the back end, searched to a byte-exact rewrite.

usage: converge.py run CORPUS [--from RUNDIR] [--classes schedule,copies,regalloc,frame] [--limit N] [--vas VA,VA]
                         [--jobs J] [--tag NAME] [--families F,F] [--max-size B] [--timeout S] [--stage-share even|none]
                         [--cheap auto|full|pch|trim|pch+trim]
       converge.py show OUTDIR

RUNDIR is an lbench `--task src` run: each function's own source compiled and its miss classified (diffclass.py);
without --from, the newest finished one of the corpus with DIFF rows (with --vas: with those rows) is used and named.
`converge.py run --help` lists the corpora (work/corpus) and their src runs (work/lbench/<corpus>/<tag>). Rows of
classes outside --classes (default schedule,copies) are counted per class when they leave a selection.
For each function of the chosen classes, smallest first:
  1. the original's listing is written from the image (tsweep's `VA mnemonic operands` form);
  2. rwsweep searches the meaning-preserving rewrite families (alias, split, swap, cmp, cflow, subst, touch, wrap, ...)
     of the function's body, scoring each variant against the original (--asm-vs), and combines the helpful ones;
  3. every variant (and combination) rwsweep reports at bdiff 0 is compiled again as the full unit and scored under
     the CI rule by rwsweep itself (--ci: lbench.ci_verify, size, every unmasked byte, relocations on masked bytes,
     fixups covered), in rwsweep's process, which runs with the row's compiler build (C2_BUILD); the first that
     MATCHes, in order of how readable its rewrite family is, is kept. (Until 2026-12-01 converge compiled them in its
     own process, whose toolchain is the one C2_BUILD named when converge started: Mount & Blade's 13.10.3052 rows
     were verified with 14.00, and 0x43f6d0's 7 matching variants scored DIFF.)
Output: work/converge/<corpus>/<tag>/{results.jsonl, <va>.cpp (the matching variant), <va>.diff}. Nothing is written
to the source tree: a match goes into the project through its own check (spore-decomp: tools/contrib/check.py).
Each stage's variants are in their own directory (rwsweep --stage s1, s2, ..: work/rwsweep/<unit>@<build>/s<k>/vNNNN):
ids restart in every stage, so a variant is named by stage and id; results.jsonl gives the match's (and otherwise the
best one's: `best`) stage, id, family, rewrite, source line and file, and <va>.verify / <va>.log say the stage too.

Big units (Mount & Blade: 200+ headers per unit): rwsweep compiles each variant through a cheaper unit once that unit
reproduced the full unit's bytes for the target (--cheap, tools/cheapunit.py); stage 1's choice is passed to the later
stages; each candidate's trial (same bytes and time, or why it was refused) is in results.jsonl (`unit_trials`) and on
the row's `unit trials:` line. --timeout caps a row; with --stage-share even (the default) each stage gets the row's
time left / the stages left as rwsweep's --budget (unused time passes on), measures in spread order (families take
turns, sites spread over the body) and a stage cut at its share hands on to the next one; it also stops at twice what
its measured compile time predicts, keeping what it measured (results.jsonl: unit, compile_s, budgets, cut, cuts with
the skipped variants per family). A function whose body is not in
its unit (a template member instantiated from a header) is SKIP with where the body is, without a compile. rwsweep's
unit / estimate / progress / CUT OFF lines are relayed while a row runs (docs/c2/tracer.md "converge").
"""
import argparse, collections, difflib, glob, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import corpus as corpusmod

OUT = os.path.join(ROOT, "work", "converge")
# rewrite families by how readable the result is (a plain alias or reordering beats a helper template or __assume)
READABLE = ["swap", "split", "cmp", "cflow", "subst", "unalias", "reread", "mix", "alias", "paren", "const", "guard", "byval",
            "touch", "wrap"]


def project_root(path):
    d = os.path.dirname(os.path.abspath(path))
    while d != os.path.dirname(d) and not os.path.exists(os.path.join(d, ".git")):      # a worktree's .git is a file
        d = os.path.dirname(d)
    return d


def rel_flags(flags, root):
    """/I paths under root made relative to it: rwsweep runs from the project root (its tracer wants such paths)."""
    out = []
    for f in flags.split():
        if f[:2] == "/I" and os.path.isabs(f[2:]) and f[2:].startswith(root + os.sep):
            f = "/I" + os.path.relpath(f[2:], root)
        out.append(f)
    return out


def write_listing(img, row, path):
    import diffclass
    va = int(row["va"], 16)
    with open(path, "w") as f:
        f.write("FUN_%s  (%d bytes)\n" % (row["va"], row["size"]))
        for i in diffclass.dis(img.bytes_at(va, row["size"]), va):
            f.write("%08x  %s  %s\n" % (i.address, i.mnemonic, i.op_str))


def family_of(rewrite_line):
    m = re.match(r"\s*v\d+(?:\+v\d+)*\s+(\w+)", rewrite_line)
    return m.group(1) if m else None


# the search in stages, cheapest and most productive first (pilot, 2026-11-25: all 6 matches of 40 came from alias);
# a later stage runs only when the stage before it moved some variant closer to the original (rdiff or bdiff below
# the baseline's): when no single rewrite of a family helps, wider families rarely do. That stop is a heuristic, not a
# proof (a later family can match where no earlier one helped): --all-stages runs every stage. A stage with no
# variant at all is no evidence and never stops the row.
STAGES = ["alias", "split,subst,swap,cmp,unalias,reread,mix", "touch,wrap,paren,cflow,const,guard,byval"]


# rwsweep lines relayed to converge's own output while a row runs (the rest goes to <va>.log)
PROGRESS = re.compile(r"(unit:|unit trial:|baseline:|estimate:|progress:|CUT OFF|not rewritable|\d+ variables, |ci: )")
# rwsweep --ci's verdict per variant: `ci: <id> <STATUS> <detail>: <variant .cpp>`
CI_LINE = re.compile(r"^ci: (v\d+(?:\+v\d+)*)\s+(\S+)\s+(.*): (\S+\.cpp)$", re.M)


def run_streaming(argv, cwd, env, timeout, va, grace_of):
    """Run argv, relaying PROGRESS lines as they come; killed `timeout` s after the start, plus the grace grace_of(log
    so far) gives once rwsweep has said what a compile costs (its in-flight compiles finish past its own deadline).
    -> (output, killed)."""
    import threading, queue
    p = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         errors="replace")
    q, lines = queue.Queue(), []

    def rd():
        for ln in p.stdout:
            q.put(ln)
        q.put(None)
    threading.Thread(target=rd, daemon=True).start()
    t0, killed = time.time(), False
    while True:
        left = t0 + timeout + grace_of("".join(lines)) - time.time()
        try:
            ln = q.get(timeout=max(0.1, min(left, 5)))
        except queue.Empty:
            if left <= 0:
                p.kill()
                killed = True
                break
            continue
        if ln is None:
            break
        lines.append(ln)
        if PROGRESS.match(ln):
            print("  %s %s" % (va, ln.rstrip()), flush=True)
    p.wait()
    return "".join(lines), killed


def unit_secs(log):
    """The per-compile time rwsweep measured for the unit it chose (None before it says)."""
    m = re.search(r"^estimate: \d+ variants x ([\d.]+) s", log, re.M)
    return float(m.group(1)) if m else None


def ci_secs(log, jobs):
    """The time rwsweep announced for its CI verification (full-unit compiles; 0 before it says)."""
    m = re.search(r"^ci: verifying (\d+) variants .*~([\d.]+) s each", log, re.M)
    return 0 if not m else (int(m.group(1)) + jobs - 1) // jobs * float(m.group(2)) * 1.5


def sweep(a, x, root, lst, families, budget, unit="auto", ci=None, stage=None):
    """One rwsweep run over the given families: (log, {id: row}, {id: (CI status, detail, .cpp)} of the variants and
    combinations at bdiff 0, vdir, base, improved). ci: rwsweep's --ci CORPUS:VA. stage: rwsweep's --stage (each
    stage's variants in their own directory: ids restart at v0000 in every stage).
    budget: rwsweep's --budget (it stops starting variants then and reports how far it got); the process itself is
    killed only when it overruns that by more than a few of its compiles."""
    import lbench
    argv = ["uv", "run", "--project", ROOT, os.path.join(HERE, "rwsweep.py"), os.path.relpath(x["src"], root),
            "--func", x["sym"], "--asm-vs", lst, "--jobs", str(a.jobs), "--families", families,
            "--budget", "%d" % max(30, budget), "--cheap", unit] + (["--ci", ci] if ci else []) + \
        (["--stage", stage] if stage else []) + \
        ["--"] + rel_flags(x["flags"], root)
    env = dict(os.environ, C2_BUILD=lbench.c2_name(x["c2"]))
    log, killed = run_streaming(argv, root, env, max(30, budget), x["va"],
                                lambda lg: 60 + 3 * (unit_secs(lg) or 100) + ci_secs(lg, a.jobs))
    if killed:
        log += "\nTIMEOUT"
    vdir = re.search(r"variants: (\S+)/v<id>/v<id>\.cpp", log)
    if not vdir:
        # rwsweep stops before its last line when a combination fails to compile (two alias rewrites both named
        # rw_a: C2374); its variant directory still appears in the compiler's paths
        m = re.search(r"work[\\/]rwsweep[\\/]([^\\/\s]+)[\\/]", log)
        vdir = re.match(r"(.*)", os.path.join(ROOT, "work", "rwsweep", m.group(1), *([stage] if stage else []))) \
            if m else None
    table = {}
    for ln in log.splitlines():
        m = re.match(r"\s*(v\d+)\s+(\w+)\s+\d+\s+\d+\s+(\d+)\*?\s+(\d+)\s+\d+\s+(.*)", ln)
        if m:
            table[m.group(1)] = dict(family=m.group(2), rdiff=int(m.group(3)), bdiff=int(m.group(4)),
                                     rewrite=m.group(5).strip())
    base = re.search(r"baseline: .*rdiff (\d+), bdiff (\d+)", log)
    base = (int(base.group(1)), int(base.group(2))) if base else None
    improved = bool(base) and any(t["rdiff"] < base[0] or t["bdiff"] < base[1] for t in table.values())
    cis = {m.group(1): (m.group(2), m.group(3), m.group(4)) for m in CI_LINE.finditer(log)}
    return log, table, cis, vdir.group(1) if vdir else None, base, improved


def described(table, vdir, v):
    """{family, rewrite, line} of a variant id (or a combination `v0003+v0010`) from the stage's table and its
    variants.jsonl (rwsweep writes every variant's there, measured or not)."""
    ds = {}
    try:
        for ln in open(os.path.join(vdir, "variants.jsonl")):
            d = json.loads(ln)
            ds[d["id"]] = d
    except (OSError, TypeError, ValueError):
        pass
    parts = [dict(ds.get(i, {}), **{k: table[i][k] for k in ("family", "rewrite") if k in table.get(i, {})})
             for i in v.split("+")]
    if len(parts) == 1:
        return {k: parts[0].get(k) for k in ("family", "rewrite", "line")}
    return dict(family="combo", rewrite=" + ".join("%s: %s" % (i, p.get("rewrite")) for i, p in zip(v.split("+"), parts)),
                line=[p.get("line") for p in parts])


def verify(x, outdir, table, cis, stage=None, vdir=None):
    """rwsweep's CI verdicts (cis) written to <va>.verify; the first MATCH, singles by how readable their family is,
    then combinations, kept as <va>.cpp and <va>.diff. -> dict(variant, family, rewrite, line, stage, path) or None.
    Each .verify line names the stage, the variant's file and its rewrite: ids restart in every stage."""
    def rank(v):
        fam = table.get(v, {}).get("family")
        return ("+" in v, READABLE.index(fam) if fam in READABLE else 99, v)
    with open(os.path.join(outdir, x["va"] + ".verify"), "a") as f:
        for v in sorted(cis, key=rank):
            d = described(table, vdir, v)
            f.write("%s%s %s %s | %s line %s: %s | %s\n" % ("stage %s " % stage if stage else "", v, cis[v][0], cis[v][1],
                                                         d.get("family"), d.get("line"), d.get("rewrite"), cis[v][2]))
    for v in sorted(cis, key=rank):
        st, _det, p = cis[v]
        if st != "MATCH":
            continue
        with open(os.path.join(outdir, x["va"] + ".cpp"), "w") as f:
            f.write(open(p).read())
        was, now = (open(q, errors="replace").read().splitlines(True) for q in (x["src"], p))
        d = "".join(ln if ln.endswith("\n") else ln + "\n\\ No newline at end of file\n"
                    for ln in difflib.unified_diff(was, now, x["src"], p))         # Windows has no `diff`
        with open(os.path.join(outdir, x["va"] + ".diff"), "w") as f:
            f.write(d)
        d = described(table, vdir, v)
        return dict(variant=v, family=d.get("family") or "combo", rewrite=d.get("rewrite") or v, line=d.get("line"),
                    stage=stage, path=p)
    return None


def stage_budget(a, elapsed, stages_left):
    """rwsweep's --budget for the next stage: with --stage-share even, the row's time left split evenly over the
    stages left (what a stage does not use passes on to the later ones); with none, all of the time left (stage 1 of a
    big function then measured 424 of 951 alias variants in 2 h and no later family ran: M&B 0x4556d0)."""
    left = a.timeout - elapsed
    return left / max(1, stages_left) if getattr(a, "stage_share", "even") == "even" else left


UNIT_TRIAL = re.compile(r"^unit trial: (\S+)\s+(.*)$", re.M)


def unit_trials(log):
    """rwsweep's cheap-unit trials: [{kind, ok, secs, result}] (result: `same bytes, ..` or why it was refused:
    `DIFFERENT code (..; first change at OFF: ours against the full unit's; S s per compile)`, a pch that did not
    build, ...). The full unit's own time is in the `unit:` line."""
    out = []
    for kind, what in UNIT_TRIAL.findall(log):
        m = re.search(r"([\d.]+) s per compile", what)
        out.append(dict(kind=kind, ok=what.startswith("same bytes"), secs=float(m.group(1)) if m else None,
                        result=what.strip()[:400]))
    return out


def trials_summary(trials):
    """One line of a row's unit trials: `pch+trim same bytes 24.6 s, pch same bytes 21.7 s, trim DIFFERENT code
    (..)`; a pch attempt that did not build is shown with its reason too."""
    return ", ".join("%s %s" % (t["kind"], "same bytes %.1f s" % t["secs"] if t["ok"] and t["secs"] is not None
                                else t["result"]) for t in trials)


def not_rewritable(x):
    """Why the row's function cannot be rewritten in its source (its body is not in the unit: a template member
    instantiated from a header, an inline member of a header's class), or None. No compile."""
    import cheapunit, c2trace
    try:
        text = open(x["src"], errors="replace").read()
    except OSError as e:
        return "source unreadable: %s" % e
    if cheapunit.defined_in_unit(text, c2trace.func_decl(x["sym"])):
        return None
    where, what = cheapunit.body_location(x["src"], text, x["sym"], x["flags"].split())
    return "not rewritable here: body in %s (%s)" % (where, what) if where else "not rewritable here: %s" % what


def run_one(a, corp, x, outdir):
    t0 = time.time()
    res = dict(va=x["va"], size=x["size"], cls=x.get("cls"), sym=x["sym"], src=x["src"], variants=0, stages=0)
    why = not_rewritable(x)
    if why:
        with open(os.path.join(outdir, x["va"] + ".log"), "w") as f:
            f.write(why + "\n")
        res.update(status="SKIP", stop=why, secs=round(time.time() - t0), best_bdiff=None)
        return res
    row = next(r for r in corp.rows if r["va"] == x["va"])
    if row["c2"] != x.get("c2", row["c2"]):
        raise RuntimeError("%s: the lbench run compiled it with %s, the corpus says %s" % (x["va"], x["c2"], row["c2"]))
    root = project_root(x["src"])
    lst = os.path.join(outdir, x["va"] + ".s")
    write_listing(corp.image(), row, lst)
    stages = [a.families] if a.families else STAGES
    logs, best, unit, cleaned = [], None, a.cheap, False
    for k, fams in enumerate(stages):
        stage = "s%d" % (k + 1)
        budget = stage_budget(a, time.time() - t0, len(stages) - k)
        res.setdefault("budgets", []).append(round(budget))
        log, table, cis, vdir, base, improved = sweep(a, x, root, lst, fams, budget, unit,
                                                      ci="%s:%s" % (os.path.abspath(corp.path), x["va"]), stage=stage)
        if not cleaned and vdir and os.path.basename(vdir) == stage:
            # an earlier run's later stages: gone, so every stage directory left is this run's
            import shutil
            cleaned = True
            for sib in os.listdir(os.path.dirname(vdir)):
                if re.fullmatch(r"s\d+", sib) and sib != stage:
                    shutil.rmtree(os.path.join(os.path.dirname(vdir), sib), ignore_errors=True)
        logs.append("### stage %d: %s (variants: %s)\n%s" % (k + 1, fams, vdir, log))
        res["stages"] = k + 1
        if re.search(r"^no variant: ", log, re.M):
            # no site for these families: no evidence either way, so the next stage runs (until 2026-12-01 an empty
            # stage 1 stopped the row as "no improvement": M&B 0x463cc0 has no alias site and 34 later variants)
            res.setdefault("empty", []).append(k + 1)
            continue
        if re.search(r"^Traceback \(most recent call last\)", log, re.M):
            # rwsweep died (M&B 0x513b40, gen_cflow's IndexError, was recorded as 0 variants, "no improvement")
            res.update(status="ERROR", stop="rwsweep crashed in stage %d: %s" % (k + 1, log.strip().splitlines()[-1][:200]))
            break
        res["variants"] += len(table)
        trials = unit_trials(log)
        if trials:
            res.setdefault("unit_trials", []).extend(dict(t, stage=k + 1) for t in trials)
        m = re.search(r"^unit: (\S+?)[: ](.*)", log, re.M)
        if m:
            res["unit"] = m.group(1)
            res["unit_line"] = ("unit: " + m.group(1) + " " + m.group(2).strip())[:600]
            if unit == "auto":
                unit = m.group(1)           # later stages check that unit's baseline only (no trial of the others)
        if unit_secs(log):
            res["compile_s"] = unit_secs(log)
        m = re.search(r"^CUT OFF: the deadline passed after (\d+) of (\d+) variants.*?(?:skipped: ([^)]*)\))?$", log,
                      re.M)
        cut_here = bool(m)
        if m:
            skipped = {f: int(n) for f, n in re.findall(r"(\w+) (\d+)", m.group(3) or "")}
            res.setdefault("cuts", []).append(dict(stage=k + 1, measured=int(m.group(1)), of=int(m.group(2)),
                                                   skipped=skipped, budget=round(budget)))
            res["cut"] = "; ".join("stage %d: %d of %d variants measured" % (c["stage"], c["measured"], c["of"])
                                   for c in res["cuts"])
        if base:
            res["baseline_bdiff"] = base[1]
        if table:
            b = min(t["bdiff"] for t in table.values())
            if best is None or b < best:
                v = min((t["bdiff"], t["rdiff"], i) for i, t in table.items())[2]
                res["best"] = dict(described(table, vdir, v), variant=v, stage=k + 1, bdiff=table[v]["bdiff"],
                                   rdiff=table[v]["rdiff"], path=os.path.join(vdir, v, v + ".cpp") if vdir else None)
            best = b if best is None else min(best, b)
        if cis:
            for st, _d, _p in cis.values():
                res.setdefault("ci", {})[st] = res.get("ci", {}).get(st, 0) + 1
            hit = verify(x, outdir, table, cis, k + 1, vdir)
            if hit:
                res.update(status="MATCH", **hit)
                break
        nr = re.search(r"^not rewritable here.*", log, re.M)
        if nr:
            res.update(status="SKIP", stop=nr.group(0))
            break
        killed = "TIMEOUT" in log[-20:]
        last = k == len(stages) - 1
        # a stage cut off (or killed) at its share of the row's time is a sample, not evidence that its families do
        # not help: the next stage runs on its own share (--stage-share even). Without shares the cut ends the row.
        shared = getattr(a, "stage_share", "even") == "even" and not last and time.time() - t0 < a.timeout - 30
        if (killed or cut_here) and shared:
            continue
        if killed or cut_here or (not improved and not a.all_stages) or time.time() - t0 > a.timeout:
            res["stop"] = "timeout" if killed else "cut off: " + res["cut"] if "cut" in res else \
                "no improvement" if not improved else "budget"
            break
    with open(os.path.join(outdir, x["va"] + ".log"), "w") as f:
        f.write("\n".join(logs))
    res.setdefault("status", "NONE")
    res.setdefault("stop", "no variant in any stage" if res.get("empty") and len(res["empty"]) == res["stages"]
                   else None)
    res.update(secs=round(time.time() - t0), best_bdiff=best)
    return res


LBENCH = os.path.join(ROOT, "work", "lbench")
CORPORA = os.path.join(ROOT, "work", "corpus")


def src_runs(name):
    """The lbench `--task src` runs of corpus `name` that finished (results.jsonl written), newest first:
    [(dir, when, rows, {va of each DIFF row})]; `when` is summary.json's (minutes), else results.jsonl's mtime."""
    out = []
    d = os.path.join(LBENCH, name)
    for sub in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        p = os.path.join(d, sub)
        try:
            summ = json.load(open(os.path.join(p, "summary.json")))
            rp = os.path.join(p, "results.jsonl")
            if summ.get("task") != "src" or not os.path.exists(rp):
                continue
            when = summ.get("when") or time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(rp)))
            rows = [json.loads(l) for l in open(rp) if l.strip()]
            out.append((p, when, len(rows), {x["va"] for x in rows if x.get("status") == "DIFF"}))
        except (OSError, ValueError, KeyError):
            continue
    return sorted(out, key=lambda t: (t[1], os.path.getmtime(os.path.join(t[0], "results.jsonl"))), reverse=True)


def default_from(name, want=None):
    """--from when it is not given: the newest finished `--task src` run of the corpus with a DIFF row (with --vas:
    the newest with all of those rows DIFF). A run of matched rows only (M&B cc3052, a compiler check) has nothing
    for converge. -> (dir, note); SystemExit when there is none or the two newest are equally new."""
    allruns = src_runs(name)
    runs = [r for r in allruns if r[3] and (not want or want <= r[3])]
    if not runs:
        raise SystemExit("--from: no finished lbench --task src run of %s with %s under %s (%d src runs); make one "
                         "with `uv run tools/lbench.py run %s --task src --status nonmatching --tag NAME`, or pass "
                         "--from RUNDIR" % (name, "all of --vas as DIFF rows" if want else "a DIFF row",
                                            os.path.join(LBENCH, name), len(allruns), name))
    same = [r for r in runs if r[1] == runs[0][1]]
    if len(same) > 1:
        raise SystemExit("--from: %d src runs of %s are equally new (%s): %s; pass --from RUNDIR" % (
            len(same), name, runs[0][1], ", ".join(os.path.relpath(r[0], ROOT) for r in same)))
    p, when, n, diff = runs[0]
    return p, "--from %s (the newest lbench --task src run of %s with %s: %s, %d rows, %d DIFF; %d src runs in "         "all; --from picks another)" % (os.path.relpath(p, ROOT), name, "--vas" if want else "DIFF rows", when, n,
                                         len(diff), len(allruns))


def where_help():
    """The --help epilog: the corpora and the lbench src runs usable as --from, and how both are made."""
    lines = ["corpora (work/corpus/<name>.jsonl, made by `uv run tools/corpus.py mb|spore|f3|fnv ...`) and their",
             "lbench --task src runs (work/lbench/<corpus>/<tag>: tag date rows/DIFF rows, newest first):"]
    for p in sorted(glob.glob(os.path.join(CORPORA, "*.jsonl"))):
        try:
            name = json.loads(open(p).readline()).get("corpus")
        except (OSError, ValueError):
            continue
        stem = os.path.basename(p)[:-6]
        runs = src_runs(name)
        lines.append("  %s%s: %s" % (stem, " (corpus %s)" % name if name != stem else "", "no src run" if not runs else
                                     ", ".join("%s %s %d/%d" % (os.path.basename(r[0]), r[1][:10], r[2], len(r[3]))
                                               for r in runs[:4]) + (", ... (%d)" % len(runs) if len(runs) > 4 else "")))
    lines += ["",
              "--from RUNDIR: an lbench --task src run (each function's own source compiled and its miss classified),",
              "  made by `uv run tools/lbench.py run CORPUS --task src --status nonmatching --tag TAG`. Without --from,",
              "  the newest finished src run of the corpus with DIFF rows (with --vas: with those rows) is used and",
              "  named in the first line.",
              "classes (diffclass.py, the run's `cls`): schedule, copies, regalloc, frame, structure, ...; when rows",
              "  of other classes than --classes are left out of a selection, they are counted per class."]
    return "\n".join(lines)


def cmd_run(a):
    corp = corpusmod.Corpus(a.corpus)
    want = {v.lower().replace("0x", "").zfill(8) for v in a.vas.split(",")} if a.vas else None
    if not a.from_:
        a.from_, note = default_from(corp.name, want)
        print(note, flush=True)
    rows = [json.loads(l) for l in open(os.path.join(a.from_, "results.jsonl"))]
    classes = set(a.classes.split(","))
    cand = [x for x in rows if x.get("status") == "DIFF" and x.get("sym") and (not a.max_size or x["size"] <= a.max_size)
            and (want is None or x["va"] in want)]
    todo = sorted((x for x in cand if x.get("cls") in classes), key=lambda x: (x["size"], x["va"]))
    excluded = collections.Counter(x.get("cls") for x in cand if x.get("cls") not in classes)
    if want:
        byva = {x["va"]: x for x in rows}
        for v in sorted(want - {x["va"] for x in cand}):
            x = byva.get(v)
            print("  %s: %s" % (v, "not in %s" % a.from_ if x is None else "status %s, not DIFF" % x.get("status")
                                if x.get("status") != "DIFF" else "no symbol" if not x.get("sym") else
                                "%d bytes, over --max-size" % x["size"]), flush=True)
    if excluded and (not todo or want):
        # the default classes are schedule,copies: a row of another class was selected silently as 0 functions
        # (M&B 0x4556d0, class structure, a 2 h run that did nothing)
        cls = ",".join(sorted(map(str, excluded)))
        print("%d rows selected (class%s %s not in --classes %s: %s); --classes %s,%s includes them" % (
            len(todo), "es" if len(excluded) > 1 else "", cls, a.classes,
            ", ".join("%s %d" % kv for kv in excluded.most_common()), a.classes, cls), flush=True)
    if not todo:
        if not excluded:
            print("0 rows selected (no DIFF row with a symbol%s%s in %s)" % (
                " among --vas" if want else "", " under --max-size" if a.max_size else "", a.from_), flush=True)
        sys.exit(1)
    if a.limit:
        todo = todo[:a.limit]
    outdir = os.path.join(OUT, corp.name, a.tag or time.strftime("%m%d-%H%M"))
    os.makedirs(outdir, exist_ok=True)
    done = set()
    rp = os.path.join(outdir, "results.jsonl")
    if os.path.exists(rp):
        done = {json.loads(l)["va"] for l in open(rp)}
    print("%d functions (%s) -> %s" % (len(todo), dict(collections.Counter(x["cls"] for x in todo)), outdir), flush=True)
    for x in todo:
        if x["va"] in done:
            continue
        r = run_one(a, corp, x, outdir)
        with open(rp, "a") as f:
            f.write(json.dumps(r) + "\n")
        print("%-10s %s %4dB %-9s %4ds %3d variants %s" % (r["status"], r["va"], r["size"], r.get("cls"), r["secs"],
              r["variants"], r.get("rewrite", "") if r["status"] == "MATCH" else r["stop"] if r["status"] in ("SKIP", "ERROR") or \
              r.get("stop") == "no variant in any stage"
              else "best listing bdiff %s of %s%s%s%s" % (r.get("best_bdiff"), r.get("baseline_bdiff"),
                                                "; unit %s %.1f s/compile" % (r["unit"], r.get("compile_s") or 0)
                                                if r.get("unit") else "",
                                                "" if not r.get("ci") else "; at bdiff 0, under the CI rule: " +
                                                " ".join("%s %d" % kv for kv in sorted(r["ci"].items())),
                                                "; CUT OFF at " + r["cut"] if r.get("cut") else
                                                "; " + r["stop"] if r.get("stop") == "timeout" else "")), flush=True)
        for c in r.get("cuts", []):
            print("           stage %d cut at its %d s share: %d of %d measured (spread order), skipped %s" % (
                c["stage"], c["budget"], c["measured"], c["of"],
                ", ".join("%s %d" % kv for kv in c["skipped"].items()) or "?"), flush=True)
        if r.get("unit_trials"):
            print("           unit trials: %s%s" % (trials_summary(r["unit_trials"]),
                                                    "; chose " + r["unit"] if r.get("unit") else ""), flush=True)
    show(outdir)


def show(outdir):
    rs = [json.loads(l) for l in open(os.path.join(outdir, "results.jsonl"))]
    c = collections.Counter((r.get("cls"), r["status"]) for r in rs)
    print("%d functions: %d MATCH" % (len(rs), sum(1 for r in rs if r["status"] == "MATCH")))
    for cls in sorted({k[0] for k in c}, key=str):
        print("  %-10s " % cls + "  ".join("%s %d" % (st, n) for (k, st), n in sorted(c.items()) if k == cls))
    fam = collections.Counter(r.get("family") for r in rs if r["status"] == "MATCH")
    if fam:
        print("  matched by family: " + "  ".join("%s %d" % kv for kv in fam.most_common()))


def main():
    # the corpora and src runs on disk, only when help is asked for (it reads every run's summary.json)
    epi = where_help() if {"-h", "--help"} & set(sys.argv[1:]) else None
    fmt = argparse.RawDescriptionHelpFormatter
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], epilog=epi, formatter_class=fmt)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", epilog=epi, formatter_class=fmt)
    r.add_argument("corpus", help="a corpus name (work/corpus/<name>.jsonl, listed below) or path")
    r.add_argument("--from", dest="from_", metavar="RUNDIR", help="an lbench --task src run of the corpus "
                   "(work/lbench/<corpus>/<tag>); default: the newest finished one, named in the first line")
    r.add_argument("--classes", default="schedule,copies", help="the run's miss classes to search (default "
                   "schedule,copies; the pilot matched none of regalloc/frame, 5 tried); rows of other classes are "
                   "counted when they leave nothing selected")
    r.add_argument("--limit", type=int)
    r.add_argument("--vas", help="comma-separated VAs: only these rows (of the chosen classes)")
    r.add_argument("--max-size", type=int)
    r.add_argument("--jobs", type=int, default=3)
    r.add_argument("--families", help="one family set in place of the staged search (STAGES)")
    r.add_argument("--all-stages", action="store_true", help="run every stage, also after a stage that moved no "
                   "variant closer (the default stop is a heuristic: it can skip a row a later family would match)")
    r.add_argument("--timeout", type=int, default=1800, help="seconds per row at most (all stages); within it each "
                   "stage stops at twice what its measured compile time predicts")
    r.add_argument("--stage-share", choices=["even", "none"], default="even", help="even (default): each stage gets "
                   "at most the row's time left / the stages left (unused time passes on to the later stages), "
                   "measures its variants in spread order (rwsweep --order spread) and a cut stage does not end the "
                   "row; none: stage 1 may take the whole --timeout and a cut ends the row")
    r.add_argument("--cheap", default="auto", help="rwsweep --cheap: auto (the fastest unit that reproduces the full "
                   "unit's bytes), full, pch, trim, pch+trim")
    r.add_argument("--tag")
    s = sub.add_parser("show")
    s.add_argument("outdir")
    a = ap.parse_args()
    if a.cmd == "run":
        cmd_run(a)
    else:
        show(a.outdir)


if __name__ == "__main__":
    main()
