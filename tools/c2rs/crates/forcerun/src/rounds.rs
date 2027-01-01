//! Runs made of runs: `--rounds N` (each round derives on the previous one's file) and the prio guard (the run again without
//! the prio kind). Each is a process of its own.

use crate::job::{stop, Out, Stop, R};
use crate::options::Options;
use crate::record::{Round, Verdict};
use crate::run::{kept_or_temporary, Temporary, IN_TEMPORARY};
use c2force::directive;
use c2force::kinds::{self, Kind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::time::Instant;
use toolchain::paths::{abspath, basename, join};
use toolchain::process::{command, status};
use toolchain::workspace::Workspace;
use toolchain::Notes;

/// Every run measured stopped by round 3.
const ROUNDS_MAX: usize = 4;

/// A finished run's record as its `--json` file has it: what is decided on here, and the rest as it is.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Ended {
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<Verdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bdiff: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rdiff: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compiles: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cached: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seconds: Option<f64>,
    #[serde(flatten)]
    more: Map<String, Value>,
}

impl Ended {
    /// A run that died left no record.
    fn read(path: &str) -> Ended {
        std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    fn score(&self) -> Option<(i64, i64)> {
        self.bdiff.map(|b| (b, self.rdiff.unwrap_or(0)))
    }
}

/// Did the run compare its forced code with the original's?
fn judged(exit: i32) -> bool {
    [Verdict::Match, Verdict::Stuck, Verdict::Review].iter().any(|v| v.exit() == exit)
}

struct Driver<'a> {
    ws: &'a Workspace,
    a: &'a Options,
    asked: Vec<Kind>,
    out: Out,
    start: Instant,
}

/// The run when it is made of others, or a derive's one pass: its exit status. None: the lines are all given.
pub fn drive(ws: &Workspace, a: &Options) -> Option<i32> {
    if a.finish.is_some() {
        return None;
    }
    let e = match go(ws, a) {
        Ok(r) => return r,
        Err(e) => e.text(),
    };
    eprintln!("{e}");
    if let Some(p) = &a.json {
        let r = crate::record::Record { error: Some(Some(e)), verdict: Some(Verdict::Error), exit: Some(1), ..Default::default() };
        if let Err(e) = crate::record::write(p, &r) {
            eprintln!("c2force: --json {e}");
        }
    }
    Some(1)
}

fn go(ws: &Workspace, a: &Options) -> R<Option<i32>> {
    let build = ws.build()?;
    let force = build.force();
    let asked = kinds::parse(a.derive.as_deref(), force.dest.is_some())?;
    let given = !a.force.is_empty() || a.directives.is_some();
    if a.derive.is_some() && a.asm_vs.is_none() {
        return stop("c2force: --derive needs --asm-vs (the original's listing to derive from)");
    }
    if a.minimize && (a.asm_vs.is_none() || a.write.is_none()) {
        return stop("c2force: --minimize needs --asm-vs (what to match) and --write-directives (where to write the rest)");
    }
    let rounds = a.rounds.unwrap_or(1);
    if !(1..=ROUNDS_MAX).contains(&rounds) {
        return stop(format!("c2force: --rounds {rounds}: 1 to {ROUNDS_MAX}"));
    }
    if a.revise && !(given && a.derive.is_some()) {
        return stop("c2force: --revise needs --directives (or --force) and --derive: it judges the given lines with the derived ones");
    }
    if rounds > 1 && a.asm_vs.is_none() {
        return stop("c2force: --rounds needs --asm-vs (each round derives from the original)");
    }
    if rounds > 1 && given && a.derive.is_none() {
        return stop("c2force: --rounds with --directives / --force needs --derive (the kinds each round derives)");
    }
    if a.asm_vs.is_none() || (given && a.derive.is_none()) {
        return Ok(None);
    }
    // a --target's replay reads no prio line
    let guarded = asked.contains(&Kind::Prio) && a.target.is_none() && force.spill.is_some() && ws.env.some("C2FORCE_PRIO_GUARD") != Some("0");
    let d = Driver { ws, a, asked, out: Out::new(build.id.as_str()), start: Instant::now() };
    if guarded {
        return d.guard().map(Some);
    }
    if rounds > 1 {
        return d.rounds(rounds).map(Some);
    }
    Ok(None)                                // one derive (run.rs)
}

/// The tool's own arguments without some options.
fn without(args: &[(String, Vec<String>)], drop: &[&str]) -> Vec<(String, Vec<String>)> {
    args.iter().filter(|(n, _)| !drop.contains(&n.as_str())).cloned().collect()
}

fn opt(name: &str, value: impl Into<String>) -> (String, Vec<String>) {
    (name.into(), vec![name.into(), value.into()])
}

/// A written file's directive lines and `# dropped:` lines, sorted: two rounds with one set give one code.
fn line_set(text: &str) -> Vec<String> {
    let mut v: Vec<String> = text.lines().filter_map(|l| directive::text(l).or_else(|| l.starts_with("# dropped:").then(|| l.trim().to_string()))).collect();
    v.sort();
    v
}

fn read(path: &str) -> R<String> {
    Ok(std::fs::read_to_string(path).map_err(|e| format!("c2force: {path}: {e}"))?)
}

impl Driver<'_> {
    /// One run of its own: its exit status. `log`: its output goes to that file.
    fn run(&self, args: &[(String, Vec<String>)], env: &[(&str, &str)], log: Option<&str>) -> R<i32> {
        let mut c = command(&[self.ws.python.clone(), join(&self.ws.root, "tools/c2force.py")], &self.ws.env);
        c.args(args.iter().flat_map(|(_, w)| w)).arg("--").args(&self.a.cl).envs(env.iter().copied());
        if self.a.keep.is_none() {
            c.env(IN_TEMPORARY, "1");
        }
        if let Some(p) = log {
            let f = std::fs::File::create(p).map_err(|e| format!("c2force: {p}: {e}"))?;
            c.stderr(Stdio::from(f.try_clone().map_err(|e| format!("c2force: {p}: {e}"))?)).stdout(Stdio::from(f));
        }
        Ok(status(c.status().map_err(|e| format!("c2force: {}: {e}", self.ws.python))?))
    }
    fn keep(&self) -> R<(String, Option<Temporary>)> {
        let notes = Notes::default();
        let k = kept_or_temporary(self.ws, &notes, self.a.keep.as_deref());
        notes.print();
        k
    }
    /// Seconds left of --budget.
    fn left(&self) -> Option<f64> {
        self.a.budget.map(|b| b - self.start.elapsed().as_secs_f64())
    }
    fn record(&self, r: &impl Serialize) -> R<()> {
        match &self.a.json {
            Some(p) => Ok(crate::record::write(p, r).map_err(|e| format!("c2force: --json {e}"))?),
            None => Ok(()),
        }
    }

    /// --rounds N: stops at bdiff 0, when bdiff does not fall below the best round's, when a set of lines comes again, or at a
    /// round that ends another way (that round's status is the run's). The best round (bdiff, rdiff, the earlier) is the result.
    fn rounds(&self, n: usize) -> R<i32> {
        struct Done {
            rec: Ended,
            round: Round,
            ok: bool,
        }
        let (work, _temporary) = self.keep()?;
        let base = without(&self.a.args, &["--write-directives", "--json", "--keep", "--rounds", "--budget"]);
        let later = without(&base, &["--force", "--directives", "--derive", "--revise"]);
        let mut all: Vec<Done> = vec![];
        let mut seen: HashMap<Vec<String>, usize> = HashMap::new();
        let key = |d: &Done| (d.rec.score(), d.round.round);
        let mut stopped = format!("the round cap ({n})");
        for k in 1..=n {
            let d = join(&work, &format!("round{k}"));
            std::fs::create_dir_all(&d).map_err(|e| format!("c2force: {d}: {e}"))?;
            let (wf, jf) = (join(&d, "derived.c2force"), join(&d, "round.json"));
            for f in [&wf, &jf] {
                let _ = std::fs::remove_file(f);        // (a kept directory's earlier run)
            }
            let before = all.last().and_then(|x| x.round.file.clone());
            let mut args = match &before {
                None => base.clone(),
                Some(f) => {
                    let mut v = later.clone();
                    v.extend([opt("--directives", f), opt("--derive", kinds::joined(&self.asked)), ("--revise".into(), vec!["--revise".into()])]);
                    v
                }
            };
            if let Some(left) = self.left() {
                if k > 1 && left < 1.0 {
                    stopped = format!("the --budget deadline ({:.0} s) before round {k}", self.a.budget.unwrap_or(0.0));
                    break;
                }
                args.push(opt("--budget", format!("{:.1}", left.max(0.0))));
            }
            args.extend([opt("--write-directives", &wf), opt("--json", &jf), opt("--keep", join(&d, "keep"))]);
            self.out.say(format!("# round {k} (of at most {n}){}", before.map_or(String::new(), |f| format!(": on round {}'s file {f}", k - 1))));
            let exit = self.run(&args, &[], None)?;
            let rec = Ended::read(&jf);
            let file = std::path::Path::new(&wf).exists().then(|| wf.clone());
            let round = Round { round: k, bdiff: rec.bdiff, rdiff: rec.rdiff, lines: rec.lines, compiles: rec.compiles.unwrap_or(0), cached: rec.cached.unwrap_or(0),
                seconds: rec.seconds.unwrap_or(0.0), verdict: rec.verdict.unwrap_or(Verdict::Error), exit, file };
            let ok = judged(exit) && rec.bdiff.is_some() && round.file.is_some();
            let best = all.iter().filter(|x| x.ok).min_by_key(|x| key(x)).map(|x| (x.round.round, x.rec.bdiff.unwrap_or(0)));
            all.push(Done { rec, round, ok });
            let me = &all[all.len() - 1];
            if !ok {
                stopped = format!("round {k} ended {} (exit {exit}){}", me.round.verdict.name(),
                    if judged(exit) && me.round.file.is_none() { ", no file written: nothing to force" } else { "" });
                break;
            }
            let b = me.rec.bdiff.unwrap_or(0);
            let set = line_set(&read(&wf)?);
            if b == 0 {
                stopped = format!("bdiff 0 in round {k}");
                break;
            }
            if let Some(s) = seen.get(&set) {
                stopped = format!("round {k}'s directive set repeats round {s}'s");
                break;
            }
            seen.insert(set, k);
            if let Some((r, x)) = best.filter(|x| b >= x.1) {
                stopped = format!("bdiff did not fall in round {k} ({b}; round {r}: {x})");
                break;
            }
        }
        let best = all.iter().filter(|x| x.ok).min_by_key(|x| key(x));
        let result = all.last().filter(|x| !x.ok).or(best);
        let line = |x: &Done| match x.rec.score() {
            Some((b, r)) if x.ok => format!("{} bdiff {b} rdiff {r} ({} line(s), {} compile(s), {} cached, {} s)", x.round.round, x.round.lines.unwrap_or(0), x.round.compiles, x.round.cached,
                x.round.seconds),
            _ => format!("{} {} (exit {})", x.round.round, x.round.verdict.name(), x.round.exit),
        };
        self.out.say(format!("# rounds: {}; stopped: {stopped}", all.iter().map(line).collect::<Vec<_>>().join("; ")));
        let mut file = best.and_then(|b| b.round.file.clone());
        if let (Some(b), Some((bd, rd))) = (best, best.and_then(|b| b.rec.score())) {
            if let (Some(w), Some(f)) = (&self.a.write, &file) {
                std::fs::write(w, read(f)?).map_err(|e| format!("c2force: {w}: {e}"))?;
                file = Some(w.clone());
            }
            self.out.say(format!("# best: round {} (bdiff {bd} rdiff {rd}), its file {}{}", b.round.round, if self.a.write.is_some() { "written to " } else { "" }, file.as_deref().unwrap_or("")));
            if let (None, None, Some(f)) = (&self.a.write, &self.a.keep, &file) {
                self.out.say(format!("# (the file goes with the temporary directory; --write-directives FILE or --keep DIR keeps it)\n{}", read(f)?.trim_end()));
            }
        }
        let (verdict, exit) = result.map_or((Verdict::Error, 1), |r| (r.round.verdict, r.round.exit));
        #[derive(Serialize)]
        struct Rounds<'a> {
            #[serde(flatten)]
            of: Ended,
            rounds: Vec<&'a Round>,
            best_round: Option<usize>,
            stop: &'a str,
            file: Option<String>,
            rounds_max: usize,
            exit: i32,
        }
        let mut of = result.map(|r| r.rec.clone()).unwrap_or_default();
        of.verdict = Some(verdict);
        of.compiles = Some(all.iter().map(|x| x.round.compiles).sum());
        of.cached = Some(all.iter().map(|x| x.round.cached).sum());
        of.seconds = Some((self.start.elapsed().as_secs_f64() * 10.0).round() / 10.0);
        self.record(&Rounds { of, rounds: all.iter().map(|x| &x.round).collect(), best_round: best.map(|b| b.round.round), stop: &stopped, file, rounds_max: n, exit })?;
        self.out.say(format!("# verdict: {} (exit {exit}){}", verdict.name(), result.map_or(String::new(), |r| format!(", round {}", r.round.round))));
        Ok(exit)
    }

    /// The prio guard (docs/c2/c2force.md "Pop order"): a prio line is kept at its own stage when the code is no further from
    /// the original, but the kinds after it then search from another place and can end worse. A run that ends short of bdiff 0
    /// with a prio line in its file is made again without the kind, and the better end (a tie: the prio run's) is the result.
    fn guard(&self) -> R<i32> {
        #[derive(Clone, Copy, PartialEq, Serialize)]
        #[serde(rename_all = "lowercase")]
        enum Which {
            Prio,
            NoPrio,
        }
        /// what became of the run without prio
        #[derive(Clone, Serialize)]
        #[serde(untagged)]
        enum Twin {
            Said(&'static str),
            Ended { bdiff: Option<i64>, rdiff: i64, verdict: Option<Verdict>, exit: i32 },
        }
        #[derive(Clone, Serialize)]
        struct Guard<'a> {
            prio_lines: &'a [String],
            twin: Option<Twin>,
            kept: Which,
        }
        #[derive(Serialize)]
        struct Guarded<'a> {
            #[serde(flatten)]
            of: &'a Ended,
            prio_guard: Guard<'a>,
            #[serde(skip_serializing_if = "Option::is_none")]
            file: Option<&'a str>,
            exit: i32,
        }
        let (keep, _temporary) = self.keep()?;
        let g = join(&keep, "prio-guard");
        std::fs::create_dir_all(&g).map_err(|e| format!("c2force: {g}: {e}"))?;
        let base = without(&self.a.args, &["--write-directives", "--json", "--keep", "--derive"]);
        let (ja, jb, wb, text) = (join(&g, "prio.json"), join(&g, "noprio.json"), join(&g, "noprio.c2force"), join(&g, "noprio.txt"));
        let wa = self.a.write.as_ref().map_or_else(|| join(&g, "prio.c2force"), |w| abspath(w));
        for f in [&ja, &jb, &wb].into_iter().chain(self.a.write.is_none().then_some(&wa)) {
            let _ = std::fs::remove_file(f);
        }
        let with = |args: &[(String, Vec<String>)], ks: &[Kind], keep: &str, j: &str, w: &str| {
            [args, &[opt("--derive", kinds::joined(ks)), opt("--keep", keep), opt("--json", j), opt("--write-directives", w)]].concat()
        };
        let ea = self.run(&with(&base, &self.asked, &keep, &ja, &wa), &[("C2FORCE_PRIO_GUARD", "0")], None)?;
        let ra = Ended::read(&ja);
        let prio: Vec<String> = std::fs::read_to_string(&wa).unwrap_or_default().lines().filter_map(directive::text).filter(|l| l.starts_with("prio ")).collect();
        let mut guard = Guard { prio_lines: &prio, twin: None, kept: Which::Prio };
        let wrote = self.a.write.as_deref();
        let mut other = None;
        if let (false, Some(Verdict::Stuck), Some(sa @ (1.., _))) = (prio.is_empty(), ra.verdict, ra.score()) {
            let left = self.left();
            if left.is_some_and(|l| l < 1.0) {
                self.out.say("# prio guard: no run without prio (the --budget deadline); the prio run's result stands");
                guard.twin = Some(Twin::Said("skipped: budget"));
            } else {
                let ks: Vec<Kind> = self.asked.iter().copied().filter(|k| *k != Kind::Prio).collect();
                let kb = join(&keep, "noprio");
                let mut args = without(&base, &["--budget"]);
                args.extend(left.map(|l| opt("--budget", format!("{l:.1}"))));
                self.out.say(format!("# prio guard: the run kept {} prio line(s) and ends at bdiff {} rdiff {}: the same run without prio (--derive {}; report in {text})", prio.len(), sa.0, sa.1,
                    kinds::joined(&ks)));
                if let Some(p) = &self.a.json {
                    // it stands there while the second run goes on: a run killed by an outside limit still leaves its result
                    self.record(&Guarded { of: &ra, prio_guard: Guard { twin: Some(Twin::Said("running")), ..guard.clone() }, file: wrote, exit: ea })?;
                    self.out.say(format!("# prio guard: the prio run's result is in {p} until the no-prio run ends"));
                }
                let eb = self.run(&with(&args, &ks, &kb, &jb, &wb), &[("C2FORCE_PRIO_GUARD", "0"), ("C2FORCE_NO_FOLLOW", "1")], Some(&text))?;
                let rb = Ended::read(&jb);
                let sb = rb.score();
                guard.twin = Some(Twin::Ended { bdiff: rb.bdiff, rdiff: rb.rdiff.unwrap_or(0), verdict: rb.verdict, exit: eb });
                match sb {
                    Some(b) if judged(eb) && b < sa => {
                        self.out.say(format!("# prio guard: without prio the run ends closer (bdiff {} rdiff {} against {} {}): its result is the run's; its report:", b.0, b.1, sa.0, sa.1));
                        self.out.say(read(&text)?.trim_end());
                        let (fa, fb) = (join(&keep, "forced"), join(&kb, "forced"));
                        if std::path::Path::new(&fa).is_dir() && std::path::Path::new(&fb).is_dir() {
                            let old = format!("{fa}.prio");
                            let _ = std::fs::remove_dir_all(&old);
                            std::fs::rename(&fa, &old).and_then(|_| copy_dir(&fb, &fa)).map_err(|e| format!("c2force: {fa}: {e}"))?;
                        }
                        guard.kept = Which::NoPrio;
                        other = Some((rb, eb));
                    }
                    _ => self.out.say(format!("# prio guard: without prio bdiff {} (exit {eb}): the prio run's result stands", sb.map_or("not read".into(), |s| format!("{} rdiff {}", s.0, s.1)))),
                }
            }
        }
        let twin = guard.twin.is_some();
        let (rec, exit) = other.unwrap_or((ra, ea));
        if let (Some(w), Which::NoPrio, true) = (wrote, guard.kept, std::path::Path::new(&wb).exists()) {
            std::fs::copy(&wb, w).map_err(|e| format!("c2force: {w}: {e}"))?;
            self.out.say(format!("# prio guard: the no-prio run's directives written to {w}"));
        }
        let kept = guard.kept;
        self.record(&Guarded { of: &rec, prio_guard: guard, file: wrote, exit })?;
        if let (true, Some(v)) = (twin, rec.verdict) {
            self.out.say(format!("# verdict: {} (exit {exit}){} (prio guard: the {} run)", v.name(), if v == Verdict::Stuck { format!(": bdiff {}", rec.bdiff.unwrap_or(0)) } else { String::new() },
                if kept == Which::Prio { "prio" } else { "no-prio" }));
        }
        Ok(exit)
    }
}

fn copy_dir(from: &str, to: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let p = e?.path().to_string_lossy().into_owned();
        let q = join(to, &basename(&p));
        if std::path::Path::new(&p).is_dir() { copy_dir(&p, &q)? } else { std::fs::copy(&p, &q).map(drop)? }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_taken_out() {
        let argv: Vec<String> = ["s.c", "--func", "f", "--force", "reg:i=esi", "--write-dir", "w", "--json=j", "--minimize", "--derive", "reg"].map(String::from).to_vec();
        let a = crate::options::parse(&argv).unwrap();
        let words = |drop: &[&str]| without(&a.args, drop).into_iter().flat_map(|x| x.1).collect::<Vec<_>>().join(" ");
        assert_eq!(words(&["--write-directives", "--json"]), "s.c --func f --force reg:i=esi --minimize --derive reg");
        assert_eq!(words(&["--force", "--derive"]), "s.c --func f --write-dir w --json=j --minimize");
    }

    #[test]
    fn same_set() {
        let a = line_set("# c2force directives\nscratch f t1 eax\norder f 0 2 < 1   # why\n# dropped: reg f a esi\n#   worse\n");
        assert_eq!(a, line_set("order f 0 2 < 1\n# REFUSED: slot f b 8\nscratch f t1 eax\n# dropped: reg f a esi\n"));
        assert_eq!(a, ["# dropped: reg f a esi", "order f 0 2 < 1", "scratch f t1 eax"]);
    }
}
