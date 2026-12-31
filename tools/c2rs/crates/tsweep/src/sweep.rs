//! The command line, the variants and the two searches.

use crate::ctx::{Ctx, Need, Original};
use crate::expr::{self, Expr, Raised, Value};
use crate::names::out_name;
use crate::pyrand::Random;
use crate::{spots, Compiler, Session};
use c2core::Build;
use indexmap::IndexMap;
use listing::asm;
use regex::Regex;
use std::cmp::Ordering;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc;
use std::time::Instant;
use toolchain::workspace::Workspace;

pub const USAGE: &str = "usage: tsweep.py <template.cpp> --func SUBSTR [--metric EXPR] [--show EXPR]... [--jobs 8] [--max 256] [--top 10]
                 [--asm-vs ORIG.s [--asm-func DECORATED]] [--search grid|hill] [--start 0,1,..] [--budget SEC]
                 [--trials N] [--seed K] [-- <cl args>]";

/// How a run ends early: a command line error (status 2), or a message (status 1).
enum Fail {
    Usage(String),
    Exit(String),
}

#[derive(Default)]
struct Args {
    template: String,
    func: String,
    metric: String,
    show: Vec<String>,
    asm_vs: Option<String>,
    asm_func: String,
    jobs: usize,
    max: usize,
    top: usize,
    hill: bool,
    start: Option<String>,
    budget: Option<f64>,
    trials: Option<i64>,
    seed: i64,
    cl: Vec<String>,
}

const OPTIONS: [&str; 14] = ["--func", "--metric", "--show", "--asm-vs", "--asm-func", "--jobs", "--max", "--top", "--search", "--start", "--budget",
    "--trials", "--seed", "--help"];

fn parse_args(argv: &[String]) -> Result<Option<Args>, Fail> {
    let cut = argv.iter().position(|x| x == "--");
    let (argv, cl) = match cut {
        Some(k) => (&argv[..k], argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let mut a = Args { metric: "(rdiff, bdiff)".into(), jobs: 8, max: 256, top: 10, cl, ..Args::default() };
    let (mut template, mut func) = (None, None);
    let mut it = argv.iter();
    while let Some(x) = it.next() {
        if x == "-h" {
            return Ok(None);
        }
        if !x.starts_with("--") {
            if x.starts_with('-') && x.len() > 1 || template.is_some() {
                return Err(Fail::Usage(format!("unrecognized arguments: {x}")));
            }
            template = Some(x.clone());
            continue;
        }
        let (name, given) = x.split_once('=').map_or((x.as_str(), None), |(n, v)| (n, Some(v.to_string())));
        // a unique prefix of an option names it
        let matches: Vec<&str> = OPTIONS.iter().copied().filter(|o| o.starts_with(name)).collect();
        let option = match OPTIONS.iter().copied().find(|o| *o == name) {
            Some(o) => o,
            None if matches.len() == 1 => matches[0],
            None => return Err(Fail::Usage(format!("unrecognized arguments: {x}"))),
        };
        if option == "--help" {
            return Ok(None);
        }
        let v = match given {
            Some(v) => v,
            None => it.next().cloned().ok_or_else(|| Fail::Usage(format!("argument {option}: expected one argument")))?,
        };
        let number = || Fail::Usage(format!("argument {option}: invalid value: '{v}'"));
        match option {
            "--func" => func = Some(v),
            "--metric" => a.metric = v,
            "--show" => a.show.push(v),
            "--asm-vs" => a.asm_vs = Some(v).filter(|v| !v.is_empty()),
            "--asm-func" => a.asm_func = v,
            "--jobs" => a.jobs = v.trim().parse::<i64>().map_err(|_| number())?.max(1) as usize,
            "--max" => a.max = v.trim().parse::<i64>().map_err(|_| number())?.max(0) as usize,
            "--top" => a.top = v.trim().parse::<i64>().map_err(|_| number())?.max(0) as usize,
            "--search" => match v.as_str() {
                "grid" => a.hill = false,
                "hill" => a.hill = true,
                _ => return Err(Fail::Usage(format!("argument --search: invalid choice: '{v}' (choose from 'grid', 'hill')"))),
            },
            "--start" => a.start = Some(v).filter(|v| !v.is_empty()),
            "--budget" => a.budget = Some(v.trim().parse().map_err(|_| number())?),
            "--trials" => a.trials = Some(v.trim().parse().map_err(|_| number())?),
            "--seed" => a.seed = v.trim().parse().map_err(|_| number())?,
            _ => {}
        }
    }
    a.template = template.ok_or_else(|| Fail::Usage("the following arguments are required: template".into()))?;
    a.func = func.ok_or_else(|| Fail::Usage("the following arguments are required: --func".into()))?;
    if a.asm_func.is_empty() {
        a.asm_func.clone_from(&a.func);
    }
    Ok(Some(a))
}

/// One variant: its source, which alternative each spot has, its directory.
#[derive(Clone)]
struct Job {
    src: String,
    combo: Vec<usize>,
    dir: String,
}

/// A compiled variant: the value of every expression (the metric first), or why there is none.
struct Scored {
    job: Job,
    values: Result<Vec<Value>, String>,
}

impl Scored {
    /// The metric; None: unscored (a variant that failed, or a metric that is None).
    fn metric(&self) -> Option<&Value> {
        self.values.as_ref().ok().and_then(|v| v.first()).filter(|v| **v != Value::None)
    }
    fn why(&self) -> &str {
        self.values.as_ref().err().map_or("None", String::as_str)
    }
}

struct Sweep<'a> {
    args: Args,
    session: Session,
    compiler: &'a dyn Compiler,
    spots: Vec<Vec<String>>,
    template: String,
    out: String,
    exprs: Vec<Result<Expr, Raised>>,
    original: Option<Original>,
    need_regs: bool,
    need_scratch: bool,
    need_inplace: bool,
    made: IndexMap<Vec<usize>, Job>,
}

fn base(path: &str) -> &str {
    toolchain::paths::basename(path)
}

/// Is `a` nearer than `b`?
fn better(a: &Value, b: &Value) -> Result<bool, Fail> {
    a.order(b, "<").map(|o| o == Some(Ordering::Less)).map_err(|e| Fail::Exit(e.to_string()))
}

/// Sort by the metric, keeping the order of equals.
fn rank<T>(rows: &mut [T], key: impl Fn(&T) -> (&Value, &[usize])) -> Result<(), Fail> {
    let mut bad = None;
    rows.sort_by(|a, b| {
        let ((x, i), (y, j)) = (key(a), key(b));
        if x.equals(y) {
            return i.cmp(j);
        }
        match x.order(y, "<") {
            Ok(o) => o.unwrap_or(Ordering::Equal),
            Err(e) => {
                bad = Some(e);
                Ordering::Equal
            }
        }
    });
    bad.map_or(Ok(()), |e| Err(Fail::Exit(e.to_string())))
}

fn zero(v: &Value) -> bool {
    match v {
        Value::Tuple(t) => !t.iter().any(Value::truth),
        v => v.equals(&Value::Int(0)),
    }
}

fn joined(x: &[usize]) -> String {
    x.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
}

/// An alternative as the tables print it.
fn short(s: &str) -> String {
    s.trim().replace('\n', " ").chars().take(40).collect()
}

fn progress(text: String) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

impl Sweep<'_> {
    /// The job of one combination, written once.
    fn make(&mut self, combo: &[usize]) -> Result<Job, Fail> {
        if let Some(j) = self.made.get(combo) {
            return Ok(j.clone());
        }
        let k = self.made.len();
        let mut body = String::new();
        let (mut at, mut choice) = (0, combo.iter());
        for s in spots::find(&self.template) {
            body.push_str(&self.template[at..s.start]);
            if s.is_spot() {
                let c = choice.next().copied().unwrap_or(0);
                body.push_str(&s.alternatives()[c]);
            } else {
                body.push_str(&self.template[s.start..s.end]);
            }
            at = s.end;
        }
        body.push_str(&self.template[at..]);
        // the template's own headers, from where the variant lies
        let here = toolchain::paths::abspath(&self.args.template);
        let here = std::path::Path::new(&here).parent().map_or(String::new(), |p| p.to_string_lossy().into_owned());
        let include = Regex::new(r#"#include "([^"]+)""#).expect("a constant pattern");
        let body = include.replace_all(&body, |m: &regex::Captures| {
            let p = toolchain::paths::join(&here, &m[1]);
            if toolchain::paths::exists(&p) { format!("#include \"{p}\"") } else { m[0].to_string() }
        });
        let dir = toolchain::paths::join(&self.out, &format!("v{k:03}"));
        let src = toolchain::paths::join(&dir, &format!("v{k:03}.cpp"));
        let io = |e: std::io::Error| Fail::Exit(format!("tsweep: {src}: {e}"));
        std::fs::create_dir(&dir).map_err(io)?;
        std::fs::write(&src, body.as_bytes()).map_err(io)?;
        let job = Job { src, combo: combo.to_vec(), dir };
        self.made.insert(combo.to_vec(), job.clone());
        Ok(job)
    }

    fn score(&self, job: &Job) -> Result<Vec<Value>, Raised> {
        let need = Need { regs: self.need_regs, scratch: self.need_scratch, inplace: self.need_inplace, original: self.original.as_ref() };
        let ctx = Ctx::new(&self.session, self.compiler, &job.src, &need, &job.dir)?;
        self.exprs.iter().map(|e| e.as_ref().map_err(Clone::clone).and_then(|e| expr::eval(e, &ctx))).collect()
    }

    fn one(&self, job: &Job) -> Scored {
        Scored { job: job.clone(), values: self.score(job).map_err(|e| e.to_string()) }
    }

    /// Compile and score `jobs`, --jobs at a time; `each` sees them in their order as they come.
    fn all(&self, jobs: &[Job], mut each: impl FnMut(Scored) -> Result<(), Fail>) -> Result<(), Fail> {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            let (send, got) = mpsc::channel::<(usize, Scored)>();
            for _ in 0..self.args.jobs.min(jobs.len()) {
                let (send, next) = (send.clone(), &next);
                s.spawn(move || loop {
                    let k = next.fetch_add(1, Relaxed);
                    let Some(job) = jobs.get(k) else { break };
                    if send.send((k, self.one(job))).is_err() {
                        break;
                    }
                });
            }
            drop(send);
            let (mut held, mut due) = (std::collections::BTreeMap::new(), 0);
            for (k, r) in got {
                held.insert(k, r);
                while let Some(r) = held.remove(&due) {
                    each(r)?;
                    due += 1;
                }
            }
            Ok(())
        })
    }

    fn table(&self, metric_name: &str, ok: &[&Scored]) {
        let a = &self.args;
        let head = if metric_name == a.metric { a.metric.clone() } else { format!("{metric_name} = {}", a.metric) };
        say!("metric {head}{}", a.show.iter().map(|s| format!("  | {s}")).collect::<String>());
        for r in ok.iter().take(a.top) {
            let Ok(values) = &r.values else { continue };
            let rest: String = values[1..].iter().map(|x| format!("  | {x}")).collect();
            let chosen: Vec<String> = r.job.combo.iter().enumerate().map(|(i, c)| format!("{i}:{}", short(&self.spots[i][*c]))).collect();
            say!("{:>8}{rest}  {}  {}", values[0].to_string(), base(&r.job.src), chosen.join(" | "));
        }
    }

    fn unscored(&self, bad: &[&Scored]) {
        if let Some(first) = bad.first() {
            say!("{} variants unscored, e.g. {}: {}", bad.len(), base(&first.job.src), first.why());
        }
    }

    /// Every combination: one line per finished one (n/N, elapsed, its metric, the best so far), then the table.
    fn grid(&mut self, metric_name: &str, jobs: &[Job], first: Scored, t0: Instant) -> Result<(), Fail> {
        let total = jobs.len();
        let mut res: Vec<Scored> = vec![];
        let mut best: Option<(Value, String)> = None;
        let mut note = |r: Scored| -> Result<(), Fail> {
            let name = base(&r.job.src).to_string();
            let v = r.values.as_ref().ok().and_then(|v| v.first()).filter(|v| **v != Value::None);
            if let Some(v) = v {
                if match &best {
                    Some((b, _)) => better(v, b)?,
                    None => true,
                } {
                    best = Some((v.clone(), name.clone()));
                }
            }
            let shown = v.map_or_else(|| r.values.as_ref().err().map_or("?", String::as_str).chars().take(60).collect(), Value::to_string);
            let best = best.as_ref().map_or("-".to_string(), |(v, n)| format!("{v} ({n})"));
            res.push(r);
            progress(format!("  [{}/{total} {:>4.0}s] {name}: {shown}   best {best}", res.len(), t0.elapsed().as_secs_f64()));
            Ok(())
        };
        note(first)?;
        self.all(&jobs[1..], &mut note)?;
        let mut ok: Vec<&Scored> = res.iter().filter(|r| r.metric().is_some()).collect();
        rank(&mut ok, |r| (r.metric().unwrap_or(&Value::None), &r.job.combo))?;
        let bad: Vec<&Scored> = res.iter().filter(|r| r.metric().is_none()).collect();
        self.table(metric_name, &ok);
        self.unscored(&bad);
        if let Some(r) = ok.first().filter(|r| r.metric().is_some_and(zero)) {
            say!("METRIC 0: {}", r.job.src);
        }
        Ok(())
    }

    /// Compile what of `combos` is not done, at most --trials variants in all.
    fn evaluate(&mut self, done: &mut IndexMap<Vec<usize>, Scored>, combos: &[Vec<usize>]) -> Result<(), Fail> {
        let mut todo: Vec<&Vec<usize>> = vec![];
        let mut seen = std::collections::HashSet::new();
        for c in combos {
            if !done.contains_key(c) && seen.insert(c) {
                todo.push(c);
            }
        }
        if let Some(n) = self.args.trials {
            // (Python's slice: a negative count cuts from the end)
            let left = n - done.len() as i64;
            let left = if n < done.len() as i64 { 0 } else { left };
            todo.truncate(usize::try_from(left).unwrap_or(0));
        }
        let jobs = todo.iter().map(|c| self.make(c)).collect::<Result<Vec<_>, _>>()?;
        self.all(&jobs, |r| {
            done.insert(r.job.combo.clone(), r);
            Ok(())
        })
    }

    /// --search hill: from the start combination, every single-alternative change of the best so far is compiled (a
    /// round); the best improvement is kept, and the improving changes of the round are also tried together. A round
    /// without an improvement is followed by one round of random two- and three-alternative changes (--seed); when that
    /// finds none either, the search ends. --budget SEC / --trials N end it earlier (no new round is started).
    fn hill(&mut self, metric_name: &str, first: Scored, t0: Instant) -> Result<(), Fail> {
        let mut rng = Random::new(self.args.seed);
        let start = first.job.combo.clone();
        if first.metric().is_none() {
            return Err(Fail::Exit(format!("tsweep --search hill: the start combination has no score ({}): pick another with --start", first.why())));
        }
        let mut done: IndexMap<Vec<usize>, Scored> = IndexMap::new();
        done.insert(start.clone(), first);
        let sizes: Vec<usize> = self.spots.iter().map(Vec::len).collect();
        let value = |done: &IndexMap<Vec<usize>, Scored>, c: &[usize]| done.get(c).and_then(|r| r.metric().cloned());
        let (mut cur, mut rounds, mut why) = (start.clone(), 0, "a full round found no improvement");
        loop {
            let at = value(&done, &cur).unwrap_or(Value::None);
            if zero(&at) {
                why = "the metric is 0";
                break;
            }
            let (budget, trials) = (self.args.budget, self.args.trials);
            let over = |done: &IndexMap<Vec<usize>, Scored>| {
                budget.is_some_and(|b| t0.elapsed().as_secs_f64() >= b) || trials.is_some_and(|n| done.len() as i64 >= n)
            };
            if over(&done) {
                why = "the budget (--budget / --trials) ended it";
                break;
            }
            rounds += 1;
            let mut singles = vec![];
            for (i, &n) in sizes.iter().enumerate() {
                for k in (0..n).filter(|k| *k != cur[i]) {
                    let mut c = cur.clone();
                    c[i] = k;
                    singles.push(c);
                }
            }
            self.evaluate(&mut done, &singles)?;
            // those of `from` nearer than the current one, best first
            let improving = |done: &IndexMap<Vec<usize>, Scored>, from: &[Vec<usize>]| -> Result<Vec<Vec<usize>>, Fail> {
                let mut got: Vec<(Vec<usize>, Value)> = vec![];
                for c in from {
                    if let Some(v) = value(done, c) {
                        if better(&v, &at)? {
                            got.push((c.clone(), v));
                        }
                    }
                }
                rank(&mut got, |g| (&g.1, &g.0))?;
                Ok(got.into_iter().map(|g| g.0).collect())
            };
            let mut good = improving(&done, &singles)?;
            if good.len() > 1 && !over(&done) {
                // the improving changes of this round together, and the best two
                let changed = |c: &[usize]| c.iter().zip(&cur).position(|(a, b)| a != b).unwrap_or(0);
                let (mut joint, mut two) = (cur.clone(), cur.clone());
                for c in &good {
                    let i = changed(c);
                    if joint[i] == cur[i] {
                        joint[i] = c[i];
                    }
                }
                for c in &good[..2] {
                    two[changed(c)] = c[changed(c)];
                }
                let more = [joint, two];
                self.evaluate(&mut done, &more)?;
                good.extend(more);
                good = improving(&done, &good)?;
            }
            if good.is_empty() && sizes.len() > 1 && !over(&done) {
                // nothing alone: a few changed at once, at random
                let mut multi = std::collections::BTreeSet::new();
                for _ in 0..4 * sizes.len() {
                    let mut c = cur.clone();
                    let k = sizes.len().min([2, 2, 3][rng.below(3)]);
                    for i in rng.sample(sizes.len(), k) {
                        let other: Vec<usize> = (0..sizes[i]).filter(|x| *x != cur[i]).collect();
                        let other = if other.is_empty() { vec![cur[i]] } else { other };
                        c[i] = other[rng.below(other.len())];
                    }
                    multi.insert(c);
                }
                let mut multi: Vec<Vec<usize>> = multi.into_iter().collect();
                rng.shuffle(&mut multi);
                self.evaluate(&mut done, &multi[..multi.len().min(2 * sizes.len())])?;
                good = improving(&done, &multi)?;
            }
            let now = value(&done, good.first().unwrap_or(&cur)).unwrap_or(Value::None);
            let was = if good.is_empty() { ": no improvement".to_string() } else { format!(" (was {at})") };
            progress(format!("  [round {rounds}, {:>4.0}s, {} compiled] best {now}{was}", t0.elapsed().as_secs_f64(), done.len()));
            match good.into_iter().next() {
                Some(g) => cur = g,
                None => break,
            }
        }
        // which alternatives mattered: the best combination with one spot put back to the start's alternative
        let back: Vec<Vec<usize>> = (0..sizes.len()).filter(|i| cur[*i] != start[*i]).map(|i| {
            let mut c = cur.clone();
            c[i] = start[i];
            c
        }).collect();
        if self.args.trials.is_none_or(|n| (done.len() as i64) < n) {
            self.evaluate(&mut done, &back)?;
        }
        let mut ok: Vec<&Scored> = done.values().filter(|r| r.metric().is_some()).collect();
        rank(&mut ok, |r| (r.metric().unwrap_or(&Value::None), &r.job.combo))?;
        let bad: Vec<&Scored> = done.values().filter(|r| r.metric().is_none()).collect();
        let total = sizes.iter().try_fold(1usize, |a, n| a.checked_mul(*n)).unwrap_or(usize::MAX);
        say!("hill search: {rounds} round(s), {} of {total} combinations compiled in {:.0} s; stopped: {why}", done.len(), t0.elapsed().as_secs_f64());
        self.table(metric_name, &ok);
        self.unscored(&bad);
        let best = value(&done, &cur).unwrap_or(Value::None);
        let from = value(&done, &start).unwrap_or(Value::None);
        say!("best: {best}  (start {}: {from})\n  source: {}\n  alternatives: {}", joined(&start), done[&cur].job.src, joined(&cur));
        if back.is_empty() {
            say!("the start combination is the best found");
        } else {
            say!("which alternatives mattered (the best with that one spot back at the start's alternative):");
            for c in &back {
                let i = c.iter().zip(&cur).position(|(a, b)| a != b).unwrap_or(0);
                let v = value(&done, c);
                let same = v.as_ref().is_some_and(|v| v.equals(&best));
                let with = if done.contains_key(c) { v.unwrap_or(Value::None).to_string() } else { "(not compiled: --trials)".into() };
                say!("  spot {i}: {} -> {}   {with} with the start's, {best} with the best's{}", short(&self.spots[i][start[i]]),
                    short(&self.spots[i][cur[i]]), if same { "   (no change: this spot is not needed)" } else { "" });
            }
        }
        if zero(&best) {
            say!("METRIC 0: {}", done[&cur].job.src);
        }
        Ok(())
    }
}

/// The original's instructions; said once when the listing runs past the function's end.
fn original(path: &str, x64: bool) -> Result<Original, Fail> {
    let text = std::fs::read(path).map_err(|e| Fail::Exit(format!("tsweep: {path}: {e}")))?;
    let text = String::from_utf8_lossy(&text).replace("\r\n", "\n");
    let listing = asm::orig_text(&text, x64).map_err(|e| Fail::Exit(format!("tsweep: {path}: {e}")))?;
    if let Some(w) = asm::orig_warning(path, &listing) {
        eprintln!("{w}");
    }
    Ok(Original { listing, path: path.to_string() })
}

fn sweep(mut args: Args, ws: Workspace, compiler: &dyn Compiler) -> Result<(), Fail> {
    let metric_name = args.metric.clone();
    if args.metric.trim() == "inplace" {
        // the original's instructions NOT paired in place, then bdiff: 0 = all in place
        args.metric = "(notinplace, bdiff)".into();
        if args.show.is_empty() {
            args.show = ["inplace", "rdiff", "bdiff", "ninstr", "frame"].map(String::from).to_vec();
        }
    }
    if args.asm_vs.is_some() && args.show.is_empty() {
        args.show = vec!["ninstr".into(), "frame".into()];
    }
    let texts: Vec<String> = std::iter::once(args.metric.clone()).chain(args.show.iter().cloned()).collect();
    let joined_texts = texts.join(" ");
    let has = |p: &str, t: &str| Regex::new(p).is_ok_and(|r| r.is_match(t));
    let need_regs = texts.iter().any(|e| has(r"\b(prio|reg|pops)\(", e));
    let need_scratch = texts.iter().any(|e| has(r"\b(cur|sreg|rot|off|gone|sat|ins|dst)\(", e));
    let need_inplace = has(r"\b(inplace|notinplace)\b", &joined_texts);
    if has(r"\b(bdiff|rdiff|regdiff|posdiff|ninstr|ninstr_orig|frame|inplace|notinplace)\b", &joined_texts) && args.asm_vs.is_none() {
        return Err(Fail::Exit("bdiff/rdiff/regdiff need --asm-vs (the original's disassembly); give --metric for a trace-only score".into()));
    }
    let id = ws.build_id();
    let build = Build::load(id.as_str(), std::path::Path::new(&ws.root)).map_err(Fail::Exit)?;
    let x64 = build.table.as_ref().and_then(|t| t.get("arch")).and_then(|a| a.as_str()) == Some("x64");
    let original = args.asm_vs.as_deref().map(|p| original(p, x64)).transpose()?;

    let bytes = std::fs::read(&args.template).map_err(|e| Fail::Exit(format!("tsweep: {}: {e}", args.template)))?;
    let template = String::from_utf8_lossy(&bytes).replace("\r\n", "\n").replace('\r', "\n");
    let found = spots::find(&template);
    if found.iter().any(|s| s.text.contains("{{") && s.is_spot()) {
        return Err(Fail::Exit("nested {{..}} alternatives are not supported: flatten the grid (every variant would fail to compile)".into()));
    }
    // a `{{..}}` without `<|>` is code, not a spot (a nested brace initialiser); one with a lone `|` is a mistyped spot
    for s in found.iter().filter(|s| !s.is_spot() && !s.text.contains('{')) {
        let c: Vec<char> = s.text.chars().collect();
        let lone = (0..c.len()).any(|i| c[i] == '|' && !(i > 0 && "|<".contains(c[i - 1])) && !c.get(i + 1).is_some_and(|n| "|>".contains(*n)));
        if lone {
            progress(format!("warning: line {}: {{{{{}}}}} has a `|` but no `<|>`: alternatives are separated by `<|>`; it stays code",
                template[..s.start].matches('\n').count() + 1, s.text.chars().take(60).collect::<String>()));
        }
    }
    let spots: Vec<Vec<String>> = found.iter().filter(|s| s.is_spot()).map(spots::Spot::alternatives).collect();
    let ncomb = spots.iter().try_fold(1usize, |a, s| a.checked_mul(s.len())).unwrap_or(usize::MAX);

    // the template's directory enters the name, and another c2 build has its own directory
    let build_name = (!id.is_default()).then(|| id.as_str().to_string());
    let mut out = toolchain::paths::join(&ws.path("work/tsweep"), &out_name(&args.template, build_name.as_deref(), None));
    if let Some(b) = &build_name {
        out = format!("{out}@{b}");
    }
    // also when this run refuses: an earlier run's variants are not this run's result
    let _ = std::fs::remove_dir_all(&out);
    if !args.hill && ncomb > args.max {
        return Err(Fail::Exit(format!("{ncomb} combinations (> --max {}): split the grid, or `--search hill` (one alternative changed at a time from \
                                       the best so far; --budget SEC / --trials N). The variant directory of an earlier run, {out}, was removed: \
                                       nothing was compiled", args.max)));
    }
    std::fs::create_dir_all(&out).map_err(|e| Fail::Exit(format!("tsweep: {out}: {e}")))?;

    let session = Session { ws, build, x64, func: args.func.clone(), asm_func: args.asm_func.clone(), cl: args.cl.clone() };
    let exprs = texts.iter().map(|t| expr::parse(t)).collect();
    let traces = [(need_regs, "regs"), (need_scratch || original.is_some(), "scratch")].iter().filter(|t| t.0).map(|t| t.1).collect::<Vec<_>>().join("+");
    let mut s = Sweep { args, session, compiler, spots, template, out, exprs, original, need_regs, need_scratch, need_inplace, made: IndexMap::new() };
    let combos: Vec<Vec<usize>> = if s.args.hill {
        let start = match &s.args.start {
            Some(t) => t.split(',').map(|x| x.trim().parse::<usize>()).collect::<Result<Vec<_>, _>>().ok(),
            None => Some(vec![0; s.spots.len()]),
        };
        let start = start.filter(|v| v.len() == s.spots.len() && v.iter().zip(&s.spots).all(|(x, sp)| *x < sp.len()));
        vec![start.ok_or_else(|| Fail::Exit(format!("--start: {} numbers, one per spot, each the index of an alternative (from 0)", s.spots.len())))?]
    } else {
        // as itertools.product: the first spot varies slowest
        s.spots.iter().fold(vec![vec![]], |all, sp| {
            all.iter().flat_map(|c: &Vec<usize>| (0..sp.len()).map(move |k| c.iter().copied().chain([k]).collect())).collect()
        })
    };
    let jobs = combos.iter().map(|c| s.make(c)).collect::<Result<Vec<_>, _>>()?;
    let hill = if s.args.hill { format!(" (hill search from {})", joined(&combos[0])) } else { String::new() };
    say!("{} spots, {ncomb} combinations{hill}, {} jobs (traces: {traces})", s.spots.len(), s.args.jobs);
    let _ = std::io::stdout().flush();

    // the first variant alone, before the rest: a source that does not compile with this compiler (the default is
    // cl 14.00) stops here with the compiler's words, not after every variant has failed the same way
    let t0 = Instant::now();
    let first = s.one(&jobs[0]);
    if let Err(why) = &first.values {
        if has(r"trace failed|compile error|No such file|error C\d+|fatal error", why) {
            let (name, hint) = match &build_name {
                Some(b) => (b.as_str(), ""),
                None => ("14.00.50727.762", " (the default: pass --c2 BUILD or set C2_BUILD for another, e.g. --c2 15.00)"),
            };
            let flags = s.args.cl.join(" ");
            return Err(Fail::Exit(format!("tsweep: the first variant ({}) does not compile, so no variant was run: {why}\n  compiler: cl {name}{hint}\n  flags: {}",
                first.job.src, if flags.is_empty() { "(none)" } else { &flags })));
        }
    }
    if s.args.hill {
        s.hill(&metric_name, first, t0)
    } else {
        s.grid(&metric_name, &jobs, first, t0)
    }
}

/// `c2scope tsweep ARGS..` in `ws` (the checkout and the environment); the exit status.
pub fn run(argv: &[String], mut ws: Workspace, compiler: &dyn Compiler) -> i32 {
    let out = parse_args(argv).and_then(|a| match a {
        None => {
            say!("{USAGE}\n\ndocs/c2/tracer.md");
            Ok(())
        }
        Some(a) => {
            // what a trace logs when C2TRACE_FUNC does not say
            ws.func = Some(a.func.clone());
            sweep(a, ws, compiler)
        }
    });
    let _ = std::io::stdout().flush();
    match out {
        Ok(()) => 0,
        Err(Fail::Usage(e)) => {
            eprintln!("{USAGE}\ntsweep.py: error: {e}");
            2
        }
        Err(Fail::Exit(e)) => {
            eprintln!("{e}");
            1
        }
    }
}
