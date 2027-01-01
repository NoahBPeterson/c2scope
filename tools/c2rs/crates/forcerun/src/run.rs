//! One x86 run: the unforced compile, the forced one, what became of each line, and the verdict.

use crate::after::{self, Regions};
use crate::derive::{self, Done};
use crate::frames::{self, Frame};
use crate::job::{self, stop, Compiled, Job, Names, Out, PyLink, Regs, Stop, R};
use crate::options::{Finish, Options, Target};
use crate::record::{Cheap, Eligibility, Pairs, Record, Round, Score, ScoreMode, Verdict};
use crate::report::{Partly, Report, Row};
use crate::review;
use crate::score;
use crate::set::{is_log, Set};
use c2force::directive::{self, Directive, FlowKind, OrderLine};
use c2force::log::{Answers, InlineSite};
use neartriage::listing::{read_s, Listing};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use toolchain::paths::{abspath, basename, join, TempDir};
use toolchain::points::Force;
use toolchain::workspace::Workspace;
use toolchain::Notes;

const NOTE: &str = "NOTE: forced output is an oracle, not a match. The forced listing was made by a patched c2 and must never be submitted or \
landed as a match; a match is stock cl compiling the source to the original's bytes.";
const PADNOTE: &str = "PAD (TEST ONLY): a pad line put a hole in the frame. A hole is not one of c2's choices, so this compile is NOT an equivalent and \
NOT a match, whatever its bytes: it only tests a reading of the original's frame.";
const FRAME_WHY: &str = "an EBP frame comes from _alloca, a stack aligned beyond 4 (`and esp, -8`: an 8-byte or __declspec(align) local), __try / setjmp, \
inline asm that names ebp, or /Oy-; c2force cannot change the frame kind (docs/c2/frame.md; the source construct is the lever), except a frame rounded up \
to a multiple of 8 (one unused 4-byte slot, push ecx / pop ecx): `frame FUNC align pad` (docs/c2/c2force.md \"Frame alignment\")";
const FAILED_HERE: &str = "the traced c2trace.dll did not set up the";

/// The whole run: its exit status, its record written however it ends.
pub fn main(ws: Workspace, a: &Options) -> i32 {
    let notes = Notes::default();
    let start = Instant::now();
    let mut rec = Record { pairs: Some(Pairs { n: a.pairs, ..Default::default() }), ..Default::default() };
    let mut counts = (0, 0);
    let r = go(&ws, &notes, a, &mut rec, &mut counts);
    notes.print();
    let code = match r {
        Ok(c) => c,
        Err(Stop::Error(e)) => {
            eprintln!("{e}");
            rec.error = Some(Some(e));
            1
        }
        Err(Stop::DiskFull(e)) => {             // (said already)
            rec.error = Some(Some(e));
            toolchain::Error::DiskFull(String::new()).exit_code()
        }
        Err(Stop::CompileFailed(e)) => {
            (rec.error, rec.compile_failed) = (Some(Some(e)), Some(true));
            2
        }
    };
    let Some(path) = &a.json else { return code };
    if rec.verdict.is_none() {
        rec.verdict = Some(match code { 0 => Verdict::Done, 2 => Verdict::CompileFailed, _ => Verdict::Error });
        rec.error.get_or_insert(None);
    }
    rec.exit = Some(code);
    let seconds = (start.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    (rec.compiles, rec.cached, rec.seconds) = (Some(counts.0), Some(counts.1), Some(seconds));
    rec.rounds = Some(vec![Round { round: 1, bdiff: rec.bdiff, rdiff: rec.rdiff, lines: rec.lines, compiles: counts.0, cached: counts.1, seconds,
        verdict: rec.verdict.unwrap_or(Verdict::Error), exit: code, file: rec.file.clone().flatten() }]);
    if let Err(e) = crate::record::write(path, &rec) {
        eprintln!("c2force: --json {e}");
        return if code == 0 { 1 } else { code };
    }
    code
}

pub(crate) fn read(path: &str) -> R<String> {
    // (a listing or a file of another tool may have a byte outside UTF-8)
    Ok(String::from_utf8_lossy(&std::fs::read(path).map_err(|e| format!("c2force: {path}: {e}"))?).into_owned())
}
pub(crate) fn write(path: &str, text: &str) -> R<()> {
    Ok(std::fs::write(path, text).map_err(|e| format!("c2force: {path}: {e}"))?)
}

/// The place of a file's line among the lines of its group: by kind, then as the file has them.
fn rank(d: &Directive) -> usize {
    let at = |l: &[&str]| l.iter().position(|k| *k == d.kind()).unwrap_or(0);
    match d {
        Directive::Flow(f) => FlowKind::ALL.iter().position(|k| *k == f.kind).unwrap_or(0),
        Directive::List(_) => 98,
        Directive::Frame(_) => 99,
        _ => at(&["swap", "fpreg", "spill", "unspill", "prio", "riscify"]) + at(&["corder", "cwidth", "csplit", "cjoin"]) + at(&["order", "hold"]),
    }
}

/// The run's lines: --force, then the file.
pub(crate) fn given(a: &Options, fname: &str) -> R<Set> {
    let mut set = Set::default();
    let mut put = |d: Directive, line: &str, whence: &str| -> R<()> {
        if let Some(e) = d.too_long() {
            return stop(format!("c2force: {whence}{line:.200}: {e}"));
        }
        if matches!(&d, Directive::Slot(s) if matches!(s.at, directive::Place::Home(_))) {
            return stop(format!("c2force: {whence}`slot FUNC VAR pI` (a parameter home) is the x64 form (--c2 17.00)"));
        }
        set.put(d).or_else(|d| stop(format!("c2force: {whence}{line}: `{}` lines are cl 17.00's (--c2 17.00 or 17.00-x86)", d.kind())))
    };
    let mut force: Vec<(Directive, &str)> = vec![];
    for x in &a.force {
        force.push((Directive::from_force(x, fname).map_err(|e| format!("c2force: --force {x}: {}", e.why))?, x));
    }
    force.sort_by_key(|(d, _)| if matches!(d, Directive::Order(_)) || matches!(d.kind(), "corder" | "cwidth" | "csplit" | "cjoin") { 0 } else { rank(d) });
    for (d, x) in force {
        put(d, x, "--force ")?;
    }
    if let Some(p) = &a.directives {
        let mut file: Vec<(Directive, String)> = vec![];
        for l in read(p)?.lines().filter_map(directive::text) {
            file.push((l.parse().map_err(|e| format!("c2force: {p}: {e}"))?, l));
        }
        if a.finish.is_none() {
            file.sort_by_key(|(d, _)| rank(d));
        }
        for (d, l) in file {
            put(d, &l, &format!("{p}: "))?;
        }
    }
    Ok(set)
}

/// The build has the decision point each line acts at.
pub(crate) fn points(set: &Set, f: &Force, c2: &str) -> R<()> {
    let slot = f.slot.as_ref();
    let has = |k: &str| match k {
        "reg" => f.reg.is_some(),
        "slot" | "sswap" => slot.is_some(),
        "corder" | "cwidth" | "pad" | "csplit" | "cjoin" => slot.is_some_and(|s| s.colour.is_some()),
        "scratch" => f.scratch.is_some(),
        "order" | "hold" => f.sched.is_some(),
        "fpreg" => f.fpreg.is_some(),
        "spill" | "unspill" | "prio" => f.spill.is_some(),
        "riscify" => f.riscify.is_some(),
        "swap" => f.swap.is_some(),
        "dest" => f.dest.is_some(),
        "inline" | "inlinelog" => f.inline.is_some(),
        "frame" => f.frame.is_some(),
        _ => f.flow.is_some(),
    };
    let what = |k: &str| match k {
        "reg" => "register decision point",
        "slot" | "sswap" => "slot decision point",
        "corder" | "cwidth" | "pad" | "csplit" | "cjoin" => "colour decision point",
        "scratch" => "scratch decision point",
        "order" | "hold" => "schedule decision point",
        "fpreg" => "x87 stack-or-memory decision point (13.10 FPColor's list, 14.00 / 15.00 Color's class 1 at SpillObvious)",
        "spill" | "unspill" => "spill decision point",
        "prio" => "pop-order decision point (prio acts at the spill point; x86 13.10, 14.00, 15.00)",
        "riscify" => "Riscify (riscify lines: cl 13.10 only; 14.00 and 15.00 have no such pass)",
        "swap" => "operand-sort decision point",
        "dest" => "two-address destination point (cl 13.10.3052 only)",
        "inline" | "inlinelog" => "inline decision points (x86 13.10, 14.00, 15.00)",
        "frame" => "frame alignment points",
        _ => "flow points (x86 14.00, 15.00, 13.10)",
    };
    let all = [set.upstream(), set.inline.clone(), set.written(), set.sswap.clone(), set.flow.clone()].concat();
    match all.iter().map(Directive::kind).chain(["reg"]).find(|k| !has(k)) {
        Some(k) => stop(format!("c2force: c2 {c2} has no {} in its build table", what(k))),
        None => Ok(()),
    }
}

/// The DLL set up the points the lines act at: its log says so.
fn set_up(log: &str, set: &Set) -> R<()> {
    let ok = |p: &str| log.contains(&format!("# c2force {p}")) && !log.contains(&format!("# c2force {p} -1"));
    let any = |k: &[&str]| set.written().iter().any(|d| k.contains(&d.kind()));
    let need = [
        ("point", "decision point", true),
        ("slotpoint", "slot point", !set.slot.is_empty()),
        ("schedpoint", "schedule points", !set.order.is_empty()),
        ("colourpoint", "colour point", !set.colour.is_empty() || !set.pad.is_empty()),
        ("elempoint", "colour-membership point (csplit / cjoin; the build may have none)", any(&["csplit", "cjoin"])),
        ("swappoint", "swap point", any(&["swap"])),
        ("spillpoint", "spill point", any(&["spill", "unspill", "prio"])),
        ("inlinepoint 4", "inline points", set.inline.iter().any(|d| !is_log(d))),
    ];
    match need.iter().find(|x| x.2 && !ok(x.0)) {
        Some(x) => stop(format!("c2force: {FAILED_HERE} {} (old DLL? run `c2trace.py install`)", x.1)),
        None => Ok(()),
    }
}

/// The function --func names. Several fit (template instances): the one whose length is nearest the original's.
pub(crate) fn pick(job: &Job, c: &Compiled, func: &str, orig: Option<&Listing>) -> R<Option<Regs>> {
    let mut fs = job.regs(&c.log)?;
    let under = format!("_{func}");
    if let Some(k) = fs.iter().position(|f| f.name == func || f.name == under).or((fs.len() == 1).then_some(0)) {
        return Ok(Some(Regs::of(fs.swap_remove(k))));
    }
    if fs.is_empty() {
        return Ok(None);
    }
    if let Some(o) = orig {
        let mut near = vec![];
        for (k, f) in fs.iter().enumerate() {
            near.push((job::listing(&c.asm, &f.name)?.rows.len().abs_diff(o.rows.len()), k));
        }
        near.sort();
        if near[0].0 < near[1].0 {
            job.out.say(format!("# --func {func:?}: {} functions fit; {} is the one nearest the original's {} instructions ({} off)", fs.len(), fs[near[0].1].name,
                o.rows.len(), near[0].0));
            return Ok(Some(Regs::of(fs.swap_remove(near[0].1))));
        }
    }
    stop(format!("c2force: --func {func:?} matches {} functions ({}): give the decorated name", fs.len(),
        fs.iter().take(6).map(|f| f.name.as_str()).collect::<Vec<_>>().join(", ")))
}

/// `--func 0xVA`: the function the source marks with the address: the definition after a `// @ 0xVA` line, else a comment
/// that names it after the address (`// 0xVA Class::name`).
fn marked(text: &str, va: u64) -> Option<String> {
    let re = |p: String| regex::Regex::new(&p).unwrap();
    let mark = re(format!(r"(?i)//.*@\s*0x0*{va:x}\b"));
    let named = re(format!(r"(?i)//\s*(?:@\s*)?0x0*{va:x}\b[\s:,-]*((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)\b(.*)"));
    let spec = re(r"__declspec\s*\([^)]*\)".into());
    let head = re(r"((?:[A-Za-z_]\w*\s*(?:<[^()]*>)?\s*::\s*)*~?(?:operator\s*\S+|[A-Za-z_]\w*))\s*$".into());
    let targs = re(r"<[^()]*>".into());
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, _) in lines.iter().enumerate().filter(|x| mark.is_match(x.1)) {
        let mut buf = String::new();
        for x in lines.iter().skip(i + 1).take(79) {
            let x = x.split("//").next().unwrap_or("").trim();
            if x.is_empty() || x.starts_with(['#', '*']) || x.starts_with("/*") {
                continue;
            }
            buf = format!("{buf} {}", spec.replace_all(x, " "));
            if buf.contains(['{', ';']) {
                if let Some(m) = head.captures(buf.split_once('(').map_or("", |x| x.0)) {
                    return Some(targs.replace_all(&m[1].split_whitespace().collect::<String>(), "").into_owned());
                }
                break;
            }
        }
    }
    // (a word followed by more words is prose)
    let word = |t: &str| t.starts_with(char::is_whitespace) && t.trim_start().starts_with(|c: char| c.is_alphanumeric() || c == '_');
    lines.iter().filter_map(|l| named.captures(l)).find(|m| !word(&m[2])).map(|m| m[1].to_string())
}

/// One row per call site the inliner weighed, `PATH` as a line names it.
pub(crate) fn sites(out: &Out, all: &[InlineSite], fname: &str) {
    let mine: Vec<&InlineSite> = all.iter().filter(|s| frames::own(&s.func, fname)).collect();
    out.say(format!("# the sites c2's inliner weighed in {fname} (stock c2) ({}; `inline FUNC PATH yes|no`, PATH as listed, a nested site after its enclosing one):", mine.len()));
    for s in mine {
        let why = match s.cost {
            Some(c) => format!("the cost model said {}", if c { "yes" } else { "no" }),
            None => "decided before the cost model (__forceinline, the depth limit, or the IL-size path)".into(),
        };
        out.say(format!("#   {:<48} depth {} line {:<4} {:<6} ({why})", s.path, s.depth.unwrap_or(0), s.line.unwrap_or(0), if s.inlined { "INLINE" } else { "call" }));
    }
}

/// Every pair of an order chain holds in the order c2 issued the region's nodes.
fn chains_hold(lines: &[Directive], ans: &Answers) -> bool {
    lines.iter().all(|d| {
        let Directive::Order(o) = d else { return true };
        let got = ans.issued(&o.func, o.region as i64);
        let at = |n: i64| got.and_then(|g| g.iter().position(|x| *x == n));
        o.chain.windows(2).all(|w| matches!((at(w[0] as i64), at(w[1] as i64)), (Some(a), Some(b)) if a < b))
    })
}

/// The frame offsets of a listing's names (`_x$ = -8`), above the function's own PROC line.
fn offsets(text: &str, fname: &str) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for l in text.lines() {
        let mut w = l.split_whitespace();
        match (w.next(), w.next(), w.next()) {
            (Some(n), Some("PROC"), _) if n == fname => return out,
            (Some(_), Some("PROC" | "ENDP"), _) => out.clear(),
            (Some(n), Some("="), Some(v)) => {
                if let Ok(v) = v.trim_end_matches(';').parse() {
                    out.insert(n.to_string(), v);
                }
            }
            _ => {}
        }
    }
    BTreeMap::new()
}

fn verdict_line(out: &Out, v: Verdict, more: &str) {
    out.say(format!("# verdict: {} (exit {}){more}", v.name(), v.exit()));
}

fn note_lines(notes: &[(String, Vec<String>)]) -> String {
    notes.iter().map(|(x, why)| format!("# dropped: {x}\n{}", why.iter().map(|w| format!("#   {w}\n")).collect::<String>())).collect()
}

fn text_of(l: &[Directive]) -> String {
    l.iter().map(|d| format!("{d}\n")).collect()
}

/// The lines of the forced compile in the numbering of its report, and what became of each.
struct Judged {
    used: Vec<Directive>,
    file: Vec<Directive>,
    rows: Vec<Row>,
    /// a line replaced by the part of it that applied, or by nothing
    fix: BTreeMap<usize, Vec<Directive>>,
}

impl Judged {
    fn dead(&self) -> usize {
        self.rows.iter().filter(|r| r.dead).count()
    }
    fn kept(&self, from: &[Directive]) -> Vec<Directive> {
        from.iter().enumerate().filter(|(k, _)| !self.rows[*k].dead).flat_map(|(k, d)| self.fix.get(&k).cloned().unwrap_or(vec![d.clone()])).collect()
    }
}

/// What may stand for a line that applied in part: nothing (unless it forced a pick), the runs of its chain that hold, the
/// chain without the nodes that did not, the nodes as c2 issued them.
fn shorter(d: &Directive, p: &Partly) -> Vec<Vec<Directive>> {
    let mut tries: Vec<Vec<Directive>> = if p.forced != 0 { vec![] } else { vec![vec![]] };
    let Directive::Order(o) = d else { return tries };
    if p.bad.is_empty() {
        return tries;
    }
    let ch: Vec<i64> = o.chain.iter().map(|x| *x as i64).collect();
    let without = |f: &dyn Fn(&i64) -> bool| vec![ch.iter().copied().filter(|y| !f(y)).collect::<Vec<i64>>()];
    let mut cands = vec![
        c2force::sched::chain_runs(&ch, &p.bad.iter().copied().collect()),
        without(&|y| p.bad.iter().any(|b| b.0 == *y)),
        without(&|y| p.bad.iter().any(|b| b.1 == *y)),
    ];
    if !p.issued.is_empty() {
        cands.push(vec![p.issued.iter().copied().filter(|y| ch.contains(y)).collect()]);
    }
    for c in cands {
        let l: Vec<Directive> = c.iter().filter(|r| r.len() >= 2).map(|r| Directive::Order(OrderLine { chain: r.iter().map(|x| *x as u32).collect(), ..o.clone() })).collect();
        if !l.is_empty() && !tries.contains(&l) && l[..] != [d.clone()] {
            tries.push(l);
        }
    }
    tries
}

struct Run<'r, 'j> {
    job: &'r Job<'j>,
    a: &'r Options,
    fname: String,
    fin: Finish,
}

impl Run<'_, '_> {
    fn say(&self, s: impl AsRef<str>) {
        self.job.out.say(s)
    }
    fn budget(&self) -> f64 {
        self.a.budget.unwrap_or(0.0)
    }

    /// The lines applied in part, each left out or cut to the part that applied, when that gives the forced code; true: the
    /// last trial that held was of the whole result.
    fn trim(&self, set: &Set, j: &mut Judged, l1: &Listing) -> R<bool> {
        let n = std::sync::atomic::AtomicUsize::new(1);
        let same = |cand: &BTreeMap<usize, Vec<Directive>>| -> R<bool> {
            let trial = Judged { used: vec![], file: vec![], rows: j.rows.clone(), fix: cand.clone() };
            let c = self.job.compile(&format!("trim/t{}", n.fetch_add(1, Ordering::Relaxed)), Some(&set.with_all(&trial.kept(&j.used))))?;
            let new: Vec<Directive> = cand.values().flatten().cloned().collect();
            Ok(score::same_code(&job::listing(&c.asm, &self.fname)?, l1) && chains_hold(&new, &c.answers))
        };
        let mut fix: BTreeMap<usize, Vec<Directive>> = BTreeMap::new();
        for (k, r) in j.rows.iter().enumerate() {
            let Some(p) = r.partly.as_ref().filter(|_| !r.dead) else { continue };
            let x = &j.file[k];
            let tries = shorter(x, p);
            let late = || self.job.skip(&format!("trimming {x} (kept as it is)"));
            if self.job.out_of_time() {
                late();
                continue;
            }
            let with = |t: &Vec<Directive>| {
                let mut c = fix.clone();
                c.insert(k, t.clone());
                c
            };
            // the first that holds; --jobs: all compiled together
            let mut hit = None;
            let mut stopped = false;
            if self.job.jobs > 1 {
                let c: Vec<_> = tries.iter().map(with).collect();
                hit = self.job.map(&c, &same)?.iter().position(|x| *x);
            } else {
                for (q, t) in tries.iter().enumerate() {
                    if self.job.out_of_time() {
                        late();
                        stopped = true;
                        break;
                    }
                    if same(&with(t))? {
                        hit = Some(q);
                        break;
                    }
                }
            }
            match hit.map(|q| &tries[q]) {
                Some(t) => {
                    self.say(format!("# trimmed a directive applied in part (the forced code holds {}): {x}{}", if t.is_empty() { "without it" } else { "with the part that applied" },
                        t.iter().map(|y| format!(" -> {y}")).collect::<String>()));
                    fix.insert(k, t.clone());
                }
                None if stopped => {}
                None => self.say(format!("# WARNING: kept a directive applied in part: the forced code is not the same without it{}: {x}", if tries.len() > 1 { " or with only the part that applied" } else { "" })),
            }
        }
        let any = !fix.is_empty();
        j.fix = fix;
        Ok(any)
    }

    /// The fewest lines that still give the original's code.
    fn minimize(&self, set: &Set, lines: &[Directive], orig: &Listing) -> R<Vec<String>> {
        let parse = |l: &[String]| -> R<Vec<Directive>> { l.iter().map(|x| x.parse().map_err(|e: directive::BadLine| Stop::Error(e.to_string()))).collect() };
        let best = std::cell::RefCell::new(vec![]);
        let done = std::cell::Cell::new(false);
        let r = c2force::search::minimize(lines.iter().map(Directive::to_string).collect(), 4, &mut |t| {
            if self.job.out_of_time() {
                done.set(true);
                return Err(Stop::Error(String::new()));
            }
            let l = parse(t)?;
            let c = self.job.compile("min", Some(&set.with_all(&l)))?;
            Ok(score::bdiff(&job::listing(&c.asm, &self.fname)?, orig) == 0 && chains_hold(&l, &c.answers))
        }, &mut |x| { self.say(x); Ok(()) }, &mut |l| { *best.borrow_mut() = l.to_vec(); Ok(()) });
        match r {
            Err(_) if done.get() => {
                self.job.skip("the rest of --minimize");
                Ok(best.into_inner())
            }
            r => r,
        }
    }

    fn differences(&self, l1: &Listing, orig: &Listing) {
        self.say("# where the forced listing differs:");
        score::diff_lines(l1, orig, 40).iter().for_each(|x| self.say(x));
    }

    /// --run: both objects linked with the driver, run, their output compared.
    fn check(&self, driver: &str, objs: [&str; 2]) -> R<()> {
        let m = toolchain::msvc::Msvc::selected(self.job.ws)?;
        let d = self.job.dir("run");
        std::fs::create_dir_all(&d).map_err(|e| format!("{d}: {e}"))?;
        let dobj = join(&d, "driver.obj");
        let tool = |t: &str, args: Vec<String>, what: &str| -> R<()> {
            let r = m.run(t, &args, None, self.job.notes)?.ran;
            let tail: String = r.text.chars().skip(r.text.chars().count().saturating_sub(1500)).collect();
            if r.status == 0 { Ok(()) } else { stop(format!("c2force: {what} failed\n{tail}")) }
        };
        tool("cl", vec!["/nologo".into(), "/c".into(), "/O2".into(), format!("/Fo{dobj}"), abspath(driver)], "driver compile")?;
        let env = m.env();
        let mut got = vec![];
        for (k, o) in objs.iter().enumerate() {
            let exe = join(&d, &format!("p{k}.exe"));
            tool("link", vec!["/nologo".into(), format!("/OUT:{exe}"), dobj.clone(), o.to_string()], "link")?;
            m.ensure_wine(&env, false)?;
            let out = join(&d, &format!("p{k}.txt"));
            let f = std::fs::File::create(&out).map_err(|e| format!("{out}: {e}"))?;
            let mut cmd = if cfg!(windows) { vec![] } else { vec!["wine".to_string()] };
            cmd.push(exe);
            let Some(rc) = toolchain::msvc::start(&cmd, &env, &f, Some(Duration::from_secs(120)))? else { return stop("c2force: --run: the program did not end in 120 s") };
            got.push((rc, read(&out)?.replace("\r\n", "\n")));
        }
        self.say(format!("# run {}: unforced rc {}, forced rc {}, outputs {} ({} lines)", basename(driver), got[0].0, got[1].0,
            if got[0] == got[1] { "EQUAL" } else { "DIFFER" }, got[0].1.matches('\n').count()));
        if got[0] != got[1] {
            for (x, y) in got[0].1.lines().zip(got[1].1.lines()).filter(|(x, y)| x != y) {
                self.say(format!("    -{x}\n    +{y}"));
            }
        }
        Ok(())
    }
}

/// The written file without the lines that did nothing: each a comment, with why.
fn rewrite(run: &Run, path: &str, set: &Set, j: &Judged, up: &[Row], flow: &[Row]) -> R<()> {
    let ups: Vec<Directive> = set.upstream();
    let flows: Vec<(usize, &Directive)> = set.flow.iter().enumerate().filter(|(_, d)| !is_log(d)).collect();
    let all: Vec<(&Directive, &Row, Option<&Vec<Directive>>)> = ups.iter().zip(up).map(|(d, r)| (d, r, None))
        .chain(j.file.iter().enumerate().map(|(k, d)| (d, &j.rows[k], j.fix.get(&k))))
        .chain(flows.iter().filter_map(|(k, d)| Some((*d, flow.get(*k)?, None)))).collect();
    let mut t: String = read(path)?.split_inclusive('\n').filter(|l| l.starts_with("# c2force directives") || l.starts_with("# budget")).collect();
    for (d, r, fix) in &all {
        match fix {
            _ if r.dead => {}
            Some(l) => t += &text_of(l),
            None => t += &format!("{d}\n"),
        }
    }
    let why = |l: &[String]| l.iter().map(|w| format!("#   {w}\n")).collect::<String>();
    for (d, r, _) in all.iter().filter(|x| x.1.dead) {
        let w = r.why();
        t += &format!("# {}: {d}\n{}", Row::status(&w), why(&w));
    }
    for (d, r, fix) in &all {
        if let Some(l) = fix {
            t += &format!("# trimmed (applied in part; the forced code holds {}): {d}\n{}", if l.is_empty() { "without it" } else { "with the part that applied" }, why(&r.blocked));
        }
    }
    t += &note_lines(&run.fin.notes);
    write(path, &t)?;
    let n = all.iter().filter(|x| x.1.dead).count();
    run.say(format!("# {path} rewritten: {n} directive(s) that did nothing left out (refused or not reached; kept as `# REFUSED:` comments with the reason){}",
        if j.fix.is_empty() { String::new() } else { format!(", {} applied in part trimmed or left out", j.fix.len()) }));
    Ok(())
}

/// The directory of a run without --keep: gone when this is dropped, at the end of the command.
pub(crate) struct Temporary;

/// Set for the runs a command starts with a --keep in its own temporary directory.
pub(crate) const IN_TEMPORARY: &str = "C2FORCE_IN_TEMPORARY";

/// `--keep` as an absolute path, or a temporary directory.
pub(crate) fn kept_or_temporary(ws: &Workspace, notes: &Notes, keep: Option<&str>) -> R<(String, Option<Temporary>)> {
    if let Some(k) = keep {
        return Ok((toolchain::run::keep_path(ws, k, notes), None));
    }
    let t = TempDir::new("c2force_").map_err(|e| format!("c2force: temporary directory: {e}"))?;
    let path = t.path.clone();
    *job::TEMPORARY.lock().unwrap() = Some(t);
    Ok((path, Some(Temporary)))
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if let Ok(mut t) = job::TEMPORARY.lock() {
            t.take();
        }
    }
}

fn go(ws: &Workspace, notes: &Notes, a: &Options, rec: &mut Record, counts: &mut (usize, usize)) -> R<i32> {
    let src = abspath(&a.src);
    let (keep, _temporary) = kept_or_temporary(ws, notes, a.keep.as_deref())?;
    let build = ws.build()?;
    let c2 = build.id.as_str().to_string();
    let mut func = a.func.clone();
    let out = Out::new(&c2);
    if let Some(va) = func.trim_start_matches('@').strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()) {
        let at = func.trim_start_matches('@');
        func = marked(&read(&src)?, va).ok_or(format!("c2force: --func {}: no `// @ {at}` marker (or a comment naming the function after the address) in {src}: give the \
function's name", a.func))?;
        out.say(format!("# --func {}: {func} (the source's marker)", a.func));
    }
    let mut job = Job::new(ws, notes, &src, &a.cl, &func, &keep)?;
    job.slim = a.slim || ws.env.some("C2FORCE_SLIM").is_some_and(|v| v != "0");
    job.jobs = a.jobs;
    job.ltcg = a.ltcg.then(|| PyLink::new(ws));
    let fin = a.finish.clone().unwrap_or_default();
    job.deadline = fin.left.or(a.budget).map(|s| Instant::now() + Duration::from_secs_f64(s.max(0.0)));
    job.skipped.lock().unwrap().extend(fin.skipped.iter().cloned());
    let given = !a.force.is_empty() || a.directives.is_some();
    let r = if a.finish.is_none() && a.asm_vs.is_some() && (!given || a.derive.is_some()) { derived(&mut job, a, rec, build.force()) } else { with_job(&mut job, a, fin, rec, build.force()) };
    *counts = (job.compiles.load(Ordering::Relaxed), job.cached.load(Ordering::Relaxed));
    if job.slim {
        job::sweep(&keep);
    }
    r
}

/// The derive, then its set forced and reported as a file's would be.
fn derived(job: &mut Job, a: &Options, rec: &mut Record, force: &Force) -> R<i32> {
    job.search.store(true, Ordering::Relaxed);
    let done = derive::pass(job, a, force, rec);
    job.search.store(false, Ordering::Relaxed);
    let (file, fin) = match done? {
        Done::Exit(code) => return Ok(code),
        Done::Set(file, fin) => (file, fin),
    };
    let b = Options { force: vec![], directives: Some(file), finish: Some(fin.clone()), stable_names: None, ..a.clone() };
    let own = rec.clone();
    let r = with_job(job, &b, fin, rec, force);
    // what the derive said of itself
    (rec.kinds_asked, rec.kinds_not_run, rec.kinds_ran, rec.pairs) = (own.kinds_asked, own.kinds_not_run, own.kinds_ran, own.pairs);
    (rec.cheap, rec.score, rec.eligibility, rec.why, rec.inline_lines) = (own.cheap, own.score, own.eligibility, own.why, own.inline_lines);
    r
}

/// The base compile again with the lines that decide the IL: what the other kinds are named on.
pub(crate) fn rebase(job: &Job, what: &str, lines: &[Directive], orig: Option<&Listing>) -> R<(Compiled, Regs)> {
    job.progress(&format!("base compile (the {what} lines forced)"));
    let c = job.compile(&format!("base-{what}"), Some(lines))?;
    match pick(job, &c, &job.func, orig)? {
        Some(f) => Ok((c, f)),
        None => stop(format!("c2force: no function matching {:?} was register-allocated with the {what} lines forced", job.func)),
    }
}

pub(crate) fn with_job(job: &mut Job, a: &Options, fin: Finish, rec: &mut Record, force: &Force) -> R<i32> {
    let c2 = job.build.id.as_str().to_string();
    let orig = a.asm_vs.as_ref().map(|p| read_s(p, false)).transpose()?;
    let bare = given(a, "f")?;
    points(&bare, force, &c2)?;
    let quiet = a.finish.is_some();             // the derive said it already
    let logged = !bare.inline.is_empty();
    job.progress(&format!("base compile (unforced, regs hooks{})", if logged { ", every inline site logged" } else { "" }));
    let every: Directive = "inlinelog *".parse().map_err(|e: directive::BadLine| e.to_string())?;
    let mut base = job.compile("base", if logged { Some(std::slice::from_ref(&every)) } else { None })?;
    let func = job.func.clone();
    let Some(mut f0) = pick(job, &base, &func, orig.as_ref())? else {
        return stop(format!("c2force: no function matching {func:?} was register-allocated"));
    };
    let fname = f0.f.name.clone();
    if fname.len() > directive::FUNC_MAX {
        return stop(format!("c2force: {fname:.120}...: a decorated name of {} characters; c2trace.dll compares at most {}", fname.len(), directive::FUNC_MAX));
    }
    if fname != func && fname != format!("_{func}") {
        job.func = fname.clone();               // every later compile and directive names this one function
    }
    let mut set = given(a, &fname)?;
    rec.func = Some(fname.clone());
    (rec.src, rec.c2, rec.asm_vs) = (Some(job.src.clone()), Some(c2.clone()), Some(a.asm_vs.clone()));
    (rec.kinds_asked, rec.kinds_ran, rec.kinds_not_run) = (Some(vec![]), Some(vec![]), Some(BTreeMap::new()));
    rec.target = Some(a.target.map(|t| t.name().to_string()));
    rec.cheap = Some(Cheap { mode: a.cheap.clone(), unit: "full" });
    rec.score = Some(ScoreMode { mode: if fin.by_regions { "regions" } else { "whole" }, asked: a.score.clone(), regions: None, structural: None, base_score: None });
    if set.inline.iter().any(is_log) && !quiet {
        sites(&job.out, &base.answers.inlinesites, &fname);
    }
    // The inline and dest lines decide the IL: the base is compiled again with them, and every other kind is named there.
    let stock = (base.asm.clone(), base.obj.clone());
    let mut inlined = base.asm.clone();         // the compile with the inline lines alone: the reviews' base
    let up_inline: Vec<Directive> = set.inline.iter().filter(|d| !is_log(d)).cloned().collect();
    if !up_inline.is_empty() {
        (base, f0) = rebase(job, "inline", &up_inline, orig.as_ref())?;
        inlined = base.asm.clone();
        if !quiet {
            let (l, s) = (job::listing(&inlined, &fname)?, job::listing(&stock.0, &fname)?);
            job.out.say(format!("# the inline lines ({}) reach every compile of this run; the other kinds are read on that compile (listing against stock c2: bdiff {}, {} -> {} instructions)",
                up_inline.len(), score::bdiff(&l, &s), s.rows.len(), l.rows.len()));
        }
    }
    rec.inline_lines = Some(up_inline.iter().map(Directive::to_string).collect());
    let l_inline = job::listing(&base.asm, &fname)?;
    if let Some(o) = &orig {
        // the original's counts beside ours: a shape no choice changes is said before the forced compile
        let e = Eligibility::of(&l_inline, o);
        if !quiet {
            job.out.say(e.line(basename(a.asm_vs.as_deref().unwrap_or(""))));
            if !e.eligible {
                job.out.say(format!("# WARNING: not eligible (the calls or conditional branches differ (calls: the original {}, ours {}; conditional branches: the original {}, ours {}): no \
register, slot, scratch or order choice adds or removes one)", e.calls[1], e.calls[0], e.jcc[1], e.jcc[0]));
            }
        }
        rec.eligibility = Some(e);
    }
    if !set.dest.is_empty() {
        let mut l = set.upstream();
        l.extend(set.flow.iter().cloned());
        (base, f0) = rebase(job, "dest", &l, orig.as_ref())?;
    }
    job.names = Names::of(Arc::new(Regs::of(f0.f.clone())))?;
    let asm0 = base.asm.clone();
    if !set.dest.is_empty() {
        crate::names::scratch(job, &fname, &mut set)?;
    }

    // names that survive an edit: `STEM#k` and renumbered `stem$N` become the elements' current names
    let mut groups = None;
    let framed = !(set.slot.is_empty() && set.sswap.is_empty() && set.colour.is_empty());
    if framed {
        let value = set.with_all(&set.value);
        if let Some(fr) = Frame::trace(job, "slots", &fname, &value)? {
            let g = fr.groups();
            let map = frames::rename(job, &g, &fname, &mut set.slot.iter_mut().chain(&mut set.sswap).chain(&mut set.colour).collect::<Vec<_>>())?;
            if let Some(to) = &a.stable_names {
                let Some(from) = &a.directives else { return stop("c2force: --stable-names OUT rewrites the --directives file: give one") };
                let (t, n) = frames::stable(&read(from)?, &g, &fname, &map);
                write(to, &t)?;
                job.out.say(format!("# --stable-names: {to} written from {from}, {n} frame element name(s) respelled"));
            }
            groups = Some((g, fr));
        } else if let Some(d) = set.sswap.first() {
            return stop(format!("c2force: {d}: the packer never ran for {fname}"));
        }
    }
    if a.stable_names.is_some() && groups.is_none() {
        job.out.say(format!("# --stable-names: nothing written: {}", if framed { format!("the packer never ran for {fname} (no frame elements)") } else { "the file has no frame line".into() }));
    }
    let on_colours = |name: &str, set: &Set| Frame::trace(job, name, &fname, &set.with_all(&[set.colour.clone(), set.value.clone()].concat()));
    for d in std::mem::take(&mut set.sswap) {
        let Directive::Sswap(s) = &d else { continue };
        // on the layout the colour lines give
        let on = if set.colour.is_empty() { groups.as_ref().map(|g| g.1.clone()) } else { on_colours("slots-sswap", &set)? };
        let Some(fr) = on else { return stop(format!("c2force: {d}: the packer never ran for {fname}")) };
        let pair = fr.trade(&s.func, &s.a, &s.b)?;
        job.out.say(format!("# sswap {} {}: {}", s.a, s.b, pair.iter().map(|p| match p { Directive::Slot(x) => format!("slot {} {}", x.var, x.at), p => p.to_string() }).collect::<Vec<_>>().join(", ")));
        set.slot.extend(pair);
    }

    let up = set.upstream();
    let flow = set.flow_real();
    if set.written().is_empty() && up.is_empty() && flow.is_empty() && !fin.judged {
        if let (Some(o), Some(p)) = (&orig, &a.asm_vs) {
            return nothing(job, a, &fin, rec, &l_inline, o, p, force);
        }
        if set.flow.is_empty() {
            if set.inline.is_empty() {
                return stop("c2force: nothing to force (give --force reg:VAR=REG / slot:VAR=OFF / order:R:A<B or --directives)");
            }
            job.progress("done");               // only inlinelog: the sites are the answer
            return Ok(0);
        }
    }
    if !set.pad.is_empty() {
        let fr = on_colours("slots-pad", &set)?;
        for p in &mut set.pad {
            p.at = fr.as_ref().ok_or(format!("the packer never ran for {fname}")).and_then(|f| f.pad(&p.line));
        }
    }
    let run = Run { job, a, fname: fname.clone(), fin };
    run.finish(&mut set, Parts { stock, inlined, base, f0, asm0, orig, groups: groups.map(|g| g.0) }, rec, force)
}

/// Nothing is forced: a match already (bdiff 0), or stuck.
#[allow(clippy::too_many_arguments)]
fn nothing(job: &Job, a: &Options, fin: &Finish, rec: &mut Record, l0: &Listing, orig: &Listing, asm_vs: &str, force: &Force) -> R<i32> {
    let s = score::score(l0, orig);
    job.out.say(format!("# against {asm_vs}: bdiff {} rdiff {}", s.bdiff, s.rdiff));
    let v = if s.bdiff == 0 { Verdict::Match } else { Verdict::NothingDerived };
    let (res, lines) = score::residual(l0, orig, force.frame.is_some());
    job.out.say(fin.nothing.as_deref().unwrap_or("# oracle: nothing derived by the kinds that ran (none): the difference is outside these choices. What differs, and the tool for each:"));
    for x in &lines {
        job.out.say(format!("#   - {x}"));
    }
    if lines.is_empty() {
        job.out.say("#   - nothing the aligned scores break down (bdiff counts relocations, call targets or a range past the function's end): check the listing's range");
    }
    let skipped = job.skipped();
    if !skipped.is_empty() {
        job.out.say(format!("#   (the --budget deadline left out: {})", skipped.join("; ")));
        if let Some(w) = &a.write {                 // an empty set, with what the budget left out
            write(w, &format!("# c2force directives (docs/c2/c2force.md) for {}, c2 {}: nothing derived\n# budget: the derive stopped at the --budget deadline ({:.0} s); not done: {}\n",
                basename(&job.src), job.build.id.as_str(), a.budget.unwrap_or(0.0), skipped.join("; ")))?;
            job.out.say(format!("# directives written to {w} (none)"));
        }
    }
    (rec.verdict, rec.bdiff, rec.rdiff, rec.lines, rec.file) = (Some(v), Some(s.bdiff), Some(s.rdiff), Some(0), Some(a.write.clone().filter(|_| !skipped.is_empty())));
    (rec.unforced, rec.n_stock, rec.n_forced, rec.residual, rec.skipped) = (Some(s), Some(l0.rows.len()), Some(None), Some(res), Some(skipped));
    job.progress("done");
    job.out.say(NOTE);
    Ok(v.exit())
}

/// The compiles a run starts from.
struct Parts {
    /// stock c2's listing and object
    stock: (String, String),
    inlined: String,
    base: Compiled,
    f0: Regs,
    asm0: String,
    orig: Option<Listing>,
    groups: Option<frames::Groups>,
}

impl Run<'_, '_> {
    fn finish(&self, set: &mut Set, p: Parts, rec: &mut Record, force: &Force) -> R<i32> {
        let (job, a, fname) = (self.job, self.a, self.fname.as_str());
        let c2 = job.build.id.as_str();
        let up = set.upstream();
        let flow = set.flow_real();
        let used = set.compiled();
        let head = |min: Option<&str>| format!("# c2force directives (docs/c2/c2force.md) for {}, c2 {c2}{}: an oracle's input; a build forced with them is never a match\n",
            basename(&job.src), min.map_or(String::new(), |o| format!(", minimized (each one needed for bdiff 0 against {o})")));
        let budget = |what: &str| if job.skipped().is_empty() { String::new() } else {
            format!("# budget: the {what} stopped at the --budget deadline ({:.0} s); not done: {}\n", self.budget(), job.skipped().join("; "))
        };
        if let Some(w) = &a.write {
            write(w, &[head(None), budget("derive"), text_of(&up), text_of(&set.written()), text_of(&flow), note_lines(&self.fin.notes)].concat())?;
            self.say(format!("# directives written to {w}"));
        }
        job.progress("forced compile");
        if !self.fin.crashes.is_empty() {
            self.say(format!("# {} trial(s) crashed c2 and were scored as failed (their directive files above; --json trial_crashes)", self.fin.crashes.len()));
            rec.trial_crashes = Some(self.fin.crashes.clone());
        }
        let c1 = job.compile("forced", Some(&set.with_all(&used)))?;
        set_up(&c1.log, set)?;
        let f1 = pick(job, &c1, &job.func, None)?;
        self.say(format!("{fname}  c2 {c2}  {} directive(s)", used.len() + up.len() + flow.len()));

        let (l0u, l1) = (job::listing(&p.asm0, fname)?, job::listing(&c1.asm, fname)?);
        let ebp = ebp_note(&l0u, p.orig.as_ref());
        let mut rp = Report { job, fname, ans: &c1.answers, base: &p.f0, forced: f1.as_ref(), counts: Default::default() };
        let unspilled: Vec<String> = set.value.iter().filter_map(|d| match d { Directive::Unspill(x) => Some(x.var.to_string()), _ => None }).collect();
        let rows = rp.chosen(&used, &set.pad, p.groups.is_some(), &unspilled, &ebp, &self.fin.dags)?;
        let padded = used.iter().zip(&rows).any(|(d, r)| matches!(d, Directive::Pad(_)) && !r.dead);
        let fl_rows = if flow.is_empty() { vec![Row::default(); set.flow.len()] } else { rp.flows(&set.flow)? };
        let inl: Vec<Directive> = up.iter().filter(|d| matches!(d, Directive::Inline(_))).cloned().collect();
        let mut dest_rows = rp.dests(&set.dest)?;
        let mut up_rows = if inl.is_empty() { vec![] } else {
            let calls = |func: &str| -> Vec<String> {
                let rows = job::listing(&c1.asm, func).map(|l| l.rows).unwrap_or_default();     // (no such function in the listing: no call)
                rows.iter().filter(|r| r.0 == "call").filter_map(|r| r.1.split_whitespace().last().map(String::from)).collect()
            };
            rp.inlines(&inl, calls)?
        };
        up_rows.append(&mut dest_rows);
        for l in c1.log.lines().filter(|l| l.starts_with("# c2force ") && l.contains(" renumbered ")) {
            let w: Vec<&str> = l.split_whitespace().collect();
            if let [_, _, _, "renumbered", _, from, "->", to, ..] = w[..] {
                self.say(format!("# renumbered {from} -> {to} (an edit before the function shifted its scope number; the one element with its stem; update the file)"));
            }
        }
        let mut n: Vec<_> = rp.counts.iter().collect();
        n.sort();
        self.say(format!("# {}", n.iter().map(|(k, n)| format!("{n} {k}")).collect::<Vec<_>>().join(", ")));

        let mut j = Judged { file: set.written(), used, rows, fix: BTreeMap::new() };
        let mut checked = false;
        if a.write.is_some() {
            if j.rows.iter().any(|r| r.partly.is_some() && !r.dead) {
                if job.out_of_time() {
                    job.skip("trimming the lines applied in part (kept as they are)");
                } else {
                    job.progress("trim the lines applied in part");
                    checked = self.trim(set, &mut j, &l1)?;
                }
            }
            if (j.dead() > 0 || !j.fix.is_empty()) && !checked {
                // the kept set must give the forced code, so that a replay of the file reproduces it
                if job.out_of_time() {
                    job.skip("re-verifying the set without the refused lines");
                } else {
                    job.progress("verify the written set");
                    let v = job::listing(&job.compile("verify", Some(&set.with_all(&j.kept(&j.used))))?.asm, fname)?;
                    if score::same_code(&v, &l1) {
                        self.say(format!("# the written set (without the {} line(s) that did nothing) gives the forced code: re-verified (one compile)", j.dead() + j.fix.len()));
                    } else {
                        self.say(format!("# WARNING: without the refused / unreached lines the forced code differs (bdiff {} against the forced compile): they are kept in {} (a replay reports them \
refused)", score::bdiff(&v, &l1), a.write.as_deref().unwrap_or("")));
                        j.rows.iter_mut().for_each(|r| r.dead = false);
                        j.fix.clear();
                    }
                }
            }
        }
        let kept = j.kept(&j.used);
        let changed = j.dead() > 0 || !j.fix.is_empty() || up_rows.iter().chain(&fl_rows).any(|r| r.dead);
        if let (Some(w), true) = (&a.write, changed) {
            rewrite(self, w, set, &j, &up_rows, &fl_rows)?;
        }
        if !(set.slot.is_empty() && set.colour.is_empty() && set.pad.is_empty()) {
            let (x, y) = (offsets(&read(&p.asm0)?, fname), offsets(&read(&c1.asm)?, fname));
            let m: Vec<String> = x.iter().filter_map(|(n, o)| y.get(n).filter(|q| *q != o).map(|q| format!("{n} {o}->{q}"))).collect();
            self.say(format!("# slots that moved (listing, unforced -> forced): {}", if m.is_empty() { "none".into() } else { m.join(" ") }));
        }
        if let (Some(f1), false) = (&f1, set.reg.is_empty()) {
            self.moved(&p.f0, f1);
        }

        // "unforced" is stock c2: the inline and dest lines are forced choices too
        let l0 = if up.is_empty() { l0u } else { job::listing(&p.stock.0, fname)? };
        self.say(format!("# forced listing against the unforced one: bdiff {} ({} -> {} instructions)", score::bdiff(&l1, &l0), l0.rows.len(), l1.rows.len()));
        if let Some(e) = &rec.eligibility {
            self.say(format!("# instructions (pads and EH funclets not counted): the original {}, ours {} unforced, {} forced", e.n_orig, e.n_ours, score::shape(&l1)[0]));
        }
        let orig = p.orig.as_ref();
        let sc = orig.map(|o| (score::score(&l0, o), score::score(&l1, o)));
        let mut res = None;
        if let (Some(o), Some((s0, s1)), Some(name)) = (orig, sc, &a.asm_vs) {
            self.say(format!("# against {name}: unforced bdiff {} rdiff {}; forced bdiff {} rdiff {}", s0.bdiff, s0.rdiff, s1.bdiff, s1.rdiff));
            res = Some(score::residual(&l1, o, force.frame.is_some()));
            self.result(set, &j, &up_rows, &fl_rows, padded, s1, &l1, o, res.as_ref().map_or(&[], |r| &r.1), &p.f0, &kept, &head, &budget)?;
        }
        let b1 = sc.map(|s| s.1.bdiff);
        let after = after::After { run: job, a, fin: &self.fin, fname };
        let regions = match (b1, &a.asm_vs) {
            (Some(b), Some(_)) if b != 0 && !padded && self.fin.deriving => after.regions(&if up.is_empty() { p.asm0.clone() } else { p.stock.0.clone() }, &c1.asm)?,
            _ => None,
        };
        if let Some(d) = &a.run {
            self.check(d, [if up.is_empty() { &p.base.obj } else { &p.stock.1 }, &c1.obj])?;
        }
        if !job.skipped().is_empty() {
            self.say(format!("# budget: stopped at the --budget deadline ({:.0} s); not done: {}", self.budget(), job.skipped().join("; ")));
            if let Some(w) = a.write.as_ref().filter(|w| std::path::Path::new(w).exists()) {
                let t = read(w)?;
                let mut l: Vec<&str> = t.split_inclusive('\n').filter(|l| !l.starts_with("# budget:")).collect();
                let b = budget("run");
                l.insert(1.min(l.len()), &b);
                write(w, &l.concat())?;
            }
        }
        let mut verdict = b1.map(|b| if b == 0 { Verdict::Match } else { Verdict::Stuck });
        if padded {
            verdict = Some(Verdict::Pad);
        }
        let l_inl = if up.is_empty() { None } else { Some(job::listing(&p.inlined, fname)?) };
        let codes = review::Codes { forced: review::rows(&l1), orig: orig.and_then(review::rows), unforced: review::rows(l_inl.as_ref().unwrap_or(&l0)) };
        let all = set.with_all(&[]);
        let text: Vec<String> = kept.iter().map(Directive::to_string).collect();
        let rr = review::returns(job, fname, &codes, &text, &all)?;
        let cr = review::calls(job, fname, &codes, &text, &all)?;
        if (!rr.review.is_empty() || !cr.review.is_empty()) && verdict == Some(Verdict::Match) {
            self.say(format!("# not an equivalent: the bytes match, but {} (the REVIEW line above); verdict REVIEW", review::what(&rr, &cr)));
            verdict = Some(Verdict::Review);
        }
        let wd = a.write.as_ref().filter(|w| std::path::Path::new(w).exists());
        if let Some(w) = wd {
            let mut t: String = read(w)?.split_inclusive('\n').filter(|l| !l.starts_with("# REVIEW")).collect();
            for x in rr.review.iter().chain(&cr.review) {
                t += &format!("# REVIEW (not an equivalent: verdict REVIEW at bdiff 0): {x}\n");
            }
            write(w, &t)?;
        }
        (rec.return_review, rec.call_review) = (Some(rr), Some(cr));
        if a.target.is_some() {
            let bad = self.target(wd.map(String::as_str), &[text.join("\n"), flow.iter().map(Directive::to_string).collect::<Vec<_>>().join("\n")].join("\n"))?;
            if !bad.is_empty() && !padded {
                verdict = Some(Verdict::Target);        // a file its replay misreads is no result, a match or not
            }
            rec.target_problems = Some(bad);
        }
        let n = match wd {
            Some(w) => read(w)?.lines().filter_map(directive::text).count(),
            None => kept.len() + flow.len() + up.len(),
        };
        (rec.file, rec.lines) = (Some(wd.cloned()), Some(n));
        (rec.n_stock, rec.n_forced) = (Some(l0.rows.len()), Some(Some(l1.rows.len())));
        let mut left = String::new();
        if let (Some((s0, s1)), Some((r, _))) = (sc, res) {
            (rec.bdiff, rec.rdiff, rec.unforced) = (Some(s1.bdiff), Some(s1.rdiff), Some(Score { ..s0 }));
            if verdict == Some(Verdict::Stuck) {
                if self.fin.deriving {
                    after.stuck(&r.classes, regions.as_ref(), rec)?;
                }
                let what = if r.classes.is_empty() { r.class.clone().unwrap_or("None".into()) } else { r.classes.join(", ") };
                left = format!(": bdiff {}, left: {what}{}", s1.bdiff, regions.as_ref().map_or(String::new(), Regions::text));
            }
            rec.residual = Some(r);
        }
        rec.skipped = Some(job.skipped());
        rec.regions = regions.map(|r| r.json);
        if let Some(v) = verdict {
            verdict_line(&job.out, v, &left);
        }
        rec.verdict = Some(verdict.unwrap_or(Verdict::Done));
        job.progress("done");
        if a.keep.is_some() && job.ws.env.some(IN_TEMPORARY).is_none() {
            self.say(format!("# kept {} (base/, forced/: logs, listings, objects; forced/c2force.txt: the directives)", job.keep));
        }
        self.say(NOTE);
        if padded {
            self.say(format!("# {PADNOTE}"));
        }
        if let (Some(w), Some(g)) = (wd, &p.groups) {
            let (t, n) = frames::stable(&read(w)?, g, fname, &BTreeMap::new());
            if n > 0 {
                write(w, &t)?;
                self.say(format!("# {w}: {n} frame element name(s) written as STEM#k (the k-th element of that stem by scope number: the spelling an edit before the function does not break)"));
            }
        }
        // a replay leaves the byte verdict to its caller, whose own rule can pass a row that is STUCK here
        Ok(match verdict {
            Some(Verdict::Stuck) if !self.fin.deriving => 0,
            v => v.map_or(0, Verdict::exit),
        })
    }

    fn moved(&self, f0: &Regs, f1: &Regs) {
        let mut was: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let out = |r: &trace::regs::Row| r.out.as_ref().map_or("None".to_string(), |o| o.to_string());
        for r in &f0.f.rows {
            was.entry(&r.name).or_default().push(out(r));
        }
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        let mut m = vec![];
        for r in &f1.f.rows {
            let k = seen.entry(&r.name).or_default();
            let old = was.get(r.name.as_str()).and_then(|v| v.get(*k)).map_or("None", String::as_str);
            *k += 1;
            if old != out(r) {
                m.push(format!("{} {old}->{}", r.name, out(r)));
            }
        }
        self.say(format!("# registers that moved (regs, unforced -> forced): {}", if m.is_empty() { "none".into() } else { m.join(" ") }));
    }

    /// What the comparison with the original says, and --minimize.
    #[allow(clippy::too_many_arguments)]
    fn result(&self, set: &Set, j: &Judged, up_rows: &[Row], fl_rows: &[Row], padded: bool, s1: Score, l1: &Listing, orig: &Listing, rest: &[String], f0: &Regs, kept: &[Directive],
              head: &dyn Fn(Option<&str>) -> String, budget: &dyn Fn(&str) -> String) -> R<()> {
        let _ = f0;
        let asm_vs = self.a.asm_vs.as_deref().unwrap_or("");
        let kinds: HashSet<&str> = set.with_all(&set.written()).iter().filter(|d| !is_log(d)).map(Directive::kind).collect();
        let has = |k: &[&str]| k.iter().any(|x| kinds.contains(x));
        let what = [("inline decisions", has(&["inline"])), ("two-address destinations", has(&["dest"])), ("cross-block placements", set.flow.iter().any(|d| matches!(d, Directive::Flow(_)))),
            ("frame alignments", has(&["frame"])), ("operand sorts", has(&["swap"])), ("x87 stack choices", has(&["fpreg"])), ("spills", has(&["spill", "unspill"])), ("priorities", has(&["prio"])),
            ("Riscify registers", has(&["riscify"])), ("registers", has(&["reg"])), ("slots", has(&["slot"])), ("colours", has(&["corder", "cwidth", "csplit", "cjoin"])),
            ("scratch picks", has(&["scratch"])), ("orders", has(&["order", "hold"]))].iter().filter(|x| x.1).map(|x| x.0).collect::<Vec<_>>().join(" and ");
        if padded {
            self.say(format!("# {PADNOTE} Forced bdiff {} against {} with the hole ({}).", s1.bdiff, basename(asm_vs),
                if s1.bdiff == 0 { "the hole reading fits: every byte the original's" } else { "still differs" }));
            if s1.bdiff != 0 {
                self.differences(l1, orig);
            }
            return Ok(());
        }
        if s1.bdiff == 0 {
            self.say(format!("# oracle: with these {what} forced the code is the original's (bdiff 0): these choices are the only difference. Next: find the source edit that makes stock c2 choose \
them (rasim need/want, slotwant)."));
            if set.flow.iter().any(|d| matches!(d, Directive::Flow(_))) {
                self.say("# the cross-block placements: `c2trace.py merges` says why each tail / head pair merged or not (a register, a call target, the size rule), docs/c2/il_fg.md sections 7-8 the rules");
            }
            if let (true, Some(w)) = (self.a.minimize, &self.a.write) {
                let short = self.minimize(set, kept, orig)?;
                let alive = |l: &[Directive], r: &[Row]| l.iter().enumerate().filter(|(k, d)| !is_log(d) && !r.get(*k).is_some_and(|r| r.dead)).map(|x| format!("{}\n", x.1)).collect::<String>();
                let t = [head(Some(basename(asm_vs))), budget("run"), alive(&set.upstream(), up_rows), short.iter().map(|x| format!("{x}\n")).collect(), alive(&set.flow, fl_rows),
                    note_lines(&self.fin.notes)].concat();
                write(w, &t)?;
                self.say(format!("# minimized: {} -> {} directive(s), written to {w}", kept.len(), short.len()));
            }
            let _ = j;
            return Ok(());
        }
        let (pads, other) = score::pads(l1, orig);
        for (off, x, y) in &pads {
            self.say(format!("# pad/alignment difference at +0x{off:x}: ours {}, the original {}", if *x > 0 { format!("{x} byte(s) of padding") } else { "no pad".into() },
                if *y > 0 { format!("{y} byte(s)") } else { "none".into() }));
        }
        if !pads.is_empty() {
            self.say(format!("# why (the head's offset or its loop-head flag): c2trace.py loopheads {} --func {} --orig {asm_vs} (C2FORCE=<directives> for the forced build; --search for loop \
spellings)", self.job.src, self.job.func));
            if other == 0 {
                self.say(format!("# oracle: the forced code is the original's but for the padding above (bdiff {} counts it and the offsets it moves): an alignment difference (a loop or label \
alignment; docs/c2/layout.md), not one of these choices", s1.bdiff));
            }
        }
        self.say(format!("# oracle: still {} from the original with the {what} forced: there is a difference besides these choices (or a choice not forced / refused). What kind, and the tool for \
each:", s1.bdiff));
        rest.iter().for_each(|x| self.say(format!("#   - {x}")));
        if !self.job.skipped().is_empty() {
            self.say(format!("#   (the --budget deadline left out: {}; a run without --budget may derive more)", self.job.skipped().join("; ")));
        }
        self.differences(l1, orig);
        Ok(())
    }

    /// The file as the target's replay reads it: long comment lines wrapped, then its limits checked.
    fn target(&self, file: Option<&str>, lines: &str) -> R<Vec<String>> {
        use serde_json::json;
        let width = Target::LINE_BYTES;
        let mut t = lines.to_string();
        if let Some(w) = file {
            let was = read(w)?;
            t = c2force::text::answer(&json!({"op": "wrap_comments", "text": was, "width": width}))?.as_str().unwrap_or("").to_string();
            if t != was {
                write(w, &t)?;
            }
        }
        let name = Target::Upstream4.name();
        let v = c2force::text::answer(&json!({"op": "target_problems", "text": t, "target": name, "kinds": Target::KINDS, "lines": Target::LINES, "line_bytes": width, "func": Target::FUNC}))?;
        let bad: Vec<String> = v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
        bad.iter().for_each(|x| self.say(format!("# TARGET {name}: {x}")));
        self.say(format!("# --target {name}: {}", if bad.is_empty() {
            format!("the {} holds only what its replay reads, within its limits", if file.is_some() { "file" } else { "directive set" })
        } else { format!("{} problem(s) above", bad.len()) }));
        Ok(bad)
    }
}

/// Of a `reg VAR ebp` line that is refused `reserved` or not reached.
fn ebp_note(ours: &Listing, orig: Option<&Listing>) -> String {
    let theirs = orig.map(score::ebp_frame);
    if score::ebp_frame(ours) {
        return format!("      (ebp is this function's frame pointer in our compile (`mov ebp, esp`): _regAvail has no ebp, so no web gets it{}; {FRAME_WHY})", match theirs {
            Some(false) => "; the original's is an ESP frame, so the frame kind differs",
            Some(true) => "; the original's ebp is its frame pointer too, so the value it wants is elsewhere: this line's votes paired an ebp-relative address",
            None => "",
        });
    }
    if theirs == Some(true) {
        return format!("      (the original uses ebp as its frame pointer, ours does not: a frame difference, not a register choice; {FRAME_WHY})");
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_may_stand_for_a_chain() {
        let of = |d: &str, p: Partly| -> Vec<String> { shorter(&d.parse().unwrap(), &p).iter().map(|l| text_of(l).trim_end().replace('\n', "; ")).collect() };
        let bad = |b: &[(i64, i64)], issued: &[i64], forced| Partly { bad: b.to_vec(), issued: issued.to_vec(), forced };
        // the runs that hold, without a pair's first node, without its second, as issued; nothing when no pick was forced
        assert_eq!(of("order f 0 4 < 6 < 2", bad(&[(6, 2)], &[], 1)), ["order f 0 4 < 6", "order f 0 4 < 2"]);
        assert_eq!(of("hold f 3 1 < 2 < 3 < 4", bad(&[(2, 3)], &[1, 3, 2, 4, 9], 0)),
            ["", "hold f 3 1 < 2; hold f 3 3 < 4", "hold f 3 1 < 3 < 4", "hold f 3 1 < 2 < 4", "hold f 3 1 < 3 < 2 < 4"]);
        assert_eq!(of("spill f x", bad(&[], &[], 0)), [""]);
    }
}
