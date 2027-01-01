//! One function's traced compiles: a set of directives in, the listing, object and c2's answers out.

use c2force::directive::{Directive, FpregLine, PrioLine, PrioMode, Web};
use c2force::log::{self, Answers};
use neartriage::listing::{listing_instrs, Listing};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use toolchain::builds::Build;
use toolchain::paths::{abspath, basename, join, TempDir};
use toolchain::config::FuncFilter;
use toolchain::force::ForceSource;
use toolchain::run::{Runners, LOGCAP_STATUS, TraceOutput, TraceRequest, Tracer};
use toolchain::workspace::{Env, Workspace};
use toolchain::{Error, Notes};
use trace::regs::{self, Func};
use trace::regs_hooks::{self, HookLists, Layout};

/// Why a run ends before its verdict.
#[derive(Debug)]
pub enum Stop {
    /// exit status 1, with this message
    Error(String),
    /// a compile failed (exit status 2): said already
    CompileFailed(String),
    /// the disk guard stopped a compile (exit status 28): said already
    DiskFull(String),
}

impl From<String> for Stop {
    fn from(e: String) -> Stop {
        Stop::Error(e)
    }
}
impl From<Error> for Stop {
    fn from(e: Error) -> Stop {
        match e {
            Error::DiskFull(s) => Stop::DiskFull(s),
            e => Stop::Error(e.to_string()),
        }
    }
}
impl Stop {
    pub fn text(self) -> String {
        match self {
            Stop::Error(e) | Stop::CompileFailed(e) | Stop::DiskFull(e) => e,
        }
    }
}
pub type R<T> = Result<T, Stop>;

/// The command's temporary directory (run.rs `Temporary`): also removed where `Out::say` ends the process.
pub(crate) static TEMPORARY: Mutex<Option<TempDir>> = Mutex::new(None);

pub fn stop<T>(why: impl Into<String>) -> R<T> {
    Err(Stop::Error(why.into()))
}

/// stdout, line by line. A quoted command names the compiler build (another build's answer is plausible and wrong).
pub struct Out {
    build: String,
}

impl Out {
    pub fn new(build: &str) -> Out {
        Out { build: build.into() }
    }
    pub fn say(&self, s: impl AsRef<str>) {
        use std::io::Write;
        let s = s.as_ref();
        let shown = if s.contains('`') { self.named(s) } else { s.to_string() };
        let mut o = std::io::stdout().lock();
        if writeln!(o, "{shown}").and_then(|_| o.flush()).is_err() {
            drop(TEMPORARY.lock().map(|mut t| t.take()));
            std::process::exit(141);        // the reader went away
        }
    }
    fn named(&self, s: &str) -> String {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = RE.get_or_init(|| regex::Regex::new(r"`((?:c2trace|schedwant|icount|realize|slotwant|framefields|c2force|opsites|tsweep|regmap)(?:\.py)?) ").unwrap());
        re.replace_all(s, |c: &regex::Captures| {
            let end = c.get(0).unwrap().end();
            if s[end..].starts_with("--c2 ") { c[0].to_string() } else { format!("`{} --c2 {} ", &c[1], self.build) }
        }).into_owned()
    }
}

/// The regs report of one compile, with what the directives' ordinals are read from.
pub struct Regs {
    pub f: Func,
    /// the part of it c2force::regs reads
    json: Value,
}

impl Regs {
    pub fn of(f: Func) -> Regs {
        let num = |n: &trace::events::Num| serde_json::to_value(n).unwrap_or(Value::Null);
        let rows: Vec<Value> = f.rows.iter().map(|r| {
            json!({"name": r.name, "gr": r.gr.0, "id": num(&r.num), "npass": r.npass, "cls": r.cls.map(|c| c.0), "out": r.out.as_ref().map(|o| o.to_string()),
                "pop": r.pop, "prio": num(&r.prio), "imm": r.imm, "ben": num(&r.ben),
                "choice": {"nbrs": r.choice.iter().flat_map(|c| &c.nbrs).map(|n| json!({"gr": n.gr.0})).collect::<Vec<_>>()}})
        }).collect();
        let dec: Vec<Value> = f.decisions.iter().flatten().filter_map(|d| match &d.what {
            regs::What::Looked { gr, num: n, name, .. } => Some(json!({"t": "so", "name": name, "npass": d.npass, "gr": gr.0, "num": num(n)})),
            _ => None,
        }).collect();
        let fp = f.fp.as_ref().map(|fp| json!({"ev": fp.events.iter().map(|e| {
            json!({"t": e.tag(), "name": e.web().and_then(|w| w.1), "gr": e.web().map(|w| format!("{:x}", w.0 .0))})
        }).collect::<Vec<_>>()}));
        let immof: Vec<Value> = f.passes.iter().flat_map(|(n, p)| p.imm.iter().map(move |(g, i)| json!([n, g.0, i]))).collect();
        let json = json!({"name": f.name, "rows": rows, "dec": dec, "fp": fp, "immof": immof, "_fields": f.fields});
        Regs { f, json }
    }
    /// One question to c2force::regs.
    pub fn ask(&self, op: &str, mut q: Value) -> R<Value> {
        q["op"] = json!(op);
        q["fn"] = self.json.clone();
        Ok(c2force::regs::answer(&q)?)
    }
    /// The rows of a name's coloured webs, in pop order.
    pub fn colourings(&self, name: &str) -> R<Vec<usize>> {
        Ok(indexes(&self.ask("colourings", json!({"name": name}))?))
    }
    /// .. and of every web of a name (`VAR#k`: one).
    pub fn prio_rows(&self, var: &str) -> R<Vec<usize>> {
        Ok(indexes(&self.ask("prio_rows", json!({"var": var}))?))
    }
    /// The webs a line has to name to move `name` off the register `from`, and why none, or that it is a guess.
    pub fn targets(&self, name: &str, from: &str) -> R<(Vec<Web>, String)> {
        let v = self.ask("reg_targets", json!({"name": name, "fr": from}))?;
        let webs = v[0].as_array().into_iter().flatten().filter_map(Value::as_str).map(|x| x.parse().map_err(Stop::from)).collect::<R<_>>()?;
        Ok((webs, v[1].as_str().unwrap_or("").into()))
    }
    fn say(&self, op: &str, q: Value) -> R<String> {
        Ok(self.ask(op, q)?.as_str().unwrap_or("").into())
    }
    pub fn mixed_note(&self, name: &str, note: &str, searched: bool) -> R<String> {
        self.say("mixed_note", json!({"name": name, "note": note, "searched": searched}))
    }
    /// Why the report has no web of a name.
    pub fn not_reached(&self, var: &str, layout: &Layout) -> R<String> {
        let missing: Vec<(String, String, String)> = trace::regs_missing::missing(&self.f, layout).unwrap_or_default().into_iter().map(|m| (m.name, m.kind, m.reason)).collect();
        self.say("not_reached", json!({"var": var, "missing": missing}))
    }
    /// Who has the register a line was refused.
    pub fn holder(&self, e: &log::RegEvent) -> R<String> {
        self.say("holder", json!({"e": {"gr": e.gr, "had": e.had, "want": e.want, "var": e.var}}))
    }
    /// `prio` lines that may explain register lines: (the line's place in `regs`, the prio line).
    pub fn prio_candidates(&self, regs: &[Directive]) -> R<Vec<(usize, Directive)>> {
        let q: Vec<Value> = regs.iter().map(|d| match d { Directive::Reg(r) => json!([r.func, r.var.to_string(), r.reg.to_string()]), _ => json!(["", "", ""]) }).collect();
        let v = self.ask("prio_candidates", json!({"regs": q}))?;
        v.as_array().into_iter().flatten().map(|x| {
            Ok((x[0].as_u64().unwrap_or(0) as usize, x[1].as_str().unwrap_or("").parse().map_err(|e: c2force::directive::BadLine| Stop::Error(e.to_string()))?))
        }).collect()
    }
    /// A line per x87 value: on the stack where c2 left it off, in memory where c2 kept it.
    pub fn fp_candidates(&self, func: &str) -> R<Vec<FpregLine>> {
        let v = self.ask("fp_candidates", json!({}))?;
        v.as_array().into_iter().flatten().map(|x| Ok(FpregLine { func: func.into(), var: x[0].as_str().unwrap_or("").parse()?, stack: x[1] == "st" })).collect()
    }
    pub fn json(&self) -> &Value {
        &self.json
    }
}

fn indexes(v: &Value) -> Vec<usize> {
    v.as_array().into_iter().flatten().filter_map(Value::as_u64).map(|x| x as usize).collect()
}

/// The values a temp takes its register from, up to the first with a web (in `colour`); empty: none has.
pub fn inherits(final_il: &[String], var: &str, colour: &std::collections::BTreeSet<String>) -> R<Vec<String>> {
    let v = c2force::regs::answer(&json!({"op": "inherits", "final": final_il, "var": var, "colour": colour, "depth": 6}))?;
    Ok(v.as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect())
}

type Ordinals = HashMap<(String, i64), i64>;

/// The DLL counts a `VAR#k` of a spill, fpreg or prio line by its own events; a file counts the rows of the regs report.
/// Both are of the unforced compile.
#[derive(Default)]
pub struct Names {
    pub fpreg: Ordinals,
    pub spill: Ordinals,
    pub prio: Ordinals,
    /// how many webs of a name SpillObvious looked at
    pub seen: HashMap<String, i64>,
    pub base: Option<Arc<Regs>>,
}

/// A number no web has.
const NOWHERE: u32 = 9999;

impl Names {
    pub fn of(base: Arc<Regs>) -> R<Names> {
        let table = |v: &Value| -> Ordinals {
            v["k"].as_array().into_iter().flatten().map(|x| ((x[0].as_str().unwrap_or("").into(), x[1].as_i64().unwrap_or(0)), x[2].as_i64().unwrap_or(0))).collect()
        };
        let spill = base.ask("spill_ordinals", json!({"classes": [0, null]}))?;
        let mut classes: Vec<Option<i64>> = base.f.rows.iter().map(|r| r.cls.map(|c| c.0)).collect();
        classes.sort();
        classes.dedup();
        classes.retain(|c| !(*c == Some(1) && base.f.fp.is_some()));
        let prio = base.ask("spill_ordinals", json!({"classes": classes}))?;
        let seen = spill["seen"].as_array().into_iter().flatten().filter_map(|x| Some((x[0].as_str()?.to_string(), x[1].as_i64()?))).collect();
        Ok(Names { fpreg: table(&base.ask("fp_ordinals", json!({}))?), spill: table(&spill), prio: table(&prio), seen, base: Some(base) })
    }
    /// An unnamed field's row name of `t+4`; else the name itself.
    fn field(&self, name: &str) -> String {
        self.base.iter().flat_map(|b| &b.f.fields).find(|x| x.1 == name).map_or(name.to_string(), |x| x.0.clone())
    }
    pub fn fpreg_of(&self, name: &str, k: u32) -> Option<i64> {
        self.fpreg.get(&(self.field(name), k as i64)).copied()
    }
    /// The line as the DLL gets it.
    pub fn dll(&self, d: &Directive) -> R<String> {
        let nth = |t: &Ordinals, name: &str, k: u32| t.get(&(name.to_string(), k as i64)).map_or(NOWHERE, |j| *j as u32);
        let mut d = d.clone();
        match &mut d {
            Directive::Spill(c2force::directive::SpillLine { var, .. }) | Directive::Unspill(c2force::directive::UnspillLine { var, .. }) => {
                if let Some(k) = var.nth {
                    var.nth = Some(nth(&self.spill, &var.name, k));
                }
            }
            Directive::Fpreg(FpregLine { var, .. }) => {
                if let Some(k) = var.nth {
                    var.nth = Some(self.fpreg_of(&var.name, k).map_or(NOWHERE, |j| j as u32));
                }
            }
            Directive::Prio(PrioLine { func, var, mode }) => {
                let val = match &self.base {
                    Some(b) => b.ask("prio_resolve", json!({"var": var.to_string(), "mode": mode.to_string()}))?[0].clone(),
                    None => Value::Null,
                };
                let val = match &val {
                    Value::Null => return Ok(format!("prio {} {}#99999 same", func, var.name)),
                    Value::String(s) => s.clone(),
                    v => v.to_string(),
                };
                if matches!(mode, PrioMode::Before(_) | PrioMode::After(_)) && var.nth.is_none() && val != "same" {
                    var.nth = Some(1);      // the number is the first pop's: only that web gets it
                }
                if let Some(k) = var.nth {
                    var.nth = Some(nth(&self.prio, &var.name, k));
                }
                return Ok(format!("prio {} {} {}", func, var, val));
            }
            _ => {}
        }
        Ok(d.to_string())
    }
}

/// What one compile gave.
pub struct Compiled {
    pub log: String,
    pub asm: String,
    pub obj: String,
    pub answers: Answers,
    /// a directive's place in the given list -> the DLL's number for it
    pub number: Vec<usize>,
}

pub struct Job<'a> {
    pub ws: &'a Workspace,
    pub notes: &'a Notes,
    pub build: Arc<Build>,
    /// c2core's view of the same build
    pub table: c2core::Build,
    pub hooks: HookLists,
    pub layout: Layout,
    pub out: Out,
    pub src: String,
    pub cl: Vec<String>,
    pub func: String,
    pub keep: String,
    pub slim: bool,
    pub jobs: usize,
    pub deadline: Option<Instant>,
    pub start: Instant,
    pub compiles: AtomicUsize,
    pub cached: AtomicUsize,
    /// trials: a compile that crashes c2 is a failed trial, not the end
    pub search: AtomicBool,
    pub crashes: Mutex<Vec<String>>,
    pub skipped: Mutex<Vec<String>>,
    pub names: Names,
    pub ltcg: Option<PyLink>,
}

/// The kinds the DLL numbers after the others: what decides the IL (inline, dest), the cross-block kinds, the lists.
fn more(d: &Directive) -> bool {
    matches!(d, Directive::Inline(_) | Directive::Dest(_) | Directive::Flow(_) | Directive::Frame(_) | Directive::List(_))
}

impl<'a> Job<'a> {
    pub fn new(ws: &'a Workspace, notes: &'a Notes, src: &str, cl: &[String], func: &str, keep: &str) -> R<Job<'a>> {
        let build = ws.build()?;
        let table = trace::api::build_at(&ws.root, build.id.as_str())?;
        let (hooks, layout) = regs_hooks::of(&table)?;
        Ok(Job { ws, notes, table, hooks, layout, out: Out::new(build.id.as_str()), build, src: abspath(src), cl: cl.to_vec(), func: func.into(),
            keep: keep.into(), slim: false, jobs: 2, deadline: None, start: Instant::now(), compiles: AtomicUsize::new(0), cached: AtomicUsize::new(0),
            search: AtomicBool::new(false), crashes: Mutex::default(), skipped: Mutex::default(), names: Names::default(), ltcg: None })
    }
    /// The build's register names, by c2's number.
    pub fn reg_names(&self) -> std::collections::BTreeMap<String, String> {
        self.layout.reg_names().into_iter().map(|(k, n)| (k.to_string(), n.to_string())).collect()
    }
    /// The names of the build's opcodes (none in its table: the report has their numbers).
    pub fn opnames(&self) -> std::collections::BTreeMap<u32, String> {
        let t = self.table.get("opnames").and_then(Value::as_object);
        t.into_iter().flatten().filter_map(|(k, v)| Some((u32::from_str_radix(k, 16).ok()?, v.as_str()?.to_string()))).collect()
    }
    pub fn progress(&self, what: &str) {
        self.flush();
        eprintln!("c2force: [{:.1} s] {} ({} compile(s), {} cached)", self.start.elapsed().as_secs_f64(), what, self.compiles.load(Ordering::Relaxed),
            self.cached.load(Ordering::Relaxed));
    }
    /// What the toolchain had to say.
    pub fn flush(&self) {
        self.notes.print();
    }
    pub fn out_of_time(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
    pub fn skip(&self, what: &str) {
        self.skipped.lock().unwrap().push(what.into());
        self.out.say(format!("# budget: {what} not done (the --budget deadline passed)"));
    }
    pub fn skipped(&self) -> Vec<String> {
        self.skipped.lock().unwrap().clone()
    }
    pub fn dir(&self, name: &str) -> String {
        join(&self.keep, name)
    }
    /// The listing a traced compile left in a directory.
    pub fn asm_in(&self, dir: &str) -> String {
        join(dir, &format!("{}.asm", self.stem()))
    }
    fn stem(&self) -> &str {
        let b = basename(&self.src);
        b.rsplit_once('.').filter(|x| !x.0.is_empty()).map_or(b, |x| x.0)
    }

    /// A traced compile with `hooks`, forced with the file `force`.
    pub fn trace(&self, dir: &str, hooks: &[String], force: Option<&str>, func: Option<&str>) -> R<TraceOutput> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
        let req = TraceRequest {
            src: self.src.clone(), hooks: hooks.to_vec(), cl: self.cl.clone(), keep: Some(dir.into()),
            func: FuncFilter::Named(func.unwrap_or(&self.func).into()), ltcg: self.ltcg.as_ref().map(|l| l as &dyn toolchain::run::LtcgLink),
            force: force.map_or(ForceSource::None, |f| ForceSource::File(f.into())), ..Default::default()
        };
        let r = Tracer::new(self.ws, Runners::default(), self.notes)?.run(&req);
        match &r {
            Ok(o) if o.cached => self.cached.fetch_add(1, Ordering::Relaxed),
            _ => self.compiles.fetch_add(1, Ordering::Relaxed),
        };
        self.flush();
        match r {
            Err(Error::NoLog { output, why }) => Err(self.failed(&format!("{output}\n{why}"), 1, force)),
            r => Ok(r?),
        }
    }

    /// A compile that failed: cl's output and one `# ERROR` line on stdout, the line again on stderr.
    pub(crate) fn failed(&self, output: &str, status: i32, force: Option<&str>) -> Stop {
        print!("{output}");
        let errs: Vec<&str> = output.lines().map(str::trim).filter(|x| x.contains("error C") || x.contains("error D")).take(3).collect();
        let msg = format!("c2force: {}compile failed (cl rc {}){}{}", if force.is_some() { "the forced " } else { "the " }, status,
            if errs.is_empty() { String::new() } else { format!(": {}", errs.join(" | ")) },
            force.map_or(String::new(), |f| format!("; directives: {f} (an internal compiler error in a forced compile is a c2force bug: report it)")));
        self.out.say(format!("# ERROR {msg}"));
        eprintln!("{msg}");
        Stop::CompileFailed(msg)
    }

    /// The compile of these directives (None: c2 unforced), its files in `KEEP/<name>`.
    pub fn compile(&self, name: &str, lines: Option<&[Directive]>) -> R<Compiled> {
        let dir = self.dir(name);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
        let given = lines.unwrap_or(&[]);
        let mut order: Vec<usize> = (0..given.len()).collect();
        order.sort_by_key(|&k| if matches!(given[k], Directive::Reg(_)) { 0 } else if more(&given[k]) { 2 } else { 1 });
        let mut number = vec![0; given.len()];
        order.iter().enumerate().for_each(|(n, &k)| number[k] = n);
        let force = lines.map(|_| join(&dir, "c2force.txt"));
        if let Some(f) = &force {
            let mut text = "# c2force directives (docs/c2/c2force.md): reg FUNC VAR REG\n".to_string();
            for &k in &order {
                text += &self.names.dll(&given[k])?;
                text.push('\n');
            }
            std::fs::write(f, text).map_err(|e| format!("{f}: {e}"))?;
        }
        let hooks = self.hooks.regs.clone().ok_or(format!("c2 {}: no regs hooks in the build table", self.build.id.as_str()))?;
        let o = self.trace(&dir, &hooks, force.as_deref(), None)?;
        let (asm, obj) = (join(&dir, &format!("{}.asm", self.stem())), join(&dir, &format!("{}.obj", self.stem())));
        if o.status != 0 {
            let capped = o.status == LOGCAP_STATUS || o.output.contains("# log cap reached") || o.log.get(o.log.len().saturating_sub(300)..).is_some_and(|t| t.contains("# log cap reached"));
            if self.search.load(Ordering::Relaxed) && force.is_some() && (capped || o.output.contains("C1001") || o.output.contains("INTERNAL COMPILER ERROR")) {
                let f = force.unwrap_or_default();
                self.out.say(format!("# trial crashed c2 ({}, cl rc {}): its lines are not kept; directives {} (a c2force bug or a choice c2 cannot take: report it)",
                    if capped { "the trace log reached its cap: c2 looped" } else { "C1001" }, o.status, f));
                self.crashes.lock().unwrap().push(f);
                if capped {
                    let _ = std::fs::remove_file(join(&dir, "c2trace.log"));
                }
                // the function with no instructions: the worst score
                std::fs::write(&asm, format!("{0} PROC\n{0} ENDP\n", self.func)).map_err(|e| format!("{asm}: {e}"))?;
                return Ok(Compiled { log: String::new(), asm, obj, answers: Answers::default(), number });
            }
            return Err(self.failed(&o.output, o.status, force.as_deref()));
        }
        if self.slim && !matches!(name, "base" | "forced") {
            drop_logs(&dir);
        }
        Ok(Compiled { answers: log::parse(&o.log), log: o.log, asm, obj, number })
    }

    /// The functions of a regs log that fit --func.
    pub fn regs(&self, log: &str) -> R<Vec<Func>> {
        Ok(regs::parse(log, &self.func, &self.layout, false).map_err(|e| e.to_string())?)
    }

    pub fn listing(&self, asm: &str) -> R<Listing> {
        listing(asm, &self.func)
    }
    /// f over the items, up to --jobs at once.
    pub fn map<T: Sync, U: Send>(&self, items: &[T], f: impl Fn(&T) -> R<U> + Sync) -> R<Vec<U>> {
        parallel(self.jobs, items, f)
    }
}

/// f over the items, up to `jobs` at once; the answers in the items' order.
pub fn parallel<T: Sync, U: Send>(jobs: usize, items: &[T], f: impl Fn(&T) -> R<U> + Sync) -> R<Vec<U>> {
    if jobs <= 1 || items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<R<U>>>> = Mutex::new(items.iter().map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..jobs.min(items.len()) {
            s.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::Relaxed);
                let Some(x) = items.get(k) else { break };
                let r = f(x);
                done.lock().unwrap()[k] = Some(r);
            });
        }
    });
    done.into_inner().unwrap().into_iter().map(|r| r.unwrap_or_else(|| stop("a compile's thread ended without an answer"))).collect()
}

pub fn listing(asm: &str, func: &str) -> R<Listing> {
    // a trial that crashed c2 left no instruction
    match listing_instrs(asm, func, false) {
        Err(_) if std::fs::read_to_string(asm).is_ok_and(|t| t == format!("{func} PROC\n{func} ENDP\n")) => Ok(Listing { listing: true, ..Default::default() }),
        r => Ok(r?),
    }
}

/// --slim: a trial's trace log (tens of MB) and .pdb.
pub fn drop_logs(dir: &str) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = e.file_name();
        if n == "c2trace.log" || n.to_string_lossy().ends_with(".pdb") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// .. under the whole keep directory, but base/ and forced/.
pub fn sweep(root: &str) {
    drop_logs(root);
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if e.path().is_dir() && !(e.file_name() == "base" || e.file_name() == "forced") {
            sweep(&e.path().to_string_lossy());
        }
    }
}

/// The web a directive names, for its lookup in the regs report.
pub fn web(d: &Directive) -> Option<&Web> {
    match d {
        Directive::Reg(x) => Some(&x.var),
        Directive::Spill(x) => Some(&x.var),
        Directive::Unspill(x) => Some(&x.var),
        Directive::Fpreg(x) => Some(&x.var),
        Directive::Prio(x) => Some(&x.var),
        _ => None,
    }
}

/// The /LTCG link of tools/c2fltcg.py: its plan and the link itself run there.
pub struct PyLink {
    python: String,
    tools: String,
    env: Env,
}

impl PyLink {
    pub fn new(ws: &Workspace) -> PyLink {
        let mut env = ws.env.clone();
        env.set("C2TRACE_LTCG", "1");
        PyLink { python: ws.python.clone(), tools: ws.path("tools"), env }
    }
    fn ask(&self, call: &str, args: &Value) -> toolchain::Result<Value> {
        let code = format!("import json, sys; a = json.loads(sys.argv.pop()); sys.path.insert(0, sys.argv.pop()); import c2fltcg; r = {call}; print(\"\\n\" + json.dumps(r))");
        let (st, out, err) = toolchain::process::capture(&[self.python.clone(), "-c".into(), code, self.tools.clone(), args.to_string()], &self.env)?;
        out.trim_end().rsplit('\n').next().filter(|_| st == 0).and_then(|l| serde_json::from_str(l).ok())
            .ok_or_else(|| Error::Refused(format!("c2force: --ltcg: tools/c2fltcg.py failed (exit {st}): {}", (out + &err).trim_end())))
    }
}

impl toolchain::run::LtcgLink for PyLink {
    fn plan(&self, src: &str, cl: &[String]) -> toolchain::Result<(String, Vec<String>)> {
        let v = self.ask("(lambda p: [p['dir'], p['args']])(c2fltcg.prepare(*a))", &json!([src, cl]))?;
        serde_json::from_value(v).map_err(|e| Error::Refused(e.to_string()))
    }
    fn link(&self, src: &str, cl: &[String], dir: &str, cfg: &str, log: &str, force: Option<&str>) -> toolchain::Result<toolchain::process::Ran> {
        let v = self.ask("c2fltcg.link_traced(*a)", &json!([src, cl, dir, cfg, log, force]))?;
        let (status, text) = serde_json::from_value(v).map_err(|e| Error::Refused(e.to_string()))?;
        Ok(toolchain::process::Ran { status, text })
    }
}
