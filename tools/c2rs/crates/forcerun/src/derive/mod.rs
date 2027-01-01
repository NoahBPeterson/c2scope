//! One derive: the directives that give a function the original's choices, each kind read on the compile that has the kinds
//! before it forced. inline and dest decide the IL and come first; then swap, slot / colour, reg, prio, unspill, scratch,
//! riscify, flow, order, fpreg, spill; then every derived line is judged again by leaving it out (check.rs).

mod ahead;
mod check;
mod flow;
mod frame;
mod picks;
mod regions;
pub(crate) mod regs;
pub(crate) mod search;
mod values;

use crate::frames::{self, Frame};
use crate::job::{self, stop, Job, Names, Regs, R};
use crate::names;
use crate::options::{Finish, Options, SlotWant, Target};
use crate::record::{Cheap, Eligibility, Pairs, Record, ScoreMode, Verdict};
use crate::run;
use crate::set::{is_log, Set};
use c2force::directive::{self, Directive, OrderLine};
use c2force::kinds::{self, Kind};
use neartriage::listing::{read_s, Listing};
use regions::Regions;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use toolchain::paths::{basename, join};
use toolchain::points::Force;

/// The kinds of line drop_worse and the searches tell apart, in the order the DLL numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Group {
    Reg,
    Slot,
    Scratch,
    Order,
    Colour,
    /// swap, fpreg, spill, unspill, prio, riscify
    Value,
}
use Group::*;

impl Group {
    const ALL: [Group; 6] = [Reg, Slot, Scratch, Order, Colour, Value];
    fn of(d: &Directive) -> Group {
        match d {
            Directive::Reg(_) => Reg,
            Directive::Slot(_) => Slot,
            Directive::Scratch(_) => Scratch,
            Directive::Order(_) => Order,
            Directive::Corder(_) | Directive::Cwidth(_) | Directive::Csplit(_) | Directive::Cjoin(_) => Colour,
            _ => Value,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Reg => "reg",
            Slot => "slot",
            Scratch => "scratch",
            Order => "order",
            Colour => "colour",
            Value => "swap",
        }
    }
}

/// How a derive ended.
pub enum Done {
    /// with this exit status, before any line was forced
    Exit(i32),
    /// its complete set of directives (the file's path), and what goes along
    Set(String, Finish),
}

struct Pass<'r, 'j> {
    job: &'r mut Job<'j>,
    a: &'r Options,
    force: &'r Force,
    fname: String,
    orig: Listing,
    asm_vs: String,
    /// region scores; None: the whole function's
    scorer: Option<Regions>,
    /// the kinds still to derive, and those started
    on: Vec<Kind>,
    ran: Vec<Kind>,
    set: Set,
    /// the lines this run derived
    der: Vec<Directive>,
    /// line -> how a given file left it out: not derived again
    avoid: HashMap<String, String>,
    avoided: Mutex<Vec<Directive>>,
    /// lines left out on purpose, with why
    notes: Vec<(String, Vec<String>)>,
    /// the check has judged lines
    judged: bool,
    pairs: Mutex<Pairs>,
    /// the compile the kinds are named on
    base: Arc<Regs>,
    asm0: String,
    count: AtomicUsize,
    wants: Vec<SlotWant>,
    /// schedwant's reading of each region
    regions: Vec<flow::Region>,
}

/// A question to tools/c2fask.py.
#[derive(Serialize)]
struct Ask<'a> {
    op: &'a str,
    src: &'a str,
    cl: &'a [String],
    func: &'a str,
    keep: &'a str,
    asm_vs: Option<&'a str>,
    asm_func: Option<&'a str>,
    /// slots: the packer model's offsets too
    model: bool,
    /// sched: these regions' dagdiff even where the order is the original's
    regions: Vec<u32>,
}

pub fn pass(job: &mut Job, a: &Options, force: &Force, rec: &mut Record) -> R<Done> {
    let asked = kinds::parse(a.derive.as_deref(), force.dest.is_some())?;
    if force.reg.is_none() {
        return stop(format!("c2force: c2 {} has no register decision point in its build table (\"force\")", job.build.id.as_str()));
    }
    if a.stable_names.is_some() {               // the given file's names: a replay of it, before the derive
        if a.directives.is_none() {
            return stop("c2force: --stable-names OUT rewrites the --directives file: give one");
        }
        let replay = Options { force: vec![], asm_vs: None, write: None, derive: None, json: None, run: None, minimize: false, target: None, ..a.clone() };
        let keep = std::mem::replace(&mut job.keep, String::new());
        job.keep = join(&keep, "stable-names");
        let r = run::with_job(job, &replay, Finish::default(), &mut Record::default(), force);
        job.keep = keep;
        r?;
    }
    let bare = run::given(a, "f")?;
    run::points(&bare, force, job.build.id.as_str())?;
    let asm_vs = a.asm_vs.clone().unwrap_or_default();
    let orig = read_s(&asm_vs, false)?;
    let targeted = |k: Kind| a.target.is_none() || Target::KINDS.contains(&k.name());
    let sites = asked.contains(&Kind::Inline) && force.inline.is_some() && targeted(Kind::Inline);
    let logged = sites || !bare.inline.is_empty();
    job.progress(&format!("base compile (unforced, regs hooks{})", if logged { ", every inline site logged" } else { "" }));
    let every: Directive = "inlinelog *".parse().map_err(|e: directive::BadLine| e.to_string())?;
    let base = job.compile("base", if logged { Some(std::slice::from_ref(&every)) } else { None })?;
    let func = job.func.clone();
    let Some(f0) = run::pick(job, &base, &func, Some(&orig))? else {
        return stop(format!("c2force: no function matching {func:?} was register-allocated"));
    };
    let fname = f0.f.name.clone();
    if fname.len() > directive::FUNC_MAX {
        return stop(format!("c2force: {fname:.120}...: a decorated name of {} characters; c2trace.dll compares at most {}", fname.len(), directive::FUNC_MAX));
    }
    if fname != func && fname != format!("_{func}") {
        job.func = fname.clone();               // every later compile and directive names this one function
    }
    let base_regs = Arc::new(f0);
    job.names = Names::of(base_regs.clone())?;
    if a.cheap == "auto" && a.run.is_none() {
        job.out.say("# unit: full (the front end runs once for all compiles)");
    } else if a.cheap != "full" && a.cheap != "auto" {
        job.out.say(format!("# unit: full (--cheap {}: the derive has no cheaper unit; the front end runs once for all compiles)", a.cheap));
    }
    rec.cheap = Some(Cheap { mode: a.cheap.clone(), unit: "full" });

    let mut p = Pass {
        a, force, orig, asm_vs, scorer: None, on: asked.clone(), ran: vec![], set: run::given(a, &fname)?, der: vec![], avoid: HashMap::new(), avoided: Mutex::default(),
        notes: vec![], judged: false, pairs: Mutex::new(Pairs { n: a.pairs, ..Default::default() }), base: base_regs, asm0: base.asm.clone(), count: AtomicUsize::new(0), wants: vec![],
        regions: vec![], fname, job,
    };
    let out: Vec<Kind> = asked.iter().copied().filter(|k| !targeted(*k)).collect();
    if !out.is_empty() {
        p.say(format!("# --target {}: not derived: {} (its replay reads {})", a.target.map_or("", Target::name), names_of(&out), Target::KINDS.join(", ")));
        p.on.retain(|k| targeted(*k));
    }
    if let Some(f) = &a.directives {
        p.left_out(f)?;
    }
    let lacks = p.lacking();
    p.on.retain(|k| !lacks.contains_key(k.name()));
    p.say(format!("# derive: {}{}", if p.on.is_empty() { "no kind".into() } else { names_of(&p.on) }, lacks.iter().map(|(k, w)| format!("; not run: {k} ({w})")).collect::<String>()));
    (rec.func, rec.src, rec.c2) = (Some(p.fname.clone()), Some(p.job.src.clone()), Some(p.job.build.id.as_str().into()));
    (rec.asm_vs, rec.kinds_asked, rec.kinds_not_run) = (Some(a.asm_vs.clone()), Some(asked.iter().map(ToString::to_string).collect()), Some(lacks.clone()));
    rec.target = Some(a.target.map(|t| t.name().to_string()));

    // the lines that decide the IL
    if logged && (p.set.inline.iter().any(is_log) || p.on(Kind::Inline)) {
        run::sites(&p.job.out, &base.answers.inlinesites, &p.fname);
    }
    let mut again = false;
    if p.on(Kind::Inline) {
        p.started(Kind::Inline);
        again = p.inline(base)?;
    }
    if !p.set.upstream().iter().all(|d| matches!(d, Directive::Dest(_))) {
        let stock = job::listing(&p.asm0, &p.fname)?;
        let l: Vec<Directive> = p.set.inline.iter().filter(|d| !is_log(d)).cloned().collect();
        p.rebase("inline", &l)?;
        let ours = p.ours()?;
        p.say(format!("# the inline lines ({}) reach every compile of this run; the other kinds are read on that compile (listing against stock c2: bdiff {}, {} -> {} instructions)",
            l.len(), crate::score::bdiff(&ours, &stock), stock.rows.len(), ours.rows.len()));
    }
    rec.inline_lines = Some(p.set.inline.iter().filter(|d| !is_log(d)).map(Directive::to_string).collect());
    let l0 = p.ours()?;
    let mut e = Eligibility::of(&l0, &p.orig);
    p.say(e.line(basename(&p.asm_vs)));
    let why = (!e.shape_same).then(|| format!("the calls or conditional branches differ (calls: the original {}, ours {}; conditional branches: the original {}, ours {}): no register, \
slot, scratch or order choice adds or removes one", e.calls[1], e.calls[0], e.jcc[1], e.jcc[0]));
    e.eligible = why.is_none();
    rec.eligibility = Some(e.clone());
    if let Some(why) = &why {
        let stopped = !p.on.is_empty() && !p.on(Kind::Flow) && !a.force_eligible;
        if stopped && p.set.inline.iter().any(|d| !is_log(d)) {
            // the inline lines are a result of their own: forced and reported, the other kinds not derived
            p.say(format!("# NOT ELIGIBLE for the other kinds, with the inline lines forced: {why}. They are not derived; the inline lines are forced and reported below (--force-eligible \
derives the rest anyway)"));
            rec.why = Some(why.clone());
            p.on.clear();
        } else if stopped {
            p.say(format!("# NOT ELIGIBLE: {why}. Change the source's structure first (`icount.py SRC --func F --asm-vs ORIG` names the instructions on one side, `c2trace.py il --diff` the \
pass); a block merged or copied after allocation: `--derive ...,flow`. --force-eligible derives anyway."));
            (rec.verdict, rec.why) = (Some(Verdict::NotEligible), Some(why.clone()));
            p.job.progress("done");
            return Ok(Done::Exit(Verdict::NotEligible.exit()));
        }
        p.say(format!("# WARNING: not eligible ({why}); deriving anyway ({})", if a.force_eligible { "--force-eligible" } else { "flow can merge or copy blocks" }));
    } else if !e.count_same && !p.on.is_empty() {
        p.say(format!("# WARNING: the instruction counts differ (the original {}, ours {}): deriving anyway, since a forced register can add or drop a save or a copy; still stuck on the \
count, it is a source or pre-allocation difference (`icount.py`, `realize.py`)", e.n_orig, e.n_ours));
    }
    p.score_mode(&l0, rec);
    if again && p.others() > 0 {
        // the given lines were named on a compile without the new inline lines: their names belong to other IL
        p.on = asked.iter().copied().filter(|k| *k != Kind::Inline && !lacks.contains_key(k.name()) && targeted(*k)).collect();
        p.say(format!("# the inline derive changed the inline lines (now {}): the {} given line(s) of other kinds were named on the compile without them; dropped, and derived again ({})",
            p.set.upstream().len(), p.others(), if p.on.is_empty() { "no kind".into() } else { names_of(&p.on) }));
        p.set = Set { inline: std::mem::take(&mut p.set.inline), ..Default::default() };
    }
    p.stages()?;
    p.end(rec, &lacks)
}

fn names_of(k: &[Kind]) -> String {
    k.iter().map(|k| k.name()).collect::<Vec<_>>().join(", ")
}

impl<'j> Pass<'_, 'j> {
    fn say(&self, s: impl AsRef<str>) {
        self.job.out.say(s)
    }
    fn on(&self, k: Kind) -> bool {
        self.on.contains(&k)
    }
    fn started(&mut self, k: Kind) {
        self.ran.push(k);
        self.job.progress(&format!("derive {k}"));
    }
    /// Our listing in the compile the kinds are named on.
    fn ours(&self) -> R<Listing> {
        job::listing(&self.asm0, &self.fname)
    }
    /// The given lines but the inline ones.
    fn others(&self) -> usize {
        self.set.written().len() + self.set.sswap.len() + self.set.dest.len() + self.set.flow.len()
    }
    /// The base compile again with these lines (and the flow ones): what the kinds after them are named on.
    fn rebase(&mut self, what: &str, lines: &[Directive]) -> R<()> {
        let l = [lines, &self.set.flow].concat();
        let (c, f) = run::rebase(self.job, what, &l, Some(&self.orig))?;
        self.base = Arc::new(f);
        self.asm0 = c.asm;
        self.job.names = Names::of(self.base.clone())?;
        Ok(())
    }
    /// Starts these kinds, or, past the deadline, leaves them out. -> any is on
    fn gate(&mut self, kinds: &[Kind]) -> bool {
        let on: Vec<Kind> = kinds.iter().copied().filter(|k| self.on(*k)).collect();
        if on.is_empty() {
            return false;
        }
        let names = on.iter().map(|k| k.name()).collect::<Vec<_>>().join("/");
        if self.job.out_of_time() {
            self.on.retain(|k| !on.contains(k));
            self.job.skip(&format!("the {names} derive"));
            return false;
        }
        self.ran.extend(on);
        self.job.progress(&format!("derive {names}"));
        true
    }

    fn group(&self, g: Group) -> &Vec<Directive> {
        match g {
            Reg => &self.set.reg,
            Slot => &self.set.slot,
            Scratch => &self.set.scratch,
            Order => &self.set.order,
            Colour => &self.set.colour,
            Value => &self.set.value,
        }
    }
    fn group_mut(&mut self, g: Group) -> &mut Vec<Directive> {
        match g {
            Reg => &mut self.set.reg,
            Slot => &mut self.set.slot,
            Scratch => &mut self.set.scratch,
            Order => &mut self.set.order,
            Colour => &mut self.set.colour,
            Value => &mut self.set.value,
        }
    }
    /// The set's lines of these groups.
    fn lines(&self, g: &[Group]) -> Vec<Directive> {
        g.iter().flat_map(|g| self.group(*g)).cloned().collect()
    }
    fn all(&self) -> Vec<Directive> {
        self.lines(&Group::ALL)
    }
    fn add(&mut self, d: Directive) {
        self.group_mut(Group::of(&d)).push(d.clone());
        self.der.push(d);
    }
    /// The derived lines of a group.
    fn mine(&self, g: Group) -> Vec<Directive> {
        self.der.iter().filter(|d| Group::of(d) == g).cloned().collect()
    }
    /// True, and said, for a line the given file left out.
    fn avoided(&self, d: &Directive) -> bool {
        let Some(how) = self.avoid.get(&d.to_string()) else { return false };
        self.say(format!("#   skip {d}: {how}"));
        self.avoided.lock().unwrap().push(d.clone());
        true
    }
    /// The lines a file names as left out (`# dropped: LINE`, `# REFUSED: LINE` ..), each with its `#   ` lines: carried into
    /// the file this run writes. A line the file also gives is in use.
    fn left_out(&mut self, path: &str) -> R<()> {
        let text = run::read(path)?;
        let live: HashSet<String> = text.lines().filter_map(canonical).collect();
        for (x, why) in dropped_lines(&text, basename(path)) {
            if !live.contains(&x) && !self.avoid.contains_key(&x) {
                self.avoid.insert(x.clone(), why[0].clone());
                self.notes.push((x, why));
            }
        }
        Ok(())
    }
    /// The kinds this build has no decision point for, with why.
    fn lacking(&self) -> BTreeMap<String, String> {
        let f = self.force;
        self.on.iter().filter_map(|k| {
            let (have, point) = match k {
                Kind::Swap => (f.swap.is_some(), "swap"),
                Kind::Slot => (f.slot.is_some(), "slot"),
                Kind::Colour => (f.slot.as_ref().is_some_and(|s| s.colour.is_some()), "colour"),
                Kind::Unspill | Kind::Spill => (f.spill.is_some(), "spill"),
                Kind::Prio => (f.spill.is_some(), "pop-order (spill point)"),
                Kind::Riscify => (f.riscify.is_some(), "Riscify (13.10 only)"),
                Kind::Scratch => (f.scratch.is_some(), "scratch"),
                Kind::Flow => (f.flow.is_some(), "flow"),
                Kind::Order => (f.sched.is_some(), "schedule"),
                Kind::Fpreg => (f.fpreg.is_some(), "x87 stack-or-memory"),
                Kind::Inline => (f.inline.is_some(), "inline"),
                Kind::Dest => (f.dest.is_some(), "two-address destination (13.10.3052 only)"),
                Kind::Reg => (true, ""),
            };
            (!have).then(|| (k.to_string(), format!("c2 {} has no {point} decision point in its build table", self.job.build.id.as_str())))
        }).collect()
    }
    fn score_mode(&mut self, l0: &Listing, rec: &mut Record) {
        let asked = self.a.score.clone();
        rec.score = Some(ScoreMode { mode: "whole", asked: asked.clone(), regions: None, structural: None, base_score: None });
        if asked == "whole" {
            return;
        }
        let n = self.orig.rows.len();
        if asked == "auto" && n < regions::MIN {
            return self.say(format!("# score: whole function ({n} instructions in the original; --score regions scores its basic blocks one by one)"));
        }
        let r = Regions::new(l0, &self.orig);
        let (n, s) = r.count();
        if asked == "auto" && (s == 0 || s == n) {
            return self.say(format!("# score: whole function ({s} of {n} regions structural: nothing to separate)"));
        }
        let b = r.score(l0);
        rec.score = Some(ScoreMode { mode: "regions", asked, regions: Some(n), structural: Some(s), base_score: Some([b.bdiff, b.rdiff]) });
        self.say(format!("# score: regions: the original's {n} basic blocks, {s} structural at the unforced compile (their score frozen), {} scored one by one; a search compares the region \
score (a block worse than unforced counts double)", n - s));
        self.scorer = Some(r);
    }

    /// A traced compile with these hooks and lines. -> (its log, its listing's path)
    fn traced(&self, name: &str, hooks: &[String], lines: &[Directive]) -> R<(String, String)> {
        let dir = self.job.dir(name);
        let file = self.force_file(&dir, lines)?;
        let o = self.job.trace(&dir, hooks, file.as_deref(), None)?;
        if o.status != 0 {
            return Err(self.job.failed(&o.output, o.status, file.as_deref()));
        }
        Ok((o.log, self.job.asm_in(&dir)))
    }
    /// The directive file of these lines and the run's inline, dest and flow lines; None: no line.
    fn force_file(&self, dir: &str, lines: &[Directive]) -> R<Option<String>> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
        let all = self.set.with_all(lines);
        if all.is_empty() {
            return Ok(None);
        }
        let mut t = String::new();
        for d in &all {
            t += &self.job.names.dll(d)?;
            t.push('\n');
        }
        let f = join(dir, "c2force.txt");
        run::write(&f, &t)?;
        Ok(Some(f))
    }
    /// What a Python tool reads off the original, on the compile with these lines.
    fn ask<T: DeserializeOwned>(&self, op: &str, name: &str, lines: &[Directive], original: bool, model: bool) -> R<T> {
        let dir = self.job.dir(name);
        let mut env = self.job.ws.env.clone();
        env.unset("C2FORCE").unset("C2FORCE_MORE");
        if let Some(f) = self.force_file(&dir, lines)? {
            env.set("C2FORCE", f);
        }
        let regions = lines.iter().filter_map(|d| match d { Directive::Order(o) if frames::own(&o.func, &self.fname) => Some(o.region), _ => None }).collect();
        let q = Ask { op, src: &self.job.src, cl: &self.job.cl, func: &self.fname, keep: &dir, asm_vs: original.then_some(self.asm_vs.as_str()), asm_func: self.a.asm_func.as_deref(),
            model, regions };
        let (from, to) = (join(&dir, "ask.json"), join(&dir, "answer.json"));
        run::write(&from, &serde_json::to_string(&q).map_err(|e| e.to_string())?)?;
        let _ = std::fs::remove_file(&to);
        let cmd = [self.job.ws.python.clone(), self.job.ws.path("tools/c2fask.py"), from, to.clone()];
        let (st, said, err) = toolchain::process::capture(&cmd, &env)?;
        if st != 0 {
            return stop(format!("c2force: the {op} reading failed (exit {st}): {}", (said + &err).trim_end()));
        }
        Ok(serde_json::from_str(&run::read(&to)?).map_err(|e| format!("{to}: {e}"))?)
    }

    fn stages(&mut self) -> R<()> {
        if self.on(Kind::Dest) {
            self.dest()?;
        } else if !self.set.dest.is_empty() {
            self.rebase_dest()?;
        }
        if self.gate(&[Kind::Swap]) {
            self.swaps();
        }
        self.frame()?;
        if self.gate(&[Kind::Reg]) {
            self.reg()?;
        }
        if self.gate(&[Kind::Prio]) {
            self.prio()?;
        }
        if self.gate(&[Kind::Unspill]) {
            self.unspill()?;
        }
        if self.gate(&[Kind::Scratch]) {
            self.scratch()?;
        }
        if self.gate(&[Kind::Riscify]) {
            self.riscify()?;
        }
        if self.gate(&[Kind::Flow]) {
            self.flow()?;
        }
        let fixes = if self.gate(&[Kind::Order]) { self.order()? } else { vec![] };
        if self.gate(&[Kind::Fpreg]) {
            self.fpreg()?;
        }
        if self.gate(&[Kind::Spill]) {
            self.spill()?;
        }
        if self.a.revise {                      // every line, given or derived, is judged
            self.der = self.all();
        }
        if !self.der.is_empty() {
            self.judged = true;
            self.check(&fixes)?;
        }
        Ok(())
    }
    /// The base with the dest lines, and the scratch lines' names on it.
    fn rebase_dest(&mut self) -> R<()> {
        let l = self.set.upstream();
        self.rebase("dest", &l)?;
        let mut set = std::mem::take(&mut self.set);
        let r = names::scratch(self.job, &self.fname, &mut set);
        self.set = set;
        r
    }
    /// The given frame lines with the elements' current names, and sswap lines as their two slot lines.
    fn given_frame(&mut self) -> R<()> {
        if self.set.slot.is_empty() && self.set.sswap.is_empty() && self.set.colour.is_empty() {
            return Ok(());
        }
        let trace = |p: &Pass, name: &str, g: &[Group]| Frame::trace(p.job, name, &p.fname, &p.set.with_all(&p.lines(g)));
        let fr = trace(self, "slots-given", &[Value])?;
        if let Some(fr) = &fr {
            let Set { slot, sswap, colour, .. } = &mut self.set;
            frames::rename(self.job, &fr.groups(), &self.fname, &mut slot.iter_mut().chain(sswap).chain(colour).collect::<Vec<_>>())?;
        }
        for d in std::mem::take(&mut self.set.sswap) {
            let Directive::Sswap(s) = &d else { continue };
            let on = if self.set.colour.is_empty() { fr.clone() } else { trace(self, "slots-sswap", &[Colour, Value])? };
            let Some(fr) = on else { return stop(format!("c2force: {d}: the packer never ran for {}", self.fname)) };
            self.set.slot.extend(fr.trade(&s.func, &s.a, &s.b)?);
        }
        Ok(())
    }

    /// The set as a file, and what its forced run says of the derive.
    fn end(self, rec: &mut Record, lacks: &BTreeMap<String, String>) -> R<Done> {
        let lacking = lacks.keys().cloned().collect::<Vec<_>>().join(", ");
        let ran = if self.ran.is_empty() { "none".into() } else { names_of(&self.ran) };
        self.say(format!("# kinds that ran: {ran}{}", if lacks.is_empty() { String::new() } else { format!("; not run: {lacking}") }));
        rec.kinds_ran = Some(self.ran.iter().map(ToString::to_string).collect());
        rec.pairs = Some(self.pairs.into_inner().unwrap());
        let avoided = self.avoided.into_inner().unwrap();
        let mut said = vec![];
        if self.ran.contains(&Kind::Reg) {
            said.push("regmap: no register line kept".to_string());
        }
        let quiet: Vec<Kind> = self.ran.iter().copied().filter(|k| *k != Kind::Reg && !avoided.iter().any(|d| match d { Directive::Order(_) => *k == Kind::Order, d => d.kind() == k.name() })).collect();
        if !quiet.is_empty() {
            said.push(format!("{}: nothing differs as read", names_of(&quiet)));
        }
        if !avoided.is_empty() {
            said.push(format!("{} derived line(s) skipped, the given file left them out: {}{}", avoided.len(), avoided.iter().take(3).map(ToString::to_string).collect::<Vec<_>>().join("; "),
                if avoided.len() > 3 { "; ..." } else { "" }));
        }
        let nothing = format!("# oracle: nothing derived by the kinds that ran ({ran}{}{}): the difference is outside these choices{}. What differs, and the tool for each:",
            if said.is_empty() { String::new() } else { format!("; {}", said.join("; ")) }, if lacks.is_empty() { String::new() } else { format!("; not run: {lacking}") },
            if avoided.is_empty() { "" } else { ", or in the skipped lines (a derive without the file derives them)" });
        let own: HashSet<u32> = self.set.order.iter().filter_map(|d| match d { Directive::Order(o) => Some(o.region), _ => None }).collect();
        let dags = self.regions.iter().filter(|r| own.contains(&(r.region as u32))).map(|r| (r.region as u32, r.diff.clone().unwrap_or_default())).collect();
        let text: String = self.set.upstream().iter().chain(&self.set.written()).chain(&self.set.flow).map(|d| format!("{d}\n")).collect();
        let path = self.job.dir("finish.c2force");
        run::write(&path, &text)?;
        Ok(Done::Set(path, Finish { judged: self.judged, notes: self.notes, skipped: vec![], left: None, crashes: self.job.crashes.lock().unwrap().clone(), deriving: true, dags, wants: self.wants,
            nothing: Some(nothing), by_regions: self.scorer.is_some() }))
    }
    fn seconds_left(&self) -> Option<f64> {
        self.job.deadline.map(|d| d.saturating_duration_since(Instant::now()).as_secs_f64())
    }
}

/// The chain of an order line.
fn chain(d: &Directive) -> Option<&OrderLine> {
    match d {
        Directive::Order(o) => Some(o),
        _ => None,
    }
}

/// A line's directive as a file writes it.
fn canonical(l: &str) -> Option<String> {
    directive::text(l).map(|t| t.parse::<Directive>().map_or(t, |d| d.to_string()))
}

/// The lines a directive file says it left out, each with how and its `#   ` lines.
pub(crate) fn dropped_lines(text: &str, file: &str) -> Vec<(String, Vec<String>)> {
    let re = regex::Regex::new(r"^# (dropped(?: \([^)]*\))?|REFUSED|NOT REACHED|BAD|SAME|trimmed \([^)]*\)): (.+)$").unwrap();
    let mut out: Vec<(String, Vec<String>)> = vec![];
    let mut on = false;
    for ln in text.lines() {
        if let Some(m) = re.captures(ln) {
            let x = canonical(&m[2]);
            on = x.is_some();
            out.extend(x.map(|x| (x, vec![format!("{} in {file}", &m[1])])));
        } else if let (true, Some(w)) = (on, ln.strip_prefix("#   ")) {
            out.last_mut().unwrap().1.push(w.into());
        } else {
            on = false;
        }
    }
    out
}
