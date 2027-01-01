//! `c2trace.py scratch SRC --func F --cases ORIG.s`: the cases of one big switch in the original's order, each with what
//! differs in it and whether that is its own fault or follows from an earlier case: the eax / ecx / edx rotation runs
//! through the whole function (docs/c2/regalloc.md 6), and so does the frame packer's list (docs/c2/slots.md).
//!
//! One traced compile (rasim's and the slots hooks together), or the kept one again (--from DIR). The cases are
//! neartriage's (rows.rs); the cursor of the original is followed by replaying the pick rule (picks.rs), its frame by
//! replaying the packer (frame.rs); verdict.rs puts the two together.

mod frame;
mod picks;
mod rows;
mod verdict;

use frame::{Frame, Slots};
use neartriage::cases::Read;
use neartriage::listing::Listing;
use neartriage::next::{Ctx, Target};
use neartriage::read::Image;
use picks::{Inputs, Registers, Walk};
use rows::{Cases, Diff};
use serde::Serialize;
use slots::args::{va, Args, Take};
use slots::build::BuildInfo;
use std::collections::BTreeMap;
use std::fmt::Write;
use toolchain::builds::Arch;
use toolchain::error::{Error, Notes};
use toolchain::paths::{basename, splitext};
use toolchain::run::{Runners, TraceRequest, Tracer};
use toolchain::workspace::Workspace;
use trace::regmap::Asm;
use trace::{regmap, regs_hooks, scratch, scratch_phase, scratch_report};
use verdict::{Kind, Origin, Verdict};

const HELP: &str = "usage: c2trace.py scratch SRC --func F --cases ORIG [--asm-func DEC] [--image EXE [--va VA --size N]]
                       [--json OUT.json] [--keep DIR | --from DIR] [--all] [-- <cl args>]

One row per switch case in the original's order: what differs (none / slots / registers / both / instructions) and
whether the case is wrong in itself (own), follows from an earlier case (inherited), or cannot be told (unclear).

  --cases ORIG   the original: 'VA mnemonic operands' lines, or a /FAsc listing of another compile (--asm-func: its function).
                 Its jump tables come from --image EXE or from #table / #btable lines (docs/c2/neartriage.md 1.2).
                 `--cases image` with --image, --va and --size reads the function from the image
  --keep DIR     keep the traced compile
  --from DIR     the same report from a kept compile, without compiling
  --all          also the rows without a difference
Doc: docs/c2/tracer.md, scratch --cases";

enum Stop {
    Message(i32, String),
    Tool(Error),
}

impl From<String> for Stop {
    fn from(e: String) -> Stop {
        Stop::Message(1, e)
    }
}

impl From<slots::types::Error> for Stop {
    fn from(e: slots::types::Error) -> Stop {
        Stop::Message(1, e.0)
    }
}

fn usage(e: impl Into<String>) -> Stop {
    Stop::Message(2, format!("c2trace.py scratch --cases: {}\n{HELP}", e.into()))
}

/// The lines of a log whose hooks are `base..base + count`, numbered from 0, with the dumps that follow them.
fn sublog(log: &str, base: usize, count: usize) -> String {
    let (mut out, mut kept) = (String::with_capacity(log.len() / 2), false);
    for ln in log.lines() {
        if ln.starts_with("E ") || ln.starts_with("X ") {
            // E SEQ DEPTH HOOK ..
            let mut at = ln.match_indices(' ').map(|x| x.0);
            let (Some(a), Some(b)) = (at.nth(2), at.next()) else { continue };
            let Some(h) = ln[a + 1..b].parse::<usize>().ok().and_then(|h| h.checked_sub(base)) else {
                kept = false;
                continue;
            };
            kept = h < count;
            if kept {
                let _ = writeln!(out, "{} {h}{}", &ln[..a], &ln[b..]);
            }
        } else if kept || ln.starts_with('#') {
            out.push_str(ln);
            out.push('\n');
        }
    }
    out
}

struct Report<'a> {
    cases: &'a Cases,
    walk: &'a Walk,
    frame: Option<&'a Frame>,
    verdicts: Vec<Verdict>,
    origins: Vec<Origin>,
    notes: Vec<String>,
}

/// How the commands below the table begin.
struct Command<'a> {
    src: &'a str,
    func: &'a str,
    orig: &'a str,
    flags: String,
}

impl Command<'_> {
    fn of(&self, tool: &str, rest: &str) -> String {
        format!("uv run tools/c2trace.py {tool} {} --func '{}' {rest}{}{}", self.src, self.func, if self.flags.is_empty() { "" } else { " " }, self.flags)
    }
}

impl Report<'_> {
    fn count(&self, k: Kind) -> usize {
        self.verdicts.iter().filter(|v| v.kind == k).count()
    }

    /// What to run for the first place to fix.
    fn next(&self, c: &Command) -> Option<(usize, String)> {
        let r = self.verdicts.iter().position(|v| v.kind == Kind::Own)?;
        let row = &self.cases.rows[r];
        if let Some(n) = row.triage.next.as_ref().filter(|n| !row.same_code() && !n.is_empty()) {
            return Some((r, n.clone()));
        }
        let mut own = self.origins.iter().filter(|o| o.rows.contains(&r)).filter_map(|o| Some((&o.what, o.edit.as_ref()?)));
        Some((r, match own.next() {
            Some((verdict::What::Slot(_), e)) => format!("{}  then: uv run tools/c2slots.py what slots.json '{e}'", c.of("slots", "--export slots.json")),
            Some((_, e)) => format!("{}  then: tools/c2rs/target/release/rasim scratch scratch.json {e}", c.of("scratch", "--why --export scratch.json")),
            None if matches!(row.diff, Diff::Slots) => c.of("slots", &format!("--orig {} --diff", c.orig)),
            None => c.of("scratch", "--why"),
        }))
    }

    fn text(&self, c: &Command, all: bool) -> String {
        let (cases, mut w) = (self.cases, String::new());
        let n = cases.rows.len();
        let _ = writeln!(w, "# {n} rows: {} without a difference, {} own, {} inherited, {} unclear", self.count(Kind::None), self.count(Kind::Own), self.count(Kind::Inherited),
                         self.count(Kind::Unclear));
        let read = self.walk.picks.iter().filter(|p| p.read.is_some()).count();
        let _ = writeln!(w, "# picks: {} of ours, {read} read off the original, {} the rule does not reproduce in our own compile{}", self.walk.picks.len(), self.walk.missed,
                         self.frame.map_or(String::new(), |f| format!("; frame: {} elements compared, {} at the original's offset after the edits below", f.compared, f.right)));
        for x in &self.notes {
            let _ = writeln!(w, "# note: {x}");
        }
        if !self.origins.is_empty() {
            let _ = writeln!(w, "\n## places to fix, in the original's order, with the rows that hang on them (`alone`: on nothing else)");
            let _ = writeln!(w, "{:<24} {:>6} {:>7} {:>6}  {:<9} what", "case", "line", "hanging", "alone", "shown by");
            for o in &self.origins {
                let _ = writeln!(w, "{:<24} {:>6} {:>7} {:>6}  {:<9} {}{}", verdict::names(cases, &o.rows, " or "), o.rows.first().map_or(String::new(), |r| verdict::line(&cases.rows[*r])),
                                 o.hanging.len(), o.alone, if o.replayed { "replay" } else { "inference" }, o.text, o.edit.as_ref().map_or(String::new(), |e| match e.split_once(",conf=") {
                                     // (a long list of elements: the whole edit is in the command below and in --json)
                                     Some((short, _)) => format!("; `{short},conf=..`"),
                                     None => format!("; `{e}`"),
                                 }));
            }
        }
        let quiet = self.verdicts.iter().enumerate().filter(|(r, v)| v.kind == Kind::Own && !self.origins.iter().any(|o| o.rows.contains(r))).count();
        if quiet > 0 {
            let _ = writeln!(w, "{quiet} more own row(s) with nothing hanging on them: in the table below");
        }
        if let Some((r, next)) = self.next(c) {
            let _ = writeln!(w, "\nfirst: {} (line {}): {next}", cases.rows[r].name, verdict::line(&cases.rows[r]));
        }
        let _ = writeln!(w, "\n{:<24} {:>6} {:>8}  {:<17} {:<9} why / from", "case", "line", "orig", "differs", "verdict");
        for (row, v) in cases.rows.iter().zip(&self.verdicts).filter(|x| all || x.1.kind != Kind::None) {
            let why = match v.kind {
                Kind::Inherited => {
                    let mut from: Vec<String> = vec![];
                    for o in self.origins.iter().filter(|o| v.from.contains(&o.what)) {
                        let kind = if matches!(o.what, verdict::What::Cursor(_)) { "cursor" } else { "frame" };
                        from.push(format!("{} ({kind}, {})", verdict::names(cases, &o.rows, " or "), if o.replayed { "replayed" } else { "inferred" }));
                    }
                    from.dedup();
                    format!("from {}", from.join(", "))
                }
                _ => v.why.clone(),
            };
            let _ = writeln!(w, "{}", format!("{:<24} {:>6} {:>8x}  {:<17} {:<9} {why}", row.name, verdict::line(row), row.orig_at, row.diff.name(), v.kind.name()).trim_end());
        }
        w
    }

    fn json(&self, c: &Command) -> Result<String, String> {
        #[derive(Serialize)]
        struct RowOut<'a> {
            case: &'a str,
            values: &'a Option<Vec<i64>>,
            line: Option<&'a str>,
            orig: i64,
            ours: i64,
            differs: &'static str,
            class: String,
            verdict: Kind,
            why: &'a str,
            /// indices into `origins`
            from: Vec<usize>,
            /// inherited: every one of them shown by a replay
            replayed: bool,
        }
        #[derive(Serialize)]
        struct OriginOut<'a> {
            cases: Vec<&'a str>,
            line: Option<&'a str>,
            kind: &'static str,
            what: &'a str,
            edit: &'a Option<String>,
            replayed: bool,
            hanging: Vec<&'a str>,
            alone: usize,
        }
        #[derive(Serialize)]
        struct Out<'a> {
            func: &'a str,
            counts: BTreeMap<&'static str, usize>,
            origins: Vec<OriginOut<'a>>,
            rows: Vec<RowOut<'a>>,
            notes: &'a [String],
            next: Option<String>,
        }
        let row = |r: &usize| &self.cases.rows[*r];
        let line = |r: usize| self.cases.rows[r].line.as_ref().map(|l| l.0.as_str());
        let origins = self.origins.iter().map(|o| OriginOut {
            cases: o.rows.iter().map(|r| row(r).name.as_str()).collect(), line: o.rows.first().and_then(|r| line(*r)),
            kind: if matches!(o.what, verdict::What::Cursor(_)) { "cursor" } else { "frame" }, what: &o.text, edit: &o.edit, replayed: o.replayed,
            hanging: o.hanging.iter().map(|r| row(r).name.as_str()).collect(), alone: o.alone,
        }).collect();
        let rows = self.verdicts.iter().enumerate().map(|(r, v)| {
            let x = row(&r);
            let from: Vec<usize> = self.origins.iter().enumerate().filter(|o| v.from.contains(&o.1.what)).map(|o| o.0).collect();
            RowOut { case: &x.name, values: &x.values, line: line(r), orig: x.orig_at, ours: x.draft_at, differs: x.diff.name(), class: x.triage.label(), verdict: v.kind, why: &v.why,
                     replayed: !from.is_empty() && from.iter().all(|k| self.origins[*k].replayed), from }
        }).collect();
        let counts = [Kind::None, Kind::Own, Kind::Inherited, Kind::Unclear].into_iter().map(|k| (if k == Kind::None { "none" } else { k.name() }, self.count(k))).collect();
        serde_json::to_string_pretty(&Out { func: c.func, counts, origins, rows, notes: &self.notes, next: self.next(c).map(|x| x.1) }).map_err(|e| e.to_string())
    }
}

const OPTIONS: &[(&str, Take)] = &[
    ("--func", Take::One), ("--cases", Take::One), ("--asm-func", Take::One), ("--image", Take::One), ("--va", Take::One), ("--size", Take::One),
    ("--json", Take::One), ("--keep", Take::One), ("--from", Take::One), ("--all", Take::Flag),
];

fn start(mut args: Vec<String>) -> Result<i32, Stop> {
    let mut ws = Workspace::here().map_err(Stop::Tool)?;
    toolchain::cli::common_args(&mut ws, &mut args);
    let split = args.iter().position(|x| x == "--").unwrap_or(args.len());
    let cl = args.get(split + 1..).unwrap_or(&[]).to_vec();
    if args[..split].iter().any(|x| x == "-h" || x == "--help") {
        println!("{HELP}");
        return Ok(0);
    }
    let a = Args::parse(&args[..split], OPTIONS).map_err(|e| usage(e.0))?;
    let [src] = &a.free[..] else { return Err(usage(format!("one source file is wanted, not {}", a.free.len()))) };
    let (Some(func), Some(orig)) = (a.get("--func"), a.get("--cases")) else { return Err(usage("--func and --cases are needed")) };
    if a.get("--keep").is_some() && a.get("--from").is_some() {
        return Err(usage("--from reads a compile that --keep kept: give one of them"));
    }
    let arch = ws.build().map_err(Stop::Tool)?.arch();
    let build = trace::api::build_at(&ws.root, ws.build_id().as_str())?;
    let (hooks, _) = regs_hooks::of(&build)?;
    let Some(picks_hooks) = hooks.scratch_x.clone().filter(|_| arch != Some(Arch::X64)) else {
        return Err(format!("scratch --cases: the picks are not traced on c2 {} (docs/c2/support-matrix.md)", build.name).into());
    };
    let info = BuildInfo::load(&ws)?;
    let slot_hooks = info.expanded_hooks();
    let (n_slots, n_picks) = (slot_hooks.len(), picks_hooks.len());
    let rest: Vec<String> = picks_hooks.into_iter().chain(hooks.color.iter().cloned()).chain(hooks.origin.iter().map(|o| o.1.clone())).collect();
    let n_rest = rest.len();
    let notes = Notes::default();
    let stem = splitext(basename(src)).0;
    let file = |d: &str, n: &str| std::path::Path::new(d).join(n).to_string_lossy().into_owned();
    let (log, dir, temp) = match a.get("--from") {
        Some(d) => (trace::cmd::read_log(&file(d, "c2trace.log"))?, d.to_string(), None),
        None => {
            ws.func = Some(func.to_string());
            let temp = if a.get("--keep").is_some() { None } else { Some(slots::compile::temp_dir("c2cases_")?) };
            let dir = a.get("--keep").map(str::to_string).or_else(|| temp.clone()).unwrap_or_default();
            let req = TraceRequest { src: src.clone(), hooks: slot_hooks.into_iter().chain(rest).collect(), cl: cl.clone(), keep: Some(dir.clone()), ..Default::default() };
            let got = Tracer::new(&ws, Runners::default(), &notes).and_then(|t| t.run(&req));
            notes.print();
            let got = got.map_err(Stop::Tool)?;
            if got.status != 0 {
                print!("{}", got.output);
            }
            (got.log, got.kept.unwrap_or(dir), temp)
        }
    };
    let asm = file(&dir, &format!("{stem}.asm"));
    let done = (|| {
        let logs = (sublog(&log, 0, n_slots), sublog(&log, n_slots, n_rest));
        let text = slots::listing::read_text(&asm)?;
        let found = slots::compile::functions(&logs.0, &info, func)?;
        let name = match found.first() {
            Some(f) => f.name.trim_matches('"').to_string(),
            // (no frame elements)
            None => neartriage::listing::proc_names(&text).into_iter().map(|p| p.1.to_string()).find(|n| c2core::func_match(func, n))
                .ok_or_else(|| format!("{asm}: no function '{func}'"))?,
        };
        let extra = scratch::Extra::after(n_picks, &hooks);
        let t = scratch::parse(&logs.1, func, &extra, scratch::Target::of(&build)?).map_err(|e| e.to_string())?;
        let (sources, _) = regmap::sources(scratch::parse(&logs.1, func, &extra, scratch::Target::of(&build)?).map_err(|e| e.to_string())?);
        let Some(report) = scratch_report::Report::of(t) else { return Err(Stop::from(format!("no scratch picks seen for '{func}'"))) };
        let snap = found.first().map(|f| slots::compile::named_snapshot(f, &info, &asm, slots::cli::env_unit(&ws).as_ref())).transpose()?;
        let target = Target::select(Some(&build.name));
        let image = a.get("--image").map(Image::open).transpose()?;
        let image_read = image.as_ref().map(|i| move |v: i64, n: usize| i.read(v, n));
        let original = match (orig, a.get("--image")) {
            ("image", Some(i)) => {
                let (Some(at), Some(size)) = (a.get("--va"), a.get("--size")) else { return Err(usage("--cases image needs --image, --va and --size")) };
                let size = size.strip_prefix("0x").map_or_else(|| size.parse().ok(), |h| usize::from_str_radix(h, 16).ok()).ok_or_else(|| usage(format!("--size {size}: no number")))?;
                neartriage::read::read_image(false, i, va(at)? as i64, size, &[])?
            }
            ("image", None) => return Err(usage("--cases image needs --image, --va and --size")),
            _ => neartriage::read::read_orig(false, orig, a.get("--asm-func").or(Some(func)))?,
        };
        let ours = neartriage::read::read_draft(false, &asm, &neartriage::read::Want { func: Some(&name), va: None, osize: None, strict: true })?.0;
        let quoted = cl.iter().map(|x| if x.contains([' ', '"', '$']) { format!("'{x}'") } else { x.clone() }).collect::<Vec<_>>().join(" ");
        let command = Command { src, func, orig, flags: if quoted.is_empty() { String::new() } else { format!("-- {quoted}") } };
        let ctx = Ctx { src: Some(src.clone()), func: Some(func.to_string()), orig: Some(orig.to_string()), draft: Some(asm.clone()), flags: Some(quoted).filter(|q| !q.is_empty()) };
        let given = Given { ours: &ours, orig: &original, text: &text, name: &name, read: image_read.as_ref().map(|r| r as Read), snap: snap.as_ref() };
        let version = scratch_report::version(&build);
        report_of(&given, &report, &sources, &version, &target, &ctx, &command, &ws, &a)
    })();
    if let Some(t) = temp {
        let _ = std::fs::remove_dir_all(t);
    }
    done
}

struct Given<'a> {
    ours: &'a Listing,
    orig: &'a Listing,
    /// our listing file
    text: &'a str,
    name: &'a str,
    read: Option<Read<'a>>,
    snap: Option<&'a slots::types::Snapshot>,
}

#[allow(clippy::too_many_arguments)]
fn report_of(g: &Given, picks: &scratch_report::Report, sources: &indexmap::IndexMap<String, regmap::Source>, version: &str, target: &Target, ctx: &Ctx, command: &Command,
             ws: &Workspace, a: &Args) -> Result<i32, Stop> {
    let asm = |l: &Listing| l.cs_text().into_iter().map(|(m, o)| Asm(m, o).norm()).collect::<Vec<_>>();
    let (ours, orig) = (asm(g.ours), asm(g.orig));
    let (i, j) = neartriage::listing::listing_proc(g.text, g.name)?;
    let mut lines = scratch_phase::source_lines(&g.text[i..j]);
    if let Some(m) = slots::cli::env_unit(ws) {
        lines.values_mut().for_each(|l| l.0 = l.0.parse().map_or(l.0.clone(), |n| m.label(n)));
    }
    let cases = rows::read(target, g.orig, g.ours, (&ours, &orig), ctx, g.read, &lines);
    let mut notes: Vec<String> = cases.notes.clone();
    if cases.switches == 0 {
        notes.push("no switch found on both sides: the function is one row".into());
    }
    let snapshot = picks.snapshot(g.name, version)?;
    let json = trace::regs_snapshot::to_json(&snapshot, b" ")?;
    let replayer = rasim::scratch::Replayer::new(&json, picks.body)?;
    let ops = regmap::final_ops(&picks.trace.final_il);
    let no_addrs = vec![];
    let input = Inputs { cases: &cases, run: &picks.trace.runs[picks.body], pos: &picks.pos, calls: &picks.calls, replayer: &replayer, ops: &ops, ours: &ours, orig: &orig,
                         addrs: g.ours.addrs.as_ref().unwrap_or(&no_addrs) };
    let walk = picks::walk(&input);
    let registers: Vec<Registers> = (0..cases.rows.len()).map(|r| picks::registers(&input, &walk, r, sources)).collect();
    let pair = |v: &[Asm]| v.iter().map(|x| (x.0.clone(), x.1.clone())).collect::<Vec<_>>();
    let frame = g.snap.map(|s| frame::read(s, &cases, g.ours, &pair(&ours), &pair(&orig))).transpose()?;
    if let (Some(s), Some(f)) = (g.snap, &frame) {
        notes.extend(f.notes.iter().cloned());
        let bad = slots::report::modelled(s)?.bad;
        if !bad.is_empty() {
            notes.push(format!("slots: the packer's model differs from the trace in {} places without any edit ({}): its replays are weak here", bad.len(), bad[0]));
        }
    }
    if walk.missed * 20 > walk.picks.len() {
        notes.push("the pick rule misses more than one pick in twenty of our own compile: the replays are weak here".into());
    }
    let slots: Vec<Slots> = (0..cases.rows.len()).map(|r| frame.as_ref().map_or(Slots::Same, |f| f.row(r))).collect();
    let (verdicts, origins) = verdict::all(&cases, &walk, &registers, frame.as_ref(), &slots);
    let r = Report { cases: &cases, walk: &walk, frame: frame.as_ref(), verdicts, origins, notes };
    if let Some(p) = a.get("--json") {
        std::fs::write(p, r.json(command)? + "\n").map_err(|e| format!("{p}: {e}"))?;
    }
    print!("{}", r.text(command, a.flag("--all")));
    Ok(0)
}

/// `c2scope casereport ARGS`
pub fn run(args: Vec<String>) -> i32 {
    match start(args) {
        Ok(n) => n,
        Err(Stop::Message(n, m)) => {
            eprintln!("{m}");
            n
        }
        Err(Stop::Tool(e)) => {
            if let Error::NoLog { output, .. } = &e {
                print!("{output}");
            }
            eprintln!("{e}");
            e.exit_code()
        }
    }
}
