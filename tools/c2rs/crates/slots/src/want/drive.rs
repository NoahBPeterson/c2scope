//! tools/slotwant.py: the wants, the model search, the levers, and each lever compiled and judged.

use super::levers::{levers_for, Edit};
use super::search::{self, model_edits, why_with, Ctx, Score};
use super::source::Source;
use super::*;
use crate::args::{va, Args, Take};
use crate::build::BuildInfo;
use crate::compile::{self, Failed};
use crate::listing::{self, lea_names};
use crate::model::{model_of, Res};
use crate::orig::{image_orig, read_orig};
use crate::report::{check, numbered};
use crate::types::*;
use c2force::score;
use neartriage::listing::Listing;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use toolchain::error::Notes;
use toolchain::workspace::Workspace;

pub const HELP: &str = "usage: slotwant.py [--c2 BUILD] <src> --func F (--asm-vs ORIG.s | --image EXE --va VA | --want W ...) [--want W ...]
                   [--max-compiles N] [--jobs J] [--depth 1|2|3] [--no-verify] [--keep DIR] [-- <cl args>]
       slotwant.py <src> --func F --diag (--asm-vs ORIG.s | --image EXE --va VA)     the derived wants only
options: --want W (with:A,B apart:A,B at:A=OFF frame=N ncol:SIZE=N)  --min-size N (8)  --top N (12)
         --emit-c2force FILE  --orig (= --asm-vs)
         --replay LOG ASM   a kept trace log and listing in place of the base compile (no lever is compiled)
Doc: docs/c2/slotwant.md";

const LEVER_NOTE: [&str; 2] = [
    "candidates: the model's predictions, written as source edits. None is compiled at this point; the `## verified` \
table below compiles each and says what it really did (`no`: the frame and the wants are as before; do not apply such a \
lever)",
    "candidates only: the model's predictions, NOT compiled (--no-verify). A lever here may change nothing when applied: \
run without --no-verify to have each one compiled and judged",
];

struct Opts {
    src: String,
    func: String,
    cl: Vec<String>,
    asm_vs: Option<String>,
    image: Option<String>,
    va: Option<u64>,
    want: Vec<String>,
    diag: bool,
    depth: i64,
    max_compiles: usize,
    emit_c2force: Option<String>,
    jobs: usize,
    no_verify: bool,
    min_size: i64,
    keep: Option<String>,
    top: usize,
    replay: Option<(String, String)>,
}

fn options(argv: &[String]) -> R<Opts> {
    let split = argv.iter().position(|x| x == "--").unwrap_or(argv.len());
    let cl = argv.get(split + 1..).unwrap_or(&[]).to_vec();
    let mut head = argv[..split].to_vec();
    // `--replay LOG ASM`
    let mut replay = None;
    if let Some(k) = head.iter().position(|x| x == "--replay") {
        if k + 2 >= head.len() {
            return err("--replay LOG ASM");
        }
        replay = Some((head[k + 1].clone(), head[k + 2].clone()));
        head.drain(k..k + 3);
    }
    use Take::*;
    let a = Args::parse(&head, &[
        ("--func", One), ("--asm-vs", One), ("--orig", One), ("--image", One), ("--va", One), ("--want", One),
        ("--diag", Flag), ("--depth", One), ("--max-compiles", One), ("--emit-c2force", One), ("--jobs", One),
        ("--no-verify", Flag), ("--min-size", One), ("--keep", One), ("--top", One),
    ])?;
    let [src] = &a.free[..] else { return err(format!("want one source file (got {})", a.free.len())) };
    Ok(Opts {
        src: src.clone(),
        func: a.get("--func").ok_or_else(|| Error("the following arguments are required: --func".into()))?.to_string(),
        cl,
        asm_vs: a.get("--asm-vs").or_else(|| a.get("--orig")).map(str::to_string),
        image: a.get("--image").map(str::to_string),
        va: a.get("--va").map(va).transpose()?,
        want: a.all("--want"),
        diag: a.flag("--diag"),
        depth: a.number("--depth", 2)?,
        max_compiles: a.number("--max-compiles", 16)?,
        emit_c2force: a.get("--emit-c2force").map(str::to_string),
        jobs: a.number("--jobs", 4)?,
        no_verify: a.flag("--no-verify"),
        min_size: a.number("--min-size", 8)?,
        keep: a.get("--keep").map(str::to_string),
        top: a.number("--top", 12)?,
        replay,
    })
}

/// One compile's packing.
struct Variant {
    s: Snapshot,
    res: Res,
    bad: Vec<String>,
    asm: String,
    frame: Option<i64>,
}

struct Tool<'a> {
    ws: &'a Workspace,
    info: BuildInfo,
    x64: bool,
    t0: Instant,
}

impl Tool<'_> {
    /// One line on stderr per phase, with the time since the start: a big frame (hundreds of elements, a function of
    /// thousands of instructions) spends minutes in the base compile, the alignments and the model search.
    fn progress(&self, text: &str) {
        eprintln!("slotwant: [{:.1} s] {text}", self.t0.elapsed().as_secs_f64());
    }

    /// A traced compile's packing (or why there is none).
    fn trace_one(&self, o: &Opts, src: &str, keep: &str, note: bool) -> Result<Variant, String> {
        std::fs::create_dir_all(keep).map_err(|e| format!("error: {keep}: {e}"))?;
        let note = |t: String| {
            if note {
                self.progress(&t);
            }
        };
        let stem = toolchain::paths::splitext(toolchain::paths::basename(src)).0.to_string();
        let (status, output, log, asm) = match &o.replay {
            Some((log, asm)) => {
                let to = std::path::Path::new(keep).join(format!("{stem}.asm"));
                std::fs::copy(asm, &to).map_err(|e| format!("error: {asm}: {e}"))?;
                let log = listing::read_text(log).map_err(|e| format!("error: {e}"))?;
                (0, String::new(), log, to.to_string_lossy().into_owned())
            }
            None => {
                let notes = Notes::default();
                let got = compile::trace(self.ws, &self.info, src, &o.cl, Some(keep), &notes);
                notes.print();
                match got {
                    Ok(t) => (t.status, t.output, t.log, t.asm),
                    Err(Failed::Message(e)) => return Err(format!("compile failed: {e}")),
                    Err(Failed::Tool(e)) => return Err(format!("compile failed: {e}")),
                }
            }
        };
        note(format!("base compile: done (cl rc {status}, trace log {} KB); reading the stack packer's events", log.len() / 1024));
        let funcs = compile::functions(&log, &self.info, &o.func).map_err(|e| format!("error: {e}"))?;
        let Some(f) = funcs.first() else {
            return Err(if status != 0 {
                format!("cl rc {status}: {}", cl_errors(&output, 300))
            } else {
                "no stack packing traced".into()
            });
        };
        let s = compile::named_snapshot(f, &self.info, &asm, self.ws_unit().as_ref()).map_err(|e| format!("error: {e}"))?;
        note(format!("base compile: {} frame elements; the packer replayed in the model and checked against the trace",
                     s.elems.len()));
        let res = model_of(&s).run(&s.base_order(), true).map_err(|e| format!("error: {e}"))?;
        let adj = crate::ebpadj::ebp_adjust(&s, &res).map_err(|e| format!("error: {e}"))?;
        let bad = check(&s, &res, &adj);
        let frame = std::path::Path::new(&asm).exists().then(|| our_frame(&asm, &s.func, self.x64)).flatten();
        Ok(Variant { s, res, bad, asm, frame })
    }

    fn ws_unit(&self) -> Option<toolchain::unit::Map> {
        crate::cli::env_unit(self.ws)
    }
}

/// The compiler's error lines from a failed compile's output, warnings dropped; the plain tail when no line says error.
fn cl_errors(text: &str, n: usize) -> String {
    let re = |r: &str| regex::Regex::new(r).ok();
    let (Some(error), Some(warning)) = (re(r"\b(fatal )?error\b"), re(r"\bwarning C\d+")) else { return text.to_string() };
    let errs: Vec<&str> = text.lines().filter(|l| error.is_match(l) && !warning.is_match(l)).map(str::trim).collect();
    if errs.is_empty() {
        let k = text.chars().count().saturating_sub(n);
        text.chars().skip(k).collect()
    } else {
        errs.join("; ").chars().take(n).collect()
    }
}

/// bdiff of our listing's function against the original's listing.
fn bdiff(asm: &str, func: &str, orig: Option<&str>, x64: bool) -> Option<i64> {
    let ours = listing::instrs(asm, func, x64).ok()?;
    let orig = neartriage::listing::orig_text(&listing::read_text(orig?).ok()?, x64).ok()?;
    if ours.decoded.is_none() {
        return Some(regdiff(x64, &ours, &orig));
    }
    let (a, b) = (ours.dec(), orig.dec());
    fn side<'a>(l: &'a Listing, dec: &'a [(String, String, bool, bool)]) -> score::Listing<'a> {
        score::Listing { dec, addrs: l.addrs.as_deref(), relocs: l.relocs, symat: l.symat.as_deref() }
    }
    Some(score::bdiff_of(x64, &side(&ours, &a), &side(&orig, &b), orig.va0).0)
}

fn regdiff(x64: bool, ours: &Listing, orig: &Listing) -> i64 {
    score::regdiff_of(x64, &ours.cs_text(), &orig.cs_text()) as i64
}

/// Instructions that differ between two of our listings (registers and mnemonics, capstone's text of both).
fn code_change(a: &str, b: &str, func: &str, x64: bool) -> Option<i64> {
    let (a, b) = (listing::instrs(a, func, x64).ok()?, listing::instrs(b, func, x64).ok()?);
    Some(regdiff(x64, &a, &b))
}

/// Elements (base names) whose set of slot-mates differs between two packings (offsets may all shift when the frame
/// changes size; which elements share a slot is what an edit really moved).
fn partition_changes(s0: &Snapshot, r0: &Res, r1: &Res, km0: &KeyMap, km1: &KeyMap) -> Vec<String> {
    fn groups<'a>(r: &Res, km: &'a KeyMap) -> HashMap<&'a Key, BTreeSet<&'a Key>> {
        let inv: HashMap<ElemId, &Key> = km.iter().map(|(k, j)| (*j, k)).collect();
        let mut by: HashMap<Option<i64>, BTreeSet<&Key>> = HashMap::new();
        for (i, o) in &r.offs {
            if let Some(k) = inv.get(i) {
                by.entry(*o).or_default().insert(k);
            }
        }
        by.into_values().flat_map(|g| g.clone().into_iter().map(move |k| (k, g.clone()))).collect()
    }
    let (g0, g1) = (groups(r0, km0), groups(r1, km1));
    km0.iter().filter(|(k, _)| g0.contains_key(*k) && g1.contains_key(*k) && g0.get(*k) != g1.get(*k))
        .map(|(_, &i)| s0.ename(i)).collect()
}

/// What one compiled lever did (verified.json).
#[derive(Clone, Serialize)]
struct Verdict {
    met: Vec<String>,
    mw: i64,
    frame: Option<i64>,
    bd: Option<i64>,
    cc: Option<i64>,
    moved: Vec<String>,
    new: Vec<String>,
    lost: Vec<String>,
    exact: bool,
    regroup: Vec<String>,
    at_o: usize,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Judged {
    Compiled(Verdict),
    Failed(String),
}

#[derive(Serialize)]
struct Verified<'a> {
    k: usize,
    edit: &'a str,
    what: &'a str,
    info: &'a Judged,
}

fn frame_text(f: Option<i64>) -> String {
    opt(f)
}

/// The command: its exit status, or the message it stops with.
pub fn run(ws: &mut Workspace, argv: &[String]) -> Result<i32, String> {
    if argv.iter().take_while(|x| *x != "--").any(|x| x == "-h" || x == "--help") {
        println!("{HELP}");
        return Ok(0);
    }
    let msg = |e: Error| format!("slotwant.py: {e}");
    let mut o = options(argv).map_err(msg)?;
    ws.func = Some(o.func.clone());
    let src_path = toolchain::paths::abspath(&o.src);
    let dir = std::path::Path::new(&src_path).parent().map_or_else(String::new, |p| p.to_string_lossy().into_owned());
    o.cl.push(format!("/I{dir}"));
    let info = BuildInfo::load(ws).map_err(|e| e.0)?;
    let x64 = crate::cli::is_x64(ws);
    let tool = Tool { ws, info, x64, t0: Instant::now() };
    let source_bytes = std::fs::read(&src_path).map_err(|e| format!("slotwant: {src_path}: {e}"))?;
    let mut key = source_bytes.clone();
    key.extend(format!("{:?}", (&o.func, &o.cl, ws.env.get("C2_BUILD"))).bytes());
    let h: String = toolchain::hash::sha1(key).to_string().chars().take(10).collect();
    let name = toolchain::paths::splitext(toolchain::paths::basename(&src_path)).0.to_string();
    let wd = o.keep.clone().unwrap_or_else(|| ws.path(&format!("work/slotwant/{name}-{h}")));
    std::fs::create_dir_all(&wd).map_err(|e| format!("slotwant: {wd}: {e}"))?;
    let cwd = std::env::current_dir().map_or_else(|_| ws.root.clone(), |d| d.to_string_lossy().into_owned());
    println!("# slotwant {} --func {}  (work dir {})", toolchain::paths::relpath(&src_path, &cwd), o.func, toolchain::paths::relpath(&wd, &ws.root));

    tool.progress(&format!("base compile: {} traced with the stack packer's hooks (c2 {})", toolchain::paths::basename(&src_path),
                           tool.info.name));
    let base_dir = format!("{wd}/base");
    let base = tool.trace_one(&o, &src_path, &base_dir, true).map_err(|e| format!("slotwant: the base compile: {e}"))?;
    let (s, res, frame0) = (&base.s, &base.res, base.frame);
    let func = s.func.clone();
    println!("# {func}: {} elements, {} colours, T={}, frame {}{}; model {}", s.elems.len(), res.ncols(), res.t,
             frame_text(frame0), if res.sort { " sorted" } else { "" },
             if base.bad.is_empty() { "exact".into() } else { format!("INEXACT ({} differences): what-ifs are weaker", base.bad.len()) });

    let mut orig_path = o.asm_vs.clone();
    let (mut ofr, mut om) = (None, crate::orig::OrigMap::new());
    if o.asm_vs.is_some() || o.image.is_some() {
        let ins = match (&o.asm_vs, &o.image) {
            (Some(p), _) => read_orig(p),
            (None, Some(i)) => image_orig(i, o.va.ok_or_else(|| "slotwant: --image needs --va".to_string())?, x64),
            (None, None) => Ok(vec![]),
        }.map_err(msg)?;
        if o.asm_vs.is_none() {
            let p = format!("{wd}/orig.s");
            let text: String = ins.iter().map(|i| format!("{:08x} {} {}\n", i.0, i.1, i.2)).collect();
            std::fs::write(&p, text).map_err(|e| format!("slotwant: {p}: {e}"))?;
            orig_path = Some(p);
        }
        ofr = frame_alloc(&asm_of(&ins));
        tool.progress(&format!("original: {} instructions aligned with our listing (which of its slots each of our {} \
elements has)", ins.len(), s.elems.len()));
        let mut pop = o.image.as_ref().map(|i| crate::orig::CalleePop::open(i)).transpose().map_err(msg)?;
        let (m, _) = orig_keys(s, &base.asm, &ins, pop.as_mut(), x64).map_err(msg)?;
        om = m;
        if !x64 && !s.f.is_ebp() {
            tool.progress(&format!("original: {} element(s) seen; aligned once more with our push depth", om.len()));
            om = merge_orig(&om, &orig_keys_ourdepth(s, &base.asm, &ins).map_err(msg)?);
        }
        tool.progress(&format!("original: {} element(s) seen in its code", om.len()));
        let agree = om.iter().filter(|(i, v)| res.off(**i) == Some(v.0)).count();
        println!("# original: frame {} (ours {}, {:+}), {} of our elements seen in its code, {agree} at our offset; bdiff {}",
                 frame_text(ofr), frame_text(frame0), frame0.unwrap_or(0) - ofr.unwrap_or(0), om.len(),
                 opt(bdiff(&base.asm, &func, orig_path.as_deref(), x64)));
    }

    let mut wants: Vec<Want> = o.want.iter().map(|w| Want::parse(s, w)).collect::<R<_>>().map_err(|e| e.0)?;
    if wants.is_empty() && !om.is_empty() {
        tool.progress(&format!("wants: derived from the original's slots (pairs of {} element(s))", om.len()));
        if let Some(f) = ofr.filter(|f| Some(*f) != frame0) {
            wants.push(Want::new(Kind::Frame(f), 4));
        }
        let (dw, used) = derive_auto(s, &res.offs, &om, o.min_size, 24);
        if used != o.min_size {
            println!("# no element of {} bytes or more is paired differently: the wants below are those of the small ones \
(--min-size {used})", o.min_size);
            o.min_size = used;
        }
        wants.extend(dw);
    }
    if o.diag || wants.is_empty() {
        println!("\n## wants derived from the original (name the ones that matter with --want)");
        let frame = ofr.filter(|f| *f != 0).map(|f| Want::new(Kind::Frame(f), 1));
        for w in frame.into_iter().chain(derive_wants(s, &res.offs, &om, o.min_size, 60)) {
            let ex = match w.kind {
                Kind::With(a, b) | Kind::Apart(a, b) => format!("   ours {} / {}, orig {} / {}", opt(res.off(a)), opt(res.off(b)),
                                                                 om[&a].0, om[&b].0),
                _ => String::new(),
            };
            println!("  --want '{}'{ex}", w.label(s));
        }
        if wants.is_empty() || o.diag {
            return Ok(0);
        }
    }

    let sizes = s.sizes();
    if let Some(path) = &o.emit_c2force {
        let (mut ls, mut split) = (vec![], HashSet::new());
        for w in wants.iter().filter(|w| !w.met(&res.offs, frame0, &sizes)) {
            match w.kind {
                Kind::With(a, b) => ls.push(format!("cjoin {func} {} {}", s.ename(a), s.ename(b))),
                Kind::Apart(a, b) => {
                    // the one of the two that shares with others in ours leaves its colour (once per element)
                    let x = if split.contains(&a) { b } else { a };
                    if split.insert(x) {
                        ls.push(format!("csplit {func} {}", s.ename(x)));
                    }
                }
                _ => {}
            }
        }
        ls.sort_by_key(|l: &String| !l.starts_with("csplit"));
        let text = format!("# slotwant --emit-c2force: the wants not met, as colour directives. csplit lines first.\n{}",
                           ls.iter().map(|l| format!("{l}\n")).collect::<String>());
        std::fs::write(path, text).map_err(|e| format!("slotwant: {path}: {e}"))?;
        println!("# {} c2force line(s) written to {path} (try: c2force.py SRC --func F --asm-vs ORIG.s --directives {path} \
-- FLAGS; a line refused `conflict` / `size` is a liveness or size difference, i.e. a source question)", ls.len());
    }
    println!("\n## wants ({})", wants.len());
    let mut focus: BTreeSet<ElemId> = BTreeSet::new();
    for w in &wants {
        let met = w.met(&res.offs, frame0, &sizes);
        let mut st = if met { "met".to_string() } else { "NOT met".to_string() };
        if let Kind::Ncol(z, _) = w.kind {
            st += &format!(" (ours {})", ncols(&res.offs, &sizes).get(&z).copied().unwrap_or(0));
        }
        println!("  {:<48} {st}", w.label(s));
        match w.kind {
            Kind::With(a, b) if !met => {
                let (txt, x, y, bl) = why_with(s, res, a, b).map_err(msg)?;
                println!("      why: {txt}");
                focus.extend([x, y]);
                focus.extend(bl);
                if let Some(lg) = res.log.get(&y) {
                    focus.extend(res.arena[lg.res].members.iter().copied());
                }
            }
            Kind::Apart(a, b) => focus.extend([a, b]),
            Kind::At(a, _) => focus.extend([a]),
            _ => {}
        }
    }
    for w in &wants {
        if let Kind::Ncol(z, _) = w.kind {
            for c in res.cols().filter(|c| crate::model::align4(c.size) == z) {
                focus.extend(c.members.iter().copied());
            }
        }
    }
    if focus.is_empty() {
        // frame only: every element of the largest colours
        let mut cols: Vec<_> = res.cols().collect();
        cols.sort_by_key(|c| std::cmp::Reverse(c.size));
        for c in cols.into_iter().take(6) {
            focus.extend(c.members.iter().copied());
        }
    }

    let good = |v: &(i64, usize, usize)| v.1 >= 2 && 2 * v.1 > v.2;
    let orig_part: Vec<(ElemId, i64)> = om.iter()
        .filter(|(i, v)| good(v) && s.elems.get(*i).is_some_and(|e| e.size >= o.min_size && !e.param))
        .map(|(i, v)| (*i, v.0)).collect();
    let ctx = Ctx { wants: &wants, orig_part: &orig_part, orig_frame: ofr };
    let cands = model_edits(s, res, &wants, &focus).map_err(msg)?;
    tool.progress(&format!("model search: {} candidate edits for {} focus element(s) of {}, {} want(s)", cands.len(), focus.len(),
                           s.elems.len(), wants.len()));
    let (base_s, rows) = search::search(s, res, &ctx, &cands, frame0, o.depth, 40, o.top);
    println!("\n(uses:X=N in the model = the packer's reference count of X: one per operand of an instruction that names \
the slot, counted when the stack is packed, i.e. after the optimiser and before the late flow merges, with no loop \
weight. One more = one more instruction reading or writing that slot there: a reload of a spilled `this` is one, a \
member access through a register is none. Equal sizes are visited by uses descending: docs/c2/slots.md 1-3.)");
    let total: i64 = wants.iter().map(|w| w.w).sum();
    println!("\n## model: edits that meet more wants (base: weight {} of {total} met, {} of {} elements share slots as in \
the original, frame {})", base_s[0], base_s[1], orig_part.len(), frame_text(frame0));
    for r in &rows {
        let shown: Vec<String> = r.edits.iter().map(|e| match e.split_once(",conf=") {
            Some((head, _)) if e.starts_with("add:") => format!("{head},conf=<{}>", e.matches('#').count()),
            _ => e.clone(),
        }).collect();
        let j = shown.join(" ");
        let sc: Score = r.score;
        println!("  {:>4}  as orig {:<3} frame {:<6} moved {:<3}  {j}   ({})", sc[0], sc[1], frame_text(r.frame), -sc[3],
                 numbered(s, &j));
        for e in r.edits.iter().filter(|e| e.starts_with("add:bridge")) {
            println!("        add:bridge = the original has an element we lack: {} bytes, live where the smaller one is (its \
conflicts), joining that colour before the larger one is visited", e.split(',').nth(1).unwrap_or(""));
        }
    }
    if rows.is_empty() {
        println!("  no single edit or pair of the model's edits meets more of the wants");
    }

    tool.progress(&format!("model search: done, {} row(s); source levers for {} focus element(s)", rows.len(), focus.len()));
    let listing_text = listing::read_text(&base.asm).map_err(msg)?;
    let Some(func_line) = first_line(&listing_text, &func) else {
        println!("\n(no source lines in the listing: no levers)");
        return Ok(0);
    };
    let src = Source::open(&src_path).map_err(msg)?;
    let body = src.body(func_line).map_err(msg)?;
    let addr = lea_names(&listing_text, &func).map_err(msg)?;
    let model_rows: Vec<Vec<String>> = rows.iter().map(|r| r.edits.clone()).collect();
    let mut lev = levers_for(&src, body, s, &model_rows, &wants, &focus, &addr);
    println!("\n## levers ({} source edits{})", lev.len(), if o.no_verify { ", not compiled" } else { "" });
    if !lev.is_empty() {
        println!("  {}", LEVER_NOTE[usize::from(o.no_verify)]);
    }
    for (k, (ed, why)) in lev.iter().enumerate() {
        let note = if ed.note.is_empty() { String::new() } else { format!("  NOTE {}", ed.note) };
        println!("  [{k}] {:<32} {}   (from {why}){note}", ed.name, ed.what);
    }
    if lev.is_empty() {
        println!("  none: the model's edits name elements that are not address-taken (their lifetimes are their definitions \
and uses: a statement moved, not a scope) or edits with no catalogue lever (uses, pos)");
    }
    if o.no_verify || lev.is_empty() || o.replay.is_some() {
        return Ok(0);
    }
    std::io::stdout().flush().ok();

    let mut rest = lev.split_off(o.max_compiles.min(lev.len()));
    tool.progress(&format!("levers: {} of {} compiled with the slots trace, {} at once (--max-compiles, --jobs)", lev.len(),
                           lev.len() + rest.len(), o.jobs.max(1)));
    let file = toolchain::paths::basename(&src_path).to_string();
    let compile_all = |eds: &[(Edit, String)], first: usize, after: &str| -> Vec<Result<Variant, String>> {
        let results: Vec<Mutex<Option<Result<Variant, String>>>> = eds.iter().map(|_| Mutex::new(None)).collect();
        let next = AtomicUsize::new(0);
        // the source holds a cache of its statements, which the jobs do not share
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel::<(usize, String)>();
            let texts: Vec<Result<String, String>> = eds.iter().map(|e| e.0.apply(&src.text).map_err(|e| e.0)).collect();
            let texts = std::sync::Arc::new(texts);
            for _ in 0..o.jobs.max(1) {
                let tx = tx.clone();
                let (texts, next, results, wd, file, tool, o) = (texts.clone(), &next, &results, &wd, &file, &tool, &o);
                scope.spawn(move || loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some(text) = texts.get(k) else { break };
                    let one = || -> Result<Variant, String> {
                        let text = text.as_ref().map_err(|e| format!("error: {e}"))?;
                        let d = format!("{wd}/v{}", first + k);
                        std::fs::create_dir_all(&d).map_err(|e| format!("error: {d}: {e}"))?;
                        let p = format!("{d}/{file}");
                        std::fs::write(&p, Source::file_bytes(text)).map_err(|e| format!("error: {p}: {e}"))?;
                        tool.trace_one(o, &p, &format!("{d}/t"), false)
                    };
                    let got = one();
                    let said = got.as_ref().err().map_or_else(String::new, |e| format!(": {}", e.chars().take(100).collect::<String>()));
                    if let Ok(mut slot) = results[k].lock() {
                        *slot = Some(got);
                    }
                    let _ = tx.send((k, said));
                });
            }
            drop(tx);
            for (k, said) in rx {
                eprintln!("  compiled [{}] {}{said}{after}", first + k, eds[k].0.name);
            }
        });
        results.into_iter().map(|r| r.into_inner().ok().flatten().unwrap_or_else(|| Err("error: not compiled".into()))).collect()
    };
    let mut results = compile_all(&lev, 0, "");
    // a lever that does not compile gives its place to the next one past --max-compiles
    let bad = results.iter().filter(|r| r.is_err()).count();
    if bad > 0 && !rest.is_empty() {
        let k0 = lev.len();
        rest.truncate(bad);
        results.extend(compile_all(&rest, k0, " (in place of one that did not compile)"));
        lev.extend(rest);
    }

    println!("\n## verified (each lever compiled with the slots trace)");
    tool.progress(&format!("levers: {} compiled ({} failed); each one's packing and code compared with the base and the \
original", lev.len(), results.iter().filter(|r| r.is_err()).count()));
    let km0 = keymap(s);
    let ik0: HashMap<ElemId, &Key> = km0.iter().map(|(k, i)| (*i, k)).collect();
    // (sort key, lever, verdict)
    let mut table: Vec<((i64, i64, i64), usize, Judged)> = vec![];
    for (k, ((ed, _), r)) in lev.iter().zip(&results).enumerate() {
        let v = match r {
            Ok(v) => v,
            Err(e) => {
                let text = format!("did not compile: {}", e.lines().next().unwrap_or("").chars().take(120).collect::<String>());
                table.push(((-1, i64::MIN, i64::MIN), k, Judged::Failed(text)));
                continue;
            }
        };
        let mut km = keymap(&v.s);
        if ed.name.starts_with("share:") {
            // Y is gone: its want is now X's (one element)
            for kk in km0.keys() {
                let Some(alias) = ed.alias.get(&stem(&kk.0)) else { continue };
                if km.contains_key(kk) {
                    continue;
                }
                let of_base: Vec<Option<ElemId>> = km0.keys().filter(|k3| k3.0 == *alias).map(|k3| km.get(k3).copied()).collect();
                let xs: Vec<ElemId> = km.iter().filter(|(k2, j)| k2.0 == *alias && k2.2 == kk.2 && of_base.contains(&Some(**j)))
                    .map(|x| *x.1).collect();
                if let [j] = xs[..] {
                    km.insert(kk.clone(), j);
                }
            }
        }
        let ws: Vec<Option<Want>> = wants.iter().map(|w| w.remap(&km0, s, &km)).collect();
        let szv = v.s.sizes();
        let met: Vec<&Want> = ws.iter().flatten().filter(|w| w.met(&v.res.offs, v.frame, &szv)).collect();
        let lost: Vec<String> = wants.iter().zip(&ws).filter(|x| x.1.is_none()).map(|x| x.0.label(s)).collect();
        let mw: i64 = met.iter().map(|w| w.w).sum();
        let inv: HashMap<ElemId, &Key> = km.iter().map(|(k, j)| (*j, k)).collect();
        let moved: Vec<String> = km0.iter().filter_map(|(kk, &i)| match km.get(kk) {
            None => Some(format!("{} gone", s.ename(i))),
            Some(&j) => (res.off(i) != v.res.off(j)).then(|| format!("{} {}->{}", s.ename(i), opt(res.off(i)), opt(v.res.off(j)))),
        }).collect();
        let new: Vec<String> = v.s.elems.keys().filter(|j| inv.get(j).is_none_or(|k| !km0.contains_key(*k)))
            .map(|&j| v.s.ename(j)).collect();
        let regroup = partition_changes(s, res, &v.res, &km0, &km);
        let at_o = om.iter().filter(|(i, x)| {
            good(x) && ik0.get(i).and_then(|k| km.get(*k)).is_some_and(|&j| v.res.off(j) == Some(x.0))
        }).count();
        let bd = bdiff(&v.asm, &func, orig_path.as_deref(), x64);
        let cc = code_change(&base.asm, &v.asm, &func, x64);
        let target = ofr.unwrap_or(v.frame.unwrap_or(0));
        let sort = (mw, -(v.frame.unwrap_or(0) - target).abs(), -bd.unwrap_or(0));
        table.push((sort, k, Judged::Compiled(Verdict {
            met: met.iter().map(|w| w.text.clone().unwrap_or_else(|| w.label(&v.s))).collect(), mw, frame: v.frame, bd, cc, moved,
            new, lost, exact: v.bad.is_empty(), regroup, at_o,
        })));
    }
    table.sort_by(|a, b| b.0.cmp(&a.0));
    let b0 = bdiff(&base.asm, &func, orig_path.as_deref(), x64);
    let ngood = om.values().filter(|v| good(v)).count();
    let a0 = om.iter().filter(|(i, v)| good(v) && res.off(**i) == Some(v.0)).count();
    let at_base = if om.is_empty() { String::new() } else { format!(", {a0} of {ngood} elements at the original's offset") };
    println!("  base: weight {} of {total}, frame {}, bdiff {}{at_base}", base_s[0], frame_text(frame0), opt(b0));
    for (_, k, judged) in &table {
        let ed = &lev[*k].0;
        let info = match judged {
            Judged::Failed(t) => {
                println!("  [{k}] {:<30} {t}", ed.name);
                continue;
            }
            Judged::Compiled(v) => v,
        };
        let verdict = if info.mw == total { "WANT" } else if info.mw > base_s[0] { "better" } else if info.mw == base_s[0] { "no" } else { "worse" };
        let mut tail = if info.exact { String::new() } else { "  (model inexact)".into() };
        if !om.is_empty() {
            tail += &format!("  at orig {}/{ngood}", info.at_o);
        }
        tail += &if info.frame == frame0 {
            format!("  [compiled: the frame is unchanged, {}]", frame_text(frame0))
        } else {
            format!("  [compiled: frame {} -> {}]", frame_text(frame0), frame_text(info.frame))
        };
        println!("  [{k}] {:<30} {verdict:<6} weight {}/{total}  frame {}  bdiff {} (base {})  code changed {}  regrouped {}{tail}",
                 ed.name, info.mw, frame_text(info.frame), opt(info.bd), opt(b0), opt(info.cc), info.regroup.len());
        if info.mw > base_s[0] || verdict == "WANT" {
            println!("      met: {}", info.met.join("; "));
            println!("{}", ed.diff(&src).map_err(msg)?);
            if !info.regroup.is_empty() {
                let more = if info.regroup.len() > 12 { " ..." } else { "" };
                println!("      regrouped (slot-mates changed): {}{more}",
                         info.regroup.iter().take(12).cloned().collect::<Vec<_>>().join(", "));
            }
            if !info.new.is_empty() {
                println!("      new elements: {}", info.new.iter().take(8).cloned().collect::<Vec<_>>().join(", "));
            }
        }
    }
    let rows: Vec<Verified> = table.iter()
        .map(|(_, k, info)| Verified { k: *k, edit: &lev[*k].0.name, what: &lev[*k].0.what, info }).collect();
    let path = format!("{wd}/verified.json");
    let text = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
    std::fs::write(&path, text).map_err(|e| format!("slotwant: {path}: {e}"))?;
    Ok(0)
}

/// The first source line of the function in the listing.
fn first_line(text: &str, func: &str) -> Option<i64> {
    let (i, j) = neartriage::listing::listing_proc(text, func).ok()?;
    let re = regex::Regex::new(r"(?m)^; (\d+)\s*:").ok()?;
    re.captures(&text[i..j]).and_then(|m| m[1].parse().ok())
}

