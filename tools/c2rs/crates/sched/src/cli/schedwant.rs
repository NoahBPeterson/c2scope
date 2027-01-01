//! `schedwant.py` (which DAG changes give the issue order the original has) and `schedil.py` (which IL order does):
//! the regions found in our code and in the original's, then `want.rs` / `ilorder.rs` per differing region.

use super::{c2sched, emit, finish, flag, globals, join, read_log, stem, trace, usage_error, val, Args, Compile, TempDir};
use crate::build::{flags, short, Model, Result, Sched};
use crate::ilorder::{ilorder, Opts, Record};
use crate::matching::{anchor_map, final_offsets, offset_lines, want_from_listing, want_from_orig, window_note, Ins, Keys, Matchable,
                      Ours, Placement, Wanted};
use crate::models::{by_lex, Xenon};
use crate::ppc;
use crate::region64::Graph64;
use crate::replay::Graph;
use crate::want::{analyse, dagdiff, Reg, WantOpts};
use crate::x64::alias::fn_alias_info;
use crate::x64::log::{hooks as hooks64, parse as parse64};
use crate::x64::tables::Tables;
use crate::x86log::{instr_text, parse, Func, Tid};
use indexmap::IndexMap;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::sync::{Arc, LazyLock};

pub const USAGE: &str = "\
schedwant.py <src> --func F --asm-vs ORIG.s [--asm-func F] [--region K] [--depth 1|2] [--keep DIR | --from-keep DIR] [-- <cl args>]
       schedwant.py <src> --func F --asm-vs ORIG.s --dagdiff [--region K] [-- <cl args>]    our DAG against the
            original's order: the edges that block it (memory edges first), and whether cutting them gives it (sched.md)
       schedwant.py <src> --func F --region K --want-lex 1,2,4,3,... [-- <cl args>]
       schedwant.py <src> --func F --image GAME.pe --va VA [--size N] [-- <cl args>]     Xbox 360: the original's
            words from a game image (--asm-vs ORIG: a /FAsc listing or `ADDRESS WORD` rows), placed by the PowerPC
            aligner (by alliebyte)
       schedwant.py <src> --cuts [--func F] [-- <cl args>]    every region the 81-tuple limit cut
       [--want-src VARIANT.cpp] [--top N] [--edges]

c2sched.py prints what the list scheduler did (heights, successor counts, priorities, issue order). This tool runs
the other way. For each scheduled region whose issue order differs from the original's, it:

  1. finds the original's order: each node's tuple is placed in our listing by its offset in the final IL
     (@Encode@4), that instruction is matched to ORIG.s around the place the two listings align (same text, then
     same text nearby, then same mnemonic in place), and the matched nodes are put in the original's order; when
     that fails, the region's pre-schedule instructions are matched to a window of ORIG.s (mnemonic and the set of
     registers, esp left out); or --want-lex. The last line counts the regions: in the original's order, differing
     (printed), not located. Xbox 360 builds (--c2 6251, --c2 xbox360): the PowerPC aligner by alliebyte (LSC4)
     places each region's issue sequence in our listing (opcode, registers, immediates, displacement, symbol; at one
     place only) and reads the original's order off the words that differ there (one permutation, no repeated word,
     relocated words checked, no data dependence turned round). Anything uncertain is an abstention, printed with its
     reason (`-- region K: abstained: ...`); the original must have our word count;
  2. replays the scheduler with sched.md rules 5-8 (height = 1 + max(successor height + edge latency), priority =
     (height + successors) << 10 | reads memory << 15 | sets the branch flags << 23, then the scheduler state machine
     c2sched.py --verify checks; a breakable dependence does not hold its consumer back, whether it broke in this
     compile or not). The traced order is replayed first as a check;
  3. tries DAG perturbations and replays each one, keeping those that give the wanted order (or more of its
     prefix than the traced DAG does):
       unalias:X        X loses every memory edge (types 0x20/0x40/0x80): X reads/writes a symbol nothing else in the region
                        may alias (rule 4), or goes through the same base register at a disjoint offset
       alias:X          X, a store, gains memory edges to every other store of the region (rule 4a)
       cut:X>Y          one DAG edge removed (memory: aliasing; anti/output: a register reuse; true: a different value)
       ns:X+1, ns:X-1   one more / fewer successor of X (a use added or removed, a value that feeds a push)
       Xbox 360 builds also:
       dep:X>Y          one more memory edge, latency 0, from the memory operation X to a later one Y
       barrier@X        `_ReadWriteBarrier();` after X: a code-less pseudo-op
       slot@X[>Y]       a code-less unit-0 pseudo-op after X with no predecessor (an unused C label); noslot:X removes one
     --depth 2 (the default) also tries pairs (unalias, alias and ns edits only);
  4. prints, for each one that works, what it means in source.

x64 (a build table whose `arch` is x64, cl 17.00; docs/c2/sched17.md 6.3): the DAG is predicted from the region's IL
where that gives the traced order, else the traced one; the same edits, plus
       move:X<Y, move:X>Y   the statement of X moved to just before / after Y: the DAG rebuilt from the moved IL";

pub const SCHEDIL_USAGE: &str = "\
schedil.py <src> --func F --asm-vs ORIG.s [--region K] [--json OUT] [--budget N] [--selftest N]
                  [--keep DIR | --from-keep DIR] [-- <cl args>]                        (--c2 17.00)

schedwant.py perturbs the DAG (edges, successor counts, single statement moves) and replays the scheduler. This tool
keeps the DAG rule and changes only the IL ORDER the scheduler sees: for each region whose issue order differs from
the original's (same instructions, other order; regions and the wanted order are schedwant's), it searches the
orders of the region's tuples (every true register dependence kept; the jcc / label positions fixed) for one that
the model (the DAG predicted from the reordered IL: memory edges follow the new order, register anti / output edges
between two tuples whose order flipped are dropped, as another allocation would not have them) issues in the wanted
order:

  1. hill-climb from our IL order: at the first issue difference (we issue X, the original Y) try Y moved before X,
     X moved after Y and every position between, repaired into a valid order; keep the best; repeat;
  2. the same from the wanted order itself (the original's issue order used as the IL order);
  3. a solution is minimised toward our IL order and reported as the tuple pairs whose order must flip.

Per region the verdict: `solved` (an IL order gives the wanted order), `prio` (no IL order does: at the first
difference the wanted tuple has a lower static priority or is not ready, so the DAG / priorities differ, not the
order), `nomodel` (the DAG of the region is not predicted from its IL: no order can be replayed). --json writes the
regions and schedwant's region map for other tools.

Where no IL order gives it: `edgeedit`, the smallest DAG change (an edge removed, a latency or successor count
changed, a memory edge added) that does; and `gamereg`, the same model with the original's registers renamed onto
the matched tuples: a region the original's allocation alone puts in order is a register-allocation difference.
--selftest N: the search run on N orders the model itself made from random IL orders (how many it finds back).";

/// A located region of the x64 run (schedil --json).
#[derive(Serialize)]
struct RegMap {
    k: usize,
    region: Option<String>,
    n: usize,
    same: bool,
    orig: IndexMap<i64, usize>,
    offs: IndexMap<i64, i64>,
    how: &'static str,
}

struct Schedil {
    opts: Opts,
    records: Vec<Record>,
    regmap: Vec<RegMap>,
}

struct Want<'a> {
    a: &'a Args,
    src: &'a str,
    func: &'a str,
    asm_func: Option<&'a str>,
    region: Option<i64>,
    want_lex: Option<Vec<i64>>,
    opts: WantOpts,
}

/// The original's `VA mnemonic operands` rows (tsweep.orig_instrs).
pub fn orig_instrs(path: &str, x64: bool) -> Result<Vec<Ins>> {
    let text = read_log(path)?;
    Ok(neartriage::listing::orig_text(&text, x64).map_err(|e| format!("{}: {}", path, e))?.rows)
}

/// Our listing's instructions of a function: capstone's text of our bytes and their offsets.
pub fn our_listing(asm: &str, func: &str, x64: bool) -> Option<(Vec<Ins>, Vec<i64>)> {
    let l = neartriage::listing::listing_instrs(asm, func, x64).ok()?;
    let cs = l.cs_text();
    Some((cs, l.addrs.unwrap_or_default()))
}

/// --want-src: the variant's code as the original.
fn variant(b: &Sched, src: &str, hooks: &[String], cl: &[String], func: &str, asm_func: &str, x64: bool) -> Result<Vec<Ins>> {
    let d = TempDir::new("schedwant_")?;
    trace(b, Compile { src, hooks, cl, keep: Some(&d.0), func, only: x64, say: false, env: &[] })?;
    let asm = join(&d.0, &format!("{}.asm", stem(src)));
    let got = our_listing(&asm, asm_func, x64).map(|(cs, addrs)| {
        if addrs.is_empty() {
            cs
        } else {
            let by: BTreeMap<i64, Ins> = addrs.into_iter().zip(cs).collect();
            by.into_values().collect()
        }
    });
    got.filter(|v| !v.is_empty()).ok_or_else(|| format!("--want-src: {} not in the variant's listing", func))
}

struct Original {
    rows: Vec<Ins>,
    keys: Keys,
}

/// The original's order of one region: through our listing, else by instruction keys.
fn locate(reg: &Matchable, offmap: &HashMap<Tid, i64>, ours: Option<&Ours>, orig: Option<&Original>,
          amap: &BTreeMap<usize, usize>, loose: bool) -> (Option<(Wanted, &'static str)>, Placement) {
    let mut pl = Placement::default();
    let Some(orig) = orig else { return (None, pl) };
    if let Some(ours) = ours.filter(|_| !offmap.is_empty() && !amap.is_empty()) {
        let (w, p) = want_from_listing(reg, offmap, ours, &orig.keys, &orig.rows, amap, loose);
        pl = p;
        if let Some(w) = w {
            return (Some((w, "through our listing")), pl);
        }
    }
    let ours = ours.filter(|_| !amap.is_empty()).map(|o| (o.cs, amap));
    (want_from_orig(reg, &orig.rows, ours).map(|w| (w, "by instruction keys")), pl)
}

#[derive(Default)]
struct Stats {
    same: usize,
    differ: usize,
    lost: usize,
}

impl Stats {
    fn total(&self) -> usize {
        self.same + self.differ + self.lost
    }
}

fn summary(s: &Stats, placed_by_offsets: bool) -> String {
    format!("# {} regions with 2+ instructions: {} in the original's order, {} differ{}, {} not located in the original{}\n", s.total(),
            s.same, s.differ, if s.differ > 0 { " (above)" } else { "" }, s.lost,
            if placed_by_offsets { "" } else { " (no final-IL offsets: matched by pre-schedule instruction keys only)" })
}

/// The wanted order of --want-lex: the nodes named, then the rest by lex index.
fn wanted_lex(lexes: &[i64], reg: &Reg, strict: bool) -> Result<Vec<Tid>> {
    let bylex: HashMap<i64, Tid> = reg.keys().into_iter().map(|t| (reg.lex(t), t)).collect();
    let mut want = vec![];
    for x in lexes {
        match bylex.get(x) {
            Some(&t) => want.push(t),
            None if strict => return Err(format!("--want-lex: no node {} in the region", x)),
            None => {}
        }
    }
    let rest: Vec<Tid> = reg.by_lex().into_iter().filter(|t| !want.contains(t)).collect();
    want.extend(rest);
    Ok(want)
}

fn rows(reg: &Reg, out: &mut String) {
    let w = if reg.x64() { 8 } else { 6 };
    for t in reg.by_lex() {
        let (ht, ns, fl, prio) = reg.facts(t);
        let _ = writeln!(out, "   {:>3} ht {:>2} ns {} {:<4} {:>w$}  {}", reg.lex(t), ht, ns, flags(fl), format!("{:x}", prio),
                         short(reg.text(t)), w = w);
    }
}

/// One differing region: its report, or the diff of its DAG, or schedil's search.
#[allow(clippy::too_many_arguments)]
fn region_report(b: &Sched, w: &Want, reg: &Reg, want: &[Tid], pl: &Placement, at: (&str, usize), il: &mut Option<Schedil>,
                 out: &mut String) -> Result<()> {
    if let Some(s) = il {
        if let Some(rec) = ilorder(reg, want, pl, s.opts, out)? {
            s.records.push(rec);
        }
        return Ok(());
    }
    if w.a.has("--dagdiff") {
        dagdiff(reg, want, Some(at), out)?;
        return Ok(());
    }
    analyse(b, reg, want, w.opts, out)
}

/// The final-IL hook of the scratch report: it places every scheduled tuple in our listing.
fn encode_hook(b: &Sched) -> Result<Option<String>> {
    let (h, _) = trace::regs_hooks::of(&b.core_build()?)?;
    Ok(h.scratch.into_iter().flatten().find(|h| h.starts_with("@Encode@")))
}

/// The probes of one schedwant run.
pub fn probes(b: &Sched) -> Result<Vec<String>> {
    if b.is_x64() {
        let mut h = hooks64(b, false, true)?;
        h.push(format!("@Encode@4{}", trace::ilcmd::IlHooks::of(&b.core_build()?)?.spec));
        return Ok(h);
    }
    let mut h = c2sched::hooks(b)?;
    h.extend(encode_hook(b)?);
    Ok(h)
}

/// --cuts: the regions of exactly 81 nodes (SchBlockTail's limit), per function.
fn cuts_report(b: &Sched, funcs: &[Func], asm: &str, log: &str, nhooks: usize, out: &mut String) {
    static OP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^_?OP[A-Z]").expect("a constant pattern"));
    let mut n = 0;
    for f in funcs {
        let txt = instr_text(&f.pre, &f.regions, b);
        let lines = offset_lines(asm, &f.name);
        let offmap = if lines.is_empty() { HashMap::new() } else { final_offsets(log, &f.name, nhooks, false) };
        for (k, r) in f.regions.iter().enumerate() {
            let by: Vec<Tid> = by_lex(r);
            if by.len() != 81 {
                continue;
            }
            n += 1;
            let ps: Vec<String> = by.iter().filter_map(|t| {
                let code = txt.get(t)?.split_whitespace().next()?;
                if !OP.is_match(code) {
                    return None;
                }
                let line = offmap.get(t).and_then(|o| lines.get(o)).map_or(String::new(), |l| format!(" (source line {})", l));
                Some(format!("lex {} {}{}", r.nodes[t].lex, code.trim_start_matches('_'), line))
            }).collect();
            let q = |t: &Tid| short(txt.get(t).map_or("?", String::as_str));
            let next = f.regions.get(k + 1).and_then(|r2| by_lex(r2).first().map(q));
            let _ = writeln!(out, "{} region {}: cut after 81 tuples", f.name, k);
            let _ = writeln!(out, "   tuples that emit no code: {}", if ps.is_empty() { "none".to_string() } else { ps.join(", ") });
            let _ = writeln!(out, "   the region's last three: {}", by[by.len() - 3..].iter().map(q).collect::<Vec<_>>().join("  /  "));
            let _ = writeln!(out, "   after the cut: {}", next.unwrap_or_else(|| "(the next region is not in the trace: fewer than 2 instructions, or the function's end)".into()));
        }
    }
    let _ = writeln!(out, "{} region(s) cut by the 81-tuple limit in {} function(s) traced. One tuple more or fewer before a cut moves it by one instruction: a parenthesised float expression (OPPAREN) is such a tuple, and an instruction left outside changes the flags edges at the region's end (docs/c2/sched.md rule 2).", n, funcs.len());
}

/// Xbox 360 --asm-vs / --image: the original's order per region from the PowerPC aligner, then the replay and search.
fn main_ppc(b: &Sched, w: &Want, funcs: &[Func], ours: Result<(Vec<ppc::Ins>, ppc::Code)>, xenon: &Arc<Xenon>) -> Result<()> {
    let (code, (words, relocs)) = ours.map_err(|e| format!("schedwant: our listing / object of {} cannot be read: {}", w.func, e))?;
    let f = funcs.last().ok_or("no function")?;
    let name = f.name.as_str();
    let func = w.asm_func.unwrap_or(name);
    let size = w.a.int("--size", 10)?.map_or(4 * words.len(), |s| s as usize);
    let got = match w.a.get("--image") {
        Some(image) => ppc::orig_words(None, func, Some(image), w.a.int("--va", 16)?, size),
        None => ppc::orig_words(w.a.get("--asm-vs"), func, None, w.a.int("--va", 16)?, size),
    };
    let (orig, base) = got.map_err(|e| format!("schedwant: the original's words: {}", e))?;
    let full = instr_text(&f.pre, &f.regions, b); // with the extended dump's ` ; ` notes
    let txt: HashMap<Tid, String> = full.iter().map(|(&t, v)| (t, v.split(" ; ").next().unwrap_or("").to_string())).collect();
    let table = ppc::Table::of(b)?;
    let regs = ppc::regions_of(&f.regions, &full);
    let res = ppc::align(&table, &regs, &code, &words, &relocs, &orig, base);
    let runs = if funcs.len() > 1 { format!(" (the last of {} Schedule runs)", funcs.len()) } else { String::new() };
    let at = if base != 0 { format!(" at {:08x}", base) } else { String::new() };
    let mut out = String::new();
    let _ = writeln!(out, "== {}: {} regions{}; the original: {} words{}, ours {} (PowerPC aligner by alliebyte, tools/x360/ppcalign.py)", name, f.regions.len(), runs,
                     orig.len(), at, words.len());
    if orig.len() != words.len() {
        out.push_str("   the word counts differ: every region abstains. Match the instruction count first (x360check --diff)\n");
    }
    let mut stats = Stats::default();
    let mut why: IndexMap<String, usize> = IndexMap::new();
    for (k, r) in f.regions.iter().enumerate() {
        let Some((p, v)) = res.get(&k).filter(|_| w.region.is_none_or(|x| x == k as i64)) else { continue };
        let g = Graph::new(b, r, Some(xenon.clone()))?;
        let reg = Reg::X86(g, txt.clone());
        let range = || p.lines.iter().flatten().map(|x| *x.1);
        let how = p.how.as_deref().unwrap_or("");
        match v.status {
            ppc::Status::Same => {
                stats.same += 1;
                if w.region.is_some() {
                    let _ = writeln!(out, "-- region {}: the original has the traced order (placed at +0x{:x}, {})", k,
                                     4 * range().min().unwrap_or(0), how);
                }
            }
            ppc::Status::Abstain => {
                stats.lost += 1;
                let reason = v.why.clone().unwrap_or_default();
                *why.entry(reason.clone()).or_insert(0) += 1;
                let at: Vec<String> = v.lines.iter().map(|i| format!("+0x{:x}", 4 * i)).collect();
                let tail = if at.is_empty() { String::new() } else { format!("; differing words at {}", at.join(" ")) };
                let _ = writeln!(out, "-- region {}: abstained: {}{}", k, reason, tail);
            }
            ppc::Status::Reordered => {
                stats.differ += 1;
                let want = wanted_lex(v.wanted.as_deref().unwrap_or(&[]), &reg, true)?;
                let pairs: Vec<String> = v.pairs.iter().flatten().map(|(x, y)| format!("{}<{}", y, x)).collect();
                let _ = writeln!(out, "-- region {} ({} instrs; placed at +0x{:x}..+0x{:x}, {}; {} words moved; lex pairs the other way round: {})",
                                 k, reg.len(), 4 * range().min().unwrap_or(0), 4 * range().max().unwrap_or(0), how, v.lines.len(), pairs.join(" "));
                rows(&reg, &mut out);
                region_report(b, w, &reg, &want, &Placement::default(), (name, k), &mut None, &mut out)?;
            }
        }
        emit(&out);
        out.clear();
    }
    let mut reasons: Vec<(&String, &usize)> = why.iter().collect();
    reasons.sort_by_key(|x| std::cmp::Reverse(*x.1));
    let reasons: Vec<String> = reasons.iter().map(|(w, n)| format!("{} {}", n, w)).collect();
    let tail = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
    let _ = writeln!(out, "# {} regions with 2+ instructions: {} in the original's order, {} differ{}, {} abstained{}", stats.total(),
                     stats.same, stats.differ, if stats.differ > 0 { " (above)" } else { "" }, stats.lost, tail);
    emit(&out);
    Ok(())
}

fn main_x86(b: &Sched, w: &Want, il: &mut Option<Schedil>) -> Result<i32> {
    let a = w.a;
    let xenon_build = b.model == Model::Xenon;
    // Xbox 360: x86's listing aligner reads x86 rows and register names; the original's order comes from the PowerPC
    // aligner instead
    let is_ppc = xenon_build && (a.has("--asm-vs") || a.has("--image")) && w.want_lex.is_none() && !a.has("--want-src");
    let cuts = a.has("--cuts");
    let sched_hooks = c2sched::hooks(b)?;
    let enc = encode_hook(b)?;
    let mut hooks = sched_hooks.clone();
    hooks.extend(enc.clone());
    if is_ppc {
        hooks[0] = ppc::extended(&hooks[0]); // call symbols and branch conditions for the match
    }
    let temp;
    let (kd, rc, output, log) = match a.get("--from-keep") {
        Some(d) => (d.to_string(), 0, String::new(), read_log(&join(d, "c2trace.log"))?),
        None => {
            let kd = match a.get("--keep") {
                Some(k) => k.to_string(),
                None => {
                    temp = TempDir::new("schedwant_")?;
                    temp.0.clone()
                }
            };
            let t = trace(b, Compile { src: w.src, hooks: &hooks, cl: &a.cl, keep: Some(&kd), func: w.func, only: false, say: false, env: &[] })?;
            (kd, t.status, t.output, t.log)
        }
    };
    let asm = join(&kd, &format!("{}.asm", stem(w.src)));
    let asm_func = w.asm_func.unwrap_or(w.func);
    let ours = our_listing(&asm, asm_func, false);
    let srcline = offset_lines(&asm, asm_func);
    let funcs = parse(&log, w.func, b)?;
    let mut out = String::new();
    if cuts {
        cuts_report(b, &funcs, &asm, &log, sched_hooks.len(), &mut out);
        emit(&out);
        return Ok(0);
    }
    let ppc_ours = funcs.last().filter(|_| is_ppc).map(|f| -> Result<(Vec<ppc::Ins>, ppc::Code)> {
        let code = ppc::listing(&read_log(&asm)?, &f.name)?;
        Ok((code, ppc::coff(&join(&kd, &format!("{}.obj", stem(w.src))), &f.name)?))
    });
    if rc != 0 {
        emit(&output);
    }
    if funcs.is_empty() {
        return Err(format!("function '{}' never reached Schedule", w.func));
    }
    let xenon = if xenon_build { Some(Arc::new(Xenon::of(b)?)) } else { None };
    if let (Some(ours), Some(x)) = (ppc_ours, &xenon) {
        main_ppc(b, w, &funcs, ours, x)?;
        return Ok(0);
    }
    let mut orig = match a.get("--asm-vs") {
        Some(p) => Some(orig_instrs(p, false)?),
        None => None,
    };
    if let Some(v) = a.get("--want-src") {
        orig = Some(variant(b, v, &sched_hooks, &a.cl, w.func, asm_func, false)?);
    }
    let orig = orig.map(|rows| Original { keys: Keys::of(&rows), rows });
    let ours = ours.as_ref().map(|(cs, addrs)| Ours::new(cs, addrs));
    let amap = match (&ours, &orig) {
        (Some(o), Some(g)) => anchor_map(o.cs, &g.rows, false),
        _ => BTreeMap::new(),
    };
    let offmap = if enc.is_some() && ours.as_ref().is_some_and(|o| !o.addrs.is_empty()) {
        final_offsets(&log, w.func, sched_hooks.len(), false)
    } else {
        HashMap::new()
    };
    let mut stats = Stats::default();
    // x86: one Schedule run per function. The Xbox 360 builds schedule twice (before allocation and from
    // dop2_CodegenFinish); the listing's order is the last run's
    let f = if xenon_build { funcs.last() } else { funcs.first() }.ok_or("no function")?;
    let txt = instr_text(&f.pre, &f.regions, b);
    let runs = if xenon_build && funcs.len() > 1 { format!(" (the last of {} Schedule runs)", funcs.len()) } else { String::new() };
    let _ = writeln!(out, "== {}: {} regions{}", f.name, f.regions.len(), runs);
    for (k, r) in f.regions.iter().enumerate() {
        if w.region.is_some_and(|x| x != k as i64) {
            continue;
        }
        let g = Graph::new(b, r, xenon.clone())?;
        if g.nodes.len() < 2 {
            continue;
        }
        let n = g.nodes.len();
        let reg = Reg::X86(g, txt.clone());
        let mut pl = Placement::default();
        let want = match &w.want_lex {
            Some(l) => {
                let want = wanted_lex(l, &reg, true)?;
                let _ = writeln!(out, "-- region {} ({} instrs)", k, n);
                want
            }
            None => {
                let Reg::X86(g, _) = &reg else { continue };
                let lex = |t: Tid| reg.lex(t);
                let text = |t: Tid| txt.get(&t).cloned();
                let m = Matchable { nodes: reg.keys(), lex: &lex, text: &text, order: &g.order };
                let (got, p) = locate(&m, &offmap, ours.as_ref(), orig.as_ref(), &amap, false);
                pl = p;
                let Some((got, how)) = got else {
                    stats.lost += 1;
                    if w.region.is_some() {
                        let _ = writeln!(out, "-- region {}: no window of the original matches its instructions", k);
                    }
                    continue;
                };
                if got.order == reg.order() {
                    stats.same += 1;
                    if w.region.is_some() {
                        let _ = writeln!(out, "-- region {}: the original has the traced order ({} of {} instructions matched {})", k,
                                         got.matched, n, how);
                    }
                    continue;
                }
                stats.differ += 1;
                let _ = writeln!(out, "-- region {} ({} instrs; original window at line {}, {} of {} instructions matched {})", k, n,
                                 got.start + 1, got.matched, n, how);
                if how == "through our listing" {
                    if let Some(note) = window_note(pl.window) {
                        let _ = writeln!(out, "   {}", note);
                    }
                }
                if n == 81 && !xenon_build {
                    // sched.md rule 2: SchBlockTail ends a region after 81 tuples, code or not. The block's next
                    // instruction is then outside it; if that one reads or writes flags, this region's last flags
                    // writer gets output edges it would not have with the reader inside (SchmdPseudoCCDef)
                    let ps: Vec<String> = reg.by_lex().into_iter()
                        .filter(|t| txt.get(t).and_then(|x| x.split_whitespace().next()).is_some_and(|x| x.trim_start_matches('_').starts_with("OP")))
                        .map(|t| {
                            let line = offmap.get(&t).and_then(|o| srcline.get(o)).map_or(String::new(), |l| format!(" (source line {})", l));
                            format!("{}{}", reg.lex(t), line)
                        })
                        .collect();
                    let tail = if ps.is_empty() {
                        "No tuple here is a pseudo-op; a Riscify split put back after Schedule (13.10) also counts without code.".to_string()
                    } else {
                        format!("Tuples here that emit no code and still count: lex {} (an OPPAREN is a parenthesised float expression: `-(a * b)` has one, `a * -b` has none)", ps.join(", "))
                    };
                    let _ = writeln!(out, "   cut by the 81-tuple limit, not by a label or a branch: the block goes on after this region. The original's region may hold one tuple fewer (then what follows is inside it, and a flags writer at this region's end has no output edges). {}", tail);
                }
                got.order
            }
        };
        rows(&reg, &mut out);
        region_report(b, w, &reg, &want, &pl, (&f.name, k), il, &mut out)?;
        emit(&out);
        out.clear();
    }
    if w.want_lex.is_none() {
        out.push_str(&summary(&stats, !offmap.is_empty()));
    }
    emit(&out);
    Ok(rc)
}

fn main_x64(b: &Sched, w: &Want, il: &mut Option<Schedil>) -> Result<i32> {
    let a = w.a;
    let tables = Tables::new(b);
    let mut hooks = hooks64(b, false, true)?;
    let hk = hooks.len();
    hooks.push(format!("@Encode@4{}", trace::ilcmd::IlHooks::of(&b.core_build()?)?.spec));
    let cl = if a.cl.is_empty() { vec!["/O2".to_string()] } else { a.cl.clone() };
    let temp;
    let (kd, rc, output, log) = match a.get("--from-keep") {
        Some(d) => (d.to_string(), 0, String::new(), read_log(&join(d, "c2trace.log"))?),
        None => {
            let kd = match a.get("--keep") {
                Some(k) => k.to_string(),
                None => {
                    temp = TempDir::new("schedwant_")?;
                    temp.0.clone()
                }
            };
            let env: &[(&str, &str)] = &[("C2TRACE_ILPAS", "1")];
            let t = trace(b, Compile { src: w.src, hooks: &hooks, cl: &cl, keep: Some(&kd), func: w.func, only: true, say: false, env })?;
            (kd, t.status, t.output, t.log)
        }
    };
    let asm_func = w.asm_func.unwrap_or(w.func);
    let ours = our_listing(&join(&kd, &format!("{}.asm", stem(w.src))), asm_func, true);
    if rc != 0 {
        emit(&output);
    }
    let fns: Vec<_> = parse64(&tables, &log)?.into_iter()
        .filter(|f| c2core::func_match(w.func, &f.func) && f.regions.iter().any(|r| !r.sel.is_empty()))
        .collect();
    let Some(f) = fns.first() else { return Err(format!("function '{}' never reached Schedule", w.func)) };
    let mut orig = match a.get("--asm-vs") {
        Some(p) => Some(orig_instrs(p, true)?),
        None => None,
    };
    if let Some(v) = a.get("--want-src") {
        orig = Some(variant(b, v, &hooks64(b, false, false)?, &cl, w.func, asm_func, true)?);
    }
    let orig = orig.map(|rows| Original { keys: Keys::of(&rows), rows });
    let ours = ours.as_ref().map(|(cs, addrs)| Ours::new(cs, addrs));
    let amap = match (&ours, &orig) {
        (Some(o), Some(g)) => anchor_map(o.cs, &g.rows, true),
        _ => BTreeMap::new(),
    };
    let offid = if ours.as_ref().is_some_and(|o| !o.addrs.is_empty()) { final_offsets(&log, w.func, hk, true) } else { HashMap::new() };
    let mut stats = Stats::default();
    let model = f.model();
    let info = fn_alias_info(&tables, f)?;
    let regions: Vec<_> = f.regions.iter().filter(|r| !r.sel.is_empty()).collect();
    let mut out = String::new();
    let _ = writeln!(out, "== {}: {} regions (x64, {} model)", f.func, regions.len(), model.name());
    for (k, r) in regions.iter().enumerate() {
        if w.region.is_some_and(|x| x != k as i64) || r.sel.len() < 2 {
            continue;
        }
        let g = Graph64::new(&tables, r, model, Some(info.clone()))?;
        let tid = g.tid.clone();
        let (how_dag, static_same) = (g.how.text(), g.static_same);
        let order = g.order.clone();
        let txt = g.txt.clone();
        let reg = Reg::X64(Box::new(g), &tables);
        let n = reg.len();
        let mut pl = Placement::default();
        let want = match &w.want_lex {
            Some(l) => {
                let want = wanted_lex(l, &reg, false)?;
                let _ = writeln!(out, "-- region {} ({} instrs)", k, n);
                want
            }
            None => {
                let offmap: HashMap<Tid, i64> = tid.iter()
                    .filter_map(|(&t, i)| Some((t, *offid.get(&i64::from_str_radix(i, 16).ok()?)?)))
                    .collect();
                let lex = |t: Tid| t;
                let text = |t: Tid| txt.get(&t).cloned();
                let m = Matchable { nodes: reg.keys(), lex: &lex, text: &text, order: &order };
                let (got, p) = locate(&m, &offmap, ours.as_ref(), orig.as_ref(), &amap, true);
                pl = p;
                let Some((got, how)) = got else {
                    stats.lost += 1;
                    if w.region.is_some() {
                        let _ = writeln!(out, "-- region {}: no window of the original matches its instructions", k);
                    }
                    continue;
                };
                if let Some(s) = il {
                    s.regmap.push(RegMap { k, region: tid.keys().min().map(|t| tid[t].clone()), n, same: got.order == order,
                                           orig: pl.matches.clone(), offs: pl.offs.clone(), how });
                }
                if got.order == order {
                    stats.same += 1;
                    if w.region.is_some() {
                        let _ = writeln!(out, "-- region {}: the original has the traced order ({} of {} instructions matched {})", k,
                                         got.matched, n, how);
                    }
                    continue;
                }
                stats.differ += 1;
                let _ = writeln!(out, "-- region {} ({} instrs; original window at line {}, {} of {} instructions matched {})", k, n,
                                 got.start + 1, got.matched, n, how);
                got.order
            }
        };
        let _ = writeln!(out, "   DAG: {}; static priorities recomputed from it: {} of {} equal", how_dag, static_same, n);
        rows(&reg, &mut out);
        region_report(b, w, &reg, &want, &pl, (&f.func, k), il, &mut out)?;
        emit(&out);
        out.clear();
    }
    if w.want_lex.is_none() {
        out.push_str(&summary(&stats, !offid.is_empty()));
    }
    emit(&out);
    Ok(rc)
}

const OPTS: [super::Opt; 16] = [val("--func"), flag("--cuts"), val("--asm-vs"), val("--asm-func"), val("--image"), val("--va"),
    val("--size"), val("--want-src"), val("--region"), val("--want-lex"), val("--depth"), val("--top"), flag("--edges"),
    flag("--dagdiff"), val("--keep"), val("--from-keep")];

/// Status 2 with the usage for a command line that cannot run, else the tool's own status.
fn main(argv: &[String], usage: &str, il: &mut Option<Schedil>) -> i32 {
    let a = match Args::parse(argv, &OPTS) {
        Ok(a) => a,
        Err(e) => return usage_error(usage, &e),
    };
    let fail = |e: &str| usage_error(usage, e);
    let Some(src) = a.pos.first().cloned() else { return fail("the following arguments are required: src") };
    let cuts = a.has("--cuts");
    let func = a.get("--func").unwrap_or("").to_string();
    if cuts && func.is_empty() {
        std::env::set_var("C2TRACE_FUNC", ""); // every function of the unit is logged
    } else if func.is_empty() {
        return fail("need --func F (only --cuts goes without)");
    }
    if !cuts && !["--asm-vs", "--want-lex", "--want-src", "--image"].iter().any(|o| a.has(o)) {
        return fail("need --asm-vs ORIG.s, --image GAME --va VA (Xbox 360), --want-src VARIANT.cpp or --region K --want-lex ...");
    }
    if a.has("--image") && !a.has("--va") {
        return fail("--image needs --va VA");
    }
    let parsed = (|| -> Result<(Option<i64>, Option<Vec<i64>>, WantOpts)> {
        a.int("--va", 16)?;
        a.int("--size", 10)?;
        let lex = match a.get("--want-lex") {
            Some(v) => Some(v.split(',').map(|x| x.trim().parse().map_err(|_| format!("--want-lex: {:?}", x))).collect::<Result<Vec<i64>>>()?),
            None => None,
        };
        let opts = WantOpts { depth: a.int("--depth", 10)?.unwrap_or(2), top: a.int("--top", 10)?.unwrap_or(12).max(0) as usize,
                              edges: a.has("--edges") };
        Ok((a.int("--region", 10)?, lex, opts))
    })();
    let (region, want_lex, opts) = match parsed {
        Ok(x) => x,
        Err(e) => return fail(&e),
    };
    finish((|| {
        let b = Sched::here()?;
        if a.has("--image") && b.model != Model::Xenon {
            return Ok(usage_error(usage, "--image is for the Xbox 360 builds (--c2 6251, --c2 xbox360); x86: --asm-vs ORIG.s"));
        }
        // the build first: without --c2 / C2_BUILD this is 14.00, and another build's order differs
        let how = if std::env::var("C2_BUILD").is_ok_and(|x| !x.is_empty()) { "--c2 / C2_BUILD" } else {
            "the default build: neither --c2 nor C2_BUILD is set"
        };
        println!("# schedwant: c2 {} ({})", b.name, how);
        let w = Want { a: &a, src: &src, func: &func, asm_func: a.get("--asm-func"), region, want_lex: want_lex.clone(), opts };
        if b.is_x64() {
            main_x64(&b, &w, il)
        } else if il.is_some() {
            Err("schedil: the x64 builds only (--c2 17.00)".into())
        } else {
            main_x86(&b, &w, il)
        }
    })())
}

pub fn run(argv: Vec<String>) -> i32 {
    let argv = globals(&argv);
    if argv.iter().take_while(|x| *x != "--").any(|x| x == "-h" || x == "--help") {
        println!("usage: {}", USAGE);
        return 0;
    }
    main(&argv, USAGE, &mut None)
}

pub fn run_schedil(argv: Vec<String>) -> i32 {
    let argv = globals(&argv);
    if argv.is_empty() || argv[0] == "-h" || argv[0] == "--help" {
        println!("usage: {}", SCHEDIL_USAGE);
        return 0;
    }
    // schedil's own options are taken out first; the rest is schedwant's command line
    let mut rest = vec![];
    let (mut json, mut opts) = (None, Opts { budget: 600, selftest: 0 });
    let mut it = argv.into_iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--json" => json = it.next(),
            "--budget" | "--selftest" => {
                let Some(v) = it.next().and_then(|v| v.parse().ok()) else { return usage_error(SCHEDIL_USAGE, &format!("{} N", x)) };
                if x == "--budget" {
                    opts.budget = v;
                } else {
                    opts.selftest = v;
                }
            }
            _ => rest.push(x),
        }
    }
    let mut il = Some(Schedil { opts, records: vec![], regmap: vec![] });
    let rc = main(&rest, SCHEDIL_USAGE, &mut il);
    let Some(il) = il else { return rc };
    if rc != 0 {
        return rc;
    }
    let r = &il.records;
    let count = |v: &str| r.iter().filter(|x| x.verdict == v).count();
    println!("# schedil: {} differing regions: {} solved by IL order, {} priority / DAG differs, {} unsolved, {} no model; with the original's registers: {} by registers alone, {} by registers + IL order",
             r.len(), count("solved"), count("prio"), count("unsolved"), count("nomodel"), r.iter().filter(|x| x.by_registers().0).count(),
             r.iter().filter(|x| x.by_registers().1).count());
    if let Some(p) = json {
        #[derive(Serialize)]
        struct Out<'a> {
            regions: &'a [Record],
            regmap: &'a [RegMap],
        }
        let text = serde_json::to_string_pretty(&Out { regions: r, regmap: &il.regmap });
        match text.map_err(|e| e.to_string()).and_then(|t| std::fs::write(&p, t).map_err(|e| format!("{}: {}", p, e))) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        }
    }
    rc
}
