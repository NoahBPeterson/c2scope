//! neartriage: which kind of difference keeps a near miss from matching, read from two listings (no compile).
//! `c2scope neartriage ARGS..` is tools/neartriage.py's command line (docs/c2/neartriage.md).

pub mod api;
pub mod cases;
pub mod classify;
pub mod cli;
pub mod facts;
pub mod ins;
pub use ::listing::{asm as listing, coff, decode, jumptables};
pub mod next;
pub mod perturb;
pub mod read;
pub mod regions;
pub mod result;
pub mod slotwalk;
pub mod util;

pub use cli::run;

use crate::ins::{set_shapes, side, Side};
use crate::listing::Listing;
use crate::next::{Ctx, Target};
use crate::result::{AddendRow, Class, Components, Res, ORDER};
use crate::util::Counter;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Which of the original's instructions a draft does not have: (address, more than registers and slots differs). An
/// instruction only the draft has counts at the original's instruction before it. va: its low 32 bits are enough.
pub fn apart(x64: bool, image: &str, va: u32, size: usize, obj: &str, func: &str) -> Result<Vec<(u32, bool)>, String> {
    let base = read::Image::open(image)?.base as i64;
    let orig = read::read_image(x64, image, (base & !0xffff_ffff) | i64::from(va), size, &[])?;
    let want = read::Want { func: Some(func), va: None, osize: None, strict: false };
    let (a, b) = sides(x64, &orig, &read::read_draft(x64, obj, &want)?.0);
    let (pairs, missing, extra) = classify::align(&a, &b, false);
    let at: BTreeMap<usize, usize> = pairs.iter().map(|&(i, j)| (j, i)).collect();
    let mut out: BTreeMap<usize, bool> =
        pairs.iter().filter(|&&(i, j)| a.x[i].key != b.x[j].key).map(|&(i, j)| (i, a.x[i].mid != b.x[j].mid)).collect();
    out.extend(missing.into_iter().map(|i| (i, true)));
    out.extend(extra.into_iter().map(|j| (at.range(..j).next_back().map_or(0, |(_, &i)| i), true)));
    Ok(out.into_iter().filter_map(|(i, form)| a.x.get(i)?.va.map(|v| (v as u32, form))).collect())
}

/// The two listings as Sides with their shapes set the same way (one frame register, far addresses masked).
pub fn sides(x64: bool, orig: &Listing, draft: &Listing) -> (Side, Side) {
    let va0 = orig.va0;
    let (lo, hi, mut known) = draft.address_range(x64, va0);
    known.extend(orig.address_range(x64, va0).2); // (two objects: both know their constants)
    let rng = (lo, hi, known);
    let (mut a, mut b) = (side(x64, orig, va0, Some(&rng)), side(x64, draft, va0, Some(&rng)));
    if a.frame_reg != b.frame_reg {
        // one side sets up a frame pointer: read ebp as the frame on both
        let fr = a.frame_reg.clone().or_else(|| b.frame_reg.clone());
        set_shapes(&mut a, fr.as_deref());
        set_shapes(&mut b, fr.as_deref());
    }
    if !x64 {
        classify::far_addresses(&mut a, &mut b);
    }
    (a, b)
}

/// A relocated field of the draft that reads another offset of its symbol than the original's: `values`.
fn addend_values(x64: bool, res: &mut Res, orig: &Listing, draft: &Listing) {
    let dd = draft.dec();
    let od = orig.dec();
    let listing = |l: &Listing| l.addrs.clone();
    let (da, oa) = (listing(draft), listing(orig));
    let of = |l: &Listing, dec: &[listing::Dec], a: &Option<Vec<i64>>, f: &mut dyn FnMut(&c2force::score::Listing)| {
        f(&c2force::score::Listing { dec, addrs: a.as_deref(), relocs: l.relocs, symat: l.symat.as_deref() })
    };
    let mut rows: Vec<c2force::score::Addend> = vec![];
    if draft.decoded.is_some() && orig.decoded.is_some() {
        of(draft, &dd, &da, &mut |d| of(orig, &od, &oa, &mut |o| rows = c2force::score::bdiff_of(x64, d, o, orig.va0).1));
    }
    let mut rows: Vec<AddendRow> = rows.into_iter().map(|r| (r.symbol, r.our_va, r.orig_va, r.ours, r.orig, r.exchanged)).collect();
    res.addends = Some(rows.clone());
    // one symbol's fields that read the same offsets on both sides, only at other places: no wrong member
    let mut by: BTreeMap<String, Vec<&AddendRow>> = BTreeMap::new();
    for r in &rows {
        by.entry(r.0.clone()).or_default().push(r);
    }
    let mut order_only: BTreeSet<String> = by.iter().filter(|(_, rs)| {
        rs.iter().all(|r| r.4.is_some()) && Counter::of(rs.iter().map(|r| Some(r.3))).same(&Counter::of(rs.iter().map(|r| r.4)))
    }).map(|x| x.0.clone()).collect();
    if res.cls() == Class::Match {
        order_only.clear(); // nothing else differs: a wrong member, not an order of loads
    }
    if !order_only.is_empty() {
        let names: Vec<String> = order_only.iter().cloned().collect();
        rows.retain(|r| !order_only.contains(&r.0));
        res.note(None, format!("{} symbol(s) whose fields are read at the same offsets on both sides, at other places (the loads in \
            another order; no wrong member): {}", names.len(), names.iter().take(4).cloned().collect::<Vec<_>>().join(", ")));
        res.addends_order_only = Some(names);
    }
    if rows.is_empty() || res.cls() == Class::Structure {
        return;
    }
    let n = rows.iter().map(|r| r.1).collect::<HashSet<_>>().len() as i64;
    res.addend_text = Some(format!("{} relocated field(s) read another offset of the same symbol than the original's (another member; \
        a symbol seen at one address elsewhere: another global or constant here) (draft against original): {}", n, addend_text(&rows, 4)));
    let mut comp: Vec<(Class, i64)> = res.components.0.clone();
    match comp.iter_mut().find(|x| x.0 == Class::Values) {
        Some(x) => x.1 += n,
        None => comp.push((Class::Values, n)),
    }
    res.components = Components(ORDER.iter().filter_map(|c| comp.iter().find(|x| x.0 == *c && x.1 != 0).copied()).collect());
    if res.cls() == Class::Match || res.cls().rank() > Class::Values.rank() {
        res.class = Some(Class::Values);
        res.sub = None;
    }
}

/// One clause per symbol of the addend rows.
fn addend_text(rows: &[AddendRow], limit: usize) -> String {
    let mut by: indexmap::IndexMap<&str, Vec<&AddendRow>> = indexmap::IndexMap::new();
    for r in rows {
        by.entry(&r.0).or_default().push(r);
    }
    let mut out: Vec<String> = by.iter().take(limit).map(|(name, rs)| {
        let ours = rs.iter().map(|r| format!("{:+}", r.3)).collect::<Vec<_>>().join("/");
        let theirs = rs.iter().map(|r| r.4.map_or("another symbol".to_string(), |v| format!("{:+}", v))).collect::<Vec<_>>().join("/");
        let at = rs.iter().map(|r| format!("{:#x}", r.1)).collect::<Vec<_>>().join("/");
        format!("{} {} against {}{} at {}", name, ours, theirs, if rs[0].5 { " (exchanged)" } else { "" }, at)
    }).collect();
    if by.len() > limit {
        out.push(format!("{} more symbol(s)", by.len() - limit));
    }
    out.join("; ")
}

/// The headline is the first class with a finding; say its share when it is under half, and give `calls` with under a
/// fifth of the findings up to a class with three times as many.
fn headline_share(res: &mut Res) {
    let comp = res.components.0.clone();
    let cls = res.cls();
    let total: i64 = comp.iter().map(|x| x.1).sum();
    let mine = res.components.get(cls);
    if matches!(cls, Class::Match | Class::Structure | Class::Error) || total == 0 || comp.len() < 2 || !comp.iter().any(|x| x.0 == cls) {
        return;
    }
    let Some(&(big, n)) = comp.iter().filter(|x| x.0 != cls).max_by_key(|x| (x.1, -(x.0.rank() as i64))) else { return };
    let pct = |v: i64| 100.0 * v as f64 / total as f64;
    if cls == Class::Calls && 5 * mine < total && n >= 3 * mine {
        res.demoted = Some(cls);
        res.class = Some(big);
        res.sub = if big == Class::Registers { res.regs.clone() } else { None };
        res.note(Some(0), format!("headline: {} explains {} of the {} counted differences ({:.0}%); `calls` comes first in the order of \
            classes but has only {} ({:.0}%: the call sequences pair except at those sites), so it is an `also:` here",
            big.name(), n, total, pct(n), mine, pct(mine)));
    } else if 2 * mine < total {
        res.note(Some(0), format!("headline: {} is the first class in the order of classes and explains {} of the {} counted differences \
            ({:.0}%); the largest part is {} with {} ({:.0}%)", cls.name(), mine, total, pct(mine), big.name(), n, pct(n)));
    }
}

/// The verdict of two listings.
pub fn triage(t: &Target, orig: &Listing, draft: &Listing, ctx: &Ctx) -> Res {
    let x64 = t.x64;
    let (a, b) = sides(x64, orig, draft);
    let mut res = classify::classify(x64, &a, &b);
    res.notes = None;
    addend_values(x64, &mut res, orig, draft);
    res.frame = Some(if res.cls() != Class::Match {
        facts::frame_lines(&facts::frame_facts(x64, orig), &facts::frame_facts(x64, draft))
    } else {
        vec![]
    });
    let mut notes: Vec<String> = [orig, draft].iter().flat_map(|x| x.dropped.iter().chain(x.notes.iter())).filter(|n| !n.is_empty()).cloned().collect();
    notes.extend(res.notes.take().unwrap_or_default());
    res.notes = Some(notes);
    let (od, dd) = (orig.dec(), draft.dec());
    res.bdiff = Some(c2force::score::bdiff_of(x64,
        &c2force::score::Listing { dec: &dd, addrs: draft.addrs.as_deref(), relocs: draft.relocs, symat: draft.symat.as_deref() },
        &c2force::score::Listing { dec: &od, addrs: orig.addrs.as_deref(), relocs: orig.relocs, symat: orig.symat.as_deref() },
        orig.va0).0);
    headline_share(&mut res);
    res.next = Some(next::next_step(t, &res, ctx));
    res.types = Some(if res.cls() != Class::Match { facts::type_evidence(&a, &b) } else { vec![] });
    res
}

pub fn also(r: &Res) -> String {
    r.components.0.iter().filter(|x| x.0 != r.cls()).map(|x| format!("{} {}", x.0.name(), x.1)).collect::<Vec<_>>().join(", ")
}

pub fn show(name: &str, r: &Res, verbose: bool) {
    for d in r.frame.iter().flatten() {
        println!("{:<24} {}", name, facts::first_tag(d));
    }
    let other = also(r);
    println!("{:<24} {:<28} bdiff {:<4} n {}/{}{}", name, r.label(), r.bdiff.map_or("None".to_string(), |b| b.to_string()), r.n[0], r.n[1],
        if other.is_empty() { String::new() } else { format!("  also: {}", other) });
    for d in r.notes.iter().flatten() {
        println!("    note: {}", d);
    }
    for d in r.types.iter().flatten() {
        println!("    value types (original/draft): {}", d);
    }
    if let Some(t) = r.addend_text.as_ref().filter(|t| !t.is_empty()) {
        println!("    values: {}", t);
    }
    if verbose {
        for d in &r.detail {
            println!("    {}", d);
        }
    }
    if let Some(n) = r.next.as_ref().filter(|n| !n.is_empty()) {
        println!("    next: {}", n);
    }
}

fn truth_ok(r: &Res) -> bool {
    use crate::result::Truth;
    let got = [r.cls().name().to_string(), format!("{}/{}", r.cls().name(), r.sub.as_deref().unwrap_or(""))];
    match &r.truth {
        Some(Truth::One(t)) => got.contains(t),
        Some(Truth::Any(t)) => t.iter().any(|x| got.contains(x)),
        None => false,
    }
}

pub fn summary(rows: &[Res]) {
    use crate::result::Truth;
    let join = |c: Counter<String>, limit: usize| c.most_common().iter().take(limit).map(|x| format!("{} {}", x.0, x.1)).collect::<Vec<_>>().join(", ");
    let n = Counter::of(rows.iter().map(|r| r.cls().name().to_string()));
    println!("\n{} near misses: {}", rows.len(), join(n, usize::MAX));
    let reg = Counter::of(rows.iter().filter(|r| r.cls() == Class::Registers).map(|r| r.sub.clone().unwrap_or_default()));
    if !reg.0.is_empty() {
        println!("  registers: {}", join(reg, usize::MAX));
    }
    let scored: Vec<&Res> = rows.iter().filter(|r| r.truth.is_some()).collect();
    if scored.is_empty() {
        return;
    }
    let ok = scored.iter().filter(|r| truth_ok(r)).count();
    println!("\ntruth: {} of {} ({:.1}%) classified as their truth", ok, scored.len(), 100.0 * ok as f64 / scored.len() as f64);
    let mut by: BTreeMap<String, Vec<&Res>> = BTreeMap::new();
    for r in scored {
        let t = match &r.truth {
            Some(Truth::One(t)) => t.clone(),
            Some(Truth::Any(t)) => t.join("|"),
            None => continue,
        };
        by.entry(t).or_default().push(r);
    }
    println!("  {:<36} {:>5} {:>5}  classified as (misses)", "truth", "rows", "ok");
    for (t, rs) in by {
        let k = rs.iter().filter(|r| truth_ok(r)).count();
        let miss = Counter::of(rs.iter().filter(|r| !truth_ok(r)).map(|r| r.label()));
        println!("  {:<36} {:>5} {:>5}  {}", t, rs.len(), k, join(miss, 5));
    }
}
