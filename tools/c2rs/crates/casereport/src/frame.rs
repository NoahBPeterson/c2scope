//! Frame slots against the original's, per frame element: how far off each one is, and which edit to the packer's input
//! (an element more, fewer, of another size or use count, in a case whose own code differs) gives the original's offsets
//! in a replay of the packer (crates/slots, docs/c2/slots.md).

use crate::rows::{Cases, Row};
use neartriage::listing::Listing;
use rayon::prelude::*;
use regex::Regex;
use slots::listing::OPSYM;
use slots::model::{base_run, run_edits, Res};
use slots::orig::{disp, FRAMEOP};
use slots::types::{ElemId, Snapshot};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

/// Replays per round of the search for the next edit.
const TRIES: usize = 2500;
/// Edits looked for.
const ROUNDS: usize = 12;
/// The edits are believed when they put this share of the elements right, in percent.
const BELIEVED: usize = 80;

static SIZE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(byte|word|dword|qword|xmmword) ptr").expect("a constant pattern"));
static ESP_BY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^esp, (?:0x([0-9a-f]+)|(\d+))$").expect("a constant pattern"));

/// One frame operand of an aligned instruction: our element, and how much further up the original's slot is.
#[derive(Clone, Copy, Debug)]
struct Seen {
    elem: Option<ElemId>,
    by: i64,
}

/// An edit to the packer's input that explains slots.
#[derive(Clone, Debug)]
pub struct Origin {
    /// `c2slots.py what`'s spelling
    pub edit: String,
    /// the rows it can belong to
    pub rows: Vec<usize>,
    /// edits that do as well
    pub others: usize,
    /// ` (#5 is _x$12)` for an edit to an element of ours
    pub named: String,
    /// elements that are right with it and wrong without it
    pub elements: usize,
}

/// Why an element is not where ours is.
#[derive(Clone, Debug, PartialEq)]
enum Cause {
    Edits(Vec<usize>),
    /// its operands disagree
    Mixed,
    None,
}

pub struct Frame {
    seen: Vec<Vec<Seen>>,
    pub origins: Vec<Origin>,
    causes: HashMap<ElemId, Cause>,
    /// the edits put most elements right
    believed: bool,
    /// how far off each element is by most of its operands
    want: BTreeMap<ElemId, i64>,
    /// the row that names an element, when only one does
    only: HashMap<ElemId, usize>,
    names: HashMap<ElemId, String>,
    /// every slot is this far off because one side saves more registers
    pub saved: i64,
    /// (the original's frame size less ours, what the edits give)
    size: Option<(i64, i64)>,
    size_rows: BTreeSet<usize>,
    /// elements compared, and those at the original's offset with the edits
    pub compared: usize,
    pub right: usize,
    pub notes: Vec<String>,
}

pub fn frame_operand(text: &str) -> Option<i64> {
    let text = text.to_lowercase();
    let mut it = FRAMEOP.captures_iter(&text);
    let m = it.next()?;
    it.next().is_none().then(|| disp(&m))
}

/// Where an element lies as an instruction addresses it: from esp (the lowest local) or from ebp.
fn place(s: &Snapshot, r: &Res, i: ElemId) -> Option<i64> {
    Some(r.off(i)? - low(s, r))
}

fn low(s: &Snapshot, r: &Res) -> i64 {
    if s.f.is_ebp() {
        return 0;
    }
    r.bases.iter().skip(r.nfixed).flatten().min().map_or(0, |b| b.div_euclid(4) * 4)
}

struct Search<'a> {
    s: &'a Snapshot,
    base: &'a Res,
    want: &'a BTreeMap<ElemId, i64>,
    /// the elements by place
    order: Vec<ElemId>,
}

impl Search<'_> {
    /// How far each element moves with these edits; the frame size's change last.
    fn moved(&self, edits: &[String]) -> Option<(HashMap<ElemId, i64>, i64)> {
        let r = run_edits(self.s, edits).ok()?.0;
        let m = self.want.keys().filter_map(|i| Some((*i, place(self.s, &r, *i)? - place(self.s, self.base, *i)?))).collect();
        Some((m, low(self.s, self.base) - low(self.s, &r)))
    }
    /// How well these edits do: neighbouring slots whose distance is still not the original's (fewer is better: another
    /// edit that is missing elsewhere does not blur it), and elements at the original's offset.
    fn score(&self, edits: &[String]) -> (std::cmp::Reverse<usize>, usize) {
        let Some(m) = self.moved(edits) else { return (std::cmp::Reverse(usize::MAX), 0) };
        let rest: Vec<i64> = self.order.iter().map(|i| self.want[i] - m.0.get(i).copied().unwrap_or(0)).collect();
        let first = if self.s.f.is_ebp() { rest.last() } else { rest.first() };
        let steps = rest.windows(2).filter(|w| w[0] != w[1]).count() + usize::from(first.is_some_and(|d| *d != 0));
        (std::cmp::Reverse(steps), rest.iter().filter(|d| **d == 0).count())
    }
}

/// The elements one of our rows names.
fn names_in(ours: &Listing, k: usize, by_name: &HashMap<&str, ElemId>) -> Vec<ElemId> {
    OPSYM.captures_iter(&ours.rows[k].1).filter_map(|m| by_name.get(&m[1]).copied()).collect()
}

fn operand_size(text: &str) -> Option<i64> {
    Some(match SIZE.captures(text)?[1].to_lowercase().as_str() {
        "byte" => 1,
        "word" => 2,
        "dword" => 4,
        "qword" => 8,
        _ => 16,
    })
}

/// An element more, among those of its size and use count: where it stands there depends on its first use.
fn add(s: &Snapshot, size: i64, uses: i64, at: usize, conf: &str) -> String {
    let before = |k: (i64, i64)| s.elems.values().filter(|e| (e.size, -e.uses) < k).count();
    let (lo, hi) = (before((size, -uses)), before((size, 1 - uses)));
    format!("add:new,{size},{uses},{},conf={conf}", at.clamp(lo, hi))
}

/// The neighbours of an `add:` edit: other use counts, other places among its equals, the sizes slots are off by.
fn near(s: &Snapshot, edit: &str, steps: &[i64]) -> Vec<String> {
    let f: Vec<&str> = edit.splitn(5, ',').collect();
    let (true, [_, size, uses, at, conf]) = (edit.starts_with("add:"), &f[..]) else { return vec![] };
    let (Ok(size), Ok(uses), Ok(at), Some(conf)) = (size.parse(), uses.parse::<i64>(), at.parse::<usize>(), conf.strip_prefix("conf=")) else { return vec![] };
    let places = [1, 2, 4, 8, 16, 32].into_iter().map(|d| add(s, size, uses, at.saturating_sub(d), conf));
    let counts = [uses - 1, uses + 1, uses + 2, uses + 4].into_iter().filter(|u| *u > 0).map(|u| add(s, size, u, usize::MAX, conf));
    let sizes = steps.iter().map(|d| add(s, d.abs(), uses, usize::MAX, conf));
    places.chain(counts).chain(sizes).collect::<BTreeSet<_>>().into_iter().collect()
}

/// The edits that the differing instructions of a case allow.
fn candidates(s: &Snapshot, row: &Row, ours: &Listing, orig: &[(String, String)], by_name: &HashMap<&str, ElemId>, steps: &[i64]) -> Vec<String> {
    let mine: BTreeSet<ElemId> = row.place.keys().flat_map(|k| names_in(ours, *k, by_name)).collect();
    let own: BTreeSet<ElemId> = row.extra.iter().flat_map(|k| names_in(ours, *k, by_name)).collect();
    let gone: Vec<&(String, String)> = row.missing.iter().map(|i| &orig[*i]).filter(|x| frame_operand(&x.1).is_some()).collect();
    let mut out = vec![];
    // a local of this case lives with the case's others and with those that live across most of the function
    let n = s.elems.len();
    let wide = s.elems.iter().filter(|x| x.1.lod.as_ref().is_some_and(|l| 2 * l.len() > n)).map(|x| *x.0);
    let conf: BTreeSet<ElemId> = mine.iter().copied().chain(wide).filter(|i| !s.elems[i].param).collect();
    let conf = conf.iter().map(|i| format!("#{i}")).collect::<Vec<_>>().join(";");
    let mut sizes: BTreeSet<i64> = gone.iter().filter_map(|x| operand_size(&x.1)).map(|n| n.max(4)).collect();
    sizes.extend([4, 8, 12, 16]);
    sizes.extend(steps.iter().map(|d| d.abs()));
    sizes.extend(gone.iter().filter_map(|x| operand_size(&x.1)));
    for size in sizes {
        let refs = gone.len().max(1) as i64;
        for u in BTreeSet::from([1, 2, refs]) {
            out.push(add(s, size, u, usize::MAX, &conf));
        }
    }
    for i in &own {
        let only = ours.rows.iter().enumerate().all(|(k, _)| row.extra.contains(&k) || !names_in(ours, k, by_name).contains(i));
        if only {
            out.push(format!("del:#{i}"));
        }
    }
    for i in &mine {
        let u = s.elems[i].uses;
        out.extend([1, -1, 2, -2, 3, -3].into_iter().map(|d| u + d).filter(|u| *u > 0).map(|u| format!("uses:#{i}={u}")));
    }
    out
}

pub fn read(s: &Snapshot, cases: &Cases, ours: &Listing, ours_text: &[(String, String)], orig: &[(String, String)]) -> Result<Frame, String> {
    let base = base_run(s).map_err(|e| e.0)?;
    let by_name: HashMap<&str, ElemId> = s.listing.iter().map(|(i, l)| (l.lname.as_str(), *i)).collect();
    let mut notes = vec![];
    // a register saved on one side only moves every slot by 4 from esp
    let push = |l: &[(String, String)], k: usize| l[k].0 == "push" && matches!(l[k].1.as_str(), "ebx" | "ebp" | "esi" | "edi");
    let outside = cases.rows.iter().position(|r| r.name == "outside");
    let saved = outside.filter(|_| !s.f.is_ebp()).map_or(0, |r| {
        let r = &cases.rows[r];
        4 * (r.missing.iter().filter(|k| push(orig, **k)).count() as i64 - r.extra.iter().filter(|k| push(ours_text, **k)).count() as i64)
    });
    let mut votes: BTreeMap<ElemId, BTreeMap<i64, usize>> = BTreeMap::new();
    let mut frame_by = None;
    let mut size_rows = BTreeSet::new();
    let seen: Vec<Vec<Seen>> = cases.rows.iter().enumerate().map(|(r, row)| row.pairs.iter().filter_map(|&(o, d)| {
        let by_esp = |x: &(String, String)| {
            let m = ESP_BY.captures(&x.1).filter(|_| x.0 == "sub" || x.0 == "add")?;
            m.get(1).map_or_else(|| m[2].parse().ok(), |h| i64::from_str_radix(h.as_str(), 16).ok())
        };
        if let (Some(a), Some(b)) = (by_esp(&ours_text[d]), by_esp(&orig[o])) {
            if row.name == "outside" && a != b {
                frame_by = frame_by.or(Some(b - a));
                size_rows.insert(r);
            }
        }
        let (a, b) = (frame_operand(&ours_text[d].1)?, frame_operand(&orig[o].1)?);
        let elem = match names_in(ours, d, &by_name)[..] {
            [e] => Some(e),
            _ => None,
        };
        if let Some(e) = elem.filter(|_| !row.other_code()) {
            *votes.entry(e).or_default().entry(b - a - saved).or_insert(0) += 1;
        }
        Some(Seen { elem, by: b - a })
    }).collect()).collect();
    let want: BTreeMap<ElemId, i64> = votes.iter().filter_map(|(i, v)| {
        // one misread pair of a hundred does not unsettle an element
        let (d, n) = v.iter().max_by_key(|x| *x.1)?;
        (4 * n >= 3 * v.values().sum::<usize>()).then_some((*i, *d))
    }).collect();
    let mut by_place: Vec<(i64, ElemId)> = want.keys().filter_map(|i| Some((place(s, &base, *i)?, *i))).collect();
    by_place.sort_unstable();
    let q = Search { s, base: &base, want: &want, order: by_place.iter().map(|x| x.1).collect() };
    let touches = |i: ElemId| seen.iter().position(|v| v.iter().any(|x| x.elem == Some(i)));
    // amounts that slots are off by, or that separate two neighbours, the most frequent first
    let mut count: BTreeMap<i64, usize> = BTreeMap::new();
    for d in by_place.windows(2).map(|w| want[&w[1].1] - want[&w[0].1]).chain(frame_by).filter(|d| *d != 0) {
        *count.entry(d).or_insert(0) += 1;
    }
    let mut steps: Vec<i64> = count.keys().copied().collect();
    steps.sort_by_key(|d| std::cmp::Reverse(count[d]));
    steps.truncate(8);
    // the edits, one after the other: the one that leaves the fewest slots at a wrong distance from the next
    let some_more = cases.rows.iter().any(|r| r.other_code() && r.missing.iter().any(|i| frame_operand(&orig[*i].1).is_some()));
    let mut pool: Vec<(Option<usize>, String)> = vec![];
    for (r, row) in cases.rows.iter().enumerate().filter(|x| x.1.other_code()) {
        // an element more needs an instruction more that names the frame, where a case has one
        let more = row.missing.iter().any(|i| frame_operand(&orig[*i].1).is_some());
        let found = candidates(s, row, ours, orig, &by_name, &steps).into_iter().filter(|e| more || !some_more || !e.starts_with("add:"));
        pool.extend(found.map(|e| (Some(r), e)));
    }
    // .. or an element of another size
    for (_, i) in by_place.iter().filter(|x| !s.elems[&x.1].param) {
        pool.extend(steps.iter().map(|d| s.elems[i].size + d).filter(|n| *n > 0).map(|n| (None, format!("size:#{i}={n}"))));
    }
    let (mut edits, mut origins): (Vec<String>, Vec<Origin>) = (vec![], vec![]);
    let mut now = q.score(&edits);
    if pool.len() > TRIES && now.1 < want.len() {
        notes.push(format!("slots: {} edits to the packer's input could be tried, {TRIES} are, spread evenly", pool.len()));
        let n = pool.len();
        pool = pool.into_iter().enumerate().filter(|(k, _)| *k == 0 || k * TRIES / n != (k - 1) * TRIES / n).map(|x| x.1).collect();
    }
    while now.1 < want.len() && edits.len() < ROUNDS {
        let with = |e: &String| q.score(&edits.iter().cloned().chain([e.clone()]).collect::<Vec<_>>());
        let score = |v: &[(Option<usize>, String)]| v.par_iter().map(|x| with(&x.1)).collect::<Vec<_>>();
        let mut scored = score(&pool);
        let mut best: Vec<usize> = (0..pool.len()).collect();
        best.sort_by_key(|k| std::cmp::Reverse(scored[*k]));
        let more: Vec<(Option<usize>, String)> = best.iter().take(12).flat_map(|k| near(s, &pool[*k].1, &steps).into_iter().map(|e| (pool[*k].0, e))).collect();
        scored.extend(score(&more));
        let tried: Vec<&(Option<usize>, String)> = pool.iter().chain(&more).collect();
        let Some(top) = scored.iter().max().copied().filter(|t| t.0 > now.0 && (t.1 >= now.1 + 2 || now.0.0 - t.0.0 >= 2)) else { break };
        let mut equal: Vec<&(Option<usize>, String)> = tried.iter().zip(&scored).filter(|x| *x.1 == top).map(|x| *x.0).collect();
        // a case whose code differs is the likelier place
        if equal.iter().any(|x| x.0.is_some()) {
            equal.retain(|x| x.0.is_some());
        }
        let edit = equal[0].1.clone();
        let element = |e: &str| e.split_once(":#").and_then(|x| x.1.split('=').next()?.parse::<ElemId>().ok());
        let mut rows: Vec<usize> = equal.iter().filter_map(|x| x.0.or_else(|| touches(element(&x.1)?))).collect();
        rows.sort_unstable();
        rows.dedup();
        let named = element(&edit).map_or(String::new(), |i| format!(" (#{i} is {})", s.ename(i)));
        origins.push(Origin { rows, others: equal.len() - 1, named, elements: top.1.saturating_sub(now.1), edit: edit.clone() });
        edits.push(edit);
        now = top;
    }
    let right = now.1;
    let believed = 100 * right >= BELIEVED * want.len();
    if !believed {
        notes.push(format!("slots: with the best edits found, {right} of {} elements are at the original's offset: too few to say what the slots follow from", want.len()));
    }
    let got = q.moved(&edits).unwrap_or_default();
    let less: Vec<_> = (0..edits.len()).map(|k| {
        let rest: Vec<String> = edits.iter().enumerate().filter(|x| x.0 != k).map(|x| x.1.clone()).collect();
        q.moved(&rest).unwrap_or_default().0
    }).collect();
    let mut causes: HashMap<ElemId, Cause> = votes.iter().filter(|v| !want.contains_key(v.0)).map(|v| (*v.0, Cause::Mixed)).collect();
    for (i, d) in want.iter().filter(|x| *x.1 != 0) {
        causes.insert(*i, if !believed || got.0.get(i) != Some(d) { Cause::None } else {
            let by: Vec<usize> = (0..edits.len()).filter(|k| less[*k].get(i) != Some(d)).collect();
            Cause::Edits(if by.is_empty() { (0..edits.len()).collect() } else { by })
        });
    }
    // what is left: three slots or more in a row, all off by one amount
    let names: HashMap<ElemId, String> = s.elems.keys().map(|i| (*i, s.ename(*i))).collect();
    let rest = |i: &ElemId| want[i] - got.0.get(i).copied().unwrap_or(0);
    if believed && right < want.len() && !edits.is_empty() {
        let short: Vec<&str> = edits.iter().map(|e| e.split_once(",conf=").map_or(e.as_str(), |x| x.0)).collect();
        notes.push(format!("slots: {right} of {} elements at the original's offset with: {}", want.len(), short.join(" ")));
    }
    let mut k = 0;
    while k < by_place.len() {
        let d = rest(&by_place[k].1);
        let end = (k..by_place.len()).find(|j| rest(&by_place[*j].1) != d).unwrap_or(by_place.len());
        let slots = by_place[k..end].iter().map(|x| x.0).collect::<BTreeSet<_>>().len();
        if believed && d != 0 && slots >= 3 {
            notes.push(format!("slots: {} elements in a row, from {} up, are all {d:+} off, and no edit tried gives it: something below it is {} bytes {}", end - k, names[&by_place[k].1], d.abs(),
                               if d > 0 { "larger" } else { "smaller" }));
        }
        k = end;
    }
    let only = causes.keys().filter_map(|i| {
        let mut rows = (0..seen.len()).filter(|r| seen[*r].iter().any(|x| x.elem == Some(*i)));
        Some((*i, rows.next().filter(|_| rows.next().is_none())?))
    }).collect();
    Ok(Frame { seen, believed, want: want.clone(), origins, causes, only, names, saved, size: frame_by.map(|b| (b, got.1)), size_rows, compared: want.len(), right, notes })
}

/// What the slot differences of one row come from.
#[derive(Clone, Debug, PartialEq)]
pub enum Slots {
    Same,
    Follows {
        /// indices of Frame::origins, shown by the replay
        edits: Vec<usize>,
        /// another number of saved registers
        saved: bool,
    },
    Own(String),
    Unclear(String),
}

impl Frame {
    pub fn row(&self, r: usize) -> Slots {
        let mut edits = BTreeSet::new();
        let (mut own, mut unclear, mut off) = (None, None, false);
        for x in &self.seen[r] {
            off |= x.by != 0;
            let Some(e) = x.elem else {
                if x.by != self.saved {
                    unclear.get_or_insert_with(|| format!("a frame operand that is no packed element is {:+} off", x.by));
                }
                continue;
            };
            if let Some(d) = self.want.get(&e).filter(|d| **d != x.by - self.saved) {
                unclear.get_or_insert_with(|| format!("{} is {:+} off here and {d:+} elsewhere: another value, or two instructions taken for each other", self.names[&e], x.by - self.saved));
                continue;
            }
            if x.by == self.saved {
                continue;
            }
            let (name, by) = (&self.names[&e], x.by - self.saved);
            match self.causes.get(&e) {
                Some(Cause::Edits(v)) => edits.extend(v.iter().copied()),
                Some(Cause::Mixed) => {
                    unclear.get_or_insert_with(|| format!("{name}: its operands are off by different amounts (two values of the original in one of ours, or the reverse)"));
                }
                Some(Cause::None) | None => {
                    let text = format!("{name} is {by:+} off, and no edit tried gives it");
                    if self.believed && self.only.get(&e) == Some(&r) { &mut own } else { &mut unclear }.get_or_insert(text);
                }
            }
        }
        if self.size_rows.contains(&r) {
            off = true;
            match self.size {
                Some((want, got)) if self.believed && want == got && !self.origins.is_empty() => edits.extend(0..self.origins.len()),
                Some((want, _)) => {
                    unclear.get_or_insert_with(|| format!("the original's frame is {want:+} bytes against ours"));
                }
                None => {}
            }
        }
        match (own, unclear) {
            _ if !off => Slots::Same,
            (Some(o), _) => Slots::Own(o),
            (_, Some(u)) => Slots::Unclear(u),
            _ => Slots::Follows { edits: edits.into_iter().collect(), saved: self.saved != 0 },
        }
    }
}
