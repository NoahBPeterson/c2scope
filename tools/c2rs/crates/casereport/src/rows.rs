//! The cases of both sides, paired and aligned case by case (neartriage's --by-case), with what the later steps read of
//! them: the instruction pairs, where a side has an instruction the other lacks, the class of what differs.

use neartriage::cases::{self, CaseRow};
use neartriage::classify;
use neartriage::listing::Listing;
use neartriage::next::{Ctx, Target};
use neartriage::result::{Class, Res};
use std::collections::{BTreeMap, HashMap};
use trace::regmap::{self, Asm};

/// What differs between the two sides of a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diff {
    None,
    Slots,
    Registers,
    Both,
    /// the operands of a commutative instruction or an address the other way round
    OperandOrder,
    /// the same instructions issued in another order
    IssueOrder,
    Instructions,
}

impl Diff {
    pub fn name(self) -> &'static str {
        match self {
            Diff::None => "none",
            Diff::Slots => "slots",
            Diff::Registers => "registers",
            Diff::Both => "slots + registers",
            Diff::OperandOrder => "operand order",
            Diff::IssueOrder => "issue order",
            Diff::Instructions => "instructions",
        }
    }
}

pub struct Row {
    pub name: String,
    pub values: Option<Vec<i64>>,
    /// the address of its first instruction on each side
    pub orig_at: i64,
    pub draft_at: i64,
    /// the source line of its first instruction that starts one: (number, text)
    pub line: Option<(String, String)>,
    pub triage: Res,
    pub diff: Diff,
    /// aligned instructions: (row of the original's listing, row of ours)
    pub pairs: Vec<(usize, usize)>,
    /// instructions without a partner, as rows of the whole listings
    pub missing: Vec<usize>,
    pub extra: Vec<usize>,
    /// what only one side has are copies, and memory operands loaded first on one side and used in place on the other (cl
    /// 13.10's Riscify): both depend on which registers are free
    pub by_registers: bool,
    /// our row -> its place in the walk of the case
    pub place: HashMap<usize, usize>,
}

impl Row {
    /// Its own instructions differ, so its number of picks or frame elements may too.
    pub fn other_code(&self) -> bool {
        self.diff == Diff::Instructions
    }
    /// The same instructions, registers and slots apart.
    pub fn same_code(&self) -> bool {
        !matches!(self.diff, Diff::Instructions | Diff::OperandOrder | Diff::IssueOrder)
    }
}

pub struct Cases {
    /// in the original's order
    pub rows: Vec<Row>,
    pub notes: Vec<String>,
    pub switches: usize,
    /// our listing row -> the first case row that holds it
    pub row_of: HashMap<usize, usize>,
}

fn diff_of(r: &Res) -> Diff {
    let has = |c: &[Class]| r.components.0.iter().any(|x| x.1 != 0 && c.contains(&x.0)) || c.contains(&r.cls());
    use Class::*;
    if has(&[Structure, Calls, TailMerge, SavedSet, X87Fxch, Count, Values, BlockOrder, Motion, Error]) {
        return Diff::Instructions;
    }
    if has(&[IssueOrder]) {
        return Diff::IssueOrder;
    }
    if has(&[OperandOrder]) {
        return Diff::OperandOrder;
    }
    match (has(&[Slots, FrameSize]), has(&[Registers])) {
        (false, false) => Diff::None,
        (true, false) => Diff::Slots,
        (false, true) => Diff::Registers,
        (true, true) => Diff::Both,
    }
}

/// The pairs, the original's rows without one, ours without one, and whether two loads were paired crosswise.
type Aligned = (Vec<(usize, usize)>, Vec<usize>, Vec<usize>, bool);

/// Two loads near each other that read each other's memory: issued the other way round, whatever registers they load.
/// They are paired crosswise (pairs: ours, the original's).
fn cross_loads(pairs: &mut [(usize, usize)], ours: &[Asm], orig: &[Asm]) -> bool {
    let memory = |a: &Asm| a.1.split_once(", ").filter(|x| a.0.starts_with("mov") && !x.0.contains('[') && x.1.contains('[')).map(|x| (a.0.clone(), x.1.to_string()));
    let mut crossed = false;
    for k in 0..pairs.len() {
        let (i, j) = pairs[k];
        let (Some(a), Some(b)) = (memory(&ours[i]), memory(&orig[j])) else { continue };
        if a == b {
            continue;
        }
        // (in a frame of another size both are as far off)
        let off = |x: &(String, String)| crate::frame::frame_operand(&x.1);
        let other = (k + 1..pairs.len().min(k + 5)).find(|q| {
            let (Some(c), Some(d)) = (memory(&ours[pairs[*q].0]), memory(&orig[pairs[*q].1])) else { return false };
            c == b && d == a || matches!((off(&a), off(&b), off(&c), off(&d)), (Some(a), Some(b), Some(c), Some(d)) if a != c && d - a == b - c)
        });
        if let Some(q) = other {
            (pairs[k].1, pairs[q].1) = (pairs[q].1, pairs[k].1);
            crossed = true;
        }
    }
    crossed
}

/// The instruction pairs of one case, and the instructions only the original, only ours has.
fn aligned(c: &CaseRow, ours: &[Asm], orig: &[Asm]) -> Aligned {
    let (a, b) = neartriage::sides(false, &c.orig, &c.draft);
    let (pairs, missing, extra) = classify::align(&a, &b, false);
    let (base_a, base_b) = (c.orig.addrs.as_ref().and_then(|v| v.first()).copied().unwrap_or(0), c.draft.addrs.as_ref().and_then(|v| v.first()).copied().unwrap_or(0));
    let at = |va: Option<i64>, base: i64| va.map(|v| ((v - base) / 8) as usize); // (Code::piece numbers its instructions base + 8 * i)
    let ia = |i: usize| at(a.x[i].va, base_a);
    let ib = |j: usize| at(b.x[j].va, base_b);
    let whole = |p: &(usize, usize)| Some((c.orig_rows.get(ia(p.0)?).copied()??, c.draft_rows.get(ib(p.1)?).copied()??));
    let pairs: Vec<(usize, usize)> = pairs.iter().filter_map(whole).collect();
    // two instructions issued the other way round vote crosswise
    let swapped: Vec<(usize, usize)> = pairs.iter().map(|p| (p.1, p.0)).collect();
    let mut pairs = regmap::reorder(swapped, ours, orig, 4).0;
    let crossed = cross_loads(&mut pairs, ours, orig);
    (pairs.into_iter().map(|p| (p.1, p.0)).collect(), missing.iter().filter_map(|i| c.orig_rows.get(ia(*i)?).copied()?).collect(),
     extra.iter().filter_map(|j| c.draft_rows.get(ib(*j)?).copied()?).collect(), crossed)
}

/// Are these leftovers of the two sides all register copies, or one `op r, [m]` against `mov x, [m]` + `op r, x`?
fn by_registers(a: Vec<&Asm>, b: Vec<&Asm>) -> bool {
    let two_registers = |x: &Asm| !x.1.contains('[') && x.regs().len() == 2;
    let memory = |x: &Asm| x.1.split_once(", ").filter(|o| !o.0.contains('[')).and_then(|o| Some(o.1[o.1.find('[')?..].rsplit([' ', '+', '-']).next()?.to_string()));
    let mut left = [a, b].map(|v| v.into_iter().filter(|x| x.0 != "mov" || !two_registers(x)).collect::<Vec<_>>());
    for side in [0, 1] {
        while let Some((i, j, k)) = left[side].iter().enumerate().find_map(|(i, x)| {
            let (other, m) = (&left[1 - side], memory(x).filter(|_| x.0 != "mov")?);
            let load = other.iter().position(|y| y.0 == "mov" && memory(y).as_ref() == Some(&m))?;
            Some((i, load, other.iter().position(|y| y.0 == x.0 && two_registers(y))?))
        }) {
            left[side].remove(i);
            left[1 - side].remove(j.max(k));
            left[1 - side].remove(j.min(k));
        }
    }
    left.iter().all(Vec::is_empty)
}

/// `lines`: where the code of each source line starts in our listing.
pub fn read(t: &Target, orig: &Listing, draft: &Listing, asm: (&[Asm], &[Asm]), ctx: &Ctx, image: Option<cases::Read>,
            lines: &BTreeMap<i64, (String, String)>) -> Cases {
    let got = cases::rows(t.x64, orig, draft, image);
    let triaged = cases::triaged(t, &got.rows, ctx);
    let addr = |l: &Listing, k: Option<usize>| k.and_then(|k| l.addrs.as_ref()?.get(k).copied()).unwrap_or(i64::MAX);
    let mut rows: Vec<Row> = got.rows.iter().zip(triaged).map(|(c, triage)| {
        let first = |v: &[Option<usize>]| v.iter().flatten().next().copied();
        let mut diff = diff_of(&triage);
        let (pairs, missing, extra, crossed) = aligned(c, asm.0, asm.1);
        if crossed && diff != Diff::Instructions {
            diff = Diff::IssueOrder;
        }
        let by_registers = by_registers(missing.iter().map(|i| &asm.1[*i]).collect(), extra.iter().map(|j| &asm.0[*j]).collect());
        let place: HashMap<usize, usize> = c.draft_rows.iter().enumerate().filter_map(|(q, k)| Some(((*k)?, q))).collect();
        let draft_at = addr(draft, first(&c.draft_rows));
        let own: std::collections::HashSet<i64> = place.keys().map(|k| addr(draft, Some(*k))).collect();
        let line = lines.range(draft_at..).find(|x| own.contains(x.0)).or_else(|| lines.range(..=draft_at).next_back()).map(|x| x.1.clone());
        Row { name: c.name.clone(), values: c.values.clone(), orig_at: addr(orig, first(&c.orig_rows)), draft_at, line, triage, diff, pairs, missing,
              extra, by_registers, place }
    }).collect();
    rows.sort_by_key(|r| (r.name != "outside", r.orig_at));
    let mut row_of = HashMap::new();
    // a tail that several cases share counts for the one it stands in: the case that starts last before it
    for (r, row) in rows.iter().enumerate() {
        for k in row.place.keys() {
            let at = addr(draft, Some(*k));
            let better = |old: usize| {
                let (new, old) = (row.draft_at, rows[old].draft_at);
                (new <= at, new) > (old <= at, old)
            };
            let e = row_of.entry(*k).or_insert(r);
            if *e != r && better(*e) {
                *e = r;
            }
        }
    }
    Cases { rows, notes: got.notes, switches: got.switches, row_of }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn differences_a_register_makes() {
        let v = |x: &[&str]| x.iter().map(|t| Asm::of(t)).collect::<Vec<_>>();
        let f = |a: &[&str], b: &[&str]| by_registers(v(a).iter().collect(), v(b).iter().collect());
        assert!(f(&["add ecx, dword ptr [eax + 0x48]"], &["mov ecx, dword ptr [eax + 0x48]", "add edx, ecx"]));
        assert!(f(&["mov eax, ecx"], &[]));
        assert!(!f(&["add ecx, dword ptr [eax + 0x48]"], &["mov ecx, dword ptr [eax + 0x4c]", "add edx, ecx"]));
        assert!(!f(&["mov eax, dword ptr [0x10]"], &[]) && !f(&["add eax, ecx"], &[]));
    }
}
