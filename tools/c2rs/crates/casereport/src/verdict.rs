//! Every case's verdict, and the places the inherited ones hang on.

use crate::frame::{Frame, Slots};
use crate::picks::{Cause, Registers, Walk};
use crate::rows::{Cases, Diff, Row};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// nothing differs
    None,
    Own,
    Inherited,
    Unclear,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::None => "-",
            Kind::Own => "own",
            Kind::Inherited => "inherited",
            Kind::Unclear => "unclear",
        }
    }
}

/// What an origin does to the cases after it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    /// the rotation cursor stands elsewhere behind it (index into Walk::shifts)
    Cursor(usize),
    /// an edit to the packer's input (index into Frame::origins)
    Slot(usize),
    /// callee-saved registers
    Saved,
}

pub struct Verdict {
    pub kind: Kind,
    pub why: String,
    /// inherited: what each difference follows from
    pub from: Vec<What>,
}

/// A place later cases hang on.
pub struct Origin {
    pub what: What,
    pub rows: Vec<usize>,
    pub text: String,
    /// shown by replaying the model with an edit; false: only inferred
    pub replayed: bool,
    pub edit: Option<String>,
    /// the inherited rows that hang on it, and how many of them on nothing else
    pub hanging: Vec<usize>,
    pub alone: usize,
}

fn one(cases: &Cases, w: &Walk, regs: &Registers, slots: &Slots, r: usize) -> Verdict {
    let row = &cases.rows[r];
    let verdict = |kind, why: String| Verdict { kind, why, from: vec![] };
    if row.diff == Diff::None {
        return verdict(Kind::None, String::new());
    }
    if row.other_code() {
        // (cl 13.10 can also drop or add a copy when a register is another one)
        let shift = (0..w.picks.len()).filter(|k| w.picks[*k].row == Some(r)).find_map(|k| w.active[k].first()).filter(|s| w.shifts[**s].sure() && !w.shifts[**s].rows.contains(&r));
        let since = shift.map(|s| names(cases, &w.shifts[*s].rows, " or "));
        if let (true, Some(c)) = (row.by_registers, &since) {
            return verdict(Kind::Unclear, format!("only a copy or a load folded into its use differs, and the cursor is shifted here since {c}: it may follow from it"));
        }
        let also = since.map_or(String::new(), |c| format!("; the cursor is shifted here since {c}, which can change instructions too: look at it after that one"));
        return verdict(Kind::Own, row.triage.label() + &also);
    }
    if row.diff == Diff::OperandOrder {
        // (the operands are sorted long before registers and slots are given)
        return verdict(Kind::Own, "operand order".into());
    }
    if row.diff == Diff::IssueOrder {
        // the scheduler reads the registers: another one can move an instruction
        let shifted = (0..w.picks.len()).any(|k| w.picks[k].row == Some(r) && !w.active[k].is_empty());
        return if shifted { verdict(Kind::Unclear, "the cursor is shifted here, and the order may follow from the registers".into()) }
               else { verdict(Kind::Own, "issue order: the scheduler's (schedwant.py), or two operands evaluated the other way round (symkeys.py sites)".into()) };
    }
    if let (Registers::Own(a), _) | (_, Slots::Own(a)) = (regs, slots) {
        return verdict(Kind::Own, a.clone());
    }
    if let (Registers::Unclear(a), _) | (_, Slots::Unclear(a)) = (regs, slots) {
        return verdict(Kind::Unclear, a.clone());
    }
    let mut from = vec![];
    if let Registers::Follows(v) = regs {
        for s in v {
            if w.shifts[*s].rows.contains(&r) {
                let why = if w.shifts[*s].cause == Cause::Order { "it follows another case in the original, so its picks start from another cursor".to_string() }
                          else { format!("from pick {} on the cursor is {} in the original, and nothing before it shows why: a temporary more or fewer that left no instruction", w.picks[w.shifts[*s].at].n, cursor(w, *s)) };
                return verdict(Kind::Own, why);
            }
            from.push(What::Cursor(*s));
        }
    }
    if let Slots::Follows { edits, saved } = slots {
        from.extend(edits.iter().map(|k| What::Slot(*k)));
        from.extend(saved.then_some(What::Saved));
    }
    if from.is_empty() {
        return verdict(Kind::Unclear, format!("{}: no difference found in the aligned instructions", row.triage.label()));
    }
    Verdict { kind: Kind::Inherited, why: String::new(), from }
}

/// `edx (ours: ecx)` at a shift.
fn cursor(w: &Walk, s: usize) -> String {
    let x = &w.shifts[s];
    trace::x86reg::SCRATCH[x.cursor].to_string()
}

/// The verdicts, and the origins in the original's order.
pub fn all(cases: &Cases, w: &Walk, regs: &[Registers], frame: Option<&Frame>, slots: &[Slots]) -> (Vec<Verdict>, Vec<Origin>) {
    let mut verdicts: Vec<Verdict> = (0..cases.rows.len()).map(|r| one(cases, w, &regs[r], &slots[r], r)).collect();
    let rows_of = |x: &What| -> Vec<usize> {
        match (x, frame) {
            (What::Cursor(s), _) => w.shifts[*s].rows.clone(),
            (What::Slot(k), Some(f)) => f.origins[*k].rows.clone(),
            _ => cases.rows.iter().position(|r| r.name == "outside").into_iter().collect(),
        }
    };
    // a slot edit's own row is no heir of it
    for (r, v) in verdicts.iter_mut().enumerate().filter(|x| x.1.kind == Kind::Inherited) {
        if let Some(x) = v.from.iter().find(|x| rows_of(x) == [r]) {
            v.kind = Kind::Own;
            v.why = match (x, frame) {
                (What::Slot(k), Some(f)) => format!("its own element: `{}` in the packer gives the original's offsets{}", f.origins[*k].edit, f.origins[*k].named),
                _ => "its own frame element".into(),
            };
            v.from.clear();
        }
    }
    let mut hang: BTreeMap<What, Vec<usize>> = BTreeMap::new();
    for (r, v) in verdicts.iter().enumerate() {
        for x in &v.from {
            hang.entry(x.clone()).or_default().push(r);
        }
    }
    let mut origins: Vec<Origin> = hang.into_iter().map(|(what, hanging)| {
        let (text, replayed, edit) = match (&what, frame) {
            (What::Cursor(s), _) => {
                let x = &w.shifts[*s];
                (format!("rotation cursor at {} before pick {} ({} pick(s) read off the original right only with it{})", cursor(w, *s), w.picks[x.at].n, x.shown,
                         if x.counted { ", and as many steps as the case has loads more or fewer" } else { "" }), true,
                 Some(x.edit.clone().unwrap_or_else(|| format!("cur:{}:{}", w.picks[x.at].n, cursor(w, *s)))))
            }
            (What::Slot(k), Some(f)) => (format!("frame: {} elements at the original's offset only with the edit{}{}", f.origins[*k].elements, f.origins[*k].named, match f.origins[*k].others { 0 => String::new(), n => format!(" (or one of {n} that do the same)") }), true, Some(f.origins[*k].edit.clone())),
            _ => (format!("frame: every slot {:+} off, another number of registers saved", frame.map_or(0, |f| f.saved)), false, None),
        };
        let alone = hanging.iter().filter(|r| verdicts[**r].from.len() == 1).count();
        Origin { rows: rows_of(&what), what, text, replayed, edit, hanging, alone }
    }).collect();
    origins.sort_by_key(|o| (o.rows.iter().min().copied(), o.what.clone()));
    (verdicts, origins)
}

/// The names of some rows, at most three.
pub fn names(cases: &Cases, rows: &[usize], between: &str) -> String {
    let n: Vec<&str> = rows.iter().take(3).map(|r| cases.rows[*r].name.as_str()).collect();
    format!("{}{}", n.join(between), if rows.len() > 3 { format!("{between}{} others", rows.len() - 3) } else { String::new() })
}

pub fn line(r: &Row) -> String {
    r.line.as_ref().map_or_else(String::new, |l| l.0.clone())
}
