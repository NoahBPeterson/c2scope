//! The frame's slots and colours, read off the original's offsets (tools/c2slots.py).

use super::search::{Cand, Rules};
use super::{Group, Pass};
use crate::job::R;
use crate::options::SlotWant;
use c2force::directive::{Directive, Elem, Place, SlotLine};
use c2force::frame::{self, om_of, Om, Proposal, Snap};
use c2force::kinds::Kind;
use c2force::log::{Offset, What};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

/// The function's frame in a compile, and what the original has.
#[derive(Deserialize)]
struct Reading {
    snap: Snap,
    /// (element, the original's offset, votes for it, votes)
    om: Vec<(i64, i64, i64, i64)>,
    /// the packer model's offsets
    offs: Option<HashMap<i64, i64>>,
    /// the frame's size: the original's, ours
    frame: Option<i64>,
    ours: Option<i64>,
    shift: Option<serde_json::Number>,
}

const MEMBER_CAP: usize = 6;

fn slot(d: &Directive) -> Option<(&Elem, i64)> {
    match d {
        Directive::Slot(SlotLine { var, at: Place::Off(o), .. }) => Some((var, *o)),
        _ => None,
    }
}

impl Pass<'_, '_> {
    pub(super) fn frame(&mut self) -> R<()> {
        self.given_frame()?;
        if !self.gate(&[Kind::Slot, Kind::Colour]) {
            return Ok(());
        }
        let Some(mut r) = self.ask::<Option<Reading>>("slots", "slots", &self.lines(&[Group::Value]), true, true)? else { return Ok(()) };
        let mut om = om_of(&r.om);
        let mut s = frame::derive_slots(&r.snap, &om, r.offs.as_ref(), r.frame);
        let size = |x: Option<i64>| x.map_or("?".into(), |x| x.to_string());
        self.say(format!("# slots against {}: frame {} (ours {}), {} of our elements seen in its code, {} at our offset{}", self.asm_vs, size(r.frame), size(r.ours), om.len(), s.agree,
            if s.moves.is_empty() && !om.is_empty() { ": the frame is the original's, no slot directive derived" } else { "" }));
        self.conflicts(&s);
        if self.on(Kind::Colour) && self.colours(&r.snap, &om)? {
            // the slots again, on the compile with the colours
            if let Some(r1) = self.ask::<Option<Reading>>("slots", "slots-colour", &self.lines(&[Group::Colour, Group::Value]), true, false)? {
                r = r1;
                om = om_of(&r.om);
                s = frame::derive_slots(&r.snap, &om, None, r.frame);
                self.say(format!("# slots against {} with the colour directives forced: {} of our elements seen, {} at our offset", self.asm_vs, om.len(), s.agree));
                self.conflicts(&s);
            }
        }
        if !self.on(Kind::Slot) {
            return Ok(());
        }
        if !s.moves.is_empty() {
            self.say(format!("# slot directives derived from {} (c2slots: the original's offset per element, frame shift {}; our push depth where its votes are better)", self.asm_vs,
                r.shift.map_or("?".into(), |x| x.to_string())));
        }
        let mut any = false;
        for m in s.moves {
            if self.set.slot.iter().filter_map(slot).any(|x| x.0 .0 == m.name) {
                continue;
            }
            let d: Directive = SlotLine { func: self.fname.clone(), var: Elem(m.name.clone()), at: Place::Off(m.off) }.into();
            if !m.derived {
                self.say(format!("#   skip {} -> {}: {}", m.name, m.off, m.note));
            } else if !self.avoided(&d) {
                self.say(format!("#   {d}   ({})", m.note));
                self.add(d);
                any = true;
            }
        }
        if any { self.partners() } else { Ok(()) }
    }
    fn conflicts(&mut self, s: &frame::Slots) {
        for c in &s.conflicts {
            if !self.wants.iter().any(|w| (&w.a, &w.b) == (&c.a, &c.b) || (&w.b, &w.a) == (&c.a, &c.b)) {
                let wants = std::iter::once(format!("with:{},{}", c.a, c.b)).chain(c.wants.iter().cloned()).collect();
                self.wants.push(SlotWant { wants, a: c.a.clone(), b: c.b.clone(), offset: Some(c.off) });
            }
        }
    }

    /// The colours' order and widths, then who shares one: a search. -> lines were derived
    fn colours(&mut self, snap: &Snap, om: &Om) -> R<bool> {
        let first = |d: &Directive| d.clone().elems().first().map(|e| e.0.clone());
        let have: HashSet<(&str, Option<String>)> = self.set.colour.iter().map(|d| (d.kind(), first(d))).collect();
        let order = have.iter().any(|h| h.0 == "corder");
        let got: Vec<Proposal> = frame::derive_colours(snap, om, &self.fname, &[2, 4, 8], false, None).into_iter()
            .filter(|p| match p { Proposal::Line { line, .. } => !have.contains(&(line.kind(), first(line))) && !(order && line.kind() == "corder"), Proposal::Skip(_) => true }).collect();
        if !got.is_empty() {
            self.say(format!("# colour directives derived from {} (the original's base per local colour, from its members)", self.asm_vs));
        }
        let mut any = false;
        for p in got {
            match p {
                Proposal::Skip(why) => self.say(format!("#   skip {why}")),
                Proposal::Line { line, note } => {
                    any = true;
                    if !self.avoided(&line) {
                        self.say(format!("#   {line}   ({note})"));
                        self.add(line);
                    }
                }
            }
        }
        if self.force.slot.as_ref().is_none_or(|s| s.elem.is_none()) {
            return Ok(any);
        }
        let cands: Vec<Cand> = frame::derive_members(snap, om, &self.fname).into_iter().filter(|c| !self.set.colour.contains(&c.0)).map(|(d, note)| Cand::noted(d, note)).collect();
        if cands.is_empty() {
            return Ok(any);
        }
        let given = self.lines(&[Group::Reg, Group::Colour, Group::Value]);
        let best = self.trial("members", &given)?.sc;
        self.say(format!("# colour membership search: {} candidate(s); with the other lines bdiff {} rdiff {}", cands.len(), best.bdiff, best.rdiff));
        let kept = self.greedy("colour membership search", "members", &given, best, &cands[..cands.len().min(MEMBER_CAP)], &Rules { held: false, compat: None, settles: None })?;
        any |= !kept.is_empty();
        kept.into_iter().for_each(|d| self.add(d));
        Ok(any)
    }

    /// Two elements that trade slots. A derived line refused `overlap` by an element without a line that sits in the wanted slot
    /// gets the partner line: that element at the offset the first one leaves. Kept when the partner then applies.
    fn partners(&mut self) -> R<()> {
        let lines = self.set.slot.clone();
        let more = self.lines(&[Group::Colour, Group::Value]);
        let t = self.trial("slotpair", &[lines.clone(), more.clone()].concat())?;
        let stem = |x: &str| if x.starts_with('$') { x.to_string() } else { x.trim_start_matches('_').split('$').next().unwrap_or("").to_string() };
        let have: HashSet<String> = lines.iter().filter_map(slot).flat_map(|(v, _)| [stem(&v.0), v.0.clone()]).collect();
        let re = regex::Regex::new(r"^overlap \((\S+?) at (-?\d+) size (\d+)").unwrap();
        let mut add: Vec<Directive> = vec![];
        for d in &lines {
            let (Some((_, want)), Some(e)) = (slot(d), t.number(d).and_then(|n| t.c.answers.slot.of(n).last())) else { continue };
            let why = e.why.as_deref().unwrap_or("");
            let Some(m) = re.captures(why).filter(|_| e.what == What::Refused && !why.contains("(moved)")) else { continue };
            let Some(Offset::At(leaves)) = e.off else { continue };
            if m[2].parse() != Ok(want) || have.contains(&m[1]) || have.contains(&stem(&m[1])) || add.iter().filter_map(slot).any(|x| x.0 .0 == m[1]) {
                continue;
            }
            add.push(SlotLine { func: self.fname.clone(), var: Elem(m[1].into()), at: Place::Off(leaves) }.into());
        }
        if add.is_empty() {
            return Ok(());
        }
        let t = self.trial("slotpair", &[lines, add.clone(), more].concat())?;
        for d in add {
            if t.number(&d).is_some_and(|n| t.c.answers.slot.of(n).last().is_some_and(|e| e.what == What::Applied)) {
                self.say(format!("#   {d}   (pair: the partner of a line refused overlap; the two trade slots as one layout)"));
                self.add(d);
            } else {
                self.say(format!("#   no pair: {d} refused too"));
            }
        }
        Ok(())
    }
}
