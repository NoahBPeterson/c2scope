//! The text of one NColor run.
use crate::absent::Absent;
use crate::record::{Candidate, State};
use std::fmt::Write;

/// A block's part of a global candidate's priority.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Term {
    pub block: u32,
    pub apps: u32,
    pub live: u32,
    pub depth: u32,
    pub value: i128,
}

/// The global priority of NColPrioritizeCandidates (docs/c2/ncolor.md 2) from the traced liveness, block by block. None: the
/// candidate is local, or what it is computed from is missing.
pub fn prio_terms(c: &Candidate, st: &State) -> Option<(Vec<Term>, i128)> {
    let (first, last, apps, ranges) = match (&c.prio_input, &c.life) {
        (Some(p), _) => (p.first?, p.last?, &p.apps, &p.ranges),
        (None, Some(l)) => (c.first, c.last, &l.apps, &l.ranges),
        (None, None) => return None,
    };
    if ranges.is_empty() || st.block(first).is_some() && st.block(first) == st.block(last) {
        return None;
    }
    let (mut terms, mut apps) = (vec![], apps.iter().peekable());
    for (lo, hi) in ranges {
        for block in st.block(*lo)?..=st.block(*hi)? {
            let depth = st.depth(block);
            let shift = if st.speed.0 != 0 { (2 * depth).min(64) } else { 0 };
            let live = st.live.get(block as usize).copied().unwrap_or(0);
            let mut n = 0;
            while apps.next_if(|a| st.block(**a) == Some(block)).is_some() {
                n += 1;
            }
            let value = if n > 0 { (st.maxlive as i128 + 4 - live as i128) * n as i128 * 8 } else { -(live as i128) } << shift;
            terms.push(Term { block, apps: n, live, depth, value });
        }
    }
    let total = terms.iter().map(|t| t.value).sum();
    Some((terms, total))
}

/// The full register of a name: `ebx`, `bl` are rbx, `r15d` r15, `ymm3` xmm3.
fn family(name: &str) -> String {
    let s = name.to_lowercase();
    const PARTS: [(&str, &[&str]); 8] = [
        ("rax", &["rax", "eax", "ax", "al", "ah"]), ("rbx", &["rbx", "ebx", "bx", "bl", "bh"]), ("rcx", &["rcx", "ecx", "cx", "cl", "ch"]),
        ("rdx", &["rdx", "edx", "dx", "dl", "dh"]), ("rsi", &["rsi", "esi", "si", "sil"]), ("rdi", &["rdi", "edi", "di", "dil"]),
        ("rbp", &["rbp", "ebp", "bp", "bpl"]), ("rsp", &["rsp", "esp", "sp", "spl"]),
    ];
    if let Some((f, _)) = PARTS.iter().find(|(_, p)| p.contains(&s.as_str())) {
        return f.to_string();
    }
    if let Some(n) = s.strip_prefix("ymm").or_else(|| s.strip_prefix("zmm")).filter(|n| n.parse::<u32>().is_ok()) {
        return format!("xmm{n}");
    }
    let r = s.strip_suffix(['d', 'w', 'b']).unwrap_or(&s);
    if r.strip_prefix('r').and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| (8..16).contains(&n)) { r.into() } else { s }
}

/// rbp is the frame pointer: it is never free, or no integer set of usable registers has it.
fn rbp_reserved(cands: &[Candidate], st: &State) -> bool {
    const RBP: u32 = 6;
    let free = st.rbp_avail.as_ref().or_else(|| st.avail.as_ref()?.get(&crate::record::RegNum(RBP)));
    let mut sets = cands.iter().flat_map(|c| &c.useable).filter(|u| u.0.len() >= 3 && u.0[0] == 0 && u.0[1] & 0xe != 0).peekable();
    free.is_some_and(Vec::is_empty) || sets.peek().is_some() && sets.all(|u| u.0[1] & 1 << RBP == 0)
}

/// state: with the priority formula of each candidate (--why); absent: with the names that have no row.
pub fn report(cands: &[Candidate], given: &[String], state: Option<&State>, absent: &[Absent], x86: bool) -> String {
    let mut o = String::new();
    let back: Vec<String> = given.iter().map(|g| family(g)).collect();
    let w = cands.iter().map(|c| c.name.chars().count()).max().unwrap_or(0).max(9);
    for (i, c) in cands.iter().enumerate() {
        let regs: Vec<String> = c.regions.iter().map(|r| format!("{} {:x}..{:x}", r.reg, r.first, r.last)).collect();
        let mut notes = vec![];
        if let (Some(r), Some(ch)) = (c.regions.first(), c.choices.iter().find(|x| *x != "-")) {
            if *ch != r.reg {
                notes.push(format!("first choice {ch}"));
            }
        }
        if c.regions.len() > 1 {
            notes.push("split".into());
        }
        let mut gb: Vec<&str> = vec![];
        for r in c.regions.iter().filter(|r| back.contains(&family(&r.reg))) {
            if !gb.contains(&r.reg.as_str()) {
                gb.push(&r.reg);
            }
        }
        if !gb.is_empty() {
            notes.push(format!("given back by NColPostspill (not in {})", gb.join(", ")));
        }
        let prio = c.priority().map_or("?".into(), |p| p.to_string());
        let _ = writeln!(o, "{i:3}  {:w$}  prio {prio:<8}  {:>4x}..{:<4x} -> {}{}{}", c.name, c.first, c.last,
            if regs.is_empty() { "(no register)".into() } else { regs.join(", ") }, if notes.is_empty() { "" } else { "  ; " }, notes.join(", "));
        if let (Some(st), Some(_)) = (state, &c.life) {
            formula(&mut o, c, st, &prio);
        }
    }
    if !absent.is_empty() {
        o += "  not in the table (locals and parameters with no NColor row):\n";
        let w = absent.iter().map(|a| a.0.chars().count()).max().unwrap_or(0).max(5);
        for Absent(name, kind, why) in absent {
            let _ = writeln!(o, "    {name:w$}  {kind:<5}  {why}");
        }
    }
    if !given.is_empty() {
        let _ = writeln!(o, "given back by NColPostspill: {}", given.join(", "));
    }
    if let Some(st) = state {
        if !x86 && rbp_reserved(cands, st) {
            o += "rbp: frame pointer (reserved, unavailable for allocation)\n";
        }
        let blocks = st.blk.iter().take(st.ntup as usize).max().copied().unwrap_or(0) as usize + 1;
        let live: Vec<String> = st.live.iter().take(blocks).enumerate().map(|(b, n)| format!("B{b}:{n}")).collect();
        let _ = writeln!(o, "max live {} (+4 = the per-appearance base); live per block: {}", st.maxlive, live.join(" "));
    }
    o
}

fn formula(o: &mut String, c: &Candidate, st: &State, prio: &str) {
    if let Some((terms, total)) = prio_terms(c, st) {
        let terms: Vec<String> = terms.iter().map(|t| {
            let what = if t.apps > 0 { format!("{}x({}-{})", t.apps, st.maxlive as u64 + 4, t.live) } else { format!("live{}", t.live) };
            let shift = if t.depth > 0 && st.speed.0 != 0 { format!("<<{}", 2 * t.depth) } else { String::new() };
            format!("B{}:{what}{:+}{shift}", t.block, t.value)
        }).collect();
        let off = if total.to_string() == prio { String::new() } else { format!("  (traced {prio}: model off)") };
        let _ = writeln!(o, "       global: {}  = {total}{off}", terms.join("  "));
        return;
    }
    let (first, last) = c.prio_input.as_ref().map_or((Some(c.first), Some(c.last)), |p| (p.first, p.last));
    match first.zip(last).filter(|(a, b)| st.block(*a).is_some() && st.block(*a) == st.block(*b)) {
        Some((a, b)) => {
            let _ = writeln!(o, "       local: prio = {} tuples - length {}", st.ntup, b as i64 - a as i64);
        }
        None => o.push_str("       priority breakdown unavailable\n"),
    }
}
