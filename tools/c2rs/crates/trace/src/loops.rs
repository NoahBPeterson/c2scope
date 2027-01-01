//! `c2trace.py loopheads`: why a loop head is, or is not, padded (docs/c2/layout.md 6a). A label is padded only when
//! its symbol carries the loop-head flag and AlignmentWins says yes for its offset; this follows the flag through
//! every pass that sets, moves, copies or clears it, and explains each pad difference against an original.

use crate::events::{lines, Line, LogError, Phase};
use crate::listing::{Listing, Row};
use c2core::Build;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

// ------------------------------------------------------------------------------------------------ hooks

/// What a hook of the trace sees. The text beside each is the order of its values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Site {
    /// LgFindLoops flags a head: label.
    Find,
    /// LurUnrollModuloDoLoop flags the unrolled loop's head: label.
    Unroll,
    /// FgInsertAirlockBlock moves the flag to the new block's label: from, to.
    Airlock,
    /// FgCoalesceLabel and its group forms copy the flag to the label kept: from, its flag word, to.
    Coalesce,
    /// LoptRemoveEmptyLoop: label.
    Clear,
    /// TupRemoveLabel: label, its flag word, return address.
    Remove,
    /// AlignmentWins: offset, label; its answer at the exit.
    Align,
    /// LgFindLoops is called: return address.
    FindCall,
    /// FgInsertAirlockBlock is called: return address.
    AirlockCall,
    /// A pass starts: the function's name.
    Pass,
}

/// A build's sites. Found by scanning each c2.dll for writes of the flag: bit 2 at label symbol +0x43 (14.00, 15.00),
/// +0x3f (13.x; there in register form). 13.x has no airlock site: its x87 is FPColor, without airlock blocks.
pub fn sites(build: &str) -> Option<Vec<(Site, &'static str, &'static [&'static str])>> {
    use Site::*;
    // 13.10 and VC7.0 have the same code at other addresses; VC7.0 has no LurUnrollModuloDoLoop, and
    // FgCoalesceLabelGroupBlks tests the flag through ecx there (port-1300-9466.md)
    let v13 = |at: [&'static str; 9], blks: &'static [&'static str]| -> Vec<(Site, &'static str, &'static [&'static str])> {
        let all: [(Site, &'static str, &'static [&'static str]); 9] = [
            (Find, at[0], &["eax>0x1c>0x28"]),
            (Coalesce, at[1], &["eax>0x28", "eax>0x3f", "edi>0x1c>0x28"]),               // FgCoalesceLabelGroup
            (Coalesce, at[2], blks),                                                     // FgCoalesceLabelGroupBlks
            (Coalesce, at[3], &["esi>0x1c>0x28", "esi>0x1c>0x3f", "edi>0x1c>0x28"]),     // FgCoalesceLabel
            (Remove, at[4], &["s1>0x1c>0x28", "s1>0x1c>0x3f", "s0"]),
            (Align, at[5], &["eax", "s1>0x1c>0x28"]),
            (FindCall, at[6], &["s0"]),
            (Unroll, at[7], &["eax>0x28"]),                                              // or ebp, 4
            (Clear, at[8], &["edx>0x1c>0>0x1c>0x28"]),                                   // and ecx, ~4
        ];
        all.into_iter().filter(|x| !x.1.is_empty()).collect()
    };
    const BLKS_EDX: &[&str] = &["edx>0x28", "edx>0x3f", "eax>0x1c>0x28"];
    const BLKS_ECX: &[&str] = &["ecx>0x28", "ecx>0x3f", "eax>0x1c>0x28"];
    Some(match build {
        "14.00" => vec![
            (Find, "@LgFindLoops@8+0x319", &["eax>0x3f"]),
            (Unroll, "@LurUnrollModuloDoLoop@16+0x9f", &["ebx>0x24>0x3f"]),
            (Airlock, "@FgInsertAirlockBlock@16+0x333", &["ecx>0x3f", "esi>0x24>0x3f"]),
            (Coalesce, "@FgCoalesceLabel@8", &["eax>0x24>0x3f", "eax>0x24>0x43", "edi>0x24>0x3f"]),
            (Coalesce, "@FgCoalesceLabelGroup@12+0x68", &["esi>0x24>0x3f", "esi>0x24>0x43", "edi>0x24>0x3f"]),
            (Coalesce, "@FgCoalesceLabelGroupBlks@16+0x94", &["esi>0x24>0x3f", "esi>0x24>0x43", "eax>0x24>0x3f"]),
            (Clear, "@LoptRemoveEmptyLoop@8+0x2b5", &["eax>0x1c>0>0x24>0x3f"]),
            (Remove, "@TupRemoveLabel@4", &["s1>0x24>0x3f", "s1>0x24>0x43", "s0"]),
            (Align, "@AlignmentWins@8", &["eax", "s1>0x24>0x3f"]),
            (FindCall, "@LgFindLoops@8", &["s0"]),
            (AirlockCall, "@FgInsertAirlockBlock@16", &["s0"]),
        ],
        "15.00.30729.1" => vec![
            (Find, "510cdf5d", &["eax>0x24>0x3f"]),
            (Unroll, "510dda08", &["edi>0x24>0x3f"]),
            (Airlock, "51075925", &["edx>0x3f", "esi>0x24>0x3f"]),
            (Coalesce, "?FgCoalesceLabel@@YIXPAUtagTUPLE@@0@Z", &["ecx>0x24>0x3f", "ecx>0x24>0x43", "eax>0x24>0x3f"]),
            (Coalesce, "5107cc86", &["esi>0x24>0x3f", "esi>0x24>0x43", "eax>0x24>0x3f"]),
            (Clear, "51093c15", &["eax>0x1c>0>0x24>0x3f"]),
            (Remove, "?TupRemoveLabel@@YIXPAUtagTUPLE@@@Z", &["esi>0x24>0x3f", "esi>0x24>0x43", "s0"]),
            (Align, "?AlignmentWins@@YIHPAUtagTUPLE@@H@Z", &["eax", "s1>0x24>0x3f"]),
            (FindCall, "?LgFindLoops@@YIHPAUtagFUNC@@H@Z", &["s0"]),
            (AirlockCall, "?FgInsertAirlockBlock@@YIPAUtagBLOCK@@PAUtagFUNC@@PAUtagARC@@PAU1@2@Z", &["s0"]),
        ],
        "13.10.3052" => v13(["10754112", "10728e53", "10731244", "1071baa7", "1077230f", "107b3bae", "107529b6", "1080f745", "1072b37d"], BLKS_EDX),
        "13.10.3077" => v13(["1074dd0f", "10728e86", "10731246", "1071ba87", "1075f185", "107a448f", "1075ea4f", "1080f775", "1072b375"], BLKS_EDX),
        "13.00.9466" => v13(["107404d4", "1070c291", "107161aa", "107793c0", "10707b2e", "107792de", "107402f9", "", "10749ce7"], BLKS_ECX),
        _ => return None,
    })
}

const PORTED: &str = "14.00, 15.00.30729.1, 13.10.3052, 13.10.3077, 13.00.9466";

/// One function of c2.dll, or a stretch of one (kind "chunk").
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct C2Func {
    pub va: u32,
    pub size: u32,
    pub symbol: String,
    #[serde(default)]
    pub chunk: bool,
}

/// What a trace for loopheads was made with: the compiler's image, and its hooks' names as the tracer resolved them.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TraceInfo {
    pub image: C2Image,
    #[serde(default)]
    pub names: Vec<String>,
}

/// What c2trace.py's Image knows of the compiler's c2.dll: hook names and callers are read from it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct C2Image {
    pub base: u32,
    /// The end of the code when the build has a table without function sizes: an address in it that no function holds
    /// is shown as itself. 0: none.
    #[serde(default)]
    pub loose_end: u32,
    pub functions: Vec<C2Func>,
}

impl C2Image {
    fn containing(&self, va: u32) -> Option<String> {
        // the last function that starts at or before it (of two at one address the first)
        let best = self.functions.iter().filter(|f| f.va <= va).fold(None, |b: Option<&C2Func>, f| match b {
            Some(b) if b.va >= f.va => Some(b),
            _ => Some(f),
        });
        match best {
            Some(f) if va < f.va + f.size => Some(f.symbol.clone()),
            _ if va >= self.base + 0x1000 && va < self.loose_end => Some(format!("{:08x}", va)),
            _ => None,
        }
    }
}

/// The hook texts of a loopheads trace and what each is: the sites, then the pass markers (c2's dop2_* driver phases
/// and the passes `il` dumps, but for FgCoalesceLabels, which runs inside the early phases too).
pub fn hooks(b: &Build, img: &C2Image) -> Result<Vec<(Site, String)>, String> {
    let s = sites(&b.name).ok_or_else(|| {
        let why = b.get("lacks").and_then(|l| l.get("loopheads")).and_then(|x| x.as_str());
        format!("loopheads: no loop-head sites for c2 {}{} (ported: {})", b.name, why.map_or(String::new(), |w| format!(": {}", w)), PORTED)
    })?;
    let mut out: Vec<(Site, String)> = s.into_iter().map(|(k, at, specs)| {
        (k, format!("{}={}{}", at, specs.join(","), if k == Site::Align { "/xeax" } else { "" }))
    }).collect();
    let il = crate::ilcmd::IlHooks::of(b)?;
    let name = il.spec.trim_start_matches('=').split(',').next().unwrap_or("").to_string();
    let mut funcs: Vec<&C2Func> = img.functions.iter().filter(|f| !f.chunk).collect();
    funcs.sort_by_key(|f| f.va);
    let phases = funcs.iter().map(|f| f.symbol.as_str()).filter(|s| {
        s.strip_prefix(['@', '?']).and_then(|s| s.strip_prefix("dop2_")).is_some_and(|s| !s.starts_with("GetInitialTuples"))
    });
    let mut seen = HashSet::new();
    for p in phases.chain(il.default.iter().map(|s| s.as_str()).filter(|p| !p.contains("CoalesceLabels"))) {
        if seen.insert(p) {
            out.push((Site::Pass, format!("{}={}", p, name)));
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ events

/// The number of a label's symbol: the listing prints it (`$LL3@f`: 3).
pub type LabelNo = u32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// LgFindLoops, called from `caller`.
    Found { label: LabelNo, caller: Option<String> },
    Unrolled { label: LabelNo },
    Airlock { from: LabelNo, to: LabelNo, caller: Option<String> },
    Coalesced { from: LabelNo, to: LabelNo },
    Cleared { label: LabelNo },
    Removed { label: LabelNo, caller: Option<String> },
    /// AlignmentWins(o, label) = pad.
    Aligned { label: LabelNo, o: u32, pad: Option<bool> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub what: What,
    /// The pass it happened in.
    pub pass: String,
}

const FLAG: u32 = 4;

/// The events per function, in the order the functions appear. `names`: the hooks' names, as the tracer resolved them.
pub fn parse(log: &str, hooks: &[(Site, String)], names: &[String], img: &C2Image) -> Result<Vec<(String, Vec<Event>)>, LogError> {
    let mut out: Vec<(String, Vec<Event>)> = vec![];
    let mut at: Option<usize> = None;
    let mut pass = "?".to_string();
    let (mut find_caller, mut airlock_caller) = (None, None);
    let mut open: HashMap<usize, (usize, usize)> = HashMap::new();              // an AlignmentWins not left yet
    let mut delta = 0u32;                                                      // c2.dll's load address minus its image base
    let find = |out: &mut Vec<(String, Vec<Event>)>, name: &str| out.iter().position(|f| f.0 == name).unwrap_or_else(|| {
        out.push((name.to_string(), vec![]));
        out.len() - 1
    });
    for l in lines(log) {
        let e = match l?.1 {
            Line::Base(b) => {
                delta = b.wrapping_sub(img.base);
                continue;
            }
            Line::Event(e) => e,
            Line::Dump(_) | Line::Thread(_) | Line::Note(_) => continue,
        };
        if let Phase::Exit { eax } = e.phase {
            if let (Some((Site::Align, _)), Some((f, k))) = (hooks.get(e.hook), open.remove(&e.hook)) {
                if let What::Aligned { pad, .. } = &mut out[f].1[k].what {
                    *pad = Some(eax & 0xff != 0);
                }
            }
            continue;
        }
        let Some((site, _)) = hooks.get(e.hook) else {
            return Err(LogError { line: e.line, what: format!("hook {} is none of loopheads'", e.hook) });
        };
        if *site == Site::Pass {
            at = Some(find(&mut out, e.func()));
            pass = names.get(e.hook).cloned().unwrap_or_else(|| "?".into());
            continue;
        }
        let v = e.values();
        let word = |i: usize| v.word(i);
        let need = |i: usize| word(i).ok_or_else(|| LogError { line: e.line, what: format!("value {} of {:?} is no number", i + 1, site) });
        let caller = |i: usize| word(i).filter(|x| *x != 0).and_then(|x| img.containing(x.wrapping_sub(delta)));
        // an unflagged label coalesced or removed: nothing moves
        let flagged = |i: usize| word(i).is_some_and(|x| x & FLAG != 0);
        let what = match site {
            Site::Pass => continue,
            Site::FindCall => {
                find_caller = Some(caller(0).unwrap_or_else(|| word(0).map_or("?".into(), |x| format!("{:08x}", x.wrapping_sub(delta)))));
                continue;
            }
            Site::AirlockCall => {
                airlock_caller = Some(caller(0).unwrap_or_else(|| word(0).map_or("?".into(), |x| format!("{:08x}", x.wrapping_sub(delta)))));
                continue;
            }
            Site::Find => What::Found { label: need(0)?, caller: find_caller.clone() },
            Site::Unroll => What::Unrolled { label: need(0)? },
            Site::Clear => What::Cleared { label: need(0)? },
            Site::Airlock => What::Airlock { from: need(0)?, to: need(1)?, caller: airlock_caller.clone() },
            Site::Coalesce if flagged(1) => What::Coalesced { from: need(0)?, to: need(2)? },
            Site::Remove if flagged(1) => What::Removed { label: need(0)?, caller: caller(2) },
            Site::Coalesce | Site::Remove => continue,
            Site::Align => What::Aligned { o: need(0)?, label: need(1)?, pad: None },
        };
        let f = *at.get_or_insert_with(|| find(&mut out, "?"));
        if *site == Site::Align {
            open.insert(e.hook, (f, out[f].1.len()));
        }
        out[f].1.push(Event { what, pass: pass.clone() });
    }
    Ok(out)
}

/// A c2 function's name without its decoration.
fn plain(name: &str) -> String {
    let t = name.strip_prefix(['@', '?']).unwrap_or(name);
    let n = t.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(t.len());
    let stem = if n > 0 && !t.starts_with(|c: char| c.is_ascii_digit()) { &t[..n] } else { name };
    match name.find('+').filter(|_| !name.starts_with('?')) {
        Some(k) => format!("{}{}", stem, &name[k..]),
        None => stem.to_string(),
    }
}

/// One line of a label's history; `to`: the label the flag went to.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    text: String,
    to: Option<LabelNo>,
    /// The label the flag came from.
    from: Option<LabelNo>,
}

#[derive(Default)]
struct History {
    steps: HashMap<LabelNo, Vec<Step>>,
    /// Whether the label ends with the flag.
    flag: HashMap<LabelNo, bool>,
}

impl History {
    fn of(events: &[Event]) -> History {
        let mut h = History::default();
        let mut coalesced: HashMap<LabelNo, LabelNo> = HashMap::new();
        let mut add = |l: LabelNo, text: String, to: Option<LabelNo>, from: Option<LabelNo>| h.steps.entry(l).or_default().push(Step { text, to, from });
        for e in events {
            let at = format!("in {}", plain(&e.pass));
            match &e.what {
                What::Aligned { .. } => {}
                What::Found { label, caller } => {
                    h.flag.insert(*label, true);
                    let c = caller.as_ref().map_or(String::new(), |c| format!(", called from {}", plain(c)));
                    add(*label, format!("set by LgFindLoops (loop recognition{}) {}", c, at), None, None);
                }
                What::Unrolled { label } => {
                    h.flag.insert(*label, true);
                    add(*label, format!("set by LurUnrollModuloDoLoop (the unrolled loop's head) {}", at), None, None);
                }
                What::Airlock { from, to, caller } => {
                    h.flag.insert(*from, false);
                    h.flag.insert(*to, true);
                    let c = caller.as_ref().map_or(String::new(), |c| format!(" from {}", plain(c)));
                    add(*from, format!("moved to label {} by FgInsertAirlockBlock{} (an edge into the head split by a new block) {}", to, c, at), Some(*to), None);
                    add(*to, format!("got label {}'s flag from FgInsertAirlockBlock (it heads the new airlock block) {}", from, at), None, Some(*from));
                }
                What::Coalesced { from, to } => {
                    h.flag.insert(*to, true);
                    coalesced.insert(*from, *to);
                    add(*from, format!("coalesced into label {} (its flag copied) {}", to, at), Some(*to), None);
                    add(*to, format!("got label {}'s flag by coalescing {}", from, at), None, Some(*from));
                }
                What::Cleared { label } => {
                    h.flag.insert(*label, false);
                    add(*label, format!("cleared by LoptRemoveEmptyLoop {}", at), None, None);
                }
                What::Removed { label, caller } => {
                    h.flag.insert(*label, false);
                    add(*label, match coalesced.get(label) {
                        Some(to) => format!("removed (after coalescing into {}) {}", to, at),
                        None => format!("removed by TupRemoveLabel{} while flagged: the flag is lost {}",
                                        caller.as_ref().map_or(String::new(), |c| format!(" (from {})", plain(c))), at),
                    }, None, None);
                }
            }
        }
        h
    }

    /// The label's history, with that of each label its flag went to that the listing does not have (indented).
    fn follow(&self, label: LabelNo, listed: &HashSet<LabelNo>, depth: usize, seen: &mut HashSet<LabelNo>) -> Vec<(Option<LabelNo>, String)> {
        seen.insert(label);
        let mut out = vec![];
        for s in self.steps.get(&label).into_iter().flatten() {
            out.push((s.from, format!("{}{}", "  ".repeat(depth), s.text)));
            let Some(to) = s.to.filter(|t| !listed.contains(t) && !seen.contains(t) && depth < 6) else { continue };
            let sub: Vec<_> = self.follow(to, listed, depth + 1, seen).into_iter().filter(|x| x.0 != Some(label)).collect();
            if sub.is_empty() {
                out.push((None, format!("{}(label {}: no later event; still flagged)", "  ".repeat(depth + 1), to)));
            }
            out.extend(sub);
        }
        out
    }
}

// ------------------------------------------------------------------------------------------------ the pad rule

/// AlignmentWins (layout.md 6a) for a head at offset `o` (mod 16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Rule {
    pub o: u32,
    pub pad: bool,
    /// F and A: of the A instructions up to the first jump or 16 bytes, F lie in the head's own 16-byte line. None:
    /// the offset alone decides (0, or above 8).
    pub counts: Option<(u32, u32)>,
}

impl Rule {
    pub fn of<'a>(o: u32, code: impl Iterator<Item = (u32, &'a str)>) -> Rule {
        if o == 0 || o > 8 {
            return Rule { o, pad: o != 0, counts: None };
        }
        let (mut cum, mut a, mut f) = (0, 0, 0);
        for (len, mn) in code {
            cum += len;
            if cum > 16 {
                break;
            }
            a += 1;
            f += (o + cum <= 16) as u32;
            if mn.starts_with('j') || mn == "call" || mn == "ret" || cum >= 16 {
                break;
            }
        }
        Rule { o, pad: f < 3 && f < a, counts: Some((f, a)) }
    }
    /// The bytes to the next 16-byte line.
    fn need(&self) -> u32 {
        (16 - self.o) & 15
    }
    fn counts_text(&self) -> String {
        self.counts.map_or(String::new(), |(f, a)| format!(" F={} A={}", f, a))
    }
}

/// One label of the listing.
#[derive(Clone, Debug)]
pub struct Head {
    /// The index of the instruction it stands before.
    pub at: usize,
    pub name: String,
    pub line: Option<u32>,
    pub offset: u32,
    pub pad: u32,
    /// The target of a jump back.
    pub back_edge: bool,
    /// None: no traced site ever saw the label.
    pub flag: Option<bool>,
    pub history: Vec<String>,
    /// AlignmentWins' last call: the offset it was given, its answer.
    pub wins: Option<(u32, Option<bool>)>,
    pub rule: Rule,
}

pub fn heads(l: &Listing, events: &[Event]) -> Vec<Head> {
    let hist = History::of(events);
    let wins: HashMap<LabelNo, (u32, Option<bool>)> = events.iter().filter_map(|e| match e.what {
        What::Aligned { label, o, pad } => Some((label, (o, pad))),
        _ => None,
    }).collect();
    let listed: HashSet<LabelNo> = l.labels.iter().map(|x| x.number).collect();
    l.labels.iter().filter(|x| x.at < l.rows.len()).map(|x| {
        let row = &l.rows[x.at];
        let pad = x.at.checked_sub(1).and_then(|k| l.rows[k].pad()).unwrap_or(0);
        let rule = Rule::of(row.offset.wrapping_sub(pad) & 15, l.rows[x.at..].iter().map(|r| (r.len, r.mnemonic())));
        let mut flag = if wins.contains_key(&x.number) { Some(true) } else { hist.flag.get(&x.number).copied() };
        let mut history: Vec<String> = hist.follow(x.number, &listed, 0, &mut HashSet::new()).into_iter().map(|h| h.1).collect();
        if pad > 0 && flag != Some(true) {
            flag = Some(true);
            history.push("(flag inferred from the pad: this label's listing number is not its symbol's number)".into());
        } else if flag == Some(true) && history.is_empty() {
            history.push("flagged, but no traced site set it (a site missing from crates/trace/src/loops.rs `sites`)".into());
        }
        Head {
            at: x.at, name: x.name.clone(), line: x.line, offset: row.offset, pad, flag, history, rule,
            back_edge: l.rows[x.at..].iter().any(|r| r.offset >= row.offset && r.jumps_to(&x.name)),
            wins: wins.get(&x.number).copied(),
        }
    }).collect()
}

fn head_lines(r: &Head, all: bool) -> Vec<String> {
    if !(r.back_edge || r.flag == Some(true) || r.pad > 0 || !r.history.is_empty() || all) {
        return vec![];
    }
    let rule = &r.rule;
    let model = if r.flag == Some(true) {
        format!("o={} need {}{} -> {}", rule.o, rule.need(), rule.counts_text(), if rule.pad { "pad" } else { "no pad" })
    } else {
        format!("o={} need {}: not a candidate (no flag)", rule.o, rule.need())
    };
    let wins = r.wins.map_or(String::new(), |(o, p)| format!("  AlignmentWins(o={}) = {}", o, p.map_or(-1, |p| p as i32)));
    let mut out = vec![format!("  {:<16} +0x{:04x} line {:<5} {:<14} {:<13} pad {:<2}  {}{}", r.name, r.offset,
                               r.line.map_or("-".into(), |l| l.to_string()), if r.back_edge { "back-edge tgt" } else { "" },
                               match r.flag {
                                   Some(true) => "flag",
                                   Some(false) => "no flag",
                                   None => "never flagged",
                               }, r.pad, model, wins)];
    out.extend(r.history.iter().map(|h| format!("        {}", h)));
    out
}

// ------------------------------------------------------------------------------------------------ the original

/// What a pad difference comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Cause {
    /// The head lies at another offset: the code before it differs.
    OFFSET,
    /// The offsets agree with the rule, so the label's loop-head flag differs.
    FLAG,
    /// Both sides pad, by another length.
    SIZE,
}

/// One pad that one side has and the other not (or of another length).
#[derive(Clone, Debug)]
pub struct PadDiff {
    /// Our label there (None: none of the listing's).
    pub head: Option<usize>,
    pub cause: Option<Cause>,
    pub text: String,
}

/// Our listing's pads against the original's.
#[derive(Clone, Debug)]
pub struct Comparison {
    pub bdiff: usize,
    pub diffs: Vec<PadDiff>,
    /// The other stretches that differ.
    pub other: usize,
    pub note: Option<String>,
}

pub fn compare(l: &Listing, heads: &[Head], c: &c2force::score::Compared) -> Comparison {
    let (orig, pads) = (&c.orig, &c.pads);
    let note = orig.first().map(|x| x.addr).filter(|b| b & 15 != 0 && !pads.pads.is_empty()).map(|b| format!(
        "the original's function starts at {:08x}, not on a 16-byte boundary: its o is taken from the absolute address (the section's alignment)", b));
    let diffs = pads.pads.iter().map(|p| {
        // our head: the first real instruction at or after the pad
        let k = l.rows.iter().position(|r| r.offset as i64 >= p.offset && r.pad().is_none());
        let head = k.and_then(|k| heads.iter().rposition(|h| h.offset == l.rows[k].offset).or_else(|| heads.iter().position(|h| h.at == k)));
        let bytes = |n: i64| if n != 0 { format!("{} byte(s)", n) } else { "none".to_string() };
        let mut text = format!("pad at +0x{:x}: ours {}, the original {}", p.offset, bytes(p.ours), bytes(p.orig));
        let Some(j) = k.and_then(|k| pads.aligned.get(&k).copied()).filter(|j| *j < orig.len()) else {
            text += "; the head is not aligned with an original instruction (other code differs)";
            return PadDiff { head, cause: None, text };
        };
        let ho = (orig[j].addr - p.orig) as u32 & 15;                      // the original's head before its pad
        let rule = Rule::of(ho, orig[j..].windows(2).take(8).map(|w| ((w[1].addr - w[0].addr) as u32, w[0].mnemonic.as_str())));
        let theirs = format!("the original's head at {:08x}: o={} need {}{}", orig[j].addr, ho, rule.need(), rule.counts_text());
        let ours = head.map(|h| &heads[h]);
        let o = ours.map_or("None".to_string(), |h| h.rule.o.to_string());
        let (cause, why) = match (p.ours != 0, p.orig != 0) {
            (true, false) if rule.pad => (Cause::FLAG, format!("with the flag the rule pads the original's head too ({}), so its label had \
no loop-head flag: a different loop shape in the source (or the flag lost as in the history)", theirs)),
            (true, false) => (Cause::OFFSET, format!("{}, where the rule does not pad (ours o={}): the code before the loop differs", theirs, o)),
            (false, true) if ours.is_some_and(|h| h.flag == Some(true)) =>
                (Cause::OFFSET, format!("our label is flagged but at o={} the rule does not pad; {}", o, theirs)),
            (false, true) => (Cause::FLAG, format!("the original pads here ({}) and our label {} has no loop-head flag: see its history (a \
loop spelling whose head keeps the flag)", theirs, ours.map_or("?", |h| h.name.as_str()))),
            _ => (Cause::SIZE, format!("both pad, {} vs {} bytes: the offset differs (ours o={}, {})", p.ours, p.orig, o, theirs)),
        };
        let _ = write!(text, "\n      {:?}: {}", cause, why);
        PadDiff { head, cause: Some(cause), text }
    }).collect();
    Comparison { bdiff: c.bdiff, diffs, other: pads.other, note }
}

// ------------------------------------------------------------------------------------------------ report

/// Per function: the text `c2force::score::compare` reads.
pub type Sides = HashMap<String, String>;

/// Which functions of a trace are reported.
#[derive(Clone, Copy, Default)]
pub struct Wanted<'a> {
    /// A --func value: the first function it selects that is in the listing. None: every one.
    pub func: Option<&'a str>,
    /// The function of the listing compared with the original, when it has another name.
    pub asm_func: Option<&'a str>,
}

/// The functions of a trace with their labels read; `sides`: per function, our listing and the original's for
/// `c2force::score::compare`.
pub fn functions(log: &str, asm: &str, info: &TraceInfo, w: Wanted, sides: &Sides, b: &Build) -> Result<Vec<Function>, String> {
    let hooks = hooks(b, &info.image)?;
    let events = parse(log, &hooks, &info.names, &info.image).map_err(|e| e.to_string())?;
    let mut found: Vec<(&str, &[Event])> = events.iter().filter(|(n, _)| n != "?" && w.func.is_none_or(|f| c2core::func_match(f, n)))
        .map(|(n, e)| (n.as_str(), e.as_slice())).collect();
    if let (true, Some(f)) = (found.is_empty(), w.func) {
        found.push((f, &[]));
    }
    let mut out = vec![];
    for (name, events) in found {
        let Some(listing) = Listing::of(asm, w.asm_func.unwrap_or(name)) else { continue };
        let heads = heads(&listing, events);
        let against = match sides.get(name) {
            Some(t) => Some(compare(&listing, &heads, &c2force::score::compare(t)?)),
            None => None,
        };
        out.push(Function { name: name.to_string(), listing, heads, against });
        if w.func.is_some() {
            break;
        }
    }
    Ok(out)
}

/// Everything read about one function of one compile.
pub struct Function {
    pub name: String,
    pub listing: Listing,
    pub heads: Vec<Head>,
    pub against: Option<Comparison>,
}

/// The report on one function; `orig`: the original's file name, `again`: the --search command line.
pub fn report(f: &Function, build: &str, all: bool, orig: &str, again: &str) -> String {
    let mut out = format!("== {}  (c2 {}; a label is padded only with the loop-head flag: docs/c2/layout.md 6a)\n", f.name, build);
    for l in f.heads.iter().flat_map(|h| head_lines(h, all)) {
        let _ = writeln!(out, "{}", l);
    }
    let lost: Vec<&str> = f.heads.iter().filter(|h| h.back_edge && h.flag != Some(true)).map(|h| h.name.as_str()).collect();
    if !lost.is_empty() {
        let _ = writeln!(out, "  back-edge targets without the flag: {} (never padded)", lost.join(", "));
    }
    for h in &f.heads {
        if let Some((_, Some(p))) = h.wins.filter(|w| w.1.is_some_and(|p| p != (h.pad > 0))) {
            let _ = writeln!(out, "  note: {}: AlignmentWins said {} but the listing has pad {}", h.name, p as u8, h.pad);
        }
    }
    let Some(c) = &f.against else { return out };
    let _ = writeln!(out, "== against {}: {} pad difference(s), {} other differing stretch(es)", orig, c.diffs.len(), c.other);
    if let Some(n) = &c.note {
        let _ = writeln!(out, "  note: {}", n);
    }
    for d in &c.diffs {
        let _ = writeln!(out, "  {}", d.text);
        if let Some(h) = d.head.map(|h| &f.heads[h]).filter(|h| !h.history.is_empty()) {
            let _ = writeln!(out, "      our {}: {}", h.name, h.history.iter().map(|x| x.trim()).collect::<Vec<_>>().join("; "));
        }
    }
    if !c.diffs.is_empty() {
        let _ = writeln!(out, "  next: {}", again);
    }
    out
}

/// What the spelling search compares two variants by: the loops at one source line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtLine {
    /// `name:bytes` of each padded loop head.
    pub pads: String,
    /// `name flag` / `name no flag` of each loop head, sorted.
    pub flags: Vec<String>,
    /// The pad differences whose head is there: `name CAUSE`.
    pub diffs: Vec<String>,
}

impl AtLine {
    pub fn of(f: &Function, line: Option<u32>) -> AtLine {
        let here: Vec<&Head> = f.heads.iter().filter(|h| h.line == line && h.back_edge).collect();
        let flags: BTreeMap<String, ()> = here.iter().map(|h| (format!("{} {}", h.name, if h.flag == Some(true) { "flag" } else { "no flag" }), ())).collect();
        AtLine {
            pads: here.iter().filter(|h| h.pad > 0).map(|h| format!("{}:{}", h.name, h.pad)).collect::<Vec<_>>().join(","),
            flags: flags.into_keys().collect(),
            diffs: f.against.iter().flat_map(|c| &c.diffs).filter_map(|d| {
                let h = &f.heads[d.head?];
                (h.line == line).then(|| format!("{} {}", h.name, d.cause.map_or("?".into(), |c| format!("{:?}", c))))
            }).collect(),
        }
    }
}

/// The line and label of the loop to respell: --label's, else the head of the first pad difference, else the first
/// padded loop head.
pub fn loop_to_respell<'a>(f: &'a Function, label: Option<&str>) -> Option<&'a Head> {
    match (label, &f.against) {
        (Some(l), _) => f.heads.iter().find(|h| h.name == l),
        (None, Some(c)) if !c.diffs.is_empty() => c.diffs[0].head.map(|h| &f.heads[h]),
        _ => f.heads.iter().find(|h| h.pad > 0 && h.back_edge),
    }
}

/// `Row` of the listing as the rule reads it.
impl Row {
    fn jumps_to(&self, label: &str) -> bool {
        self.mnemonic().starts_with('j') && self.text.split(' ').next_back() == Some(label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rule_and_names() {
        // layout.md 6a: a head at o=6 whose third instruction crosses the line (F=2 < A) is padded
        assert_eq!(Rule::of(6, [(6, "mov"), (4, "add"), (2, "cmp"), (2, "jne")].into_iter()).counts, Some((2, 4)));
        assert!(Rule::of(6, [(6, "mov"), (4, "add"), (2, "cmp"), (2, "jne")].into_iter()).pad);
        assert_eq!(Rule::of(15, std::iter::empty()), Rule { o: 15, pad: true, counts: None });
        assert_eq!([plain("@LgFindLoops@8+0x319"), plain("?TupRemoveLabel@@YIXPAUtagTUPLE@@@Z"), plain("10b2e700")],
                   ["LgFindLoops+0x319", "TupRemoveLabel", "10b2e700"]);
    }
    #[test]
    fn histories() {
        let e = |what| Event { what, pass: "@dop2_X@4".into() };
        let h = History::of(&[e(What::Found { label: 3, caller: None }), e(What::Airlock { from: 3, to: 9, caller: None }), e(What::Removed { label: 9, caller: None })]);
        assert_eq!((h.flag[&3], h.flag[&9]), (false, false));
        let t: Vec<String> = h.follow(3, &HashSet::from([3]), 0, &mut HashSet::new()).into_iter().map(|x| x.1).collect();
        assert_eq!(t.len(), 3);
        assert_eq!(t[2], "  removed by TupRemoveLabel while flagged: the flag is lost in dop2_X");
    }
}
