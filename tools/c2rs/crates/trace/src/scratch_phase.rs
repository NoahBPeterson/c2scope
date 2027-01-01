//! `scratch --phase`: our picks against the original's, per switch case or block. The original's register of a pick is
//! read off its disassembly at the aligned instruction, and the cursor's phase is how many rotation steps it is ahead.

use crate::events::Addr;
use crate::final_il::Place;
use crate::regmap::{align, analyse, Asm, Counts, Sides, Verdict};
use crate::scratch::first_temp;
use crate::x86reg::{Reg, RegClass};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::LazyLock;

/// What the comparison needs of a pick.
#[derive(Clone, Debug, Deserialize)]
pub struct Pick {
    pub n: usize,
    #[serde(default)]
    pub tmp: Option<i64>,
    pub instr: Option<Addr>,
    /// its line in the IL at pick time
    #[serde(default)]
    pub text: Option<String>,
    pub reg: Option<Reg>,
    #[serde(default)]
    pub rot: bool,
    #[serde(default)]
    pub block: usize,
    /// "int", or another register list
    #[serde(default)]
    pub cls: Option<String>,
}

/// Why the original's register is what it is taken for, or not known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    At(Reg),
    /// from the other instructions that name the temp
    Temp { reg: Reg, why: String },
    Gone,
    Unaligned,
    NoOperand,
}

impl Reading {
    pub fn reg(&self) -> Option<Reg> {
        match self {
            Reading::At(r) | Reading::Temp { reg: r, .. } => Some(*r),
            _ => None,
        }
    }
    pub fn why(&self) -> &str {
        match self {
            Reading::At(_) => "",
            Reading::Temp { why, .. } => why,
            Reading::Gone => "gone",
            Reading::Unaligned => "unaligned",
            Reading::NoOperand => "no register operand to compare",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Readings {
    /// by pick number
    pub by: BTreeMap<usize, Reading>,
    pub aligned: usize,
    pub ours: usize,
    pub orig: usize,
}

fn int_regs(a: &Asm) -> Vec<Reg> {
    a.regs().into_iter().filter(|r| r.class() == RegClass::Int).collect()
}

/// The original's register of each pick. With the final IL, a pick whose temp can be judged as a whole takes that
/// register instead: its definition alone can align to another value's instruction.
pub fn orig_regs(picks: &[Pick], pos: &HashMap<Addr, Place>, sides: &Sides, final_il: Option<&[String]>) -> Readings {
    let ours: Vec<Asm> = sides.listing.iter().map(|x| Asm::of(&x.1).norm()).collect();
    let orig: Vec<Asm> = sides.orig.iter().map(Asm::norm).collect();
    let pair: HashMap<usize, usize> = align(&ours, &orig).into_iter().collect();
    let index: HashMap<i64, usize> = sides.listing.iter().enumerate().map(|(k, x)| (x.0, k)).collect();
    let read = |p: &Pick| {
        let Some(at) = p.instr.and_then(|i| pos.get(&i)) else { return Reading::Gone };
        let Some((i, j)) = index.get(&at.off).and_then(|i| Some((*i, *pair.get(i)?))) else { return Reading::Unaligned };
        let (ra, rb) = (int_regs(&ours[i]), int_regs(&orig[j]));
        match ra.iter().position(|r| Some(*r) == p.reg) {
            Some(k) if ra.len() == rb.len() => Reading::At(rb[k]),
            _ => Reading::NoOperand,
        }
    };
    let mut by: BTreeMap<usize, Reading> = picks.iter().map(|p| (p.n, read(p))).collect();
    if let Some(il) = final_il.filter(|f| !f.is_empty()) {
        for (n, reg, why) in temp_votes(il, sides, picks) {
            if by.get(&n).and_then(Reading::reg) != Some(reg) {
                by.insert(n, Reading::Temp { reg, why: why.unwrap_or_else(|| "the temp's other instructions".into()) });
            }
        }
    }
    Readings { by, aligned: pair.len(), ours: ours.len(), orig: orig.len() }
}

/// (pick, the original's register, why) of the picks whose temp regmap can judge as a whole, at every aligned
/// instruction that names it: ours when every vote agrees, the wanted one with a WANTS verdict, nothing with a mixed
/// one. Only a temp with one pick in this run and one register in our code. When the original issues two loads the
/// other way round, each definition aligns to the other value's load, which has the same register, and both picks look
/// right although every use of both temps has the other register (Mount & Blade 0x406e50, picks 6 and 7). A pick has
/// two names when several IL temps share its tmpreg; the one its own instruction defines is judged first.
fn temp_votes(final_il: &[String], sides: &Sides, picks: &[Pick]) -> Vec<(usize, Reg, Option<String>)> {
    let votes = analyse(final_il, sides, false);
    let temp = |p: &Pick| p.tmp.map(|t| format!("t{t}"));
    let il_name = |p: &Pick| p.text.as_deref().and_then(|t| first_temp(t.split_once('|')?.1)).map(str::to_string);
    let mut of: HashMap<String, BTreeSet<usize>> = HashMap::new();
    for p in picks {
        for t in [temp(p), il_name(p)].into_iter().flatten() {
            of.entry(t).or_default().insert(p.n);
        }
    }
    let judge = |t: String| {
        let b = votes.by.get(&(t.clone(), RegClass::Int)).filter(|b| b.have.0.len() == 1 && of[&t].len() == 1)?;
        match b.verdict()? {
            Verdict::Ok => Some((*b.have.0.first()?.0, None)),
            Verdict::Wants { theirs, .. } => {
                let n = b.differs.len();
                Some((theirs, Some(format!("{t}: {n} of {} aligned uses have {theirs}", n + b.agree))))
            }
            Verdict::Mixed => None,
        }
    };
    picks.iter().filter_map(|p| {
        let (reg, why) = il_name(p).and_then(judge).or_else(|| temp(p).and_then(judge))?;
        Some((p.n, reg, why))
    }).collect()
}

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("a constant pattern")
}

static LABEL: LazyLock<Regex> = LazyLock::new(|| rx(r"^(\$?[\w@$?]+):\s*$"));
static SOURCE: LazyLock<Regex> = LazyLock::new(|| rx(r"^; (\d+)\s*:\s?(.*)$"));
static CODE: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s+([0-9a-f]{5})\t[0-9a-f ]+\t+ (\w+)\s*(.*)$"));

enum Table {
    /// DD: the labels jumped to
    Jump(Vec<String>),
    /// DB: indices into a jump table
    Byte(Vec<usize>),
}

fn masm_number(s: &str) -> Option<usize> {
    match s.strip_suffix('H') {
        Some(h) => usize::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// A switch case of our listing: where its code starts, and its name (`case[3]`, or the byte-table indices that lead to
/// it when the switch uses a byte table first).
struct Case {
    off: i64,
    name: String,
}

/// The cases in layout order, from the jump tables of our function's listing, and the source line each offset starts:
/// (number, text).
fn cases(proc_text: &str) -> (Vec<Case>, BTreeMap<i64, (String, String)>) {
    let (mut labels, mut pending, mut tables, mut sources) = (HashMap::<String, i64>::new(), vec![], indexmap::IndexMap::<String, Table>::new(), BTreeMap::new());
    let (mut table, mut source): (Option<String>, Option<(String, String)>) = (None, None);
    for ln in proc_text.lines() {
        if let Some(m) = LABEL.captures(ln) {
            pending.push(m[1].to_string());
            table = Some(m[1].to_string());
        } else if let Some(m) = SOURCE.captures(ln) {
            source = Some((m[1].to_string(), m[2].trim().to_string()));
        } else if let Some(m) = CODE.captures(ln) {
            let Ok(off) = i64::from_str_radix(&m[1], 16) else { continue };
            let ops = m[3].split(';').next().unwrap_or("").trim();
            if matches!(&m[2], "DD" | "DB") {
                if let Some(t) = &table {
                    let t = tables.entry(t.clone()).or_insert_with(|| if &m[2] == "DD" { Table::Jump(vec![]) } else { Table::Byte(vec![]) });
                    match t {
                        Table::Jump(l) => l.push(ops.to_string()),
                        Table::Byte(b) => b.push(masm_number(ops).unwrap_or(usize::MAX)),
                    }
                }
                pending.clear();
                continue;
            }
            table = None;
            labels.extend(pending.drain(..).map(|l| (l, off)));
            if let Some(s) = source.take() {
                sources.insert(off, s);
            }
        }
    }
    let mut starts: BTreeMap<i64, BTreeSet<usize>> = BTreeMap::new();
    for t in tables.values() {
        let Table::Jump(entries) = t else { continue };
        let Some(offs) = entries.iter().map(|l| labels.get(l).copied()).collect::<Option<Vec<i64>>>() else { continue };
        let index = tables.values().filter_map(|t| match t {
            Table::Byte(b) if b.iter().max().is_some_and(|k| *k < offs.len()) => Some(b),
            _ => None,
        }).next_back();
        match index {
            Some(b) => b.iter().enumerate().for_each(|(k, e)| { starts.entry(offs[*e]).or_default().insert(k); }),
            None => offs.iter().enumerate().for_each(|(k, o)| { starts.entry(*o).or_default().insert(k); }),
        }
        offs.iter().for_each(|o| { starts.entry(*o).or_default(); });
    }
    (starts.into_iter().map(|(off, ks)| Case { off, name: format!("case[{}]", ranges(&ks.into_iter().collect::<Vec<_>>())) }).collect(), sources)
}

/// {offset: (line number, its text)}: where the code of each source line starts in a function's /FAsc listing.
pub fn source_lines(proc_text: &str) -> BTreeMap<i64, (String, String)> {
    cases(proc_text).1
}

/// `0-3,7,9`, at most four parts.
fn ranges(ks: &[usize]) -> String {
    let parts: Vec<(usize, usize)> = ks.iter().fold(vec![], |mut v, k| {
        match v.last_mut() {
            Some((_, e)) if *e + 1 == *k => *e = *k,
            _ => v.push((*k, *k)),
        }
        v
    });
    let mut r: Vec<String> = parts.iter().take(4).map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect();
    if parts.len() > 4 {
        r.push(format!("+{}", parts.len() - 4));
    }
    r.join(",")
}

/// eax ecx edx as a c d.
fn sequence<'a>(rs: impl Iterator<Item = Option<&'a Reg>>, none: &str) -> String {
    let s: Vec<String> = rs.map(|r| match r {
        None => none.to_string(),
        Some(r) if r.scratch_index().is_some() => r.to_string()[1..2].to_string(),
        Some(r) => r.to_string(),
    }).collect();
    let s = s.join(" ");
    if s.chars().count() <= 30 { s } else { format!("{}...", s.chars().take(27).collect::<String>()) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Grouping {
    Case,
    Block,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Request {
    pub func: String,
    pub by: Grouping,
    /// only the groups that differ
    pub brief: bool,
    /// our function's text in the listing
    #[serde(rename = "proc")]
    pub proc_text: String,
    /// how a report prints a line of a composed unit, where that is not its number
    pub labels: HashMap<String, String>,
}

/// What `rasim scratch --target` reads: the original's register of the picks it is known for, and each pick's group.
#[derive(Clone, Debug, Serialize)]
pub struct Target {
    pub want: Vec<(usize, Reg)>,
    pub group: Vec<(usize, usize)>,
    pub groups: Vec<String>,
}

/// A group's cursor phase: the rotation steps the original is ahead of us, and whether every pick of it agrees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CursorPhase {
    Unknown,
    Steps { ahead: usize, all: bool },
}

impl CursorPhase {
    fn steps(self) -> &'static str {
        match self {
            CursorPhase::Unknown => "?",
            CursorPhase::Steps { ahead, .. } => ["0", "+1", "-1"][ahead % 3],
        }
    }
}

struct Row {
    name: String,
    /// None: no register of the original's is known
    differs: Option<bool>,
    phase: CursorPhase,
}

/// The report's text and the target file.
pub fn report(q: &Request, picks: &[Pick], pos: &HashMap<Addr, Place>, sides: &Sides, final_il: &[String]) -> (String, Target) {
    let got = orig_regs(picks, pos, sides, Some(final_il));
    let (starts, sources) = if q.by == Grouping::Case { cases(&q.proc_text) } else { (vec![], BTreeMap::new()) };
    let by_case = !starts.is_empty();
    let place = |p: &Pick| p.instr.and_then(|i| pos.get(&i));
    let mut target = Target { want: vec![], group: vec![], groups: vec![] };
    for p in picks {
        let name = if by_case {
            place(p).and_then(|x| starts.iter().rev().find(|c| c.off <= x.off)).map_or("entry".into(), |c| c.name.clone())
        } else {
            format!("block {}", p.block)
        };
        let g = target.groups.iter().position(|n| *n == name).unwrap_or_else(|| {
            target.groups.push(name);
            target.groups.len() - 1
        });
        target.group.push((p.n, g));
    }
    let mut w = String::new();
    write(&mut w, q, picks, &got, &place, by_case, &starts, &sources, &mut target).expect("writing to a string");
    (w, target)
}

#[allow(clippy::too_many_arguments)]
fn write<'a>(w: &mut String, q: &Request, picks: &'a [Pick], got: &Readings, place: &dyn Fn(&Pick) -> Option<&'a Place>, by_case: bool, starts: &[Case],
             sources: &BTreeMap<i64, (String, String)>, target: &mut Target) -> std::fmt::Result {
    writeln!(w, "# {}: {} picks; {} of our {} instructions aligned to {} of the original's; groups: {} ({})", q.func, picks.len(), got.aligned, got.ours, got.orig,
             if by_case { "switch cases (jump-table targets, layout order)" } else { "IL blocks" }, target.groups.len())?;
    writeln!(w, "# per group: our picks / the original's ('.' = not readable there), cursor phase of the rotation picks (original minus ours, in steps; ? = unknown), first pick that differs")?;
    writeln!(w, "{:<18} {:<6} {:<30} {:<30} {:<6} first difference", "group", "status", "ours", "original", "phase")?;
    let mut rows: Vec<Row> = vec![];
    for (g, name) in target.groups.iter().enumerate() {
        let ps: Vec<(&Pick, Option<Reg>)> = picks.iter().zip(&target.group).filter(|(p, x)| x.1 == g && p.cls.as_deref().unwrap_or("int") == "int")
            .map(|(p, _)| (p, got.by.get(&p.n).and_then(Reading::reg))).collect();
        if ps.is_empty() {
            continue;
        }
        target.want.extend(ps.iter().filter_map(|(p, o)| Some((p.n, o.filter(|r| r.scratch_index().is_some())?))));
        let first = ps.iter().find(|(p, o)| o.is_some() && *o != p.reg);
        let steps: Counts<usize> = ps.iter().filter(|(p, _)| p.rot).filter_map(|(p, o)| Some((o.as_ref()?.scratch_index()? + 3 - p.reg?.scratch_index()?) % 3)).collect();
        let row = Row {
            name: name.clone(),
            differs: ps.iter().any(|x| x.1.is_some()).then_some(first.is_some()),
            phase: steps.ranked().first().map_or(CursorPhase::Unknown, |(s, n)| CursorPhase::Steps { ahead: *s, all: *n == steps.total() }),
        };
        if !q.brief || row.differs == Some(true) {
            let status = match row.differs {
                None => "-",
                Some(false) => "exact",
                Some(true) => "DIFF",
            };
            let text = first.map_or(String::new(), |(p, o)| format!("pick {} {} block {}: ours {}, original {}", p.n, place(p).map_or("gone".into(), |x| format!("+{:05x}", x.off)), p.block,
                                                                    p.reg.map_or("None".into(), |r| r.to_string()), o.map_or(String::new(), |r| r.to_string())));
            let phase = format!("{}{}", row.phase.steps(), if matches!(row.phase, CursorPhase::Steps { all: false, .. }) { "~" } else { "" });
            writeln!(w, "{:<18.18} {:<6} {:<30} {:<30} {:<6} {text}", name, status, sequence(ps.iter().map(|x| x.0.reg.as_ref()), "?"), sequence(ps.iter().map(|x| x.1.as_ref()), "."), phase)?;
            let line = starts.iter().rfind(|c| c.name == *name).and_then(|c| sources.range(c.off..).next()).filter(|_| !q.brief);
            if let Some((_, (n, text))) = line {
                let l = format!("{}: {text}", q.labels.get(n).unwrap_or(n));
                writeln!(w, "{:>18} line {:.60}", "", l)?;
            }
        }
        rows.push(row);
    }
    rows.retain(|r| r.differs.is_some());
    let differ = rows.iter().filter(|r| r.differs == Some(true)).count();
    writeln!(w, "# {} groups with readable picks: {} exact, {} differ", rows.len(), rows.len() - differ, differ)?;
    let runs: Vec<String> = rows.chunk_by(|a, b| a.phase.steps() == b.phase.steps())
        .map(|c| format!("{} {}..{} ({})", c[0].phase.steps(), c[0].name, c[c.len() - 1].name, c.len())).collect();
    writeln!(w, "# phase runs (consecutive groups in one cursor phase): {}{}", runs[..runs.len().min(30)].join("; "), if runs.len() > 30 { " ..." } else { "" })?;
    if let Some(r) = rows.iter().find(|r| r.differs == Some(true)) {
        writeln!(w, "# first group that differs: {}", r.name)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn switch_cases() {
        let t = "_f\tPROC\n; 3    : switch\n  00000\tff 24 85 00 00 00 00\t\t jmp\t DWORD PTR $LN9@f[eax*4]\n$LN2@f:\n; 5    :   case 0: g();\n  00007\t90\t\t nop\n$LN1@f:\n  00008\tc3\t\t ret\t 0\n\
                 $LN9@f:\n  00009\t00 00 00 00\t DD\t $LN2@f\n  0000d\t00 00 00 00\t DD\t $LN1@f\n  00011\t00 00 00 00\t DD\t $LN2@f\n";
        let (c, s) = cases(t);
        assert_eq!(c.iter().map(|c| (c.off, c.name.as_str())).collect::<Vec<_>>(), [(7, "case[0,2]"), (8, "case[1]")]);
        assert_eq!(s[&7], ("5".to_string(), "case 0: g();".to_string()));
        assert_eq!(ranges(&[1, 2, 3, 5, 7, 9, 11, 12]), "1-3,5,7,9,+1");
    }
}
