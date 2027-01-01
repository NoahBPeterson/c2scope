//! `numbers:`: what a c2force line of a function addresses by number, in the build the given lines make.
use crate::events::{line_notes, picks};
use crate::line::{has, same_func, Line};
use crate::stop::{rx, Result};
use std::collections::BTreeMap;
use std::fmt;

/// No region has nodes of these lex numbers: an order line for them changes no pick, and the DLL then logs every pick of its
/// region.
const LEX: (u32, u32) = (65001, 65002);
/// order / hold lines, and counts / countslog / countsmap lines, the DLL takes (c2trace.dll MAXFO, MAXCN)
const MAXFO: usize = 512;
const MAXCN: usize = 256;
/// compiles for the regions, MAXFO of them each, before the list is cut
const ROUNDS: usize = 16;

/// How a block ends at c2's layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Jcc,
    Jmp,
    Falls,
    Ends,
}

impl End {
    fn of(s: &str) -> Option<End> {
        Some(match s {
            "jcc" => End::Jcc,
            "jmp" => End::Jmp,
            "falls" => End::Falls,
            "ends" => End::Ends,
            _ => return None,
        })
    }
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            End::Jcc => "jcc",
            End::Jmp => "jmp",
            End::Falls => "falls",
            End::Ends => "ends",
        })
    }
}

/// Where a block's jump goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    None,
    Block(i64),
    /// the function's end, after a call that does not return; the block number c2 gives it
    Exit(i64),
    /// no block of the function
    Out(i64),
}

impl Target {
    pub fn number(self) -> Option<i64> {
        match self {
            Target::None => None,
            Target::Block(n) | Target::Exit(n) | Target::Out(n) => Some(n),
        }
    }
}

/// One of c2's blocks at the layout, as `layout FUNC ORDER` numbers them.
#[derive(Clone, Debug, PartialEq)]
pub struct Block {
    pub number: usize,
    /// its first source line, relative to the function
    pub line: u32,
    pub instrs: usize,
    pub end: End,
    pub to: Target,
}

/// The blocks of `func` in a log, in its order: `# c2force block F 0 line 3 instrs 6 jcc -> 2`.
pub fn blocks(log: &str, func: &str) -> Vec<Block> {
    let r = rx!(r"(?m)^# c2force block (\S+) (\d+) line (\d+) instrs (\d+) (jcc|jmp|falls|ends)(?: -> (-?\d+)( end| out)?| kind [0-9a-f]+)");
    r.captures_iter(log).filter(|m| same_func(&m[1], func)).filter_map(|m| {
        let to = m.get(6).and_then(|t| t.as_str().parse().ok());
        let to = match (to, m.get(7).map(|x| x.as_str())) {
            (None, _) => Target::None,
            (Some(n), Some(" end")) => Target::Exit(n),
            (Some(n), Some(_)) => Target::Out(n),
            (Some(n), None) => Target::Block(n),
        };
        Some(Block { number: m[2].parse().ok()?, line: m[3].parse().ok()?, instrs: m[4].parse().ok()?, end: End::of(&m[5])?, to })
    }).collect()
}

/// A profile counter a `counts` line can set.
#[derive(Clone, Debug, PartialEq)]
pub struct Counter {
    /// the function whose line takes the key: this one, or a helper inlined into it
    pub owner: String,
    /// `cK`: the helper's K-th inlined copy
    pub copy: Option<String>,
    pub kind: CounterKind,
    /// `L<line>#k` or `L<line>`
    pub key: String,
    /// `@T,@F`, `@ID` or `v@ID`
    pub ids: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum CounterKind {
    /// the lines of its two targets
    Branch { taken: i64, falls: i64 },
    Probe { typ: String },
    Switch,
    Call,
    Op,
}

/// A scheduling region, as `order FUNC R ..` numbers them: the lex numbers in the order they were issued.
#[derive(Clone, Debug, PartialEq)]
pub struct Region {
    pub number: u32,
    pub issued: Vec<u32>,
}

/// A flow site, as a line of its kind takes it, and how often c2 came there.
#[derive(Clone, Debug, PartialEq)]
pub struct Site {
    pub kind: String,
    pub at: String,
    pub visits: usize,
}

#[derive(Debug, Default, PartialEq)]
pub struct Numbers {
    pub func: String,
    pub blocks: Vec<Block>,
    pub counters: Vec<Counter>,
    pub regions: Vec<Region>,
    /// in the order c2 first met them
    pub sites: Vec<Site>,
    pub notes: Vec<String>,
}

impl fmt::Display for Counter {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let copy = self.copy.as_deref().unwrap_or("-");
        let (kind, to) = match &self.kind {
            CounterKind::Branch { taken, falls } => ("branch".into(), format!("L{taken} L{falls}")),
            CounterKind::Probe { typ } => (format!("probe:{typ}"), "- -".into()),
            CounterKind::Switch => ("switch".into(), "- -".into()),
            CounterKind::Call => ("call".into(), "- -".into()),
            CounterKind::Op => ("op".into(), "- -".into()),
        };
        write!(f, "counter {} {} {} {} {} {}", self.owner, copy, kind, self.key, self.ids, to)
    }
}

impl fmt::Display for Numbers {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "# numbers {}: {} block(s), {} counter(s), {} scheduling region(s), {} flow site(s)", self.func, self.blocks.len(), self.counters.len(),
                 self.regions.len(), self.sites.len())?;
        for b in &self.blocks {
            let to = match b.to {
                Target::None => "-".into(),
                Target::Block(n) => n.to_string(),
                Target::Exit(_) => "end".into(),
                Target::Out(_) => "out".to_string(),
            };
            writeln!(f, "block {} {} {} {} {}", b.number, b.line, b.instrs, b.end, to)?;
        }
        self.counters.iter().try_for_each(|c| writeln!(f, "{c}"))?;
        for r in &self.regions {
            let l: Vec<String> = r.issued.iter().map(u32::to_string).collect();
            writeln!(f, "region {} {} {} {} {}", r.number, l.len(), r.issued.iter().min().unwrap_or(&0), r.issued.iter().max().unwrap_or(&0), l.join(","))?;
        }
        self.sites.iter().try_for_each(|s| writeln!(f, "site {} {} {}", s.kind, s.at, s.visits))?;
        self.notes.iter().try_for_each(|n| writeln!(f, "# note: {n}"))
    }
}

fn counters(log: &str, func: &str) -> Vec<Counter> {
    struct Copy {
        owner: String,
        name: String,
        /// inlined into our function
        ours: bool,
    }
    let (mut out, mut copy): (Vec<Counter>, Option<Copy>) = (vec![], None);
    for ln in log.lines().filter(|l| l.starts_with("# c2force count") || l.starts_with("# c2force value ")) {
        if let Some(m) = rx!(r"^# c2force countscopy (\S+) c(\d+) ctx \S+ in (\S+)$").captures(ln) {
            // (the copy's rows follow, up to its `countsset H cK` line)
            copy = Some(Copy { owner: m[1].into(), name: format!("c{}", &m[2]), ours: same_func(&m[3], func) });
            continue;
        }
        if ln.starts_with("# c2force countsset ") {
            copy = None;
            continue;
        }
        let new = |owner: &str, kind, key: &str, ids: &str| Counter { owner: owner.into(), copy: None, kind, key: key.into(), ids: ids.into() };
        let n = |s: &str| s.parse().unwrap_or(0);
        let c = if let Some(m) = rx!(r"^# c2force counter (\S+) branch (L\d+#\d+) (@-?\d+,@-?\d+) status -?\d+ taken->L(-?\d+) falls->L(-?\d+)").captures(ln) {
            new(&m[1], CounterKind::Branch { taken: n(&m[4]), falls: n(&m[5]) }, &m[2], &m[3])
        } else if let Some(m) = rx!(r"^# c2force counter (\S+) probe type ([0-9a-f]+) op \S+ kind \S+ (L\d+) (@-?\d+)").captures(ln) {
            new(&m[1], CounterKind::Probe { typ: m[2].into() }, &m[3], &m[4])
        } else if let Some(m) = rx!(r"^# c2force value (\S+) (switch|call|op) (L\d+) (v@\d+) ").captures(ln) {
            let kind = match &m[2] {
                "switch" => CounterKind::Switch,
                "call" => CounterKind::Call,
                _ => CounterKind::Op,
            };
            new(&m[1], kind, &m[3], &m[4])
        } else {
            continue;
        };
        match &copy {
            Some(h) if h.owner == c.owner => {
                if h.ours {
                    out.push(Counter { copy: Some(h.name.clone()), ..c });
                }
            }
            _ if same_func(&c.owner, func) && !out.contains(&c) => out.push(c),
            _ => {}
        }
    }
    out
}

/// The lists of `func` (c2's name of it) in the build `lines` give (none: the stock build). `compile(lines, tag)` gives the
/// traced log of one forced compile. Nothing is forced beyond `lines`: the lines added are list kinds and one `order FUNC R
/// 65001 < 65002` per region, which names no node. One compile; one more (with `countsmap`) for the counters when no line gives
/// the function a profile; one more per MAXFO regions.
pub fn numbers(func: &str, lines: &[Line], compile: &mut dyn FnMut(&[Line], &str) -> Result<String>) -> Result<Numbers> {
    let asked: Vec<Line> = lines.iter().filter(|l| !l.is_ours()).cloned().collect();
    let list = |t: String| Line::read(&t);
    let with = |more: Vec<Line>| [asked.clone(), more].concat();
    let mut probe = vec![];
    if !has(&asked, func, &["layout", "blocks"]) {
        probe.push(list(format!("blocks {func}")));
    }
    if !has(&asked, func, &["flowlog"]) {
        probe.push(list(format!("flowlog {func}")));
    }
    let ncn = asked.iter().filter(|l| matches!(l.kind(), "counts" | "countslog" | "countsmap")).count();
    let profiled = has(&asked, func, &["counts"]);
    if profiled && ncn < MAXCN && !asked.iter().any(|l| l.text.split_whitespace().eq(["countslog", "*"])) {
        probe.push(list("countslog *".into()));
    }
    let room = MAXFO.saturating_sub(asked.iter().filter(|l| matches!(l.kind(), "order" | "hold")).count());
    let window = |lo: usize| (lo..lo + room).map(|r| list(format!("order {func} {r} {} < {}", LEX.0, LEX.1))).collect::<Vec<_>>();
    probe.extend(window(0));
    let log = compile(&with(probe), "numbers")?;
    let mut out = Numbers { func: func.into(), notes: line_notes(&asked, &log, "numbers"), ..Default::default() };
    let mut by: BTreeMap<usize, Block> = BTreeMap::new();
    for b in blocks(&log, func) {
        by.entry(b.number).or_insert(b);
    }
    out.blocks = by.into_values().collect();
    if out.blocks.is_empty() {
        out.notes.push("no block list: c2 did not reach its layout for this function".into());
    }
    let mut full = false;
    if profiled || has(&asked, func, &["countsmap"]) {
        out.counters = counters(&log, func);
    } else if ncn < MAXCN {
        out.counters = counters(&compile(&with(vec![list(format!("countsmap {func}"))]), "numbers_counts")?, func);
        out.notes.push(format!(
            "no counts line for {func} among the lines: its counters are those of a compile with `countsmap {func}` added (the numbering a counts \
             line's compile has). The copies of inlined helpers have counters only in a compile with a counts line"));
    } else {
        full = true;
        out.counters = counters(&log, func);
        out.notes.push(format!("no counters: {MAXCN} counts / countslog / countsmap lines already"));
    }
    if out.counters.is_empty() && !full {
        out.notes.push("no counters: c2 placed none in this function".into());
    }
    for m in rx!(r"(?m)^# c2force flow (\S+) (\w+) (L\S+) (?:call|walk|size|pull)\b").captures_iter(&log).filter(|m| same_func(&m[1], func)) {
        match out.sites.iter_mut().find(|s| s.kind == m[2] && s.at == m[3]) {
            Some(s) => s.visits += 1,
            None => out.sites.push(Site { kind: m[2].into(), at: m[3].into(), visits: 1 }),
        }
    }
    let cut: Vec<String> = rx!(r"(?m)^# c2force flow (\S+): more than (\d+) (\w+) sites, the rest not named$").captures_iter(&log).filter(|m| same_func(&m[1], func))
        .map(|m| format!("more than {n} {} sites: the first {n} are listed", &m[3], n = &m[2])).collect();
    let mut issued: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let read = |log: &str, into: &mut BTreeMap<u32, Vec<u32>>| {
        for p in picks(log).filter(|p| same_func(p.0, func)) {
            into.entry(p.1).or_default().push(p.2);
        }
    };
    read(&log, &mut issued);
    if room < 1 {
        out.notes.push(format!("{MAXFO} order / hold lines already: only the regions they name are listed"));
    }
    let (mut lo, mut round) = (0, 1);
    while room > 0 && issued.contains_key(&((lo + room - 1) as u32)) {
        // the window's last region was scheduled: there may be more
        if round == ROUNDS {
            out.notes.push(format!("more than {} scheduling regions: the first {} are listed", lo + room, lo + room));
            break;
        }
        (lo, round) = (lo + room, round + 1);
        read(&compile(&with(window(lo)), &format!("numbers_r{lo}"))?, &mut issued);
    }
    out.regions = issued.into_iter().map(|(number, issued)| Region { number, issued }).collect();
    if out.regions.is_empty() {
        out.notes.push("no scheduling regions: c2's scheduler did not run for this function (compiled without optimisation or for size, or this build has no order point)".into());
    }
    out.notes.extend(cut);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_functions_numbers() {
        let log = "# c2force block _f 0 line 3 instrs 6 jcc -> 2\n# c2force block _f 1 line 3 instrs 7 jmp -> 7 end\n# c2force block _f 2 line 4 instrs 1 falls kind c\n\
            # c2force pick _f 0 2\n# c2force pick _f 0 1\n# c2force flow _f cse L1#1 call 0\n# c2force flow _f cse L1#1 call 1\n";
        let cnt = "# c2force counter _f branch L3#1 @1,@2 status 0 taken->L4 falls->L3\n# c2force counter _g probe type 12 op 1 kind 2 L3 @5\n\
            # c2force value _f switch L4 v@3 \n";
        let mut logs = vec![log.to_string(), cnt.into()].into_iter();
        let n = numbers("_f", &[], &mut |_, _| Ok(logs.next().unwrap())).unwrap().to_string();
        assert_eq!(n.lines().take(9).collect::<Vec<_>>(), ["# numbers _f: 3 block(s), 2 counter(s), 1 scheduling region(s), 1 flow site(s)", "block 0 3 6 jcc 2",
            "block 1 3 7 jmp end", "block 2 4 1 falls -", "counter _f - branch L3#1 @1,@2 L4 L3", "counter _f - switch L4 v@3 - -", "region 0 2 1 2 2,1", "site cse L1#1 2",
            "# note: no counts line for _f among the lines: its counters are those of a compile with `countsmap _f` added (the numbering a counts line's compile has). The copies of inlined helpers have counters only in a compile with a counts line"]);
    }
}
