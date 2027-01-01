//! What c2 answered to a directive file, read once from the `# c2force` lines of a trace log (a forced compile's log is
//! tens of MB, and a derive asks every table of every trial). Each kind of directive has its own event, keyed by the
//! directive's number (the DLL's: the file's lines from 0).
//!
//!   c2scope c2force log LOG|-   ->  the same as JSON: {"force": T, "echo": [[index, word]], ..}, T = [[index, [event]]]
//!                                   in first-seen order

use indexmap::IndexMap;
use regex::{Captures, Regex};
use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use std::sync::OnceLock;

/// The DLL's word for what it did with a directive at one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    Applied,
    /// c2's own choice already
    Same,
    Refused,
    /// a `hold` line: another node was issued instead
    Held,
    /// a `hold` line that could not
    Hold,
}

impl What {
    fn of(s: &str) -> What {
        match s {
            "applied" => What::Applied,
            "same" => What::Same,
            "held" => What::Held,
            "hold" => What::Hold,
            _ => What::Refused,
        }
    }
    pub fn held(self) -> bool {
        matches!(self, What::Applied | What::Same)
    }
}

/// How the DLL read a line of the directive file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Echo {
    Directive,
    Unsupported,
    Bad,
}

/// A frame offset, or `pI`, a parameter home (x64).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Offset {
    At(i64),
    Home(String),
}

/// `reg` lines at Color
#[derive(Clone, Debug, Serialize)]
pub struct RegEvent {
    pub what: What,
    pub func: String,
    pub var: String,
    pub web: Option<u64>,
    pub gr: Option<u64>,
    /// which web of the name (1, 2, ..)
    pub nth: Option<i64>,
    /// c2's own pick
    pub had: Option<String>,
    pub want: Option<String>,
    pub avail: Vec<String>,
    pub why: Option<String>,
}

/// `reg` lines at NColor (x64)
#[derive(Clone, Debug, Serialize)]
pub struct Reg64Event {
    pub what: What,
    pub func: String,
    pub var: String,
    pub web: Option<u64>,
    pub nth: Option<i64>,
    pub had: Option<String>,
    pub want: Option<String>,
    pub avail: Vec<String>,
    /// the first and last tuple of the region
    pub first: Option<u64>,
    pub last: Option<u64>,
    pub why: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SlotEvent {
    pub what: What,
    pub func: String,
    pub name: String,
    pub elem: Option<i64>,
    pub size: Option<i64>,
    pub off: Option<Offset>,
    pub to: Option<Offset>,
    /// the colour's base and size
    pub slot: Option<(Option<Offset>, Option<i64>)>,
    pub want: Option<Offset>,
    pub why: Option<String>,
}

/// corder, cwidth, pad, csplit, cjoin
#[derive(Clone, Debug, Serialize)]
pub struct ColourEvent {
    pub what: What,
    pub func: String,
    pub kind: String,
    pub text: String,
}

/// One pair of an `order` / `hold` chain: node a before node b.
#[derive(Clone, Debug, Serialize)]
pub struct OrderEvent {
    pub what: What,
    pub func: String,
    pub region: Option<i64>,
    pub a: Option<i64>,
    pub b: Option<i64>,
    /// hold: the node issued instead
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<i64>,
    pub why: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DestEvent {
    pub what: What,
    pub func: String,
    pub copy: bool,
    pub why: Option<String>,
}

/// A commutative two-address instruction `dest` can name.
#[derive(Clone, Debug, Serialize)]
pub struct DestSite {
    pub k: Option<i64>,
    pub op: Option<u64>,
    pub line: Option<i64>,
    pub dest: Option<i64>,
    pub temp: (bool, bool),
    pub src: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SwapEvent {
    pub what: What,
    pub func: String,
    pub k: Option<i64>,
    pub op: Option<u64>,
    pub n: Option<i64>,
    pub x87: bool,
    pub why: Option<String>,
}

/// spill, unspill: SpillObvious' look at a web the line names
#[derive(Clone, Debug, Serialize)]
pub struct SpillEvent {
    pub kind: String,
    pub web: Option<u64>,
    pub gr: Option<u64>,
    pub nrefs: Option<i64>,
    pub ben: Option<i64>,
    pub kept: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct FpregEvent {
    pub web: Option<u64>,
    pub gr: Option<u64>,
    pub prio: Option<i64>,
    pub ben: Option<i64>,
    pub color: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PrioEvent {
    pub web: Option<u64>,
    pub gr: Option<u64>,
    pub nrefs: Option<i64>,
    pub ben: Option<i64>,
    pub was: Option<i64>,
    pub prio: Option<i64>,
    pub nth: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RiscifyEvent {
    pub what: What,
    pub call: Option<i64>,
    pub busy: Option<u64>,
    pub byte: bool,
    pub cur: Option<i64>,
    pub got: String,
    pub to: Option<String>,
    pub want: Option<String>,
    pub why: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScratchEvent {
    pub what: What,
    pub func: String,
    pub tmp: Option<i64>,
    pub nth: Option<i64>,
    pub cur: String,
    pub pref: String,
    pub to: Option<String>,
    pub keep: bool,
    pub why: Option<String>,
}

/// What c2 weighed at a flow site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum FlowInfo {
    Walk { walk: Option<i64> },
    Size { size: Option<i64>, limit: Option<i64> },
    Call { ret: Option<u64> },
}

/// (function, kind, site, what was weighed)
pub type FlowSite = (String, String, String, FlowInfo);

/// A call site c2's inliner weighed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InlineSite {
    pub func: String,
    pub seq: Option<i64>,
    pub path: String,
    pub callee: String,
    pub depth: Option<i64>,
    pub limit: Option<i64>,
    pub line: Option<i64>,
    /// the cost model's answer; None: not asked
    pub cost: Option<bool>,
    pub sict: bool,
    pub inlined: bool,
}

/// Directive number -> its events, in the log's order.
#[derive(Clone, Debug)]
pub struct Table<E>(pub IndexMap<i64, Vec<E>>);

impl<E> Default for Table<E> {
    fn default() -> Self {
        Table(IndexMap::new())
    }
}

impl<E> Table<E> {
    /// The events of directive k.
    pub fn of(&self, k: usize) -> &[E] {
        self.0.get(&(k as i64)).map_or(&[], Vec::as_slice)
    }
    fn put(&mut self, k: i64, e: E) {
        self.0.entry(k).or_default().push(e);
    }
}

impl<E: Serialize> Serialize for Table<E> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        pairs(&self.0, s)
    }
}

fn pairs<K: Serialize, V: Serialize, S: Serializer>(m: &IndexMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
    let mut q = s.serialize_seq(Some(m.len()))?;
    for x in m {
        q.serialize_element(&x)?;
    }
    q.end()
}

/// Everything c2 answered in one compile.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Answers {
    pub force: Table<RegEvent>,
    #[serde(serialize_with = "pairs")]
    pub echo: IndexMap<i64, Echo>,
    pub slot: Table<SlotEvent>,
    pub colour: Table<ColourEvent>,
    pub order: Table<OrderEvent>,
    /// (function, region, the nodes in the order they were issued)
    pub picks: Vec<(String, i64, Vec<i64>)>,
    pub dest: Table<DestEvent>,
    #[serde(serialize_with = "pairs")]
    pub destcand: IndexMap<String, Vec<DestSite>>,
    pub swap: Table<SwapEvent>,
    pub spill: Table<SpillEvent>,
    pub fpreg: Table<FpregEvent>,
    pub prio: Table<PrioEvent>,
    pub riscify: Table<RiscifyEvent>,
    pub scratch: Table<ScratchEvent>,
    pub force64: Table<Reg64Event>,
    pub flowsites: Vec<FlowSite>,
    pub inlinesites: Vec<InlineSite>,
    /// (directive number, its text) of the flow, flowlog and frame lines
    pub flowdirs: Vec<(i64, String)>,
    /// (directive number, what, site, text)
    pub flowev: Vec<(i64, What, String, String)>,
    pub frameev: Vec<(i64, What, String)>,
    pub inlinedirs: Vec<(i64, String)>,
    pub inlineev: Vec<(i64, What, String, String)>,
    pub nbad: usize,
    /// (number, text) of every line as the DLL read it
    #[serde(skip)]
    pub directives: Vec<(i64, String)>,
}

impl Answers {
    /// Did directive k hold in this compile: applied, or (`same`) c2's own choice already; a pick forced or held, a
    /// spill / unspill / fpreg / prio line that met its web.
    pub fn held(&self, k: usize, same: bool) -> bool {
        let ok = |w: What| w == What::Applied || same && w == What::Same;
        self.force.of(k).iter().any(|e| ok(e.what)) || self.slot.of(k).iter().any(|e| ok(e.what))
            || self.scratch.of(k).iter().any(|e| ok(e.what)) || self.colour.of(k).iter().any(|e| ok(e.what))
            || self.swap.of(k).iter().any(|e| ok(e.what)) || self.riscify.of(k).iter().any(|e| ok(e.what))
            || self.dest.of(k).iter().any(|e| ok(e.what))
            || self.order.of(k).iter().any(|e| matches!(e.what, What::Applied | What::Held))
            || !self.spill.of(k).is_empty() || !self.fpreg.of(k).is_empty() || !self.prio.of(k).is_empty()
    }
    /// The order the nodes of a region were issued in.
    pub fn issued(&self, func: &str, region: i64) -> Option<&[i64]> {
        let under = format!("_{func}");
        self.picks.iter().find(|p| p.1 == region && (p.0 == func || p.0 == under)).map(|p| p.2.as_slice())
    }
    /// The DLL's number of a flow, frame or inline line, by its text.
    pub fn number(&self, text: &str) -> Option<i64> {
        self.flowdirs.iter().chain(&self.inlinedirs).find(|d| d.1 == text).map(|d| d.0)
    }
}

macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

fn g<'a>(m: &'a Captures, i: usize) -> Option<&'a str> {
    m.get(i).map(|x| x.as_str())
}
fn int(m: &Captures, i: usize) -> Option<i64> {
    g(m, i)?.parse().ok()
}
fn hex(m: &Captures, i: usize) -> Option<u64> {
    u64::from_str_radix(g(m, i)?, 16).ok()
}
/// The directive's number.
fn idx(m: &Captures) -> i64 {
    m[1].parse().unwrap_or(-1)
}
fn offset(m: &Captures, i: usize) -> Option<Offset> {
    let s = g(m, i)?;
    if s.starts_with('p') { Some(Offset::Home(s.into())) } else { s.parse().ok().map(Offset::At) }
}
/// A group as an owned string; None when it did not take part or is empty.
fn some(m: &Captures, i: usize) -> Option<String> {
    g(m, i).filter(|s| !s.is_empty()).map(str::to_string)
}
fn own(m: &Captures, i: usize) -> Option<String> {
    g(m, i).map(str::to_string)
}
fn list(m: &Captures, i: usize) -> Vec<String> {
    m[i].split(',').map(str::to_string).collect()
}

pub fn parse(log: &str) -> Answers {
    let mut a = Answers::default();
    if !log.contains("# c2force ") {
        return a;
    }
    let line = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #(\d+) (\S+) (?:-> (\S+) |want (\S+) )?avail (\S+)(?: fl5 [0-9a-f]+: (.*))?$");
    let sline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) elem (-?\d+)(?: size (-?\d+) (p?-?\d+))?(?: -> (p?-?\d+) slot (p?-?\d+) (-?\d+)| want (p?-?\d+))?(?:: (.*))?$");
    let kline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (corder|cwidth|pad|csplit|cjoin) ?(.*)$");
    let oline = rx!(r"^# c2force (\d+) (applied|refused) (\S+) r (\d+) lex (\d+) < (\d+)(?:: (.*))?$");
    let pline = rx!(r"^# c2force pick (\S+) (\d+) (\d+)$");
    let hline = rx!(r"^# c2force (\d+) (held|hold) (\S+) r (\d+) lex (\d+) for (\d+): (?:issued lex (\d+)|(.*))$");
    let wline = rx!(r"^# c2force (\d+) (applied|refused) (\S+) swap (\d+) op ([0-9a-f]+) n (\d+)(?: w ([0-9a-f]+) ([0-9a-f]+)( x87)?)?(?:: (.*))?$");
    let dsline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) dest (\d+) (\d)(?: act \S+ -> \S+( copy)?)?(?:: (.*))?$");
    let dcline = rx!(r"^# c2force destcand (\S+) (\d+) op ([0-9a-f]+) line (\d+) act [0-9a-f]+ src (.*) temp ([01])([01]) dest (\d)$");
    let bline = rx!(r"^# c2force (\d+) (spill|unspill) (\S+) (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) nrefs (-?\d+) benefit (-?\d+) (?:-> (-?\d+)|kept)$");
    let fline = rx!(r"^# c2force (\d+) applied (\S+) fpreg (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) prio (-?\d+) benefit (-?\d+) -> (st|mem)(?: #(\d+))?( color)?$");
    let prline = rx!(r"^# c2force (\d+) prio (\S+) (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) nrefs (-?\d+) benefit (-?\d+) prio (-?\d+) -> (-?\d+) #(\d+)$");
    let rgline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) riscify call (\d+) busy ([0-9a-f]+) byte (\d) cursor (-?\d+) got (\S+)(?: -> (\S+)| want (\S+): (.*))?$");
    let cline = rx!(r"^# c2force (\d+) (applied|refused) (\S+) t(\d+) #(\d+) cur (\S+) pref (\S+) (?:-> (\S+)( keep)?|want (\S+): (.*))$");
    let tail = rx!(r":[0-9a-f]+$");
    // x64 (force_log64), the flow sites (flow_sites) and the inliner's sites (inline_sites)
    let line64 = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #(\d+) (\S+) (?:-> (\S+) |want (\S+) )?avail (\S+) tup ([0-9a-f]+) ([0-9a-f]+)(?:: (.*))?$");
    let flsite = rx!(r"^# c2force flow (\S+) (tailmerge|codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse) (\S+) (walk (\d+)|size (-?\d+) limit (\d+)|call ([0-9a-f]+))$");
    let insite = rx!(r"^# c2force inline-site (\S+) (\d+) (\S+) depth (\d+) limit (-?\d+) line (\d+) cost (\S+) sict (\d+) -> (inline|call)$");
    let flline = rx!(r"^# c2force (\d+) (applied|same) (\S+) (tailmerge|codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse) (\S+) (on|off): (.*)$");
    let fldir = rx!(r"^# c2force (\d+) directive ((?:tailmerge|codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse|flowlog|frame) .*)$");
    let frline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) frame align (\S+) \((.*)\)$");
    let inev = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) inline (\S+) (yes|no): (.*)$");
    let indire = rx!(r"^# c2force (\d+) directive (inline(?:log)? .*)$");
    let badline = rx!(r"^# c2force \d+ bad$");
    let mut picks: IndexMap<(String, i64), Vec<i64>> = IndexMap::new();

    for ln in log.split('\n') {
        if !ln.starts_with("# c2force ") {
            continue;
        }
        let ln = ln.strip_suffix('\r').unwrap_or(ln);
        if let Some(m) = line.captures(ln) {
            a.force.put(idx(&m), RegEvent { what: What::of(&m[2]), func: m[3].into(), var: m[4].into(), web: hex(&m, 5), gr: hex(&m, 6), nth: int(&m, 7),
                had: own(&m, 8), want: some(&m, 9).or(some(&m, 10)).or(own(&m, 8)), avail: list(&m, 11), why: own(&m, 12) });
        } else {
            let mut f = ln.split_whitespace().skip(2);
            let word = |w: &str| match w {
                "directive" => Some(Echo::Directive),
                "unsupported" => Some(Echo::Unsupported),
                "bad" => Some(Echo::Bad),
                _ => None,
            };
            if let (Some(k), Some(w)) = (f.next().and_then(|k| k.parse().ok()), f.next().and_then(word)) {
                a.echo.insert(k, w);
                if w == Echo::Directive {
                    a.directives.push((k, f.collect::<Vec<_>>().join(" ")));
                }
            }
        }
        let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        if let Some(m) = fldir.captures(ln) {
            a.flowdirs.push((idx(&m), words(&m[2])));
        } else if let Some(m) = indire.captures(ln) {
            a.inlinedirs.push((idx(&m), words(&m[2])));
        } else if let Some(m) = flline.captures(ln) {
            a.flowev.push((idx(&m), What::of(&m[2]), m[5].into(), m[7].into()));
        } else if let Some(m) = frline.captures(ln) {
            a.frameev.push((idx(&m), What::of(&m[2]), m[5].into()));
        } else if let Some(m) = inev.captures(ln) {
            a.inlineev.push((idx(&m), What::of(&m[2]), m[4].into(), m[6].into()));
        } else if badline.is_match(ln) {
            a.nbad += 1;
        }
        if let Some(m) = line64.captures(ln) {
            a.force64.put(idx(&m), Reg64Event { what: What::of(&m[2]), func: m[3].into(), var: m[4].into(), web: hex(&m, 5), nth: int(&m, 7),
                had: own(&m, 8), want: some(&m, 9).or(some(&m, 10)).or(own(&m, 8)), avail: list(&m, 11), first: hex(&m, 12), last: hex(&m, 13),
                why: own(&m, 14) });
        } else if let Some(m) = flsite.captures(ln) {
            let info = if g(&m, 5).is_some() {
                FlowInfo::Walk { walk: int(&m, 5) }
            } else if g(&m, 6).is_some() {
                FlowInfo::Size { size: int(&m, 6), limit: int(&m, 7) }
            } else {
                FlowInfo::Call { ret: hex(&m, 8) }
            };
            a.flowsites.push((m[1].into(), m[2].into(), m[3].into(), info));
        } else if let Some(m) = insite.captures(ln) {
            let callee = m[3].rsplit('/').next().unwrap_or("").split('#').next().unwrap_or("");
            a.inlinesites.push(InlineSite { func: m[1].into(), seq: int(&m, 2), path: m[3].into(), callee: callee.into(), depth: int(&m, 4),
                limit: int(&m, 5), line: int(&m, 6), cost: (&m[7] != "-").then(|| &m[7] == "yes"), sict: &m[8] == "1", inlined: &m[9] == "inline" });
        }
        if let Some(m) = sline.captures(ln) {
            a.slot.put(idx(&m), SlotEvent { what: What::of(&m[2]), func: m[3].into(), name: m[4].into(), elem: int(&m, 5), size: int(&m, 6),
                off: offset(&m, 7), to: offset(&m, 8), slot: g(&m, 9).map(|_| (offset(&m, 9), int(&m, 10))), want: offset(&m, 11), why: own(&m, 12) });
        }
        if let Some(m) = kline.captures(ln) {
            a.colour.put(idx(&m), ColourEvent { what: What::of(&m[2]), func: m[3].into(), kind: m[4].into(),
                text: m[5].strip_prefix(": ").unwrap_or(&m[5]).into() });
        }
        if let Some(m) = pline.captures(ln) {
            picks.entry((m[1].to_string(), m[2].parse().unwrap_or(-1))).or_default().push(m[3].parse().unwrap_or(-1));
        } else if let Some(m) = oline.captures(ln) {
            a.order.put(idx(&m), OrderEvent { what: What::of(&m[2]), func: m[3].into(), region: int(&m, 4), a: int(&m, 5), b: int(&m, 6), c: None,
                why: own(&m, 7) });
        } else if let Some(m) = hline.captures(ln) {
            a.order.put(idx(&m), OrderEvent { what: What::of(&m[2]), func: m[3].into(), region: int(&m, 4), a: int(&m, 6), b: int(&m, 5),
                c: int(&m, 7), why: own(&m, 8) });
        }
        if let Some(m) = dsline.captures(ln) {
            a.dest.put(idx(&m), DestEvent { what: What::of(&m[2]), func: m[3].into(), copy: g(&m, 6).is_some(), why: own(&m, 7) });
        } else if let Some(m) = dcline.captures(ln) {
            a.destcand.entry(m[1].to_string()).or_default().push(DestSite { k: int(&m, 2), op: hex(&m, 3), line: int(&m, 4), dest: int(&m, 8),
                temp: (&m[6] == "1", &m[7] == "1"), src: m[5].split_whitespace().map(|x| tail.replace(x, "").into_owned()).collect() });
        }
        if let Some(m) = wline.captures(ln) {
            a.swap.put(idx(&m), SwapEvent { what: What::of(&m[2]), func: m[3].into(), k: int(&m, 4), op: hex(&m, 5), n: int(&m, 6),
                x87: g(&m, 9).is_some(), why: own(&m, 10) });
        }
        if let Some(m) = bline.captures(ln) {
            a.spill.put(idx(&m), SpillEvent { kind: m[2].into(), web: hex(&m, 6), gr: hex(&m, 5), nrefs: int(&m, 7), ben: int(&m, 8), kept: g(&m, 9).is_none() });
        }
        if let Some(m) = fline.captures(ln) {
            a.fpreg.put(idx(&m), FpregEvent { web: hex(&m, 5), gr: hex(&m, 4), prio: int(&m, 6), ben: int(&m, 7), color: g(&m, 10).is_some() });
        }
        if let Some(m) = prline.captures(ln) {
            a.prio.put(idx(&m), PrioEvent { web: hex(&m, 5), gr: hex(&m, 4), nrefs: int(&m, 6), ben: int(&m, 7), was: int(&m, 8), prio: int(&m, 9),
                nth: int(&m, 10) });
        }
        if let Some(m) = rgline.captures(ln) {
            a.riscify.put(idx(&m), RiscifyEvent { what: What::of(&m[2]), call: int(&m, 4), busy: hex(&m, 5), byte: &m[6] == "1", cur: int(&m, 7),
                got: m[8].into(), to: own(&m, 9), want: own(&m, 10), why: own(&m, 11) });
        }
        if let Some(m) = cline.captures(ln) {
            a.scratch.put(idx(&m), ScratchEvent { what: What::of(&m[2]), func: m[3].into(), tmp: int(&m, 4), nth: int(&m, 5), cur: m[6].into(),
                pref: m[7].into(), to: some(&m, 8).or(own(&m, 10)), keep: g(&m, 9).is_some(), why: own(&m, 11) });
        }
    }
    a.picks = picks.into_iter().map(|((f, r), v)| (f, r, v)).collect();
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held() {
        let a = parse("# c2force 0 applied _f x web 1 gr 2 #1 esi -> ebx avail eax,ebx\n# c2force 1 same _f y web 3 gr 4 #1 edi avail edi\n\
# c2force 2 refused _f z web 5 gr 6 #1 ebx want esi avail ebx fl5 0: interferes (x holds it)\n# c2force 3 applied _f r 0 lex 4 < 2\n");
        assert_eq!([0, 1, 2, 3, 4].map(|k| a.held(k, true)), [true, true, false, true, false]);
        assert!(!a.held(1, false));
    }
}
