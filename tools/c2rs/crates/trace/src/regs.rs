//! What c2's register allocator did, read from the log of a `c2trace.py regs` compile: one `Func` per function Color
//! ran on, with every globreg it popped (`Row`), every Spillcosts pass (`Pass`) and, in order, every preference, list
//! insertion and spill / defer / split decision. docs/c2/regalloc.md has the allocator, regs_hooks.rs the hooks.
//!
//! regs_snapshot.rs writes the records for rasim, regs_report.rs as tables, regs_missing.rs explains the variables
//! without a row.

use crate::events::{lines, Addr, Dump, Event, Line, LogError, Num, Phase, Values, Word};
use crate::regs_fp::Fp;
use crate::regs_hooks::{DecisionHook, Layout, Role};
use indexmap::IndexMap;
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

/// The kind of a globreg's symbol (SYM's kind byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymKind {
    Temp,
    Local,
    Param,
    /// a constant or an address kept in a register
    Imm,
    Other(u8),
    Unread,
}

impl SymKind {
    pub fn of(word: Option<i64>) -> SymKind {
        match word.map(|w| (w & 0xff) as u8) {
            None => SymKind::Unread,
            Some(3) => SymKind::Temp,
            Some(4) => SymKind::Local,
            Some(5) => SymKind::Param,
            Some(0xd) => SymKind::Imm,
            Some(k) => SymKind::Other(k),
        }
    }
    /// The name of a symbol of this kind that has none of its own: `t12`, `local7`, `imm0`.
    fn unnamed(self, key: i64) -> String {
        match self {
            SymKind::Temp => format!("t{key}"),
            SymKind::Other(_) | SymKind::Unread => format!("{self}_{key}"),
            _ => format!("{self}{key}"),
        }
    }
}

impl fmt::Display for SymKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            SymKind::Temp => f.pad("temp"),
            SymKind::Local => f.pad("local"),
            SymKind::Param => f.pad("param"),
            SymKind::Imm => f.pad("imm"),
            SymKind::Other(k) => f.pad(&format!("k{k}")),
            SymKind::Unread => f.pad("kNone"),
        }
    }
}

impl Serialize for SymKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// A register class of Color (0 int, 1 x87, 5 the Xbox 360's vector registers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Class(pub i64);

impl Class {
    pub const INT: Class = Class(0);
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.0 {
            0 => f.write_str("int"),
            1 => f.write_str("x87 (GFx)"),
            n => write!(f, "class {n}"),
        }
    }
}

/// What became of a popped globreg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// the register's name (of an x87 web on 14.00 / 15.00: GF0 ..)
    Register(String),
    /// spilled, or deferred: popped again later
    SpillOrDefer,
    Uncolourable,
    /// FPColor's outcome, as the build table words it ("x87 stack", ..)
    Fp(String),
    /// FPColor split the web before it was popped
    FpSplit(FpSplit),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpSplit {
    /// at a call
    Call,
    /// for stack depth, after another web's colouring
    Depth,
    Unknown,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.pad(match self {
            Outcome::Register(r) | Outcome::Fp(r) => r,
            Outcome::SpillOrDefer => "spill/defer",
            Outcome::Uncolourable => "uncolourable",
            Outcome::FpSplit(FpSplit::Call) => "split (call)",
            Outcome::FpSplit(FpSplit::Depth) => "split (depth)",
            Outcome::FpSplit(FpSplit::Unknown) => "split (?)",
        })
    }
}

impl Serialize for Outcome {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// An immediate candidate: a constant or an address that a register may hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imm {
    /// `1000`, `-1`, `0x12345`, `&ga`, `&arr+12`, `&"abc"` (a string literal), `&g` (a function)
    pub text: String,
    pub size: i64,
    pub what: ImmWhat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmWhat {
    Const(i64),
    Data(Addr),
    Code(Addr),
    Leaf(u8),
}

impl Imm {
    /// The value name c2force takes (`k0`, `k-1`), for an integer constant.
    pub fn kname(&self) -> Option<String> {
        match self.what {
            ImmWhat::Const(v) => Some(format!("k{v}")),
            _ => None,
        }
    }
    pub fn kind(&self) -> String {
        match self.what {
            ImmWhat::Const(_) => "const".into(),
            ImmWhat::Data(_) => "addr".into(),
            ImmWhat::Code(_) => "code".into(),
            ImmWhat::Leaf(k) => format!("k{k}"),
        }
    }
}

impl Serialize for Imm {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("text", &self.text)?;
        m.serialize_entry("kind", &self.kind())?;
        m.serialize_entry("size", &self.size)?;
        match &self.what {
            ImmWhat::Const(v) => m.serialize_entry("value", v)?,
            ImmWhat::Data(a) | ImmWhat::Code(a) => m.serialize_entry("sym", a)?,
            ImmWhat::Leaf(_) => {}
        }
        m.end()
    }
}

/// One block's part of a globreg's priority (regalloc.md 3.2).
#[derive(Clone, Debug)]
pub struct Term {
    pub block: usize,
    pub w: i64,
    /// P: how many referenced globregs the block has
    pub p: i64,
    /// the cost of the references; None: live through the block, not referenced
    pub cost: Option<i64>,
    pub delta: i64,
    pub bb: Option<Addr>,
}

/// The GLOBREG record's fields the decisions test.
#[derive(Clone, Debug, Serialize)]
pub struct Record {
    pub fl5: i64,
    pub fl6: i64,
    pub nrefs: Option<i64>,
    /// one block holds the whole range
    pub single: bool,
    pub nenter: Option<i64>,
}

/// .. when the globreg was popped
#[derive(Clone, Debug, Serialize)]
pub struct PopRecord {
    #[serde(flatten)]
    pub rec: Record,
    pub avail_empty: bool,
    pub lastop: Option<i64>,
    pub dope: Option<i64>,
    pub dst10: Option<i64>,
    pub speed: Option<i64>,
}

/// .. when it entered the priority list
#[derive(Clone, Debug, Serialize)]
pub struct InsertRecord {
    #[serde(flatten)]
    pub rec: Record,
    pub prio: Num,
    #[serde(rename = "defOrd")]
    pub def_ord: Num,
    pub lastop: Option<i64>,
    pub name: String,
    pub kind: Option<SymKind>,
}

/// (register, count): c2's PREF records
pub type Prefs = Vec<(i64, i64)>;

/// An uncoloured globreg that interferes with the one being coloured.
#[derive(Clone, Debug, Serialize)]
pub struct Neighbour {
    pub gr: Addr,
    pub num: Num,
    pub avail: Vec<i64>,
    pub ben: Num,
    pub coloured: Option<bool>,
    pub name: String,
    pub prefs: Prefs,
}

/// A globreg copied to or from the one being coloured: it gets a preference for the same register.
#[derive(Clone, Debug, Serialize)]
pub struct Partner {
    pub gr: Addr,
    pub num: Num,
    pub coloured: Option<bool>,
}

/// What ChoosePhysReg saw when it coloured a globreg (regalloc.md 4).
#[derive(Clone, Debug, Default, Serialize)]
pub struct Choice {
    /// the registers still allowed; None: not logged
    pub avail: Option<Vec<i64>>,
    pub prefs: Prefs,
    pub nbrs: Vec<Neighbour>,
    pub partners: Vec<Partner>,
}

/// Where a popped web's priority came from.
#[derive(Clone, Debug)]
pub enum Terms {
    Color(Vec<Term>),
    /// 13.10's FPColor
    Fp(Vec<crate::regs_fp::FpTerm>),
}

/// One pop of a globreg off the priority list.
#[derive(Clone, Debug)]
pub struct Row {
    pub gr: Addr,
    pub cls: Option<Class>,
    pub name: String,
    pub kind: SymKind,
    pub prio: Num,
    pub ben: Num,
    pub refs: Num,
    pub def_ord: Num,
    pub num: Num,
    /// (register, weight), in the order they were tried
    pub cands: Vec<(String, i64)>,
    pub out: Option<Outcome>,
    pub pop: usize,
    /// the Spillcosts pass it was costed in; 0: before any (FPColor)
    pub npass: usize,
    /// FPColor's costing pass
    pub fpass: Option<usize>,
    pub terms: Terms,
    pub imm: Option<Imm>,
    pub repopped: bool,
    pub choice: Option<Choice>,
    /// the choice events of a pop whose colour is not known yet (`Layout::choice_first`)
    pending: Option<Choice>,
    pub rec: Option<PopRecord>,
    /// the FPColor event that says whether it could be coloured
    pub fpcheck: Option<usize>,
}

impl Row {
    pub fn new(gr: Addr, name: String, kind: SymKind, pop: usize) -> Row {
        Row { gr, cls: None, name, kind, prio: Num::Unread, ben: Num::Unread, refs: Num::Unread, def_ord: Num::Unread, num: Num::Unread,
              cands: vec![], out: None, pop, npass: 0, fpass: None, terms: Terms::Color(vec![]), imm: None, repopped: false,
              choice: None, pending: None, rec: None, fpcheck: None }
    }
    /// The register it got.
    pub fn register(&self) -> Option<&str> {
        match &self.out {
            Some(Outcome::Register(r)) => Some(r),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BlockCost {
    pub w: i64,
    pub p: i64,
    pub bb: Option<Addr>,
}

/// A globreg's term in a block, as Spillcosts made it.
#[derive(Clone, Debug)]
pub struct PassTerm {
    pub block: usize,
    pub name: String,
    pub gr: Addr,
    pub cost: Option<i64>,
    pub delta: i64,
}

/// One Spillcosts pass.
#[derive(Clone, Debug, Default)]
pub struct Pass {
    pub cls: Option<Class>,
    pub blocks: BTreeMap<usize, BlockCost>,
    pub terms: Vec<PassTerm>,
    pub imm: HashMap<Addr, Imm>,
}

/// InsertInList put a globreg in the priority list, or a deferred web went back into it.
#[derive(Clone, Debug)]
pub struct Insert {
    pub npass: usize,
    pub after_pop: usize,
    /// None: InsertByBenefit re-inserted a deferred web
    pub web: Option<InsertedWeb>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InsertedWeb {
    pub gr: Addr,
    pub num: Num,
    pub avail: Vec<i64>,
    pub ben: Num,
    pub prefs: Prefs,
    #[serde(rename = "x", skip_serializing_if = "Option::is_none")]
    pub rec: Option<InsertRecord>,
    /// the preference list was cut at the hook's last spec: the next event continues it
    #[serde(skip)]
    more: bool,
}

/// Spillcosts gave `gr` a preference for the other side of a copy.
#[derive(Clone, Debug, Serialize)]
pub struct PrefEvent {
    pub npass: usize,
    pub after_pop: usize,
    pub gr: Addr,
    pub num: Num,
    pub reg: i64,
    /// the kind of copy
    pub site: String,
    /// the coloured globreg on the other side; None: a physical register
    pub src: Option<Addr>,
    pub src_num: Option<Num>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MarkSite {
    /// a member of InsertSplitPoints' split set
    Isp,
    /// a byte-register neighbour left without a register
    Nbr8,
    /// a neighbour left without a register
    Nbr,
    /// Spill deleted a dead definition that used it
    NeedLives,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PieceSite {
    /// NewLiveRanges
    Nlr,
    Use,
    Def,
}

/// A spill, defer or split decision (regalloc.md 3.6, record numbers 3.6.9); `ret`: what the test returned.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "t")]
pub enum What {
    /// SpillObvious looks at a new globreg
    #[serde(rename = "so")]
    Looked { gr: Addr, num: Num, nrefs: Num, ben: Num, lastop: Option<i64>, fl5: Option<i64>, name: String },
    #[serde(rename = "spill")]
    Spilled { gr: Addr, num: Num },
    /// the record is retired (folded, substituted, spilled)
    #[serde(rename = "remove")]
    Removed { gr: Addr, num: Num },
    /// CmdSubstDef; ok: the definition was folded into its use
    #[serde(rename = "subst")]
    Subst {
        gr: Addr,
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ok: Option<bool>,
    },
    /// ret 1: pinned to the preferred register
    #[serde(rename = "restrict")]
    Restrict {
        gr: Addr,
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<i64>,
    },
    #[serde(rename = "force1")]
    ForceSingleBlock { gr: Addr },
    #[serde(rename = "forceair")]
    ForceNoAirlocks { gr: Addr },
    /// ret 1: queued again behind its components, or folded
    #[serde(rename = "btd")]
    BetterToDefer {
        gr: Addr,
        cls: Num,
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<i64>,
    },
    #[serde(rename = "fold")]
    Fold {
        gr: Addr,
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<i64>,
    },
    #[serde(rename = "mark")]
    Mark { site: MarkSite, gr: Addr },
    #[serde(rename = "recalc")]
    Recalc { gr: Addr },
    /// CmdUpdateCost: benefit += delta
    #[serde(rename = "bencost")]
    Benefit { gr: Addr, delta: i64 },
    #[serde(rename = "loadcost")]
    LoadCost { gr: Addr, delta: i64 },
    #[serde(rename = "nofold")]
    NoFold { gr: Addr, delta: i64 },
    /// the web keeps only these registers
    #[serde(rename = "bytepress")]
    BytePressure { gr: Addr, regs: Vec<i64> },
    #[serde(rename = "piece")]
    Piece { site: PieceSite, gr: Addr, num: Num, parent: Option<Addr>, pnum: Num },
    #[serde(rename = "reload")]
    Reload { gr: Addr, num: Num, tup: Option<Addr> },
    /// the next record number and the records waiting for reuse (full: the list was read to its end)
    #[serde(rename = "freelist")]
    FreeList { gr: Addr, next: Num, ids: Vec<i64>, full: bool },
    #[serde(rename = "new")]
    New { gr: Addr, num: Num },
}

impl What {
    pub fn gr(&self) -> Addr {
        use What::*;
        match self {
            Looked { gr, .. } | Spilled { gr, .. } | Removed { gr, .. } | Subst { gr, .. } | Restrict { gr, .. } | ForceSingleBlock { gr }
            | ForceNoAirlocks { gr } | BetterToDefer { gr, .. } | Fold { gr, .. } | Mark { gr, .. } | Recalc { gr } | Benefit { gr, .. }
            | LoadCost { gr, .. } | NoFold { gr, .. } | BytePressure { gr, .. } | Piece { gr, .. } | Reload { gr, .. } | FreeList { gr, .. }
            | New { gr, .. } => *gr,
        }
    }
    /// The name of the event in the snapshot and the reports.
    pub fn tag(&self) -> &'static str {
        use What::*;
        match self {
            Looked { .. } => "so",
            Spilled { .. } => "spill",
            Removed { .. } => "remove",
            Subst { .. } => "subst",
            Restrict { .. } => "restrict",
            ForceSingleBlock { .. } => "force1",
            ForceNoAirlocks { .. } => "forceair",
            BetterToDefer { .. } => "btd",
            Fold { .. } => "fold",
            Mark { .. } => "mark",
            Recalc { .. } => "recalc",
            Benefit { .. } => "bencost",
            LoadCost { .. } => "loadcost",
            NoFold { .. } => "nofold",
            BytePressure { .. } => "bytepress",
            Piece { .. } => "piece",
            Reload { .. } => "reload",
            FreeList { .. } => "freelist",
            New { .. } => "new",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Decision {
    pub npass: usize,
    /// how many pops were made before it
    pub after_pop: usize,
    #[serde(flatten)]
    pub what: What,
}

/// The function's IL with globreg numbers instead of operands (`T G` lines).
#[derive(Clone, Debug, Serialize)]
pub struct GlobregDump {
    pub npass: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cls: Option<Class>,
    pub after_pop: usize,
    pub lines: Vec<String>,
}

/// The cost Spillcosts gave one reference: (pass, tuple, globreg number, cost, "s" or "d")
pub type RefCost = (usize, Addr, i64, i64, &'static str);

/// A block of the function at Color's entry.
#[derive(Clone, Debug, Default)]
pub struct Block {
    /// source lines, counted from the function's first line
    pub lines: BTreeSet<i64>,
    pub il: Vec<String>,
}

/// A variable's leaf that GrgIdentifyCandidates looked at.
#[derive(Clone, Debug)]
pub struct Leaf {
    pub volatile: bool,
    pub ty: Option<i64>,
    pub sym: Option<Addr>,
    pub kind: SymKind,
    pub address_taken: bool,
    /// has a user variable's record
    pub ssr: bool,
    pub key: Option<i64>,
    pub name: String,
}

/// What the optimiser knew of the function's variables before Color.
#[derive(Clone, Debug, Default)]
pub struct Candidates {
    name: String,
    /// the tuples before GlobalOptimize
    pub il: Vec<String>,
    pub leaves: Vec<Leaf>,
    /// the symbols made register candidates
    pub converted: HashSet<Addr>,
}

/// One function's allocation.
#[derive(Clone, Debug, Default)]
pub struct Func {
    pub name: String,
    pub base_line: i64,
    pub rows: Vec<Row>,
    /// the blocks in list order
    pub order: Vec<Addr>,
    pub blocks: IndexMap<Addr, Block>,
    /// by number; 0 holds what came before the first pass
    pub passes: BTreeMap<usize, Pass>,
    /// a block's number in pass 1 (later passes walk only the blocks a split touched, so they renumber)
    pub first_number: HashMap<Addr, usize>,
    pub split_removed: BTreeMap<usize, Vec<Addr>>,
    pub inserts: Vec<Insert>,
    pub pref_events: Vec<PrefEvent>,
    /// None: no decision events in this log
    pub decisions: Option<Vec<Decision>>,
    pub fp: Option<Fp>,
    /// an unnamed aggregate field's name -> VAR+OFF, as `c2force fpreg` takes it
    pub fields: IndexMap<String, String>,
    pub split_dumps: Vec<GlobregDump>,
    pub pass_dumps: Vec<GlobregDump>,
    pub ref_costs: Vec<RefCost>,
    pub candidates: Option<Candidates>,
}

/// A symbol's name without its leading underscore; `t12`, `local7` for one that has none.
pub fn sym_name(name: &Word, key: Option<i64>, kind: Option<i64>) -> String {
    match name.text().map(|s| s.strip_prefix('_').unwrap_or(s)).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => key.map_or("?".into(), |k| SymKind::of(kind).unnamed(k)),
    }
}

pub(crate) fn name_at(v: &Values, i: usize) -> Result<String, LogError> {
    Ok(sym_name(v.at(i)?, v.maybe(i + 1)?, v.maybe(i + 2)?))
}

/// The register numbers of one SBV chunk (base, low word, high word); an empty set has no chunk, so it reads as `?`.
fn chunk(v: &Values, i: usize) -> Result<Vec<i64>, LogError> {
    let Some(base) = v.maybe(i)? else { return Ok(vec![]) };
    let w = v.maybe(i + 1)?.unwrap_or(0) | v.maybe(i + 2)?.unwrap_or(0) << 32;
    Ok((0..64).filter(|k| w >> k & 1 != 0).map(|k| base + k).collect())
}

/// The avail set a hook logged: its first chunk at value 2, the later ones where the build's table says.
fn avail(v: &Values, hook: usize, l: &Layout) -> Result<Vec<i64>, LogError> {
    let mut out = chunk(v, 2)?;
    let mut seen = vec![v.at(2)?.clone()];
    for &o in l.avail_more.get(&hook).into_iter().flatten().filter(|o| *o + 3 <= v.len()) {
        if !seen.contains(v.at(o)?) {
            seen.push(v.at(o)?.clone());
            out.extend(chunk(v, o)?);
        }
    }
    Ok(out)
}

/// (register, count) pairs of an unrolled PREF chain, up to the first that could not be read.
fn prefs(v: &Values, from: usize, to: usize) -> Prefs {
    (from..to.min(v.len())).step_by(2).map_while(|i| Some((v.opt(i)?.int()?, crate::events::s32(v.opt(i + 1)?.int()?)))).collect()
}

fn record(v: &Values, i: usize) -> Result<Record, LogError> {
    let w = v.maybe(i)?.unwrap_or(0);
    Ok(Record { fl5: w >> 8 & 0xff, fl6: w >> 16 & 0xff, nrefs: v.maybe(i + 1)?, single: v.at(i + 2)? == v.at(i + 3)?, nenter: v.maybe(i + 4)?.map(|x| x & 0xff) })
}

/// `??_C@_03FIKCJHKP@abc?$AA@` -> `"abc"`, when the literal's text is spelled out plainly.
fn string_literal(name: &str) -> Option<String> {
    let t = name.strip_prefix("??_C@_0")?.strip_suffix('@')?;
    let letters = |s: &str| s.len() - s.trim_start_matches(|c| ('A'..='P').contains(&c)).len();
    let t = if t.starts_with(|c: char| c.is_ascii_digit()) { &t[1..] } else { t[letters(t)..].strip_prefix('@').filter(|_| letters(t) > 0)? };
    let n = letters(t);
    let t = t[n..].strip_prefix('@').filter(|_| n > 0)?;
    let t = t.strip_suffix("?$AA").unwrap_or(t);
    t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ').then(|| format!("\"{t}\""))
}

/// Describe an immediate candidate from its leaf's value or symbol and its kind word.
fn immediate(val: Option<i64>, word: Option<i64>, name: Option<String>) -> Option<Imm> {
    let (val, word) = (val?, word?);
    let (kind, size) = ((word & 0xff) as u8, word >> 16 & 0xfff);
    let sym = || format!("&{}", name.clone().unwrap_or_else(|| format!("sym@{val:x}")));
    let sv = crate::events::s32(val);
    let (text, what) = match kind {
        7 => (if -4096 < sv && sv < 4096 { sv.to_string() } else { format!("0x{val:x}") }, ImmWhat::Const(sv)),
        3 => (sym(), ImmWhat::Data(Addr(val))),
        4 => (sym(), ImmWhat::Code(Addr(val))),
        k => (format!("leaf{k}@{val:x}"), ImmWhat::Leaf(k)),
    };
    Some(Imm { text, size, what })
}

/// A symbol's name from a block event's three name values: a data symbol's base, a code symbol, the data offset.
fn immediate_name(v: &Values, i: usize) -> Result<Option<String>, LogError> {
    let tidy = |s: &str| string_literal(s).unwrap_or_else(|| s.strip_prefix('_').unwrap_or(s).to_string());
    if let Some(s) = v.at(i)?.text() {
        let off = v.maybe(i + 2)?.filter(|o| 0 < *o && *o < 1 << 31);
        return Ok(Some(tidy(s) + &off.map_or(String::new(), |o| format!("+{o}"))));
    }
    Ok(v.at(i + 1)?.text().map(tidy))
}

/// The state while one function's events are read.
#[derive(Default)]
struct Reader {
    f: Func,
    /// the number of the current pass, and of its last block
    npass: usize,
    nblk: usize,
    cls: Option<Class>,
    /// the latest row of a globreg
    row_of: HashMap<Addr, usize>,
    /// a globreg's terms, and the pass they are of
    terms: HashMap<Addr, (usize, Vec<Term>)>,
    /// the row being coloured
    choosing: Option<usize>,
    /// a dump of the globreg view goes to `f.pass_dumps`, not `f.split_dumps`
    dump_of_pass: bool,
    /// the block the IL dump is in
    bb: Option<Addr>,
    imm_names: HashMap<i64, String>,
    imm_dups: HashMap<String, usize>,
}

/// Every function matching `pat` whose registers the log's compile allocated. `pieces`: it was traced with --pieces.
pub fn parse(log: &str, pat: &str, l: &Layout, pieces: bool) -> Result<Vec<Func>, LogError> {
    let mut out = vec![];
    let mut cur: Option<Reader> = None;
    let mut early: Option<Candidates> = None;
    let mut in_early = false;
    for line in lines(log) {
        let e = match line?.1 {
            Line::Note(_) | Line::Thread(_) | Line::Base(_) => {
                in_early = false;
                continue;
            }
            Line::Dump(d) => {
                match (&mut early, &mut cur) {
                    (Some(c), _) if in_early => if d.starts_with("I ") {
                        c.il.push(d.to_string());
                    },
                    (_, Some(r)) => r.dump(d),
                    _ => {}
                }
                continue;
            }
            Line::Event(e) => e,
        };
        in_early = false;
        let role = l.role(e.hook, pieces);
        let entered = e.phase == Phase::Enter;
        match role {
            Role::EarlyIl if entered => {
                early = Some(Candidates { name: e.values().name(0)?.to_string(), ..Default::default() });
                in_early = true;
            }
            Role::Leaf if entered => if let Some(c) = &mut early {
                let v = e.values();
                if v.len() >= 8 {
                    c.leaves.push(leaf(&v)?);
                }
            },
            Role::LeafConverted if entered => if let Some(c) = &mut early {
                c.converted.extend(e.values().maybe_addr(0)?);
            },
            Role::EarlyIl | Role::Leaf | Role::LeafConverted => {}
            Role::Function if entered => {
                out.extend(cur.take().map(|r| r.f));
                let v = e.values();
                let name = v.name(0)?;
                if c2core::func_match(pat, name) {
                    let candidates = early.take().filter(|c| c.name == name);
                    let base_line = v.opt(1).and_then(Word::int).unwrap_or(0);
                    cur = Some(Reader { f: Func { name: name.to_string(), base_line, candidates, ..Default::default() }, ..Default::default() });
                }
                early = None;
            }
            role => if let Some(r) = &mut cur {
                r.event(&e, role, l)?;
            },
        }
    }
    out.extend(cur.map(|r| r.f));
    Ok(out)
}

fn leaf(v: &Values) -> Result<Leaf, LogError> {
    let word = v.maybe(4)?;
    Ok(Leaf {
        volatile: v.maybe(1)?.unwrap_or(0) & 0x40 != 0,
        ty: v.maybe(2)?.map(|t| t & 0xffff),
        sym: v.maybe_addr(3)?,
        kind: SymKind::of(Some(word.unwrap_or(0))),
        address_taken: word.unwrap_or(0) >> 8 & 2 != 0,
        ssr: v.maybe(5)? != Some(0),
        key: v.maybe(6)?,
        name: sym_name(v.at(7)?, v.maybe(6)?, word),
    })
}

impl Reader {
    /// A `T` line at or after Color's entry.
    fn dump(&mut self, d: &str) {
        let mut w = crate::events::words(d);
        match w.next() {
            Some("G") => {
                let dumps = if self.dump_of_pass { &mut self.f.pass_dumps } else { &mut self.f.split_dumps };
                if let Some(x) = dumps.last_mut() {
                    x.lines.push(d.get(2..).unwrap_or("").to_string());
                }
            }
            Some("X") => if let Some(fp) = &mut self.f.fp {
                fp.view_line(d.get(2..).unwrap_or(""));
            },
            Some("B") => if let Some(bb) = w.next().and_then(crate::py_hex).map(Addr) {
                self.bb = Some(bb);
                self.f.order.push(bb);
            },
            Some("I") => if let Some(bb) = self.bb {
                let b = self.f.blocks.entry(bb).or_default();
                b.lines.extend(w.nth(2).and_then(|x| x.parse::<i64>().ok()));
                b.il.push(d.to_string());
            },
            _ => {}
        }
    }

    fn pass(&mut self) -> &mut Pass {
        self.f.passes.entry(self.npass).or_default()
    }

    fn row(&mut self, gr: Addr) -> Option<&mut Row> {
        let k = *self.row_of.get(&gr)?;
        self.f.rows.get_mut(k)
    }

    /// The choice record the events of a colouring go to.
    fn choice(&mut self, l: &Layout) -> Option<&mut Choice> {
        let r = self.f.rows.get_mut(self.choosing?)?;
        if l.choice_first { r.pending.as_mut() } else { r.choice.as_mut() }
    }

    fn event(&mut self, e: &Event, role: &Role, l: &Layout) -> Result<(), LogError> {
        let Phase::Exit { eax } = e.phase else { return self.enter(e, role, l) };
        if let Some(d) = l.exit_decisions.get(&e.hook) {
            return self.decision(*d, &e.values());
        }
        match role {
            Role::Colour => {
                let v = e.values();
                let reg = v.name(1)?.to_string();
                if let Some(r) = v.maybe_addr(0)?.and_then(|g| self.row(g)) {
                    r.out = Some(Outcome::Register(reg));
                }
            }
            Role::Decision(DecisionHook::NewGlobreg) => {
                let v = e.values();
                if let Some(gr) = v.maybe_addr(0)? {
                    self.decide(What::New { gr, num: v.num(1)? });
                }
            }
            Role::Decision(d) => self.returned(*d, eax),
            Role::Fp(h) => crate::regs_fp::exit(&mut self.f, *h, &e.values())?,
            _ => {}
        }
        Ok(())
    }

    fn enter(&mut self, e: &Event, role: &Role, l: &Layout) -> Result<(), LogError> {
        let v = e.values();
        match role {
            Role::Class => {
                self.cls = v.maybe(0)?.map(Class);
                let cls = self.cls;
                self.pass().cls = cls;
            }
            Role::Pop => self.pop(&v, l, None)?,
            Role::FpPop { cls, out } => {
                self.cls = Some(Class(*cls));
                self.pop(&v, l, Some(out.as_deref()))?;
            }
            Role::FpOutcome(o) => {
                let gr = v.addr(0)?;
                if let Some(r) = self.row(gr) {
                    r.out = Some(Outcome::Fp(o.clone()));
                }
                if let Some(fp) = &mut self.f.fp {
                    fp.outcome(gr, o == "x87 stack");
                }
            }
            Role::Colour => {
                self.choosing = self.row_of.get(&v.addr(0)?).copied();
                if let Some(r) = self.choosing.and_then(|k| self.f.rows.get_mut(k)) {
                    if !l.choice_first {
                        r.choice = Some(Choice::default());
                    } else if r.pending.as_ref().is_some_and(|c| c.avail.is_some()) {
                        r.choice = r.pending.take();
                    }
                    if let Some(Word::Text(reg)) = v.opt(1) {
                        r.out = Some(Outcome::Register(reg.clone()));
                    }
                }
            }
            Role::Candidate => {
                let c = (v.name(0)?.to_string(), v.s32(1)?);
                if let Some(r) = self.f.rows.last_mut() {
                    r.cands.push(c);
                }
            }
            Role::SpillOrDefer | Role::Uncolourable => if let Some(r) = v.maybe_addr(0)?.and_then(|g| self.row(g)) {
                r.out = Some(if *role == Role::SpillOrDefer { Outcome::SpillOrDefer } else { Outcome::Uncolourable });
            },
            Role::CostPass => {
                self.npass += 1;
                self.nblk = 0;
                let cls = self.cls;              // a pass after a split runs inside the class's loop
                self.pass().cls = cls;
                if v.has_dump(Dump::Globregs) {
                    let d = GlobregDump { npass: self.npass, cls: None, after_pop: self.f.rows.len(), lines: vec![] };
                    self.f.pass_dumps.push(d);
                    self.dump_of_pass = true;
                }
            }
            Role::BlockEnd => {
                self.nblk += 1;
                let (pw, w, bb) = (v.int(0)?, v.int(1)?, v.opt(2).and_then(Word::int).map(Addr));
                let (n, p) = (self.nblk, if w != 0 { pw.div_euclid(w) } else { 0 });
                self.pass().blocks.insert(n, BlockCost { w, p, bb });
                if let (1, Some(bb)) = (self.npass, bb) {
                    self.f.first_number.entry(bb).or_insert(n);
                }
            }
            Role::Referenced => {
                let cost = v.s32(1)?;
                self.term(&v, l.imm_at.get(&e.hook).copied(), l, Some(cost), cost * v.int(2)?)?;
            }
            Role::LiveThrough => self.term(&v, l.imm_at.get(&e.hook).copied(), l, None, -v.int(1)?)?,
            Role::SplitRemoved => {
                let gr = v.addr(0)?;
                self.f.split_removed.entry(self.npass).or_default().push(gr);
            }
            Role::Neighbour => {
                let n = Neighbour { gr: v.addr(0)?, num: v.num(1)?, avail: avail(&v, e.hook, l)?, ben: v.snum(5)?,
                                    coloured: v.maybe(6)?.map(|x| x != 0), name: name_at(&v, 7)?, prefs: vec![] };
                if let Some(c) = self.choice(l) {
                    c.nbrs.push(n);
                }
            }
            Role::NeighbourPref => if let (Some(reg), Some(n)) = (v.maybe(1)?, v.snum(2)?.get()) {
                if let Some(x) = self.choice(l).and_then(|c| c.nbrs.last_mut()) {
                    x.prefs.push((reg, n));
                }
            },
            Role::OwnAvail => {
                let a = avail(&v, e.hook, l)?;
                if let Some(c) = self.choice(l) {
                    c.avail = Some(a);
                }
            }
            Role::OwnPref => if let (Some(reg), Some(n)) = (v.maybe(0)?, v.snum(1)?.get()) {
                if let Some(c) = self.choice(l) {
                    c.prefs.push((reg, n));
                }
            },
            Role::Partner => {
                let p = Partner { gr: v.addr(0)?, num: v.num(1)?, coloured: v.maybe(2)?.map(|x| x != 0) };
                if let Some(c) = self.choice(l) {
                    c.partners.push(p);
                }
            }
            Role::Insert => {
                let ps = prefs(&v, 6, 12);
                let more = ps.len() == 3;
                let web = InsertedWeb { gr: v.addr(0)?, num: v.num(1)?, avail: avail(&v, e.hook, l)?, ben: v.snum(5)?, prefs: ps, rec: None, more };
                self.f.inserts.push(Insert { npass: self.npass, after_pop: self.f.rows.len(), web: Some(web) });
            }
            Role::InsertMorePrefs => {
                let gr = v.maybe_addr(0)?;
                if let Some(w) = self.f.inserts.last_mut().and_then(|i| i.web.as_mut()).filter(|w| w.more && Some(w.gr) == gr) {
                    w.more = false;
                    w.prefs.extend(prefs(&v, 1, v.len()));
                }
            }
            Role::InsertDeferred => self.f.inserts.push(Insert { npass: self.npass, after_pop: self.f.rows.len(), web: None }),
            Role::Preference(site) => {
                // an 8th value: the hook sits before c2's test that the copy's other side is a globreg (kind 2)
                let globreg = v.opt(7).is_none_or(|w| w.int().is_some_and(|w| w & 0xff == 2));
                if let (true, Some(0), Some(reg)) = (globreg, v.maybe(6)?, v.maybe(2)?) {
                    let coloured = v.maybe(4)?.is_some_and(|w| w & 0xff == 2);
                    self.f.pref_events.push(PrefEvent {
                        npass: self.npass, after_pop: self.f.rows.len(), gr: v.addr(0)?, num: v.num(1)?, reg, site: site.clone(),
                        src: if coloured { v.maybe_addr(3)? } else { None }, src_num: if coloured { Some(v.num(5)?) } else { None } });
                }
            }
            Role::Decision(d) => self.decision(*d, &v)?,
            Role::Fp(h) => {
                let before = self.f.rows.len();
                crate::regs_fp::enter(&mut self.f, *h, &v, self.npass, l)?;
                if let Some(r) = self.f.rows.get(before) {      // a web split before its pop got a row
                    self.row_of.insert(r.gr, before);
                }
            }
            Role::SplitRound => {
                self.f.split_dumps.push(GlobregDump { npass: self.npass, cls: self.cls, after_pop: self.f.rows.len(), lines: vec![] });
                self.dump_of_pass = false;
            }
            Role::RefCost { src } => {
                let c = (self.npass, v.addr(2)?, v.int(1)?, v.s32(0)?, if *src { "s" } else { "d" });
                self.f.ref_costs.push(c);
            }
            Role::Function | Role::Leaf | Role::LeafConverted | Role::EarlyIl | Role::Other => {}
        }
        Ok(())
    }

    /// A globreg left the priority list. fp: FPColor popped it, with its outcome when that is final.
    fn pop(&mut self, v: &Values, l: &Layout, fp: Option<Option<&str>>) -> Result<(), LogError> {
        let gr = v.addr(0)?;
        let mut r = Row::new(gr, sym_name(v.at(8)?, v.maybe(6)?, v.maybe(7)?), SymKind::of(v.maybe(7)?), self.f.rows.len() + 1);
        r.cls = self.cls;
        (r.prio, r.ben, r.refs, r.def_ord, r.num) = (v.snum(1)?, v.snum(2)?, v.num(3)?, v.num(4)?, v.num(5)?);
        r.npass = self.npass;
        r.repopped = self.row_of.get(&gr).and_then(|k| self.f.rows.get(*k)).is_some_and(|r| r.out == Some(Outcome::SpillOrDefer));
        if let Some(out) = fp {
            let k = self.f.rows.len();
            if let Some(f) = &mut self.f.fp {
                (r.fpass, r.terms) = (Some(f.passes.len()), Terms::Fp(f.terms_of(gr)));
                f.popped(gr, r.num, k, out.is_some());
            }
            r.out = out.map(|o| Outcome::Fp(o.to_string()));
        } else {
            r.terms = Terms::Color(self.terms.get(&gr).map(|t| t.1.clone()).unwrap_or_default());
            if let (SymKind::Imm, Some(&at)) = (r.kind, l.imm_at.get(&2)) {
                if v.len() > at + 1 {
                    let val = v.maybe(at)?;
                    r.imm = immediate(val, v.maybe(at + 1)?, val.and_then(|x| self.imm_names.get(&x).cloned()));
                    // the pop event has the constant's word only: an address's text comes from the block events
                    if l.imm_symbol_last && r.imm.as_ref().is_some_and(|i| !matches!(i.what, ImmWhat::Const(_))) {
                        r.imm = self.pass().imm.get(&gr).cloned();
                    }
                }
            }
        }
        self.row_of.insert(gr, self.f.rows.len());
        if l.choice_first {
            r.pending = Some(Choice::default());
            self.choosing = Some(self.f.rows.len());
        }
        self.f.rows.push(r);
        Ok(())
    }

    /// The term of a globreg in the block that just ended.
    fn term(&mut self, v: &Values, imm_at: Option<usize>, l: &Layout, cost: Option<i64>, delta: i64) -> Result<(), LogError> {
        let (npass, block) = (self.npass, self.nblk);
        let Some(b) = self.pass().blocks.get(&block).cloned() else { return Ok(()) };
        let gr = v.addr(0)?;
        let t = self.terms.entry(gr).or_default();
        if t.0 != npass {
            *t = (npass, vec![]);
        }
        t.1.push(Term { block, w: b.w, p: b.p, cost, delta, bb: b.bb });
        let at = imm_at.unwrap_or(v.len());
        if at < 3 {
            return v.err("a block event without the globreg's name");
        }
        let name = name_at(v, at - 3)?;
        if SymKind::of(v.maybe(at - 1)?) == SymKind::Imm && v.len() >= at + 5 {
            let word = v.maybe(at + 1)?;
            let last = l.imm_symbol_last && v.len() > at + 5 && word.is_some_and(|w| w & 0xff != 7);
            let val = v.maybe(if last { at + 5 } else { at })?;
            let mut nm = immediate_name(v, at + 2)?;
            if let (Some(n), Some(val)) = (&nm, val) {
                // two symbols can print alike (a struct and its first member are two candidates with one address): #2, #3 ..
                if !self.imm_names.contains_key(&val) {
                    let k = self.imm_dups.entry(n.clone()).or_default();
                    *k += 1;
                    self.imm_names.insert(val, if *k > 1 { format!("{n}#{k}") } else { n.clone() });
                }
                nm = self.imm_names.get(&val).cloned();
            }
            if let Some(i) = immediate(val, word, nm) {
                self.pass().imm.insert(gr, i);
            }
        }
        self.pass().terms.push(PassTerm { block, name, gr, cost, delta });
        Ok(())
    }

    fn decisions(&mut self) -> &mut Vec<Decision> {
        self.f.decisions.get_or_insert_with(Vec::new)
    }

    fn decide(&mut self, what: What) {
        let d = Decision { npass: self.npass, after_pop: self.f.rows.len(), what };
        self.decisions().push(d);
    }

    /// The function of a decision hook returned `eax`.
    fn returned(&mut self, h: DecisionHook, eax: i64) {
        let dec = self.decisions();
        let open = |w: &What| match (h, w) {
            (DecisionHook::CmdSubstDef, What::Subst { ret, .. }) | (DecisionHook::RestrictToReg, What::Restrict { ret, .. })
            | (DecisionHook::BetterToDefer, What::BetterToDefer { ret, .. }) | (DecisionHook::FoldAway, What::Fold { ret, .. }) => ret.is_none(),
            _ => false,
        };
        let Some(k) = dec.iter().rposition(|d| open(&d.what)) else { return };
        let gr = dec[k].what.gr();
        let removed = dec[k..].iter().any(|d| matches!(d.what, What::Removed { gr: g, .. } if g == gr));
        match &mut dec[k].what {
            What::Subst { ret, ok, .. } => (*ret, *ok) = (Some(eax), Some(removed)),   // folded iff the record was retired inside the call
            What::Restrict { ret, .. } | What::BetterToDefer { ret, .. } | What::Fold { ret, .. } => *ret = Some(eax),
            _ => {}
        }
    }

    fn decision(&mut self, h: DecisionHook, v: &Values) -> Result<(), LogError> {
        use DecisionHook::*;
        self.decisions();
        let mark = |site| Ok(What::Mark { site, gr: v.addr(0)? });
        let piece = |site| Ok(What::Piece { site, gr: v.addr(0)?, num: v.num(1)?, parent: v.maybe_addr(2)?, pnum: v.num(3)? });
        let what = match h {
            NewGlobreg => return Ok(()),                    // counted at its exit
            SpillObvious => What::Looked { gr: v.addr(0)?, num: v.num(1)?, nrefs: v.num(2)?, ben: v.snum(3)?, lastop: v.maybe(4)?,
                                           fl5: v.maybe(5)?.map(|w| w >> 8 & 0xff), name: name_at(v, 6)? },
            Spill => What::Spilled { gr: v.addr(0)?, num: v.num(1)? },
            Remove => What::Removed { gr: v.addr(0)?, num: v.num(1)? },
            CmdSubstDef => What::Subst { gr: v.addr(0)?, ret: None, ok: None },
            RestrictToReg => What::Restrict { gr: v.addr(0)?, ret: None },
            ForceSingleBlockLives => What::ForceSingleBlock { gr: v.addr(0)? },
            DecisionHook::ForceNoAirlocks => What::ForceNoAirlocks { gr: v.addr(0)? },
            FoldAway => What::Fold { gr: v.addr(0)?, ret: None },
            Recalc => What::Recalc { gr: v.addr(0)? },
            DecisionHook::BetterToDefer => What::BetterToDefer { gr: v.addr(0)?, cls: v.num(1)?, ret: None },
            MarkSplitSet => mark(MarkSite::Isp)?,
            MarkByteNeighbour => mark(MarkSite::Nbr8)?,
            MarkNeighbour => mark(MarkSite::Nbr)?,
            NeedLives => mark(MarkSite::NeedLives)?,
            // Xbox 360: this probe sits before CmdUpdateCost's _Speed test and logs _Speed and a marker with the globreg;
            // it counts only when _Speed is 0 (else CostA's does)
            CostOne if v.len() == 3 => match v.maybe(1)? {
                Some(0) => What::Benefit { gr: v.addr(0)?, delta: 1 },
                _ => return Ok(()),
            },
            CostOne if v.len() < 2 => What::Benefit { gr: v.addr(0)?, delta: 1 },
            CostTwo => What::Benefit { gr: v.addr(0)?, delta: 2 },
            CostA | CostOne | CostB => What::Benefit { gr: v.addr(0)?, delta: v.s32(1)? },
            DecisionHook::LoadCost => What::LoadCost { gr: v.addr(0)?, delta: v.s32(1)? },
            DecisionHook::NoFold => What::NoFold { gr: v.addr(0)?, delta: v.maybe(1)?.map_or(0, |w| w >> 8 & 0xff) },
            DecisionHook::BytePressure | BytePressureSplit => What::BytePressure { gr: v.addr(0)?, regs: chunk(v, 1)? },
            PieceNewRange => piece(PieceSite::Nlr)?,
            PieceUse => piece(PieceSite::Use)?,
            PieceDef => piece(PieceSite::Def)?,
            DecisionHook::Reload => What::Reload { gr: v.addr(0)?, num: v.num(1)?, tup: v.maybe_addr(2)? },
            DecisionHook::FreeList => {
                let ids: Vec<i64> = (1..v.len()).map_while(|i| v.opt(i)?.int()).collect();
                What::FreeList { gr: Addr(0), next: v.num(0)?, full: ids.len() < v.len() - 1, ids }
            }
            DecisionHook::InsertRecord => {
                let gr = v.maybe_addr(0)?;
                if let Some(w) = self.f.inserts.last_mut().and_then(|i| i.web.as_mut()).filter(|w| Some(w.gr) == gr) {
                    let kind = v.maybe(11)?;
                    w.rec = Some(self::InsertRecord { rec: record(v, 1)?, prio: v.snum(6)?, def_ord: v.num(7)?, lastop: v.maybe(8)?, name: name_at(v, 9)?,
                                                      kind: kind.map(|k| SymKind::of(Some(k))) });
                }
                return Ok(());
            }
            DecisionHook::PopRecord => {
                let gr = v.maybe_addr(0)?;
                if let Some(r) = self.f.rows.last_mut().filter(|r| Some(r.gr) == gr) {
                    r.rec = Some(self::PopRecord { rec: record(v, 1)?, avail_empty: v.maybe(6)? == Some(0), lastop: v.maybe(7)?, dope: v.maybe(8)?,
                                                   dst10: v.maybe(9)?, speed: v.maybe(10)? });
                }
                return Ok(());
            }
        };
        self.decide(what);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals() {
        assert_eq!(string_literal("??_C@_03FIKCJHKP@abc?$AA@").as_deref(), Some("\"abc\""));
        assert_eq!(string_literal("??_C@_0BA@FIKCJHKP@a?5b?$AA@"), None);
        assert_eq!(string_literal("_ga"), None);
    }

    #[test]
    fn a_short_event_is_an_error_with_its_line() {
        let l = crate::regs_hooks::of(&c2core::Build { name: "14.00".into(), table: None }).unwrap().1;
        let log = "# c2trace base 0 hooks 58\nE 1 0 0 0 0 0 0 0 0 0 0 0 | \"_f\" 1 IL\nE 1 0 2 0 0 0 0 0 0 0 0 0 | 10\n";
        let e = parse(log, "", &l, false).unwrap_err();
        assert_eq!(e.line, 3);
    }
}
