//! c2force's decision points (docs/c2/c2force.md): where c2trace.dll takes over a choice of c2's, per build. The build
//! tables' key `force`; 14.00's are force1400.json. One type per kind of point.
//!
//! A `Loc` is where the DLL finds a value at the point: a register, a stack word, a global, or a word off ebp.
use crate::builds::Hex;
use serde::Deserialize;
use std::fmt;

/// `ecx`, `s8` (the 8th word at esp), `ebp-4`, `ebp+8`, `&ebp-44` (its address), `g51255af4` (a global), `-` (nowhere).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Loc(String);

const REGS: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

impl Loc {
    pub fn nowhere() -> Loc {
        Loc("-".into())
    }

    fn valid(s: &str) -> bool {
        let hex = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit());
        let t = s.strip_prefix('&').unwrap_or(s);
        s == "-"
            || REGS.iter().any(|r| t.strip_prefix(r).is_some_and(|o| o.is_empty() || o.strip_prefix(['+', '-']).is_some_and(hex)))
            || t.strip_prefix(['s', 'g']).is_some_and(hex)
    }
}

impl fmt::Display for Loc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Loc {
    type Error = String;
    fn try_from(s: String) -> Result<Loc, String> {
        if Loc::valid(&s) { Ok(Loc(s)) } else { Err(format!("{:?} is not a register, a stack word or a global", s)) }
    }
}

impl<'de> Deserialize<'de> for Loc {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Loc, D::Error> {
        Loc::try_from(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

pub fn words<T: fmt::Display>(v: &[T]) -> String {
    v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")
}

/// The points of one build; None: not ported to it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Force {
    pub reg: Option<RegPoint>,
    pub slot: Option<SlotPoint>,
    pub sched: Option<SchedPoint>,
    pub scratch: Option<ScratchPoint>,
    pub fpreg: Option<FpregPoint>,
    pub spill: Option<SpillPoint>,
    pub swap: Option<SwapPoint>,
    pub recalc7: Option<Recalc7Point>,
    pub recalcload: Option<RecalcLoadPoint>,
    pub riscify: Option<RiscifyPoint>,
    pub dest: Option<DestPoint>,
    pub flow: Option<FlowPoints>,
    pub speed: Option<(Hex, Hex, Loc)>,
    pub speed_ncolor: Option<SpeedNcolor>,
    pub shrinkwrap: Option<Shrinkwrap>,
    pub counts: Option<Counts>,
    pub frame: Option<FramePoints>,
    /// `pad+untrained`: MdmComputeReferenceWeights and the TLS word of the profile mode
    pub frame_weights: Option<Vec<Hex>>,
    pub layout: Option<LayoutPoint>,
    /// TupCCExclude, for `B^` in a layout line
    pub layout_ccexclude: Option<Hex>,
    pub inline: Option<InlinePoints>,
    pub order: Option<OrderPoint>,
    pub conv: Option<ConvPoints>,
    /// x86: MdmAlignCall's entry and what the DLL calls and reads there
    pub conv_align: Option<Vec<Hex>>,
    /// x86: RdrEntry, RdrFunction, and what the DLL reads there
    pub conv_params: Option<Vec<Hex>>,
    /// _InvokeCompilerPassW's entry, in a build proven for several files in one process
    pub invoke: Option<Hex>,
    /// (address, value) pairs written over c2's code: one code-generation thread
    pub onethread: Option<Vec<Hex>>,
}

/// Where the register pick is final: after ChoosePhysReg's loop and before the web's colour is written (x86 Color), or
/// where NColor has chosen a region's register (17.00 on).
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum RegPoint {
    Ncol(NcolPoint),
    Color(ColorPoint),
}

impl RegPoint {
    pub fn at(&self) -> Hex {
        match self {
            RegPoint::Ncol(p) => p.at,
            RegPoint::Color(p) => p.at,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ColorPoint {
    pub at: Hex,
    /// the web being coloured
    pub gr: Loc,
    /// every place that holds the pick (all are written; the first is read)
    pub best: Vec<Loc>,
    /// _regAvail[9]
    pub regavail: Option<Hex>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NcolKind {
    Ncol,
}

#[derive(Clone, Debug, Deserialize)]
pub struct NcolPoint {
    pub kind: NcolKind,
    pub at: Hex,
    pub locs: Vec<Loc>,
    pub ffo: Hex,
    pub covered: Hex,
    pub regattrib: Hex,
    pub phys: Hex,
    pub init: Hex,
    pub best: Option<Hex>,
    pub nranges: Option<Loc>,
    /// unspill / recalc: the stack word of the region's benefit
    pub benefit: Option<Hex>,
    /// .. and what its cost reads
    #[serde(default)]
    pub bendef: Vec<String>,
}

/// ColorStackElements' exit, after the listing's offsets are fixed.
#[derive(Clone, Debug, Deserialize)]
pub struct SlotPoint {
    pub at: Hex,
    /// 12.00: a second exit, for a frame off ebp
    pub at2: Option<Hex>,
    /// after the colours are sorted, before their offsets are given
    pub colour: Option<Hex>,
    /// where colorElemental has its element
    pub elem: Option<ElemPoint>,
    #[serde(flatten)]
    pub model: SlotModel,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum SlotModel {
    StackPack(StackPack),
    Tables(SlotTables),
}

#[derive(Clone, Debug, Deserialize)]
pub struct ElemPoint {
    pub at: Hex,
    pub sym: Loc,
    pub ret: Loc,
    pub npar: Loc,
    pub this: Option<Loc>,
}

/// c2's packer in globals (to 15.00).
#[derive(Clone, Debug, Deserialize)]
pub struct SlotTables {
    nelem: Hex,
    num2sym: Hex,
    lod: Hex,
    colours: Hex,
    ncolours: Hex,
    func: Hex,
    cap: Hex,
    flags: Hex,
    alloca: Hex,
    nohome: Hex,
    cookie: Hex,
    gscopy: Hex,
    overlays: Hex,
    pub nparams: Option<Hex>,
    pub step: Option<Loc>,
    /// the colour record's size, where it is not 14.00's, and its /GS byte
    pub csize: Option<Hex>,
    pub cgs: Option<GsByte>,
}

impl fmt::Display for SlotTables {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let SlotTables { nelem, num2sym, lod, colours, ncolours, func, cap, flags, alloca, nohome, cookie, gscopy, overlays, .. } = self;
        f.write_str(&words(&[nelem, num2sym, lod, colours, ncolours, func, cap, flags, alloca, nohome, cookie, gscopy, overlays]))
    }
}

/// The offset of a colour's /GS byte; -1: it has none (`-` in the table).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(try_from = "String")]
pub struct GsByte(pub i32);

impl TryFrom<String> for GsByte {
    type Error = String;
    fn try_from(s: String) -> Result<GsByte, String> {
        if s == "-" { Ok(GsByte(-1)) } else { s.parse::<Hex>().map(|h| GsByte(h.0 as i32)) }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StackPackKind {
    StackPack,
}

/// c2's packer as a C++ object (17.00 on): `this` where the point has it, offsets into the thread's data (t..), MOD,
/// FUNC, StackPack and the symbols.
#[derive(Clone, Debug, Deserialize)]
pub struct StackPack {
    pub kind: StackPackKind,
    this: Loc,
    tfunc: Hex,
    tovl: Hex,
    tnohome: Hex,
    tmod: Hex,
    modgs: Hex,
    cap: Hex,
    cookie: Hex,
    flags: Hex,
    gscopy: Hex,
    shadow: Hex,
    nelem: Hex,
    lod: Hex,
    colours: Hex,
    ncolours: Hex,
    nparams: Hex,
    num2sym: Hex,
    sssr: Hex,
    skind: Hex,
    stnum: Hex,
    stoff: Hex,
    ssize: Hex,
    sacode: Hex,
    sfl6: Hex,
    nnext: Hex,
    /// StackPack at the colour point
    pub cthis: Option<Loc>,
    pub step: Option<Loc>,
    /// x86: 14.00's frame rules on this object
    pub x86: Option<Vec<String>>,
}

impl fmt::Display for StackPack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self;
        let rest = [
            s.tfunc, s.tovl, s.tnohome, s.tmod, s.modgs, s.cap, s.cookie, s.flags, s.gscopy, s.shadow, s.nelem, s.lod, s.colours, s.ncolours,
            s.nparams, s.num2sym, s.sssr, s.skind, s.stnum, s.stoff, s.ssize, s.sacode, s.sfl6, s.nnext,
        ];
        write!(f, "{} {}", s.this, words(&rest))
    }
}

/// `pick`: SchSelectInstrs once its node passed the unit, busy and time tests; `region`: SchSchedGraph once the region's
/// entry and exit nodes are stored; the globals, and a DAG node's offsets of its lexical index, unit and flags.
#[derive(Clone, Debug, Deserialize)]
pub struct SchedPoint {
    pub pick: Hex,
    pub region: Hex,
    ready: Hex,
    entry: Hex,
    exit: Hex,
    lex: Hex,
    unit: Hex,
    fl: Hex,
    #[serde(flatten)]
    pub x87: Option<SchedX87>,
}

impl fmt::Display for SchedPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&words(&[self.ready, self.entry, self.exit, self.lex, self.unit, self.fl]))
    }
}

/// x87 picks: SchmdBadForFPSch and how it is called (1: 13.10's ecx / edx / eax / push; 0: edi = node; 2: 12.00's), _Speed,
/// the last-issued global it is passed (0: none), where SchSelectInstrs holds the unit, the busy table and
/// max(busy[unit], 0) (`-`: no second copy).
#[derive(Clone, Debug, Deserialize)]
pub struct SchedX87 {
    bad: Hex,
    badkind: Hex,
    speed: Hex,
    last: Hex,
    unitloc: Loc,
    busy: Hex,
    busyloc: Loc,
    busyloc2: Loc,
}

impl fmt::Display for SchedX87 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self;
        write!(f, "{} {} {} {} {} {} {} {}", s.bad, s.badkind, s.speed, s.last, s.unitloc, s.busy, s.busyloc, s.busyloc2)
    }
}

/// RegAssign's preference test: where the temporary's symbol and the operand leaf are, and the globals of the pick.
#[derive(Clone, Debug, Deserialize)]
pub struct ScratchPoint {
    pub at: Hex,
    tmp: Loc,
    leaf: Loc,
    regmap: Hex,
    regavail: Hex,
    conflicts: Hex,
    regsym: Hex,
    next: Hex,
    list: Hex,
}

impl fmt::Display for ScratchPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.tmp, self.leaf, words(&[self.regmap, self.regavail, self.conflicts, self.regsym, self.next, self.list]))
    }
}

/// 13.10: FPAddToPriorityList's insertion of one web. 14.00 and 15.00 colour x87 values in Color (class 1), so the
/// point is the spill point and `cls` says where the class is (less `clsbase`, in words, when that is not 0).
#[derive(Clone, Debug, Deserialize)]
pub struct FpregPoint {
    pub at: Hex,
    pub web: Loc,
    pub cls: Option<Loc>,
    pub clsbase: Option<Hex>,
}

/// SpillObvious' look at one web, after Spillcosts gave its benefit and before the reference count is tested.
#[derive(Clone, Debug, Deserialize)]
pub struct SpillPoint {
    pub at: Hex,
    pub web: Loc,
}

/// OptLeftWeightTree once the sorted operand list is stored; `pre`: the sort path's own instruction, where the unsorted
/// path joins at `at`.
#[derive(Clone, Debug, Deserialize)]
pub struct SwapPoint {
    pub at: Hex,
    pub tup: Loc,
    pub pre: Option<Hex>,
    pub fpcls: Option<Hex>,
}

/// 17.00 x86: the region's second fold test (size).
#[derive(Clone, Debug, Deserialize)]
pub struct Recalc7Point {
    pub at: Hex,
    pub locs: Vec<Loc>,
}

/// 17.00 x86: NColLoadCanBeRecalcd, its helpers and the thread's data they read.
#[derive(Clone, Debug, Deserialize)]
pub struct RecalcLoadPoint {
    pub at: Hex,
    md: Hex,
    get: Hex,
    spill: Hex,
    has: Hex,
    tups: Hex,
    webs: Hex,
    func: Hex,
    rng: Hex,
}

impl fmt::Display for RecalcLoadPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&words(&[self.md, self.get, self.spill, self.has, self.tups, self.webs, self.func, self.rng]))
    }
}

/// 13.10: Riscify's GetReg, its cursor, register list and count.
#[derive(Clone, Debug, Deserialize)]
pub struct RiscifyPoint {
    pub getreg: Hex,
    pub cursor: Hex,
    pub list: Hex,
    pub count: Hex,
}

/// LoLegalizeTuple's action word.
#[derive(Clone, Debug, Deserialize)]
pub struct DestPoint {
    pub at: Hex,
    pub tup: Loc,
    pub act: Loc,
    pub dope: Hex,
}

/// A flow point: its address, N of the `ret N` that skips a function entry (-1: not one), three locations.
pub type FlowAt = (Hex, i32, Loc, Loc, Loc);

/// Cross-block placement (docs/c2/c2force.md "Flow"): FgDoCommonTailMerge's entry (the two jumps), the walk's end (the
/// match count), the size rule, FgCodeMotion's copy test, the entries of FgCanMoveCode, FgTryHeadMerge,
/// FgDoCommonHeadMerge, FgTryTailMerge, FgCrossJumpRemove, GoptFindCopyValue (0: the leaf is not propagated), GoptCantCse
/// (1: the recomputation stays), and 17.00's own.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct FlowPoints {
    tail: Option<FlowAt>,
    walk: Option<FlowAt>,
    size: Option<FlowAt>,
    copy: Option<FlowAt>,
    #[serde(rename = "move")]
    can_move: Option<FlowAt>,
    jcchead: Option<FlowAt>,
    dohead: Option<FlowAt>,
    ftail: Option<FlowAt>,
    cross: Option<FlowAt>,
    cv: Option<FlowAt>,
    cantcse: Option<FlowAt>,
    copylim: Option<FlowAt>,
    cseat: Option<FlowAt>,
    pull: Option<FlowAt>,
    noret: Option<FlowAt>,
}

impl FlowPoints {
    /// (the point's number in c2trace.dll, its name in the table, the point).
    pub fn all(&self) -> impl Iterator<Item = (u32, &'static str, &FlowAt)> {
        let s = self;
        [
            ("tail", &s.tail), ("walk", &s.walk), ("size", &s.size), ("copy", &s.copy), ("move", &s.can_move), ("jcchead", &s.jcchead),
            ("dohead", &s.dohead), ("ftail", &s.ftail), ("cross", &s.cross), ("cv", &s.cv), ("cantcse", &s.cantcse), ("copylim", &s.copylim),
            ("cseat", &s.cseat), ("pull", &s.pull), ("noret", &s.noret),
        ]
        .into_iter()
        .zip(1..)
        .filter_map(|((name, p), n)| p.as_ref().map(|p| (n, name, p)))
    }
}

/// Size or speed for NColor alone: the points around it, the flag's offset in the thread's data.
#[derive(Clone, Debug, Deserialize)]
pub struct SpeedNcolor {
    pub points: Vec<Hex>,
    pub flag: Hex,
}

/// cl 17.00 x86's shrink-wrapping: the prolog, the gate and the save locations; what its checks read.
#[derive(Clone, Debug, Deserialize)]
pub struct Shrinkwrap {
    pub prolog: Hex,
    pub gate: Hex,
    pub locs: Hex,
    pub tls: Vec<Hex>,
    pub glob: Vec<Hex>,
    /// offsets of its lists from ebp
    pub lists: Vec<Hex>,
}

/// Profile counts (cl 17.00): the points, c2's functions, globals and thread data.
#[derive(Clone, Debug, Deserialize)]
pub struct Counts {
    pub points: Vec<CountsAt>,
    #[serde(rename = "fn")]
    pub functions: Vec<Hex>,
    pub glob: Vec<Hex>,
    pub tls: Vec<Hex>,
    pub machine: Option<Hex>,
    pub zero: Vec<Hex>,
    /// the inlined helpers' and switches' offsets
    pub rec: Option<Hex>,
    #[serde(default)]
    pub inl: Vec<Hex>,
}

/// [address, the point's number, FUNC's location(, N of the `ret N` that skips a function entry)].
#[derive(Clone, Debug, Deserialize)]
#[serde(from = "CountsRow")]
pub struct CountsAt {
    pub at: Hex,
    pub point: u32,
    pub func: Loc,
    pub ret: i32,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CountsRow {
    Skippable(Hex, u32, Loc, i32),
    Plain(Hex, u32, Loc),
}

impl From<CountsRow> for CountsAt {
    fn from(r: CountsRow) -> CountsAt {
        match r {
            CountsRow::Skippable(at, point, func, ret) => CountsAt { at, point, func, ret },
            CountsRow::Plain(at, point, func) => CountsAt { at, point, func, ret: -1 },
        }
    }
}

/// Frame alignment.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum FramePoints {
    Pad(FramePad),
    /// cl 17.00 x86: [entry, after MdmCanDoubleAlign, the hint bit, 4 words of the thread's data, a global(, for `pad`:
    /// Lower's, StkSetStackAlignment's and MdmInsertEntryExit's points, MdmFixFrameAlignment, its call-graph test, the
    /// thread's word "8-byte data")]
    V17(Vec<Hex>),
}

/// 14.00 and 15.00: points 3 to 7 [address, the FUNC's register (point 7: the symbol's)]: Lower after its node test,
/// StkSetStackAlignment after it stored 4, MdmInsertEntryExit at its run-time-aligned test, MdmFixFrameAlignment at its
/// node test, MdmDetermineDoubleAlignAndFpo where it reads the node before the weighing.
#[derive(Clone, Debug, Deserialize)]
pub struct FramePad {
    pub points: Vec<(Hex, Loc)>,
    /// MdmFixFrameAlignment
    pub fix: Hex,
    pub conv: Convention,
    /// "8-byte data"
    pub data: Loc,
    /// FUNC's stack alignment, frame size, run-time-aligned byte and bit, flags word and has-a-call bit; the symbol's
    /// node; the node's flags, padded bit, relies bit
    pub layout: Vec<Hex>,
    /// where point 7 finds the FUNC
    pub func7: Loc,
    /// what the weighing after point 7 reads: three score slots | the speed word | a global
    pub dda: String,
    pub onoff: Option<FrameOnOff>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
pub enum Convention {
    #[serde(rename = "s")]
    Stdcall,
}

impl fmt::Display for Convention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Convention::Stdcall => f.write_str("s"),
        }
    }
}

/// Frame `on` / `off`: MdmDetermineDoubleAlignAndFpo's entry (point 8), the join after MdmInsertEntryExit's
/// MdmFixFrameAlignment call (9), its test of the node's hint before it takes the alignment away from a function
/// without locals (10); the FUNC's second flags word and its aligned bit, the over-aligned-locals bit, the /Oy global,
/// and the three gates the routine tests before it weighs.
#[derive(Clone, Debug, Deserialize)]
pub struct FrameOnOff {
    pub entry: Hex,
    pub join: (Hex, Loc),
    pub undo: (Hex, Loc, Loc),
    pub aflags: Hex,
    pub abit: Hex,
    pub lalign: Hex,
    pub oy: Hex,
    pub gates: Vec<Gate>,
}

/// A global that must be set (`!`: must be 0).
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Gate {
    va: Hex,
    zero: bool,
}

impl TryFrom<String> for Gate {
    type Error = String;
    fn try_from(s: String) -> Result<Gate, String> {
        Ok(Gate { va: s.trim_start_matches('!').parse()?, zero: s.starts_with('!') })
    }
}

impl fmt::Display for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", if self.zero { "!" } else { "" }, self.va)
    }
}

/// Block layout (cl 17.00): [address, FUNC's location, the pragma, thread data, c2's functions..].
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct LayoutPoint {
    pub at: Hex,
    pub func: Loc,
    pub rest: Vec<Hex>,
}

impl TryFrom<Vec<String>> for LayoutPoint {
    type Error = String;
    fn try_from(v: Vec<String>) -> Result<LayoutPoint, String> {
        let [at, func, rest @ ..] = &v[..] else { return Err("layout: an address and a location".into()) };
        Ok(LayoutPoint { at: at.parse()?, func: Loc::try_from(func.clone())?, rest: rest.iter().map(|x| x.parse()).collect::<Result<_, _>>()? })
    }
}

/// Inline decisions: the entries of Inline, ShouldInlineCallTuple, InlCallGraphDecision and ConsiderCandidate; where SICT
/// has the CANDIDATES; the callee symbol's call-graph node and flags offsets. 17.00: SICT's own layout (the call
/// tuple's callee leaf, its kind, the symbol; the other leaf's chain; the depth's and limit's stack words), and a probe
/// after its depth tests where `nodeloc` holds the node it goes on with.
#[derive(Clone, Debug, Deserialize)]
pub struct InlinePoints {
    pub top: Option<Hex>,
    pub sict: Option<Hex>,
    pub icgd: Option<Hex>,
    pub cc: Option<Hex>,
    pub nodeat: Option<Hex>,
    pub cand: Option<Loc>,
    pub node: Option<Hex>,
    pub nfl: Option<Hex>,
    pub layout: Option<Vec<Hex>>,
    pub nodeloc: Option<Loc>,
}

/// 17.00: NColor's candidate array and the count of its non-integer ones.
#[derive(Clone, Debug, Deserialize)]
pub struct OrderPoint {
    pub at: Hex,
    pub array: Loc,
    pub nfp: Hex,
}

/// Callee conventions under /LTCG.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum ConvPoints {
    /// 14.00: MscRemoveDeadArguments' entry, where the callee records are written, and EncProcessSymbols' entry, where
    /// they are put back (it reads them, and +0xb4 is not a register map to it)
    Records { entry: Hex, end: Hex },
    /// 17.00: MscRemoveDeadArguments' entry, four values it reads(, x86: EncProcessSymbols)
    V17(Vec<Hex>),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locations() {
        for s in ["ecx", "s8", "s3c", "ebp-4", "&ebp-44", "g51255af4", "-"] {
            assert_eq!(Loc::try_from(s.to_string()).unwrap().to_string(), s);
        }
        for s in ["", "rax", "s", "ebp-", "10", "g"] {
            assert!(Loc::try_from(s.to_string()).is_err(), "{}", s);
        }
    }
}
