//! A c2force directive (docs/c2/c2force.md): one choice of c2's, forced. One variant per kind of line, one parser
//! (`str::parse`) and one writer (`Display`): a line read and written again is the same line, its blanks collapsed, its
//! numbers in decimal and its source lines as `L<n>`.
//!
//! ```text
//! let d: Directive = "reg ?f@@YAHH@Z i#2 esi".parse()?;
//! let d = Directive::from_force("order:0:3<5", "?f@@YAHH@Z")?;      // the command line's --force KIND:ARGS
//! let l = read(&text)?;                                             // a whole file, comments left out
//! ```

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

/// c2trace.dll's limits on a name: FUNC (and an inline line's CALLEE), any other word.
pub const FUNC_MAX: usize = 4096;
pub const VAR_MAX: usize = 255;
/// ... and on an inline line's path: characters, segments.
pub const INPATH_MAX: usize = 16383;
pub const INPATH_SEGMENTS: usize = 32;
/// `dest FUNC 99999 1` forces nothing: c2 then lists the function's candidates.
pub const DEST_LIST: u32 = 99999;

/// A line that is no directive: the line, what is wrong with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadLine {
    pub line: String,
    pub why: String,
}

impl Display for BadLine {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "'{}': {}", self.line, self.why)
    }
}
impl std::error::Error for BadLine {}

type R<T> = Result<T, String>;

// ---------------------------------------------------------------------------------------------- registers

/// A general register, whatever part of it is meant (c2's and the x86 encoding's order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Gpr {
    Ax, Cx, Dx, Bx, Sp, Bp, Si, Di, R8, R9, R10, R11, R12, R13, R14, R15,
}

impl Gpr {
    pub const ALL: [Gpr; 16] = [
        Gpr::Ax, Gpr::Cx, Gpr::Dx, Gpr::Bx, Gpr::Sp, Gpr::Bp, Gpr::Si, Gpr::Di, Gpr::R8, Gpr::R9, Gpr::R10, Gpr::R11, Gpr::R12, Gpr::R13, Gpr::R14, Gpr::R15,
    ];
    fn stem(self) -> &'static str {
        ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"][self as usize]
    }
    fn numbered(self) -> bool {
        self as usize >= 8
    }
}

/// The part of a general register a name means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Part {
    /// al, sil, r8b
    Low,
    /// ah
    High,
    Word,
    Dword,
    Qword,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reg {
    Gpr(Gpr, Part),
    Xmm(u8),
    Mm(u8),
}

impl Reg {
    pub const EAX: Reg = Reg::Gpr(Gpr::Ax, Part::Dword);
    pub const ECX: Reg = Reg::Gpr(Gpr::Cx, Part::Dword);
    pub const EDX: Reg = Reg::Gpr(Gpr::Dx, Part::Dword);
    pub const EBX: Reg = Reg::Gpr(Gpr::Bx, Part::Dword);
    pub const EBP: Reg = Reg::Gpr(Gpr::Bp, Part::Dword);
    pub const ESP: Reg = Reg::Gpr(Gpr::Sp, Part::Dword);
    pub const ESI: Reg = Reg::Gpr(Gpr::Si, Part::Dword);
    pub const EDI: Reg = Reg::Gpr(Gpr::Di, Part::Dword);
    /// al, ax -> eax; the others as they are (32-bit code)
    pub fn wide32(self) -> Reg {
        match self {
            Reg::Gpr(g, _) => Reg::Gpr(g, Part::Dword),
            r => r,
        }
    }
    /// eax, al -> rax (64-bit code)
    pub fn wide64(self) -> Reg {
        match self {
            Reg::Gpr(g, _) => Reg::Gpr(g, Part::Qword),
            r => r,
        }
    }
    /// eax .. edi
    pub fn is_gpr32(self) -> bool {
        matches!(self, Reg::Gpr(g, Part::Dword) if !g.numbered())
    }
    /// the registers of RegAssign's rotation
    pub fn is_scratch32(self) -> bool {
        [Reg::EAX, Reg::ECX, Reg::EDX].contains(&self)
    }
}

impl Display for Reg {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match *self {
            Reg::Xmm(n) => write!(f, "xmm{}", n),
            Reg::Mm(n) => write!(f, "mm{}", n),
            Reg::Gpr(g, p) if g.numbered() => write!(f, "{}{}", g.stem(), match p { Part::Low | Part::High => "b", Part::Word => "w", Part::Dword => "d", Part::Qword => "" }),
            Reg::Gpr(g, p) => {
                let s = g.stem();
                match p {
                    Part::Qword => write!(f, "r{}", s),
                    Part::Dword => write!(f, "e{}", s),
                    Part::Word => f.write_str(s),
                    Part::High => write!(f, "{}h", &s[..1]),
                    Part::Low if s.ends_with('x') => write!(f, "{}l", &s[..1]),
                    Part::Low => write!(f, "{}l", s),
                }
            }
        }
    }
}

impl FromStr for Reg {
    type Err = String;
    fn from_str(s: &str) -> R<Reg> {
        let bad = || format!("{}: no register", s);
        if let Some((k, max)) = s.strip_prefix("xmm").map(|k| (k, 16)).or_else(|| s.strip_prefix("mm").map(|k| (k, 8))) {
            let n: u8 = num(k).map_err(|_| bad())?;
            return if n >= max { Err(bad()) } else if max == 16 { Ok(Reg::Xmm(n)) } else { Ok(Reg::Mm(n)) };
        }
        for g in Gpr::ALL {
            for p in [Part::Dword, Part::Qword, Part::Low, Part::High, Part::Word] {
                if p == Part::High && !["ax", "bx", "cx", "dx"].contains(&g.stem()) {
                    continue;
                }
                let r = Reg::Gpr(g, p);
                if r.to_string() == s {
                    return Ok(r);
                }
            }
        }
        Err(bad())
    }
}

// ---------------------------------------------------------------------------------------------- the words of a line

/// VAR or VAR#k: every web (x64: region) of that name, or the k-th.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Web {
    pub name: String,
    pub nth: Option<u32>,
}

impl Web {
    pub fn all(name: &str) -> Web {
        Web { name: name.into(), nth: None }
    }
    pub fn nth(name: &str, k: u32) -> Web {
        Web { name: name.into(), nth: Some(k) }
    }
}

impl Display for Web {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.write_str(&self.name)?;
        self.nth.map_or(Ok(()), |k| write!(f, "#{}", k))
    }
}

impl FromStr for Web {
    type Err = String;
    fn from_str(s: &str) -> R<Web> {
        let (name, nth) = numbered(s)?;
        if name.is_empty() { Err(format!("{}: no name", s)) } else { Ok(Web { name: name.into(), nth }) }
    }
}

/// A frame element by its listing name (`_it$62639`, `$T7`, `tv45`), as the k-th element of a stem by scope number
/// (`_it#2`: it survives a renumbering; the driver writes the present name for the DLL) or by its number (`@12`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Elem(pub String);

impl Elem {
    /// `_it$62639`, `_it$`, `_it`, `it` -> `it`; None for `$T123`, `tv45`, `@7`
    pub fn stem(&self) -> Option<&str> {
        crate::stem(&self.0)
    }
    /// `_it#2` -> (`_it`, 2)
    pub fn sharp(&self) -> Option<(&str, u32)> {
        let (a, k) = self.0.split_once('#')?;
        if a.is_empty() || a.starts_with('@') { None } else { Some((a, num(k).ok()?)) }
    }
}
impl Display for Elem {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl From<&str> for Elem {
    fn from(s: &str) -> Elem {
        Elem(s.into())
    }
}

/// Where a slot line puts its element: a frame offset (x64: in the packed locals) or, on x64, parameter home I.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Place {
    Off(i64),
    Home(u32),
}
impl Display for Place {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Place::Off(n) => write!(f, "{}", n),
            Place::Home(i) => write!(f, "p{}", i),
        }
    }
}
impl FromStr for Place {
    type Err = String;
    fn from_str(s: &str) -> R<Place> {
        match s.strip_prefix('p') {
            Some(k) => num(k).map(Place::Home),
            None => int0(s).map(Place::Off),
        }
    }
}

/// Where a pad line's hole goes: below a frame offset, or (as the DLL reads it) into the colour of an element; -1 none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PadAt {
    Off(i64),
    Elem(i32),
}

/// `tN` or `tN#k`: RegAssign's k-th pick for temp tN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Temp {
    pub key: u32,
    pub nth: Option<u32>,
}
impl Display for Temp {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "t{}", self.key)?;
        self.nth.map_or(Ok(()), |k| write!(f, "#{}", k))
    }
}
impl FromStr for Temp {
    type Err = String;
    fn from_str(s: &str) -> R<Temp> {
        let (t, nth) = numbered(s)?;
        Ok(Temp { key: num(t.strip_prefix('t').ok_or(format!("{}: want tN or tN#k", s))?)?, nth })
    }
}

/// A place in Color's pop order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PrioMode {
    First,
    Last,
    /// c2's own place, logged
    Same,
    Before(Web),
    After(Web),
    Value(i64),
}
impl Display for PrioMode {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            PrioMode::First => f.write_str("first"),
            PrioMode::Last => f.write_str("last"),
            PrioMode::Same => f.write_str("same"),
            PrioMode::Before(w) => write!(f, "before:{}", w),
            PrioMode::After(w) => write!(f, "after:{}", w),
            PrioMode::Value(n) => write!(f, "{}", n),
        }
    }
}
impl FromStr for PrioMode {
    type Err = String;
    fn from_str(s: &str) -> R<PrioMode> {
        Ok(match s {
            "first" => PrioMode::First,
            "last" => PrioMode::Last,
            "same" => PrioMode::Same,
            _ => match s.split_once(':') {
                Some(("before", w)) => PrioMode::Before(w.parse()?),
                Some(("after", w)) => PrioMode::After(w.parse()?),
                _ => PrioMode::Value(num(s)?),
            },
        })
    }
}

/// The cross-block decisions: placement after allocation, and Globopt's copy propagation and cse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowKind {
    TailMerge, CodeMotion, BlockMove, HeadMerge, FTail, CrossJump, CopyProp, Cse,
}
impl FlowKind {
    pub const ALL: [FlowKind; 8] = [
        FlowKind::TailMerge, FlowKind::CodeMotion, FlowKind::BlockMove, FlowKind::HeadMerge, FlowKind::FTail, FlowKind::CrossJump, FlowKind::CopyProp, FlowKind::Cse,
    ];
    pub fn name(self) -> &'static str {
        ["tailmerge", "codemotion", "blockmove", "headmerge", "ftail", "crossjump", "copyprop", "cse"][self as usize]
    }
    pub fn named(s: &str) -> Option<FlowKind> {
        FlowKind::ALL.into_iter().find(|k| k.name() == s)
    }
    /// Why the kind has no `on` line; None: it has one.
    pub fn no_on(self) -> Option<&'static str> {
        match self {
            FlowKind::TailMerge | FlowKind::CodeMotion => None,
            FlowKind::CopyProp | FlowKind::Cse => Some("an `on` would force a value c2 did not find equal; only `off` (c2 finds nothing) is legal"),
            _ => Some("c2 has no size rule there: a site it skipped has code that differs, so `on` is not legal (`c2trace.py merges --pairs` says which test failed)"),
        }
    }
}

/// `L<a>[,L<b>][#k]`: a jump, or a pair, by source line relative to the function, as `c2trace.py merges` prints l<n>.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Site {
    pub a: u32,
    pub b: Option<u32>,
    pub nth: Option<u32>,
}
impl Display for Site {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "L{}", self.a)?;
        if let Some(b) = self.b {
            write!(f, ",L{}", b)?;
        }
        self.nth.map_or(Ok(()), |k| write!(f, "#{}", k))
    }
}
impl FromStr for Site {
    type Err = String;
    fn from_str(s: &str) -> R<Site> {
        let line = |t: &str| num::<u32>(t.strip_prefix('L').unwrap_or(t));
        let (at, nth) = numbered(s)?;
        let (a, b) = match at.split_once(',') {
            Some((a, b)) => (line(a)?, Some(line(b)?)),
            None => (line(at)?, None),
        };
        Ok(Site { a, b, nth })
    }
}

/// `A#i/B#j/CALLEE#k`: a call site by its chain of enclosing inlined callees. A number left out means every site of the
/// name (the last segment) or the first copy.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InlinePath(pub Vec<Web>);
impl InlinePath {
    pub fn callee(&self) -> &str {
        self.0.last().map_or("", |w| &w.name)
    }
}
impl Display for InlinePath {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        for (k, s) in self.0.iter().enumerate() {
            write!(f, "{}{}", if k > 0 { "/" } else { "" }, s)?;
        }
        Ok(())
    }
}
impl FromStr for InlinePath {
    type Err = String;
    fn from_str(s: &str) -> R<InlinePath> {
        let l: Vec<Web> = s.split('/').map(|x| x.parse()).collect::<R<_>>()?;
        if l.iter().any(|w| w.nth == Some(0)) {
            return Err(format!("{}: sites are counted from 1", s));
        }
        if s.len() > INPATH_MAX || l.len() > INPATH_SEGMENTS {
            return Err(format!("a path of {} characters and {} segments: c2trace.dll reads at most {} and {}", s.len(), l.len(), INPATH_MAX, INPATH_SEGMENTS));
        }
        Ok(InlinePath(l))
    }
}

/// What a frame line asks of the 8-byte alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameAlign {
    /// the function aligns itself (`and esp, -8`)
    On,
    Off,
    /// its callers do; it rounds its frame up. `callee`: what a callee relies on (`pad+callee`, `pad-callee`); `untrained`:
    /// the unused slot is below the locals
    Pad { callee: Option<bool>, untrained: bool },
}
impl Display for FrameAlign {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            FrameAlign::On => f.write_str("on"),
            FrameAlign::Off => f.write_str("off"),
            FrameAlign::Pad { callee, untrained } => write!(f, "pad{}{}", match callee { None => "", Some(true) => "+callee", Some(false) => "-callee" }, if *untrained { "+untrained" } else { "" }),
        }
    }
}
impl FromStr for FrameAlign {
    type Err = String;
    fn from_str(s: &str) -> R<FrameAlign> {
        let (pad, untrained) = s.strip_suffix("+untrained").map_or((s, false), |p| (p, true));
        Ok(match (pad, untrained) {
            ("on", false) => FrameAlign::On,
            ("off", false) => FrameAlign::Off,
            ("pad", _) => FrameAlign::Pad { callee: None, untrained },
            ("pad+callee", _) => FrameAlign::Pad { callee: Some(true), untrained },
            ("pad-callee", _) => FrameAlign::Pad { callee: Some(false), untrained },
            _ => return Err(format!("{}: want on, off, pad, pad+callee or pad-callee, each pad also with +untrained", s)),
        })
    }
}

/// Where cl 17.00 x86 saves callee-saved registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Shrink {
    Off,
    /// a check: c2 shrink-wraps, or says why not
    On,
    /// this register at the entry
    Entry(Reg),
}

/// Which reload of a spilled value a recalcload line means.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Reload {
    Web(Web),
    /// the one at this tuple (hexadecimal in the line)
    At(String, u32),
}
impl Display for Reload {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Reload::Web(w) => write!(f, "{}", w),
            Reload::At(v, t) => write!(f, "{}@{:x}", v, t),
        }
    }
}
impl FromStr for Reload {
    type Err = String;
    fn from_str(s: &str) -> R<Reload> {
        match s.rsplit_once('@') {
            Some((v, t)) if !v.is_empty() => u32::from_str_radix(t, 16).map(|t| Reload::At(v.into(), t)).map_err(|_| format!("{}: want VAR@POS, POS a tuple in hex", s)),
            _ => s.parse().map(Reload::Web),
        }
    }
}

/// A block of a layout line's ORDER.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Block {
    Plain(u32),
    /// `B~`: which successor gets the conditional jump, the other way round
    Inverted(u32),
    /// `B^`: its jump and the next block's trade places
    Traded(u32),
    /// `*`: every block not named
    Rest,
}
/// `0,3,1/4,*`: the blocks in their new order; behind the `/` the cold section's.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Order {
    pub hot: Vec<Block>,
    pub cold: Option<Vec<Block>>,
}
impl Display for Order {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let part = |l: &[Block]| {
            let one = |b: &Block| match b {
                Block::Plain(n) => n.to_string(),
                Block::Inverted(n) => format!("{}~", n),
                Block::Traded(n) => format!("{}^", n),
                Block::Rest => "*".into(),
            };
            l.iter().map(one).collect::<Vec<_>>().join(",")
        };
        f.write_str(&part(&self.hot))?;
        self.cold.as_ref().map_or(Ok(()), |c| write!(f, "/{}", part(c)))
    }
}
impl FromStr for Order {
    type Err = String;
    fn from_str(s: &str) -> R<Order> {
        let part = |t: &str| -> R<Vec<Block>> {
            let one = |b: &str| {
                Ok(if b == "*" { Block::Rest } else if let Some(n) = b.strip_suffix('~') { Block::Inverted(num(n)?) } else if let Some(n) = b.strip_suffix('^') { Block::Traded(num(n)?) } else { Block::Plain(num(b)?) })
            };
            t.split(',').filter(|b| !b.is_empty()).map(one).collect()
        };
        let o = match s.split_once('/') {
            Some((h, c)) => Order { hot: part(h)?, cold: Some(part(c)?) },
            None => Order { hot: part(s)?, cold: None },
        };
        if o.hot.iter().chain(o.cold.iter().flatten()).filter(|b| **b == Block::Rest).count() > 1 {
            return Err(format!("{}: `*` twice", s));
        }
        Ok(o)
    }
}

/// A counter's value; `-`: not known.
pub type Count = Option<i64>;
/// One key of a `counts` line (docs/c2/c2force.md "Keys").
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CountKey {
    Entry(i64),
    Total(i64),
    Counter { id: u32, n: i64 },
    /// the k-th probed branch of a line: taken / not taken
    Branch { line: u32, nth: Option<u32>, taken: Count, not: Count },
    Status { id: u32, status: i64 },
    Record { id: u32, sub: u32, kind: i64, status: i64, extra: Option<i64> },
    Values { id: u32, counts: Vec<(i64, i64)> },
    ValueFlags { id: u32, flags: i64 },
    Switch { line: u32, nth: Option<u32>, cases: Vec<(i64, i64)>, default: Option<i64> },
    /// this key for a helper's K-th inlined copy only
    Copy(u32, Box<CountKey>),
    Fill,
}
impl Display for CountKey {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let count = |c: &Count| c.map_or("-".into(), |n| n.to_string());
        let at = |l: &u32, k: &Option<u32>| Site { a: *l, b: None, nth: *k };
        let pairs = |l: &[(i64, i64)]| l.iter().map(|(v, n)| format!("{}:{}", v, n)).collect::<Vec<_>>();
        match self {
            CountKey::Entry(n) => write!(f, "entry={}", n),
            CountKey::Total(n) => write!(f, "total={}", n),
            CountKey::Counter { id, n } => write!(f, "@{}={}", id, n),
            CountKey::Branch { line, nth, taken, not } => write!(f, "{}={}/{}", at(line, nth), count(taken), count(not)),
            CountKey::Status { id, status } => write!(f, "status@{}={}", id, status),
            CountKey::Record { id, sub, kind, status, extra } => {
                write!(f, "bi@{}.{}={}:{}", id, sub, kind, status)?;
                extra.map_or(Ok(()), |x| write!(f, ":{}", x))
            }
            CountKey::Values { id, counts } => write!(f, "v@{}={}", id, pairs(counts).join(",")),
            CountKey::ValueFlags { id, flags } => write!(f, "vflags@{}={}", id, flags),
            CountKey::Switch { line, nth, cases, default } => {
                let mut l = pairs(cases);
                l.extend(default.map(|n| format!("default:{}", n)));
                write!(f, "switch@{}={}", at(line, nth), l.join(","))
            }
            CountKey::Copy(k, key) => write!(f, "c{}{}", k, key),
            CountKey::Fill => f.write_str("fill"),
        }
    }
}
impl FromStr for CountKey {
    type Err = String;
    fn from_str(s: &str) -> R<CountKey> {
        if s == "fill" {
            return Ok(CountKey::Fill);
        }
        if let Some(t) = s.strip_prefix('c').filter(|t| t.starts_with(|c: char| ('1'..='9').contains(&c))) {
            let n = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
            let key: CountKey = t[n..].parse()?;
            if !matches!(key, CountKey::Entry(_) | CountKey::Counter { .. } | CountKey::Status { .. } | CountKey::Branch { .. } | CountKey::Record { .. }) {
                return Err(format!("{}: cK goes before entry, @ID, status@, L or bi@", s));
            }
            return Ok(CountKey::Copy(num(&t[..n])?, Box::new(key)));
        }
        let (k, v) = s.split_once('=').ok_or(format!("{}: want KEY=VALUE or fill", s))?;
        let pairs = |v: &str| -> R<Vec<(i64, i64)>> {
            v.split(',').filter(|x| !x.is_empty()).map(|x| x.split_once(':').ok_or(format!("{}: want VALUE:COUNT", x)).and_then(|(a, b)| Ok((num(a)?, num(b)?)))).collect()
        };
        let line = |t: &str| -> R<(u32, Option<u32>)> {
            let (l, k) = numbered(t)?;
            Ok((num(l.strip_prefix(['L', 'l']).ok_or(format!("{}: want L<line>[#k]", t))?)?, k))
        };
        let count = |t: &str| if t == "-" { Ok(None) } else { num(t).map(Some) };
        Ok(match k {
            "entry" => CountKey::Entry(num(v)?),
            "total" => CountKey::Total(num(v)?),
            _ => match k.split_once('@') {
                Some(("", id)) => CountKey::Counter { id: num(id)?, n: num(v)? },
                Some(("status", id)) => CountKey::Status { id: num(id)?, status: num(v)? },
                Some(("vflags", id)) => CountKey::ValueFlags { id: num(id)?, flags: num(v)? },
                Some(("v", id)) => CountKey::Values { id: num(id)?, counts: pairs(v)? },
                Some(("bi", id)) => {
                    let (id, sub) = id.split_once('.').ok_or(format!("{}: want bi@ID.SUB", s))?;
                    let l: Vec<i64> = v.split(':').map(num).collect::<R<_>>()?;
                    let (kind, status, extra) = match l[..] {
                        [k, st] => (k, st, None),
                        [k, st, x] => (k, st, Some(x)),
                        _ => return Err(format!("{}: want TYPE:STATUS[:EXTRA]", s)),
                    };
                    CountKey::Record { id: num(id)?, sub: num(sub)?, kind, status, extra }
                }
                Some(("switch", at)) => {
                    let (l, nth) = line(at)?;
                    let (d, c): (Vec<&str>, Vec<&str>) = v.split(',').partition(|x| x.starts_with("default:"));
                    let default = d.last().map(|x| num(&x["default:".len()..])).transpose()?;
                    CountKey::Switch { line: l, nth, cases: pairs(&c.join(","))?, default }
                }
                None => {
                    let (l, nth) = line(k)?;
                    let (a, b) = v.split_once('/').ok_or(format!("{}: want TAKEN/NOTTAKEN", s))?;
                    CountKey::Branch { line: l, nth, taken: count(a)?, not: count(b)? }
                }
                _ => return Err(format!("{}: no such key", s)),
            },
        })
    }
}

// ---------------------------------------------------------------------------------------------- one struct per kind

macro_rules! lines {
    ($($(#[$d:meta])* $n:ident { $($f:ident: $t:ty),* })*) => { $($(#[$d])* #[derive(Clone, Debug, PartialEq, Eq, Hash)] pub struct $n { $(pub $f: $t),* })* };
}
lines! {
    /// `reg FUNC VAR[#k] REG`: Color's (x64, 17.00: NColor's) register of a value
    RegLine { func: String, var: Web, reg: Reg }
    /// `slot FUNC VAR OFF`: a frame element's place
    SlotLine { func: String, var: Elem, at: Place }
    /// `sswap FUNC A B`: two elements trade places
    SswapLine { func: String, a: Elem, b: Elem }
    /// `scratch FUNC tN[#k] REG [keep]`: RegAssign's pick; keep: the rotation cursor stays
    ScratchLine { func: String, temp: Temp, reg: Reg, keep: bool }
    /// `spill FUNC VAR[#k]`: in memory
    SpillLine { func: String, var: Web }
    /// `unspill FUNC VAR[#k]`: worth a register
    UnspillLine { func: String, var: Web }
    /// `prio FUNC VAR[#k] MODE`: Color's pop order
    PrioLine { func: String, var: Web, mode: PrioMode }
    /// `riscify FUNC K REG|none`: 13.10 Riscify's K-th GetReg; None: no split
    RiscifyLine { func: String, k: u32, reg: Option<Reg> }
    /// `dest FUNC K 1|2`: the source a two-address instruction overwrites
    DestLine { func: String, k: u32, source: u8 }
    /// `order FUNC R a < b ..` / `hold ..`: a scheduling region's issue order; hold: a later node also waits
    OrderLine { func: String, region: u32, chain: Vec<u32>, hold: bool }
    /// `swap FUNC K`: the K-th operand sort, the other way round
    SwapLine { func: String, k: u32 }
    /// `fpreg FUNC VAR[#k] st|mem`: an x87 value on the stack, or in memory
    FpregLine { func: String, var: Web, stack: bool }
    /// `corder FUNC A < B ..`: the frame colours' address order
    CorderLine { func: String, chain: Vec<Elem> }
    /// `cwidth FUNC VAR N`: a colour N bytes wide
    CwidthLine { func: String, var: Elem, width: u32 }
    /// `csplit FUNC VAR`: a colour of its own
    CsplitLine { func: String, var: Elem }
    /// `cjoin FUNC A B`: one colour
    CjoinLine { func: String, a: Elem, b: Elem }
    /// `pad FUNC OFF N`: a hole (a test, never an equivalent)
    PadLine { func: String, at: PadAt, size: u32 }
    /// `tailmerge FUNC SITE on|off` and the other cross-block kinds
    FlowLine { func: String, kind: FlowKind, site: Site, on: bool }
    /// `inline FUNC PATH yes|no`
    InlineLine { func: String, path: InlinePath, yes: bool }
    /// `frame FUNC align MODE`
    FrameLine { func: String, align: FrameAlign }
    /// `shrinkwrap FUNC off|on` / `shrinkwrap FUNC REG entry`
    ShrinkLine { func: String, saves: Shrink }
    /// `speed FUNC [on|off] [ncolor=on|off]`
    SpeedLine { func: String, on: Option<bool>, ncolor: Option<bool> }
    /// `recalc FUNC VAR[#k] on|off`: a constant rebuilt at each use
    RecalcLine { func: String, var: Web, on: bool }
    /// `recalcload FUNC VAR[#k|@POS] on|off`: a reload rebuilt
    RecalcLoadLine { func: String, var: Reload, on: bool }
    /// `layout FUNC ORDER`: block order
    LayoutLine { func: String, order: Order }
    /// `counts FUNC KEY ..`: profile counts
    CountsLine { func: String, keys: Vec<CountKey> }
    /// `conv CALLEE [pK=REG ..] [flex] [dead=K[,K]] [sse] [align] [params]`: a callee's convention under /LTCG
    ConvLine { callee: String, regs: Vec<(u8, Reg)>, flex: bool, dead: Vec<u8>, sse: bool, align: bool, params: bool }
    /// `flowlog FUNC` and the other lines that force nothing: c2 lists
    ListLine { func: String, what: List }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum List {
    Flow, Inline, Blocks, Counts, CountsMap, Ncol, NcolSteps,
}
impl List {
    pub const ALL: [List; 7] = [List::Flow, List::Inline, List::Blocks, List::Counts, List::CountsMap, List::Ncol, List::NcolSteps];
    pub fn name(self) -> &'static str {
        ["flowlog", "inlinelog", "blocks", "countslog", "countsmap", "ncollog", "ncolsteps"][self as usize]
    }
}

macro_rules! directive {
    ($($v:ident($s:ident)),*) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub enum Directive { $($v($s)),* }
        $(impl From<$s> for Directive { fn from(x: $s) -> Directive { Directive::$v(x) } })*
    };
}
directive!(
    Reg(RegLine), Slot(SlotLine), Sswap(SswapLine), Scratch(ScratchLine), Spill(SpillLine), Unspill(UnspillLine), Prio(PrioLine), Riscify(RiscifyLine), Dest(DestLine),
    Order(OrderLine), Swap(SwapLine), Fpreg(FpregLine), Corder(CorderLine), Cwidth(CwidthLine), Csplit(CsplitLine), Cjoin(CjoinLine), Pad(PadLine), Flow(FlowLine),
    Inline(InlineLine), Frame(FrameLine), Shrinkwrap(ShrinkLine), Speed(SpeedLine), Recalc(RecalcLine), RecalcLoad(RecalcLoadLine), Layout(LayoutLine),
    Counts(CountsLine), Conv(ConvLine), List(ListLine)
);

macro_rules! each {
    ($d:expr, $x:ident => $e:expr, $c:ident => $f:expr) => {
        match $d {
            Directive::Conv($c) => $f,
            Directive::Reg($x) => $e, Directive::Slot($x) => $e, Directive::Sswap($x) => $e, Directive::Scratch($x) => $e, Directive::Spill($x) => $e,
            Directive::Unspill($x) => $e, Directive::Prio($x) => $e, Directive::Riscify($x) => $e, Directive::Dest($x) => $e, Directive::Order($x) => $e,
            Directive::Swap($x) => $e, Directive::Fpreg($x) => $e, Directive::Corder($x) => $e, Directive::Cwidth($x) => $e, Directive::Csplit($x) => $e,
            Directive::Cjoin($x) => $e, Directive::Pad($x) => $e, Directive::Flow($x) => $e, Directive::Inline($x) => $e, Directive::Frame($x) => $e,
            Directive::Shrinkwrap($x) => $e, Directive::Speed($x) => $e, Directive::Recalc($x) => $e, Directive::RecalcLoad($x) => $e, Directive::Layout($x) => $e,
            Directive::Counts($x) => $e, Directive::List($x) => $e,
        }
    };
}

impl Directive {
    /// The line's first word.
    pub fn kind(&self) -> &'static str {
        match self {
            Directive::Reg(_) => "reg",
            Directive::Slot(_) => "slot",
            Directive::Sswap(_) => "sswap",
            Directive::Scratch(_) => "scratch",
            Directive::Spill(_) => "spill",
            Directive::Unspill(_) => "unspill",
            Directive::Prio(_) => "prio",
            Directive::Riscify(_) => "riscify",
            Directive::Dest(_) => "dest",
            Directive::Order(o) => if o.hold { "hold" } else { "order" },
            Directive::Swap(_) => "swap",
            Directive::Fpreg(_) => "fpreg",
            Directive::Corder(_) => "corder",
            Directive::Cwidth(_) => "cwidth",
            Directive::Csplit(_) => "csplit",
            Directive::Cjoin(_) => "cjoin",
            Directive::Pad(_) => "pad",
            Directive::Flow(f) => f.kind.name(),
            Directive::Inline(_) => "inline",
            Directive::Frame(_) => "frame",
            Directive::Shrinkwrap(_) => "shrinkwrap",
            Directive::Speed(_) => "speed",
            Directive::Recalc(_) => "recalc",
            Directive::RecalcLoad(_) => "recalcload",
            Directive::Layout(_) => "layout",
            Directive::Counts(_) => "counts",
            Directive::Conv(_) => "conv",
            Directive::List(l) => l.what.name(),
        }
    }
    /// The function whose compile it changes; a conv line's callee.
    pub fn func(&self) -> &str {
        each!(self, x => &x.func, c => &c.callee)
    }
    pub fn set_func(&mut self, name: &str) {
        each!(self, x => x.func = name.into(), c => c.callee = name.into())
    }
    /// It changes nothing: c2 lists something.
    pub fn is_list(&self) -> bool {
        matches!(self, Directive::List(_)) || matches!(self, Directive::Dest(d) if d.k == DEST_LIST)
    }
    /// The frame elements it names.
    pub fn elems(&mut self) -> Vec<&mut Elem> {
        match self {
            Directive::Slot(x) => vec![&mut x.var],
            Directive::Sswap(x) => vec![&mut x.a, &mut x.b],
            Directive::Cjoin(x) => vec![&mut x.a, &mut x.b],
            Directive::Corder(x) => x.chain.iter_mut().collect(),
            Directive::Cwidth(x) => vec![&mut x.var],
            Directive::Csplit(x) => vec![&mut x.var],
            _ => vec![],
        }
    }

    /// `KIND:ARGS`, the command line's --force, for the function `func`.
    pub fn from_force(text: &str, func: &str) -> Result<Directive, BadLine> {
        force(text, func).map_err(|why| BadLine { line: text.into(), why })
    }

    /// A line whose names are longer than c2trace.dll reads (it would call the line bad).
    pub fn too_long(&self) -> Option<String> {
        if self.func().len() > FUNC_MAX {
            return Some(format!("a name of {} characters: c2trace.dll reads at most {}", self.func().len(), FUNC_MAX));
        }
        if matches!(self, Directive::Inline(_) | Directive::Conv(_) | Directive::Counts(_) | Directive::Layout(_) | Directive::List(_)) {
            return None;
        }
        self.to_string().split_whitespace().skip(2).map(str::len).find(|n| *n > VAR_MAX).map(|n| format!("a VAR of {} characters: c2trace.dll reads at most {}", n, VAR_MAX))
    }
}

fn chain<T: Display>(l: &[T]) -> String {
    l.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" < ")
}
fn on(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

impl Display for Directive {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{} {}", self.kind(), self.func())?;
        match self {
            Directive::Reg(x) => write!(f, " {} {}", x.var, x.reg),
            Directive::Slot(x) => write!(f, " {} {}", x.var, x.at),
            Directive::Sswap(x) => write!(f, " {} {}", x.a, x.b),
            Directive::Scratch(x) => write!(f, " {} {}{}", x.temp, x.reg, if x.keep { " keep" } else { "" }),
            Directive::Spill(x) => write!(f, " {}", x.var),
            Directive::Unspill(x) => write!(f, " {}", x.var),
            Directive::Prio(x) => write!(f, " {} {}", x.var, x.mode),
            Directive::Riscify(x) => write!(f, " {} {}", x.k, x.reg.map_or("none".into(), |r| r.to_string())),
            Directive::Dest(x) => write!(f, " {} {}", x.k, x.source),
            Directive::Order(x) => write!(f, " {} {}", x.region, chain(&x.chain)),
            Directive::Swap(x) => write!(f, " {}", x.k),
            Directive::Fpreg(x) => write!(f, " {} {}", x.var, if x.stack { "st" } else { "mem" }),
            Directive::Corder(x) => write!(f, " {}", chain(&x.chain)),
            Directive::Cwidth(x) => write!(f, " {} {}", x.var, x.width),
            Directive::Csplit(x) => write!(f, " {}", x.var),
            Directive::Cjoin(x) => write!(f, " {} {}", x.a, x.b),
            Directive::Pad(x) => match x.at {
                PadAt::Off(o) => write!(f, " {} {}", o, x.size),
                PadAt::Elem(e) => write!(f, " @{} {}", e, x.size),
            },
            Directive::Flow(x) => write!(f, " {} {}", x.site, on(x.on)),
            Directive::Inline(x) => write!(f, " {} {}", x.path, if x.yes { "yes" } else { "no" }),
            Directive::Frame(x) => write!(f, " align {}", x.align),
            Directive::Shrinkwrap(x) => match x.saves {
                Shrink::Off => f.write_str(" off"),
                Shrink::On => f.write_str(" on"),
                Shrink::Entry(r) => write!(f, " {} entry", r),
            },
            Directive::Speed(x) => {
                x.on.map_or(Ok(()), |b| write!(f, " {}", on(b)))?;
                x.ncolor.map_or(Ok(()), |b| write!(f, " ncolor={}", on(b)))
            }
            Directive::Recalc(x) => write!(f, " {} {}", x.var, on(x.on)),
            Directive::RecalcLoad(x) => write!(f, " {} {}", x.var, on(x.on)),
            Directive::Layout(x) => write!(f, " {}", x.order),
            Directive::Counts(x) => x.keys.iter().try_for_each(|k| write!(f, " {}", k)),
            Directive::Conv(x) => {
                x.regs.iter().try_for_each(|(k, r)| write!(f, " p{}={}", k, r))?;
                if x.flex {
                    f.write_str(" flex")?;
                }
                if !x.dead.is_empty() {
                    write!(f, " dead={}", x.dead.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(","))?;
                }
                [(x.sse, " sse"), (x.align, " align"), (x.params, " params")].iter().filter(|o| o.0).try_for_each(|o| f.write_str(o.1))
            }
            Directive::List(_) => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------------------------- reading

fn num<T: FromStr>(s: &str) -> R<T> {
    if s.starts_with('+') {
        return Err(format!("{}: not a number", s));
    }
    s.parse().map_err(|_| format!("{}: not a number", s))
}

/// Python's int(s, 0): decimal or 0x hexadecimal, with a sign.
fn int0(s: &str) -> R<i64> {
    let (neg, t) = s.strip_prefix('-').map_or((false, s), |t| (true, t));
    let v = match t.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).map_err(|_| format!("{}: not a number", s))?,
        None => num(t)?,
    };
    Ok(if neg { -v } else { v })
}

/// `NAME#k` -> (NAME, k)
fn numbered(s: &str) -> R<(&str, Option<u32>)> {
    match s.split_once('#') {
        None => Ok((s, None)),
        Some((a, k)) => Ok((a, Some(num(k).map_err(|_| format!("{}: want a number after #", s))?))),
    }
}

fn onoff(s: &str) -> R<bool> {
    match s {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{}: want on or off", s)),
    }
}

fn split_chain<T>(s: &str, one: impl Fn(&str) -> R<T>) -> R<Vec<T>> {
    // (an element's name may hold a `<`: the separator is the one between blanks when there is one)
    let l: Vec<&str> = if s.contains(" < ") { s.split(" < ").collect() } else { s.split('<').collect() };
    if l.len() < 2 || l.iter().any(|x| x.trim().is_empty() || x.trim().contains(' ')) {
        return Err(format!("{}: want A < B [< ..]", s));
    }
    l.into_iter().map(|x| one(x.trim())).collect()
}

/// A line without its comment and with single blanks. A line whose first word begins with `#` is a comment; elsewhere a
/// `#` begins one only after a blank (`VAR#2`). None: nothing left.
pub fn text(line: &str) -> Option<String> {
    let t = line.trim_start();
    if t.starts_with('#') {
        return None;
    }
    let words: Vec<&str> = t.split_whitespace().take_while(|w| !w.starts_with('#')).collect();
    if words.is_empty() { None } else { Some(words.join(" ")) }
}

/// Every directive of a file's text, in order.
pub fn read(text_: &str) -> Result<Vec<Directive>, BadLine> {
    text_.lines().filter_map(text).map(|l| l.parse()).collect()
}

const WANT: &[(&str, &str)] = &[
    ("reg", "reg FUNC VAR[#k] REG"),
    ("slot", "slot FUNC VAR OFF|pI"),
    ("sswap", "sswap FUNC A B"),
    ("scratch", "scratch FUNC tN[#k] REG [keep]"),
    ("spill", "spill FUNC VAR[#k]"),
    ("unspill", "unspill FUNC VAR[#k]"),
    ("prio", "prio FUNC VAR[#k] first|last|before:OTHER[#k]|after:OTHER[#k]|N"),
    ("riscify", "riscify FUNC K REG|none"),
    ("dest", "dest FUNC K 1|2"),
    ("order", "order FUNC R L1 < L2 [< ..]"),
    ("hold", "hold FUNC R L1 < L2 [< ..]"),
    ("swap", "swap FUNC K"),
    ("fpreg", "fpreg FUNC VAR[#k] st|mem"),
    ("corder", "corder FUNC VAR < VAR [< ..]"),
    ("cwidth", "cwidth FUNC VAR N"),
    ("csplit", "csplit FUNC VAR"),
    ("cjoin", "cjoin FUNC A B"),
    ("pad", "pad FUNC OFF N"),
    ("tailmerge", "tailmerge FUNC L<a>,L<b>[#k] on|off"),
    ("codemotion", "codemotion FUNC L<a>[#k] on|off"),
    ("blockmove", "blockmove FUNC L<a>[#k] off"),
    ("headmerge", "headmerge FUNC L<a>[,L<b>][#k] off"),
    ("ftail", "ftail FUNC L<a>[#k] off"),
    ("crossjump", "crossjump FUNC L<a>[#k] off"),
    ("copyprop", "copyprop FUNC L<a>[#k] off"),
    ("cse", "cse FUNC L<a>[#k] off"),
    ("inline", "inline FUNC [A#i/..]CALLEE[#k] yes|no"),
    ("frame", "frame FUNC align on|off|pad[+callee|-callee][+untrained]"),
    ("shrinkwrap", "shrinkwrap FUNC off|on` or `shrinkwrap FUNC REG entry"),
    ("speed", "speed FUNC on|off`, `speed FUNC on|off ncolor=on|off` or `speed FUNC ncolor=on|off"),
    ("recalc", "recalc FUNC VAR on|off"),
    ("recalcload", "recalcload FUNC VAR[#k|@POS] on|off"),
    ("layout", "layout FUNC ORDER"),
    ("counts", "counts FUNC KEY .."),
    ("conv", "conv CALLEE [pK=REG ..] [flex] [dead=K[,K]] [sse] [align] [params]"),
];

impl FromStr for Directive {
    type Err = BadLine;
    fn from_str(line: &str) -> Result<Directive, BadLine> {
        let bad = |why: String| BadLine { line: line.trim().into(), why };
        let clean = text(line).ok_or_else(|| bad("no directive".into()))?;
        let w: Vec<&str> = clean.split(' ').collect();
        let (kind, func) = (w[0], w.get(1).copied());
        let want = WANT.iter().find(|x| x.0 == kind).map(|x| x.1);
        let known = want.is_some() || List::ALL.iter().any(|l| l.name() == kind);
        if !known {
            return Err(bad(format!("no kind of directive is named {}", kind)));
        }
        let form = want.map_or(format!("want `{} FUNC`", kind), |t| format!("want `{}`", t));
        let func = func.ok_or_else(|| bad(form.clone()))?;
        parse(kind, func, &w[2..]).map_err(|why| bad(if why.is_empty() { form.clone() } else { format!("{} ({})", form, why) }))
    }
}

/// The words after FUNC. An empty error: their number is wrong.
fn parse(kind: &str, func: &str, w: &[&str]) -> R<Directive> {
    let f = || func.to_string();
    let no = || Err(String::new());
    if let Some(what) = List::ALL.into_iter().find(|l| l.name() == kind) {
        return if w.is_empty() { Ok(ListLine { func: f(), what }.into()) } else { no() };
    }
    if let Some(k) = FlowKind::named(kind) {
        let [site, o] = w else { return no() };
        return flow(k, func, site, o);
    }
    Ok(match (kind, w) {
        ("reg", [v, r]) => RegLine { func: f(), var: v.parse()?, reg: r.parse()? }.into(),
        ("slot", [v, o]) => SlotLine { func: f(), var: (*v).into(), at: o.parse()? }.into(),
        ("sswap", [a, b]) => SswapLine { func: f(), a: (*a).into(), b: (*b).into() }.into(),
        ("scratch", [t, r]) => ScratchLine { func: f(), temp: t.parse()?, reg: gpr32(r)?, keep: false }.into(),
        ("scratch", [t, r, "keep"]) => ScratchLine { func: f(), temp: t.parse()?, reg: gpr32(r)?, keep: true }.into(),
        ("spill", [v]) => SpillLine { func: f(), var: v.parse()? }.into(),
        ("unspill", [v]) => UnspillLine { func: f(), var: v.parse()? }.into(),
        ("prio", [v, m]) => PrioLine { func: f(), var: v.parse()?, mode: m.parse()? }.into(),
        ("riscify", [k, r]) => {
            let (k, reg) = (num(k)?, if *r == "none" { None } else { Some(gpr32(r)?) });
            if k == 0 || reg == Some(Reg::ESP) {
                return Err("K counts from 1; not esp".into());
            }
            RiscifyLine { func: f(), k, reg }.into()
        }
        ("dest", [k, s @ ("1" | "2")]) => DestLine { func: f(), k: num(k)?, source: num(s)? }.into(),
        ("order" | "hold", [r, rest @ ..]) => OrderLine { func: f(), region: num(r)?, chain: split_chain(&rest.join(" "), num)?, hold: kind == "hold" }.into(),
        ("swap", [k]) => SwapLine { func: f(), k: num(k)? }.into(),
        ("fpreg", [v, s @ ("st" | "mem")]) => FpregLine { func: f(), var: v.parse()?, stack: *s == "st" }.into(),
        ("corder", [_, ..]) => CorderLine { func: f(), chain: split_chain(&w.join(" "), |x| Ok(x.into()))? }.into(),
        ("cwidth", [v, n]) => CwidthLine { func: f(), var: (*v).into(), width: num(n)? }.into(),
        ("csplit", [v]) => CsplitLine { func: f(), var: (*v).into() }.into(),
        ("cjoin", [a, b]) => CjoinLine { func: f(), a: (*a).into(), b: (*b).into() }.into(),
        ("pad", [o, n]) => PadLine { func: f(), at: match o.strip_prefix('@') { Some(e) => PadAt::Elem(num(e)?), None => PadAt::Off(int0(o)?) }, size: num(n)? }.into(),
        ("inline", [p, y @ ("yes" | "no")]) => InlineLine { func: f(), path: p.parse()?, yes: *y == "yes" }.into(),
        ("frame", ["align", m]) => FrameLine { func: f(), align: m.parse()? }.into(),
        ("shrinkwrap", [o]) => ShrinkLine { func: f(), saves: if onoff(o)? { Shrink::On } else { Shrink::Off } }.into(),
        ("shrinkwrap", [r, "entry"]) => {
            let r: Reg = r.parse()?;
            if ![Reg::EBX, Reg::ESI, Reg::EDI, Reg::EBP].contains(&r) {
                return Err(format!("{}: want ebx, esi, edi or ebp", r));
            }
            ShrinkLine { func: f(), saves: Shrink::Entry(r) }.into()
        }
        ("speed", [_, ..]) => {
            let (o, rest) = match w[0] { "on" | "off" => (Some(w[0] == "on"), &w[1..]), _ => (None, w) };
            let ncolor = match rest {
                [] => None,
                [n] => Some(onoff(n.strip_prefix("ncolor=").ok_or("")?)?),
                _ => return no(),
            };
            SpeedLine { func: f(), on: o, ncolor }.into()
        }
        ("recalc", [v, o]) => RecalcLine { func: f(), var: v.parse()?, on: onoff(o)? }.into(),
        ("recalcload", [v, o]) => RecalcLoadLine { func: f(), var: v.parse()?, on: onoff(o)? }.into(),
        ("layout", [o]) => LayoutLine { func: f(), order: o.parse()? }.into(),
        ("counts", [_, ..]) => CountsLine { func: f(), keys: w.iter().map(|k| k.parse()).collect::<R<_>>()? }.into(),
        ("conv", [_, ..]) => conv(func, w)?.into(),
        _ => return no(),
    })
}

fn gpr32(s: &str) -> R<Reg> {
    s.parse::<Reg>().ok().filter(|r| r.is_gpr32()).ok_or(format!("{}: want eax .. edi", s))
}

fn flow(kind: FlowKind, func: &str, site: &str, o: &str) -> R<Directive> {
    let (site, on): (Site, bool) = (site.parse()?, onoff(o)?);
    if let (true, Some(why)) = (on, kind.no_on()) {
        return Err(format!("refused: {}", why));
    }
    if kind == FlowKind::TailMerge && site.b.is_none() {
        return Err("a tail merge is a pair of jumps".into());
    }
    Ok(FlowLine { func: func.into(), kind, site, on }.into())
}

fn conv(callee: &str, w: &[&str]) -> R<ConvLine> {
    let mut c = ConvLine { callee: callee.into(), regs: vec![], flex: false, dead: vec![], sse: false, align: false, params: false };
    for x in w {
        match *x {
            "flex" => c.flex = true,
            "sse" => c.sse = true,
            "align" => c.align = true,
            "params" => c.params = true,
            _ => match x.split_once('=') {
                Some(("dead", l)) => {
                    for k in l.split(',') {
                        c.dead.push(num(k).ok().filter(|k| *k <= 30).ok_or(format!("dead {}: c2 can drop arguments 0 to 30", k))?);
                    }
                }
                Some((p, r)) if p.starts_with('p') => c.regs.push((num(&p[1..]).ok().filter(|k| *k < 10).ok_or(format!("{}: want p0 .. p9", p))?, gpr32(r)?)),
                _ => return Err(format!("{}: want pK=REG, flex, dead=K[,K], sse, align or params", x)),
            },
        }
    }
    Ok(c)
}

/// --force KIND:ARGS as the words of a line. `A=B`, `A,B` and a line's blanks mean the same where a kind has two words.
fn force(t: &str, func: &str) -> R<Directive> {
    let (kind, a) = t.split_once(':').unwrap_or((t, ""));
    let two = |s: char| a.rsplit_once(s).filter(|(x, y)| !x.is_empty() && !y.is_empty());
    match kind {
        "dest" if a == "list" => return Ok(DestLine { func: func.into(), k: DEST_LIST, source: 1 }.into()),
        "inlinelog" => return parse(kind, if a.is_empty() { func } else { a }, &[]),
        "inline" => {
            // (a decorated callee has no comma)
            let (at, y) = two('=').ok_or("want inline:[CALLER,]PATH=yes|no")?;
            let (caller, path) = at.split_once(',').unwrap_or((func, at));
            return parse(kind, caller, &[path, y]);
        }
        "conv" => {
            let (callee, how) = a.split_once('=').ok_or("want conv:CALLEE=dead=K[,K..], =sse, =align or =params")?;
            return parse(kind, callee, &how.split_whitespace().collect::<Vec<_>>());
        }
        "scratch" => {
            let (at, r) = two('=').ok_or("want scratch:tN[#k]=REG[:keep]")?;
            return match r.strip_suffix(":keep") {
                Some(r) => parse(kind, func, &[at, r, "keep"]),
                None => parse(kind, func, &[at, r]),
            };
        }
        "speed" => return parse(kind, func, &a.split(',').flat_map(str::split_whitespace).collect::<Vec<_>>()),
        "counts" => return parse(kind, func, &a.split_whitespace().collect::<Vec<_>>()),
        "corder" => return parse(kind, func, &[a]),
        _ => {}
    }
    let args: Vec<&str> = if a.is_empty() {
        vec![]
    } else {
        match kind {
            "reg" | "slot" | "cwidth" | "pad" | "fpreg" | "prio" | "riscify" | "frame" | "recalc" | "recalcload" => two('=').map(|(x, y)| vec![x, y]).ok_or(format!("want {}:A=B", kind))?,
            "shrinkwrap" => two('=').map_or(vec![a], |(x, y)| vec![x, y]),
            "sswap" | "cjoin" => two(',').or_else(|| two('=')).map(|(x, y)| vec![x, y]).ok_or(format!("want {}:A,B", kind))?,
            "dest" => a.split_once(':').map(|(x, y)| vec![x, y]).ok_or("want dest:K:1|2 or dest:list")?,
            "order" | "hold" => a.split_once(':').map(|(x, y)| vec![x, y]).ok_or(format!("want {}:R:L1<L2[<..]", kind))?,
            k if FlowKind::named(k).is_some() => two('=').map(|(x, y)| vec![x, y]).ok_or(format!("want {}:SITE=on|off", k))?,
            _ => vec![a],
        }
    };
    if !WANT.iter().any(|x| x.0 == kind) && !List::ALL.iter().any(|l| l.name() == kind) {
        return Err(format!("no kind of directive is named {}", kind));
    }
    parse(kind, func, &args).map_err(|e| if e.is_empty() { format!("want the words of `{}`", WANT.iter().find(|x| x.0 == kind).map_or(kind, |x| x.1)) } else { e })
}

impl serde::Serialize for Directive {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
impl<'de> serde::Deserialize<'de> for Directive {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Directive, D::Error> {
        <String as serde::Deserialize>::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINES: &[&str] = &[
        "reg ?f@@YAHH@Z i esi", "reg _f k-1#2 ebx", "reg f ptr$1 r8d", "reg f v xmm12", "reg f v r15", "reg f c bl",
        "slot _f _it$62639 -12", "slot f x$ p3", "slot _f _it#2 8", "sswap _f _a$ _b$", "scratch _f t123 eax", "scratch _f t123#2 edi keep",
        "spill _f k0", "unspill _f a#3", "prio _f a#2 before:t44#1", "prio _f a -17", "prio _f a first", "prio _f a same", "riscify _f 3 none", "riscify _f 1 ecx",
        "dest _f 12 2", "order _f 0 12 < 13", "hold _f 4 1 < 2 < 40", "swap _f 311", "fpreg _f t+4#2 st", "fpreg _f x mem",
        "corder _f _a$ < _b$ < $T12", "corder _f _p$std::a<int> < _b$", "cwidth _f _c$ 4", "csplit _f _c$", "cjoin _f _a$ _b$", "pad _f -8 4", "pad _f @-1 4",
        "tailmerge _f L12,L14#2 on", "codemotion _f L3 off", "headmerge _f L3,L5 off", "crossjump _f L7#1 off", "cse _f L7 off", "copyprop _f L2#3 off",
        "inline _f ?g@@YAXXZ#2/_h yes", "inline _f _h no", "frame _f align pad-callee+untrained", "frame _f align on", "frame _f align pad",
        "shrinkwrap _f off", "shrinkwrap _f ebx entry", "speed _f on", "speed _f off ncolor=on", "speed _f ncolor=off", "recalc _f k1357 on", "recalcload _f _d$1@1f1 off",
        "recalcload _f d#2 on", "layout _f 0,1,2,84^,85,*", "layout _f 0,3~,1/4,5", "conv _g p0=eax p1=ecx dead=2,3", "conv _g flex", "conv _g dead=30 sse align params",
        "counts _f entry=1000 fill L3=999/1 L2#2=-/9 total=5 @3=9 status@4=0 bi@2.0=1:2:1 bi@2.1=1:2 v@3=1:9,-4:2 vflags@3=1 switch@L3=4:900,5:50,default:10 c2@5=0 c2L10=5/6",
        "countslog *", "countsmap _f", "blocks _f", "flowlog _f", "inlinelog _f", "ncollog _f", "ncolsteps _f",
    ];

    #[test]
    fn every_line_comes_back() {
        for l in LINES {
            let d: Directive = l.parse().unwrap_or_else(|e| panic!("{}", e));
            assert_eq!(d.to_string(), *l);
            assert_eq!(d.to_string().parse::<Directive>().as_ref(), Ok(&d));
            assert_eq!(*l, format!("{} {}", d.kind(), &l[d.kind().len() + 1..]));
        }
    }

    #[test]
    fn spellings_of_one_line() {
        for (a, b) in [
            ("  slot _f\t_x$  0x10  # why", "slot _f _x$ 16"), ("tailmerge _f 12,14 off", "tailmerge _f L12,L14 off"), ("order _f 1 3<4 <5", "order _f 1 3 < 4 < 5"),
            ("pad _f -0x8 4", "pad _f -8 4"), ("corder _f _a$<_b$", "corder _f _a$ < _b$"),
        ] {
            assert_eq!(a.parse::<Directive>().unwrap().to_string(), b);
        }
        assert_eq!(read("# head\n\nswap f 1 #x\n  #reg\nreg f a#2 esi\n").unwrap().len(), 2);
    }

    #[test]
    fn the_command_line_form() {
        for (a, b) in [
            ("reg:i#2=esi", "reg F i#2 esi"), ("slot:_x$=p1", "slot F _x$ p1"), ("sswap:_a$,_b$", "sswap F _a$ _b$"), ("sswap:_a$=_b$", "sswap F _a$ _b$"),
            ("corder:_a$<_b$", "corder F _a$ < _b$"), ("cjoin:_a$,_b$", "cjoin F _a$ _b$"), ("cjoin:_a$=_b$", "cjoin F _a$ _b$"), ("csplit:_a$", "csplit F _a$"), ("pad:8=4", "pad F 8 4"),
            ("order:0:3<5<6", "order F 0 3 < 5 < 6"), ("hold:1:3<5", "hold F 1 3 < 5"), ("scratch:t5#2=edx:keep", "scratch F t5#2 edx keep"), ("swap:7", "swap F 7"),
            ("fpreg:v=st", "fpreg F v st"), ("prio:a=before:b#2", "prio F a before:b#2"), ("riscify:2=none", "riscify F 2 none"), ("dest:4:2", "dest F 4 2"), ("dest:list", "dest F 99999 1"),
            ("tailmerge:12,14#1=on", "tailmerge F L12,L14#1 on"), ("flowlog:", "flowlog F"), ("frame:align=pad+callee", "frame F align pad+callee"), ("inline:G,_h#2=no", "inline G _h#2 no"),
            ("inline:_g/_h=yes", "inline F _g/_h yes"), ("inlinelog:", "inlinelog F"), ("inlinelog:G", "inlinelog G"), ("conv:_g=dead=1,2", "conv _g dead=1,2"), ("shrinkwrap:off", "shrinkwrap F off"),
            ("shrinkwrap:esi=entry", "shrinkwrap F esi entry"), ("speed:on,ncolor=off", "speed F on ncolor=off"), ("counts:entry=1000 fill", "counts F entry=1000 fill"), ("layout:0,2~,1", "layout F 0,2~,1"),
        ] {
            assert_eq!(Directive::from_force(a, "F").map(|d| d.to_string()), Ok(b.to_string()), "{}", a);
        }
    }

    #[test]
    fn bad_lines_are_errors() {
        for l in [
            "", "# x", "reg f a", "reg f a esx", "wat f a", "slot f a x", "scratch f 5 eax", "scratch f t5 al", "prio f a second", "riscify f 0 eax", "riscify f 1 esp", "dest f 1 3", "order f 1 2",
            "corder f a", "cwidth f a b", "tailmerge f L1 on", "tailmerge f L1,L2 maybe", "crossjump f L1 on", "cse f L1 on", "inline f a#0 yes", "inline f a perhaps", "frame f align maybe", "frame f on",
            "shrinkwrap f eax entry", "speed f", "speed f fast", "recalc f a", "layout f a", "layout f *,*", "counts f", "counts f x=1", "conv g", "conv g dead=31", "conv g p0=xmm1", "swap f a", "flowlog",
        ] {
            assert!(l.parse::<Directive>().is_err(), "{}", l);
        }
        assert!(format!("spill f {}", "v".repeat(256)).parse::<Directive>().unwrap().too_long().is_some());
        assert!(format!("inline f {} yes", "g".repeat(300)).parse::<Directive>().unwrap().too_long().is_none());
    }
}
