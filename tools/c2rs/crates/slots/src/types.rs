//! The records of a slots snapshot (`c2trace.py slots --export`, docs/c2/slots.md section 8): what the packer saw of
//! one function, what it did, and what the listing calls each element. The JSON of these types is the snapshot file
//! c2force.py, realize.py and framefields.py read.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use toolchain::unit::Map as UnitMap;

/// An error to show the user: a what-if edit that names nothing, a snapshot that lacks what the packer needs.
#[derive(Clone, Debug, PartialEq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub type R<T> = Result<T, Error>;

pub fn err<T>(m: impl Into<String>) -> R<T> {
    Err(Error(m.into()))
}

/// A frame element's number (EnumerateStackElements' order).
pub type ElemId = u32;

/// Where `lodtrunc` says a LiveOnDef set was cut: not at all, or after this element (the set had more than 12 nodes).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Truncated {
    /// no set was recorded for the element (`null`)
    #[default]
    NoSet,
    /// the whole set was read (`false`)
    No,
    After(i64),
}

impl Serialize for Truncated {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Truncated::NoSet => s.serialize_none(),
            Truncated::No => s.serialize_bool(false),
            Truncated::After(n) => s.serialize_i64(*n),
        }
    }
}

impl<'de> Deserialize<'de> for Truncated {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Truncated, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum T {
            No(#[allow(dead_code)] bool),
            After(i64),
        }
        Ok(match Option::<T>::deserialize(d)? {
            None => Truncated::NoSet,
            Some(T::No(_)) => Truncated::No,
            Some(T::After(n)) => Truncated::After(n),
        })
    }
}

/// One frame element.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Elem {
    pub idx: ElemId,
    pub size: i64,
    pub uses: i64,
    pub param: bool,
    pub kind: Option<i64>,
    pub fl6: Option<i64>,
    pub fl7: Option<i64>,
    pub key: Option<i64>,
    pub name: Option<String>,
    /// an alignment code: 1 << (code - 1) bytes
    pub align: Option<i64>,
    pub ty: Option<i64>,
    /// a parameter's size and offset in its home
    pub ssize: Option<i64>,
    pub poff: Option<i64>,
    /// LiveOnDef: the elements this one conflicts with
    pub lod: Option<Vec<ElemId>>,
    pub lodtrunc: Truncated,
    pub tnum: Option<i64>,
    /// SYM+0x37 (`& 0x40000`: StkColorWeightForEBPAdj skips it)
    pub f37: Option<i64>,
    pub never: bool,
    /// the /GS level
    pub gs: i64,
    /// the conflicts `infer` added to a cut LiveOnDef set
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred: Option<Vec<ElemId>>,
}

impl Elem {
    pub fn align_or(&self, d: i64) -> i64 {
        self.align.unwrap_or(d)
    }
}

/// TryEbpAdjust's inputs (frame.md 4.9).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AdjIn {
    #[serde(rename = "E")]
    pub e: Option<i64>,
    pub eflags: Option<i64>,
    pub e60: Option<i64>,
    pub f52: Option<i64>,
    pub f60: Option<i64>,
    pub f64: Option<i64>,
    pub f4c: Option<i64>,
    pub cookie: Option<i64>,
    pub canon: Option<i64>,
    pub canonsz: Option<i64>,
    pub canonoff: Option<i64>,
    pub mdpad: Option<i64>,
    pub alignpad: Option<i64>,
    pub pogo: Option<i64>,
    pub fpo: Option<i64>,
    pub asmebp: Option<i64>,
    pub globopt: Option<i64>,
    pub wvmsafe: Option<i64>,
    pub speed: Option<i64>,
    pub stackcheck: Option<i64>,
    pub threshold: Option<i64>,
    pub ebpsym: Option<i64>,
    pub gsopt: Option<i64>,
    pub fflags: Option<i64>,
}

/// The order std::sort / qsort the colours with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortKind {
    Qsort,
    Stdsort,
}

/// The packer's rules that differ per build (table key `slots`); in a snapshot only where they are not x86's.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    /// T counts each colour rounded to this (x86 4, x64 16)
    pub tround: i64,
    /// the T >= 112 parameter-home undo exists
    pub undo: bool,
    /// offsets ascend from Alloc_local in colour order, every member at the colour's base (x64)
    pub up: bool,
    /// a parameter home also needs (home - 8) % alignment == 0 (x64)
    pub palign: bool,
    /// the alignment cap when FUNC's is 0
    pub capdef: i64,
    /// the final frame offset is packed + the outgoing-argument area (x64)
    pub argarea: bool,
    pub malign_def: bool,
    pub size_over_80: bool,
    pub sort: SortKind,
}

impl Default for Rules {
    fn default() -> Self {
        Rules { tround: 4, undo: true, up: false, palign: false, capdef: 4, argarea: false, malign_def: false,
                size_over_80: false, sort: SortKind::Qsort }
    }
}

/// The x64 frame decision (roles `frame` and `fend`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Frame {
    #[serde(rename = "A")]
    pub a: i64,
    #[serde(rename = "F")]
    pub f: i64,
    pub pushed: i64,
    #[serde(rename = "B")]
    pub b: i64,
    /// the frame registers of locals and parameters are rsp (None: not traced, the rsp rule)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lrsp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prsp: Option<bool>,
    #[serde(rename = "dyn", skip_serializing_if = "Option::is_none")]
    pub dyn_: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cap: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alloca: Option<bool>,
    #[serde(rename = "Fend", skip_serializing_if = "Option::is_none")]
    pub fend: Option<i64>,
}

/// The function's inputs of the packer (snapshot key `fn`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FnInfo {
    /// the parameter colours offered
    pub npc: Option<i64>,
    pub ebp: Option<i64>,
    pub nparams: Option<i64>,
    pub gs: Option<bool>,
    pub gscopies: Option<bool>,
    pub alloc: Option<i64>,
    pub cap: Option<i64>,
    pub dalign: Option<i64>,
    pub ebpadj: Option<i64>,
    pub v13: bool,
    #[serde(rename = "T")]
    pub t: Option<i64>,
    pub ncol: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adjin: Option<AdjIn>,
    #[serde(flatten)]
    pub rules: RulesField,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<Frame>,
}

/// The rule keys of `fn`: all of them (a build whose rules are not x86's) or none.
#[derive(Clone, Copy, Debug, Default)]
pub struct RulesField(pub Rules, pub bool);

impl Serialize for RulesField {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.1 {
            self.0.serialize(s)
        } else {
            s.serialize_map(Some(0)).and_then(serde::ser::SerializeMap::end)
        }
    }
}

impl<'de> Deserialize<'de> for RulesField {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<RulesField, D::Error> {
        Ok(RulesField(Rules::deserialize(d)?, true))
    }
}

impl FnInfo {
    pub fn rules(&self) -> Rules {
        self.rules.0
    }
    pub fn is_ebp(&self) -> bool {
        self.ebp.is_some_and(|x| x != 0)
    }
    pub fn is_gs(&self) -> bool {
        self.gs == Some(true)
    }
    pub fn is_gscopies(&self) -> bool {
        self.gscopies == Some(true)
    }
    pub fn cap_or(&self, d: i64) -> i64 {
        self.cap.filter(|c| *c != 0).unwrap_or(d)
    }
}

/// Where an element was offered a colour: a parameter's home or a local colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColourKind {
    #[serde(rename = "p")]
    Home,
    #[serde(rename = "c")]
    Local,
}

/// One refused or accepted colour of the trace: (kind, colour, its size then).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Try(pub ColourKind, pub i64, pub Option<i64>);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Placed(pub ColourKind, pub i64);

/// The trace's record of one element's colouring.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Run {
    pub idx: ElemId,
    pub tries: Vec<Try>,
    pub res: Option<Placed>,
    #[serde(default)]
    pub ncol: Option<i64>,
}

/// One colour of the offset loop: number, base offset, members with their offsets.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObsCol {
    pub c: i64,
    pub base: Option<i64>,
    pub members: Vec<(ElemId, Option<i64>)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Done {
    #[serde(rename = "T")]
    pub t: Option<i64>,
    pub npc: Option<i64>,
    pub ebp: Option<i64>,
    pub joins: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Observed {
    pub run: Vec<Run>,
    pub undo: bool,
    pub cols: Vec<ObsCol>,
    pub done: Option<Done>,
}

/// What the listing says of an element.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Listed {
    pub lname: String,
    pub loff: Option<i64>,
    pub lsize: Option<i64>,
    pub lrefs: Option<i64>,
    pub line: Option<i64>,
    /// a temporary's first referencing instruction, and the first call after it
    pub first: Option<String>,
    pub call: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub build: String,
    pub func: String,
    pub nstack: Option<i64>,
    pub params: Vec<ElemId>,
    pub elems: IndexMap<ElemId, Elem>,
    #[serde(rename = "fn")]
    pub f: FnInfo,
    pub obs: Observed,
    pub listing: IndexMap<ElemId, Listed>,
    /// the composed unit's line map, when a report must print the candidate's lines
    #[serde(skip)]
    pub unit: Option<UnitMap>,
}

/// Python int() of a decimal string (surrounding blanks, a sign and `_` separators allowed).
pub fn py_int(t: &str) -> R<i64> {
    let s = t.trim();
    let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return err(format!("not a number: {t:?}"));
    }
    s.replace('_', "").parse().map_err(|_| Error(format!("not a number: {t:?}")))
}

impl Snapshot {
    pub fn parse(text: &[u8]) -> R<Snapshot> {
        serde_json::from_slice(text).map_err(|e| Error(format!("not a slots snapshot: {e}")))
    }

    pub fn load(path: &str) -> R<Snapshot> {
        let text = std::fs::read(path).map_err(|e| Error(format!("{path}: {e}")))?;
        Snapshot::parse(&text).map_err(|e| Error(format!("{path}: {e}")))
    }

    /// The listing name, else the symbol's name, else `tv<key>`.
    pub fn ename(&self, i: ElemId) -> String {
        if let Some(l) = self.listing.get(&i) {
            return l.lname.clone();
        }
        match self.elems.get(&i) {
            Some(e) => match &e.name {
                Some(n) if !n.is_empty() => n.clone(),
                _ => format!("tv{}", e.key.map_or("None".into(), |k| k.to_string())),
            },
            None => format!("#{i}"),
        }
    }

    /// `L<line>` of the element's first reference (in a composed unit: the candidate's line), or "".
    pub fn eline(&self, i: ElemId) -> String {
        match self.listing.get(&i).and_then(|l| l.line).filter(|l| *l != 0) {
            Some(l) => format!("L{}", self.unit.as_ref().map_or_else(|| l.to_string(), |m| m.label(l))),
            None => String::new(),
        }
    }

    /// The visiting order: element index order (EnumerateStackElements numbers the sorted list).
    pub fn base_order(&self) -> Vec<ElemId> {
        let mut o: Vec<ElemId> = self.elems.keys().copied().collect();
        o.sort_unstable();
        o
    }

    pub fn max_elem(&self) -> i64 {
        self.elems.keys().max().map_or(-1, |m| *m as i64)
    }

    /// The element a what-if or a want names: `#IDX`, a listing name, a name stem or `L<line>`.
    pub fn resolve(&self, name: &str) -> R<ElemId> {
        if let Some(n) = name.strip_prefix('#') {
            let v = py_int(n)?;
            return u32::try_from(v).or_else(|_| err(format!("what-if: no element #{v}")));
        }
        let all = || self.elems.keys().copied();
        let mut hits: Vec<ElemId> = all().filter(|&i| self.ename(i) == name).collect();
        if hits.is_empty() {
            hits = all().filter(|&i| {
                self.elems[&i].name.as_deref().unwrap_or("") == name || self.ename(i).split('$').next() == Some(name)
            }).collect();
        }
        if hits.is_empty() && name.len() >= 2 && name.starts_with('L') && !name.chars().any(char::is_whitespace) {
            hits = all().filter(|&i| self.eline(i) == name).collect();
        }
        if hits.len() != 1 {
            let mut hint = "";
            if hits.is_empty() && name.starts_with("$T") {
                hint = " ($T numbers can change between compiles of the same source: name the element by its idx \
column, #N, or by its source line, L<line>)";
            }
            let lst = if hits.is_empty() {
                String::new()
            } else {
                format!(": {}", hits.iter().take(8).map(|&i| format!("#{i}={}", self.ename(i))).collect::<Vec<_>>().join(", "))
            };
            return err(format!("what-if: '{name}' names {} elements{lst}{hint}", hits.len()));
        }
        Ok(hits[0])
    }

    /// {element: size} and the like, for the lookups of a loop.
    pub fn sizes(&self) -> HashMap<ElemId, i64> {
        self.elems.iter().map(|(i, e)| (*i, e.size)).collect()
    }
}

/// Python's `%s` of an optional number.
pub fn opt(o: Option<i64>) -> String {
    o.map_or_else(|| "None".into(), |x| x.to_string())
}
