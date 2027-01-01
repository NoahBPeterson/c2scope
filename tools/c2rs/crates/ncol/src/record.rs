//! The records of an NColor run, as `c2ncol.py --export` writes them (what rasim's x64 side, ncolsim, reads).
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

/// A register by its number in 17.00's _RegName.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct RegNum(pub u32);

/// (a JSON object's key is text)
impl<'de> Deserialize<'de> for RegNum {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<RegNum, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = RegNum;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a register number")
            }
            fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<RegNum, E> {
                u32::try_from(n).map(RegNum).map_err(E::custom)
            }
            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<RegNum, E> {
                u32::try_from(n).map(RegNum).map_err(E::custom)
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<RegNum, E> {
                s.parse().map(RegNum).map_err(E::custom)
            }
        }
        d.deserialize_any(V)
    }
}

/// First and last tuple (or block, or two words that belong together).
pub type Range = (u32, u32);

/// A node of c2's sparse bit vector: base, low word, high word, and one more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitNode(pub Vec<u32>);

/// A region NColor gave a register.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Region {
    pub reg: String,
    pub first: u32,
    pub last: u32,
    /// the word at R+0x34, as logged
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benefit: Option<String>,
}

/// Where the candidate appears and lives (tuple numbers): --why, --export.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Lifetime {
    pub apps: Vec<u32>,
    pub ranges: Vec<Range>,
}

/// What its record points at.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Links {
    /// its own preference window
    pub prefwin: Option<(u32, Option<u32>)>,
    pub tied: Option<RegNum>,
    /// the anti-preference set
    pub anti: Option<u32>,
    /// its place in the array of lifetimes: ties go to the lower
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sym: Option<u32>,
}

/// The candidate as NColPrioritizeCandidates saw it (19.38).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PrioInput {
    pub first: Option<u32>,
    pub last: Option<u32>,
    #[serde(default)]
    pub apps: Vec<u32>,
    #[serde(default)]
    pub ranges: Vec<Range>,
}

/// NColBestCoverage: a cluster of a register's free ranges.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cluster {
    pub begin: u32,
    pub end: u32,
    pub benefit: u32,
    pub cost: u32,
    pub blocks: Range,
}

/// One register done: its best cluster's score, the best so far, its clusters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Coverage {
    pub reg: Option<RegNum>,
    pub score: Option<u32>,
    pub best: Option<u32>,
    pub clusters: Vec<Cluster>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NewBest {
    pub score: Option<u32>,
    pub reg: Option<RegNum>,
    pub begin: Option<u32>,
    pub end: Option<u32>,
    pub benefit: Option<u32>,
    pub cost: Option<u32>,
}

/// NColSeparateProcessedRegion: the covered pieces, and what it makes of them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Separation {
    pub n: u32,
    pub first: Option<u32>,
    pub last: Option<u32>,
    pub ranges: Vec<[u32; 6]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<Vec<Range>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest: Option<Vec<Range>>,
}

/// NColDeterminePhysregAvail's order loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DpaStep {
    /// a register that passed the usable test
    #[serde(rename = "try")]
    Try,
    /// it covers every range
    #[serde(rename = "cover")]
    Cover,
    /// the fallbacks
    C,
    B,
    A,
}

/// `[step, register, more words ..]`
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Dpa {
    Word(DpaStep, Option<RegNum>),
    Gap(DpaStep, Option<RegNum>, Option<u32>),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// the variable (`i$1`), else `tN` / `sN`
    pub name: String,
    /// as logged, unsigned: `signed`
    pub prio: Option<u32>,
    pub first: u32,
    pub last: u32,
    #[serde(default)]
    pub regions: Vec<Region>,
    /// what the order walk answered per region
    #[serde(default)]
    pub choices: Vec<String>,
    /// the registers after the rewrite
    #[serde(default, rename = "final")]
    pub final_regs: Option<Vec<String>>,
    #[serde(flatten)]
    pub life: Option<Lifetime>,
    #[serde(flatten)]
    pub links: Option<Links>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prio_input: Option<PrioInput>,
    /// per region: the preferences (register, weight)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefs: Vec<Vec<(RegNum, u32)>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anti_r: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub useable: Vec<BitNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cov: Vec<Coverage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covbest: Vec<NewBest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub separate: Vec<Separation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dpa: Vec<Dpa>,
}

impl Candidate {
    pub fn priority(&self) -> Option<i32> {
        self.prio.map(|p| p as i32)
    }
}

/// The liveness arrays after prioritization.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub maxlive: u32,
    pub ntup: u32,
    /// per block: how many candidates are live
    pub live: Vec<u32>,
    /// per tuple: its block
    pub blk: Vec<u32>,
    /// 13 words per block, the loop depth the 11th
    #[serde(default)]
    pub info: Vec<u32>,
    #[serde(default)]
    pub speed: Speed,
    /// --export: each register's free ranges before the first candidate
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avail: Option<IndexMap<RegNum, Vec<Range>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefwin: Option<IndexMap<RegNum, Vec<Range>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anti: Option<Vec<Option<u32>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbp_avail: Option<Vec<Range>>,
}

/// c2's word `favour speed` (0: size).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Speed(pub u32);

impl<'de> Deserialize<'de> for Speed {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Speed, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum E {
            Bool(bool),
            Word(u32),
        }
        Ok(Speed(match E::deserialize(d)? {
            E::Bool(b) => b as u32,
            E::Word(w) => w,
        }))
    }
}

impl State {
    pub fn block(&self, tuple: u32) -> Option<u32> {
        self.blk.get(tuple as usize).copied()
    }
    pub fn depth(&self, block: u32) -> u32 {
        (block as usize).checked_mul(crate::build::BLOCK).and_then(|k| self.info.get(k + crate::build::DEPTH)).copied().unwrap_or(0)
    }
}

/// A leaf GrgIdentifyCandidates walked over.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Leaf {
    pub leaf: u32,
    pub flags: u32,
    pub sym: u32,
    /// the symbol's kind word
    pub kw: u32,
    pub name: String,
    pub ty: Option<u32>,
}

/// What happened to the function before NColor (--absent).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Early {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cand: Vec<Leaf>,
    /// symbols TyMdCanEnReg passed
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ctype: Vec<u32>,
    /// symbols made candidates
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cstore: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub func_pg: Option<String>,
    /// the IL before GlobalOptimize
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub il_pg: Vec<String>,
}

/// NColMdPerFuncInit's inputs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PerFunc {
    pub e4: Option<u32>,
    pub e8: Option<u32>,
    pub rbpscore: Option<u32>,
    pub m1073c: Option<u32>,
}

/// A REGSET leaf's registers: a call's clobbers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegSet {
    /// the tuple's address, as logged
    pub tup: String,
    pub n: u32,
    pub regs: Vec<RegNum>,
}

/// One NColor run.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Function {
    pub func: Option<String>,
    #[serde(default)]
    pub cands: Vec<Candidate>,
    /// callee-saved registers NColPostspill gave back
    #[serde(default)]
    pub given: Vec<String>,
    #[serde(default)]
    pub state: Option<State>,
    #[serde(flatten)]
    pub early: Early,
    /// FUNC+0xe4
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fflags: Option<u32>,
    /// the IL after prioritization, and before NColSubsumption
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub il: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub il_pre: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perfunc: Option<PerFunc>,
    /// None: not asked for
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regsets: Option<Vec<RegSet>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absent: Option<Vec<crate::absent::Absent>>,
}

/// The file `--export` writes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Export {
    pub c2: String,
    pub src: String,
    pub functions: Vec<Function>,
}
