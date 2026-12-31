//! The x64 scheduler trace and its export (`c2sched_x64.py --export`, tests/data/sched17) as records. The serde
//! names are the export's JSON names.

use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};

/// A number that may be absent in the log (`?`): null reads as 0.
fn zero<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    Ok(Option::<i64>::deserialize(d)?.unwrap_or(0))
}

/// A key that is there, though its value may be null.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Ok(Some(Option::<i64>::deserialize(d)?))
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One node as the scheduler issued it (the issue probe), or as predict_dag predicts it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SelEntry {
    pub op: String,
    pub lex: i64,
    #[serde(rename = "static", default, deserialize_with = "zero")]
    pub stat: i64,
    #[serde(rename = "dyn", default)]
    pub dyn_: Option<i64>,
    #[serde(default)]
    pub node: Option<i64>,
    #[serde(default)]
    pub succ: Vec<(i64, i64)>,
    #[serde(default, deserialize_with = "zero")]
    pub height: i64,
    #[serde(default, deserialize_with = "zero")]
    pub est: i64,
    #[serde(default, deserialize_with = "zero")]
    pub cycle: i64,
    #[serde(default, deserialize_with = "zero")]
    pub unit: i64,
    #[serde(default, deserialize_with = "zero")]
    pub lat: i64,
    #[serde(default, deserialize_with = "zero")]
    pub flags: i64,
    #[serde(default, deserialize_with = "zero")]
    pub line: i64,
    /// the node's unit word
    #[serde(default)]
    pub u: Option<i64>,
    #[serde(default)]
    pub opc: Option<i64>,
    /// source / destination leaf kinds
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srck: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dstk: Option<Vec<i64>>,
    /// the tuple's type word, (+0x10, +0x28, +0x2c, +8) per source, (+0x10, +0x28) per destination (the Atom callbacks)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttype: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srcw: Option<Vec<Vec<i64>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dstw: Option<Vec<Vec<i64>>>,
    /// a prologue instruction
    #[serde(default, skip_serializing_if = "is_false")]
    pub pro: bool,
    /// the successor edges' types (--il)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etype: Option<Vec<i64>>,
    /// a branch's condition code (tuple +0xf & 0x1f)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cc: Option<i64>,
    /// the symbol kind byte of a kind-2 src1 / src2
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srcsk: Option<Vec<Option<i64>>>,
    /// the K8 decoder class (Some(None): a callback), the Atom issue port and throughput
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub dec: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thr: Option<i64>,
}

/// One tuple as the DAG builder saw it (the --il probe).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct NodeRec {
    pub opc: i64,
    #[serde(default)]
    pub kind: i64,
    #[serde(default)]
    pub tflags: i64,
    #[serde(default)]
    pub cc: Option<i64>,
    #[serde(rename = "type", default)]
    pub ty: i64,
    #[serde(default)]
    pub node: Option<i64>,
    pub lex: i64,
    /// (kind, +0x1c word) of each source / destination leaf
    #[serde(default)]
    pub src: Vec<(i64, i64)>,
    #[serde(default)]
    pub dst: Vec<(i64, i64)>,
    /// the IL line (`I ...`), `L` for a label
    #[serde(default)]
    pub il: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_opc: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widen: Option<bool>,
    /// leaf +0x24 / +0x28 words
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src2: Option<Vec<(i64, i64)>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst2: Option<Vec<(i64, i64)>>,
    /// the SYM words of source 0..2, destination 0..1
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symw: Option<Vec<Option<Vec<Option<i64>>>>>,
    /// leaf (+0x2c, +8) words: a memory leaf's symbol part and address form
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src3: Option<Vec<(i64, i64)>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst3: Option<Vec<(i64, i64)>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pro: bool,
}

/// The alias answers the compiler gave: (a, b, answer).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AliasAnswers {
    #[serde(default)]
    pub pas: Vec<(i64, i64, i64)>,
    #[serde(default)]
    pub memb: Vec<(i64, i64, i64)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Region {
    #[serde(default)]
    pub sel: Vec<SelEntry>,
    /// per cycle: (lex, dyn) of the ready list
    #[serde(default)]
    pub ready: Vec<Vec<(i64, i64)>>,
    /// the macro-fusion hold stays on under the Atom model (19.29 / 19.38)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fusion: Option<bool>,
    /// false: /O1
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<NodeRec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<AliasAnswers>,
    /// {lex: the registers its register-set destination clobbers}
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill: Option<IndexMap<String, Vec<i64>>>,
    /// variables that share a stack slot with an address-taken one (19.29)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<Vec<i64>>,
    /// [prologue instructions, issued of them, others issued before the region]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prolog: Option<[i64; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prolog_max: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Model {
    #[default]
    K8,
    Atom,
}

impl Model {
    pub fn name(self) -> &'static str {
        match self {
            Model::K8 => "k8",
            Model::Atom => "atom",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Func {
    pub func: String,
    #[serde(default)]
    pub regions: Vec<Region>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Model>,
}

impl Func {
    pub fn model(&self) -> Model {
        self.model.unwrap_or_default()
    }
}

/// (latency, throughput, port) and the K8 row of a synthetic model opcode (19.29 / 19.38).
pub type OpRows = IndexMap<String, Vec<Vec<i64>>>;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Export {
    #[serde(default)]
    pub c2: String,
    #[serde(default)]
    pub src: String,
    pub functions: Vec<Func>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oprows: Option<OpRows>,
}
