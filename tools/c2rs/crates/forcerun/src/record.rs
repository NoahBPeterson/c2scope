//! A run's record (`--json FILE`) and its verdict.

use serde::Serialize;
use std::collections::BTreeMap;

/// How a run ended. The exit status is part of the interface: a wrapper tells every outcome apart by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// the forced code is the original's (bdiff 0)
    Match,
    /// no original to compare with
    Done,
    /// a usage or set-up error: a message on stderr
    Error,
    CompileFailed,
    /// a `pad` line put a hole in the frame: a test of a reading, never an equivalent
    Pad,
    /// the calls or conditional branches differ: no choice adds or removes one
    NotEligible,
    /// bdiff above 0 after forcing
    Stuck,
    /// .. and nothing to force
    NothingDerived,
    /// the written file breaks --target's limits
    Target,
    /// bdiff 0, but the forced code leaves a value in a register that our source does not return or pass
    Review,
}

impl Verdict {
    pub fn exit(self) -> i32 {
        match self {
            Verdict::Match | Verdict::Done => 0,
            Verdict::Error => 1,
            Verdict::CompileFailed => 2,
            Verdict::Pad => 3,
            Verdict::NotEligible => 4,
            Verdict::Stuck | Verdict::NothingDerived => 5,
            Verdict::Target => 6,
            Verdict::Review => 7,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Match => "MATCH",
            Verdict::Done => "DONE",
            Verdict::Error => "ERROR",
            Verdict::CompileFailed => "COMPILE_FAILED",
            Verdict::Pad => "PAD",
            Verdict::NotEligible => "NOT_ELIGIBLE",
            Verdict::Stuck => "STUCK",
            Verdict::NothingDerived => "NOTHING_DERIVED",
            Verdict::Target => "TARGET",
            Verdict::Review => "REVIEW",
        }
    }
}

/// Instruction counts of both sides, ours first in each pair.
#[derive(Clone, Debug, Serialize)]
pub struct Eligibility {
    pub n_ours: usize,
    pub n_orig: usize,
    pub calls: [usize; 2],
    pub jcc: [usize; 2],
    pub rets: [usize; 2],
    pub shape_same: bool,
    pub count_same: bool,
    pub eligible: bool,
}

/// The return-value review.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ReturnReview {
    /// our return type's class (`void`, `int`, ..); None: not read
    pub kind: Option<String>,
    pub how: Option<String>,
    pub review: Vec<String>,
    pub note: Vec<String>,
}

/// A call of ours and the argument registers it passes.
#[derive(Clone, Debug, Serialize)]
pub struct CallArgs {
    pub callee: String,
    pub regs: Vec<String>,
}

/// The register-argument review.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CallReview {
    pub how: Option<String>,
    pub calls: Option<Vec<CallArgs>>,
    /// calls c2 added after lowering
    pub helpers: Vec<String>,
    pub review: Vec<String>,
    pub note: Vec<String>,
    /// calls of the IL that pair with none of the listing
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unpaired: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Score {
    pub bdiff: i64,
    pub rdiff: i64,
}

/// What kind of difference is left: the first class that applies (None at bdiff 0), all of them, a line for each.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Residual {
    pub class: Option<String>,
    pub classes: Vec<String>,
    pub detail: Vec<String>,
}

/// A change of the stock compile's DAG that gives the original's order in a region.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct Lever {
    pub region: i64,
    pub lever: String,
    pub meaning: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Levers {
    Read(Vec<Lever>),
    /// why schedwant gave none
    Not(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct Cheap {
    pub mode: String,
    pub unit: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScoreMode {
    pub mode: &'static str,
    pub asked: String,
    /// the original's basic blocks, those no choice can make equal, the unforced score of all (bdiff, rdiff)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regions: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structural: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_score: Option<[i64; 2]>,
}

/// One round of a derive.
#[derive(Clone, Debug, Serialize)]
pub struct Round {
    pub round: usize,
    pub bdiff: Option<i64>,
    pub rdiff: Option<i64>,
    pub lines: Option<usize>,
    pub compiles: usize,
    pub cached: usize,
    pub seconds: f64,
    pub verdict: Verdict,
    pub exit: i32,
    pub file: Option<String>,
}

/// The pair stage's counts: none for a run that derives nothing.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Pairs {
    pub n: usize,
    pub tried: usize,
    pub kept: Vec<String>,
    pub stages: usize,
}

/// The record. A field the run did not reach is left out; `Some(None)` is written as null.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Record {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asm_vs: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kinds_asked: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kinds_not_run: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kinds_ran: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline_lines: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eligibility: Option<Eligibility>,
    /// why the function is not eligible
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<ScoreMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cheap: Option<Cheap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pairs: Option<Pairs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_review: Option<ReturnReview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_review: Option<CallReview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_problems: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_stock: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_forced: Option<Option<usize>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bdiff: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdiff: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unforced: Option<Score>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub residual: Option<Residual>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trial_crashes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compile_failed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiles: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<f64>,
    /// c2fregions' summary and c2ffollow's record, as those tools give them
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regions: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_levers: Option<Option<Levers>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rounds: Option<Vec<Round>>,
}

/// The record as the file has it: keys sorted, one blank of indentation, written in one step.
pub fn write<T: Serialize>(path: &str, r: &T) -> Result<(), String> {
    fn sorted(v: serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(o) => {
                let m: BTreeMap<String, serde_json::Value> = o.into_iter().map(|(k, v)| (k, sorted(v))).collect();
                m.into_iter().collect::<serde_json::Map<_, _>>().into()
            }
            serde_json::Value::Array(a) => a.into_iter().map(sorted).collect::<Vec<_>>().into(),
            v => v,
        }
    }
    let v = sorted(serde_json::to_value(r).map_err(|e| e.to_string())?);
    let text = trace::regs_snapshot::to_json(&v, b" ")? + "\n";
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, path)).map_err(|e| format!("{path}: {e}"))
}
