//! What the scheduler tools read of a build: the sched_* keys of tools/c2builds/<build>.json, the trace hooks and the
//! cost tables of the build's c2.dll.

use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;
use toolchain::image::Pe;
use toolchain::workspace::Workspace;

pub type Result<T> = std::result::Result<T, String>;

/// A hex string of a build table.
pub fn hex(s: &str) -> Result<i64> {
    let t = s.trim();
    let (neg, b) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let b = b.strip_prefix("0x").unwrap_or(b);
    let v = i64::from_str_radix(b, 16).map_err(|_| format!("not a hex number: {:?}", s))?;
    Ok(if neg { -v } else { v })
}

#[derive(Deserialize, Default, Clone)]
pub struct P5Ops {
    pub paren: Option<String>,
    pub opmax: Option<String>,
}

#[derive(Deserialize, Default, Clone)]
pub struct G6 {
    #[serde(default)]
    pub model: String,
    pub hwt: Option<Vec<i64>>,
}

#[derive(Deserialize, Clone)]
pub struct XenonKeys {
    pub units: String,
    pub caps: String,
    pub optab: String,
    pub rows: String,
    pub variant: Option<String>,
    pub bonus_shift: Option<i64>,
}

#[derive(Deserialize, Default)]
struct DllKeys {
    opname: Option<String>,
    opcount: Option<String>,
}

#[derive(Deserialize, Default)]
struct Raw {
    arch: Option<String>,
    #[serde(default)]
    partial: bool,
    opsched: Option<Vec<String>>,
    sched_delay_cmp: Option<Vec<String>>,
    sched_ready: Option<Vec<String>>,
    #[serde(default)]
    sched_cyc_entry: bool,
    #[serde(default)]
    sched_packed_flags: bool,
    sched_p5_ops: Option<P5Ops>,
    sched_g6: Option<G6>,
    sched_model: Option<String>,
    sched_xenon: Option<XenonKeys>,
    #[serde(default)]
    sched_codeless: HashMap<String, String>,
    sched_hwt: Option<Vec<i64>>,
    #[serde(default)]
    hooks: HashMap<String, serde::de::IgnoredAny>,
    regnames: Option<HashMap<String, String>>,
    #[serde(default)]
    dll: DllKeys,
    #[serde(default)]
    globals: HashMap<String, Option<String>>,
    opsched_k8: Option<String>,
    opcount: Option<String>,
    #[serde(default)]
    opnames: HashMap<String, String>,
}

#[derive(Deserialize, Default)]
struct RawHooks {
    #[serde(default)]
    hooks: HashMap<String, HookValue>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HookValue {
    Many(Vec<String>),
    Other(serde::de::IgnoredAny),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Model {
    #[default]
    P6,
    P5,
    Xenon,
}

/// _SchmdHWT: the static-priority row, shifts per field (B, height, nsucc, C, -, L, x87 store; negative = right shift).
pub type Hwt = [i64; 7];
pub const HWT_14: Hwt = [23, 10, 10, -1, -2, 15, 0];

pub fn hwt_of(v: &[i64]) -> Result<Hwt> {
    v.try_into().map_err(|_| format!("sched_hwt: {} entries, expected 7", v.len()))
}

/// OpSchedInfo: (latency, cost, unit) rows.
pub type Cost = (i64, i64, i64);
pub const NO_COST: Cost = (0, 0, 0x300);

/// The build a tool runs for.
pub struct Sched {
    pub ws: Workspace,
    pub name: String,
    raw: Raw,
    hooks: HashMap<String, HookValue>,
    pub model: Model,
    pub hwt: Hwt,
    pub g6: Option<(Model, Hwt)>,
    /// cmp, test, jcc opcodes of SchmdShouldDelayCmp (cl 15.00)
    pub delay_cmp: Option<[i64; 3]>,
    pub ready_fields: Option<Vec<String>>,
    pub cyc_entry: bool,
    pub packed_flags: bool,
    pub p5_paren: i64,
    pub p5_opmax: i64,
    pub codeless: HashMap<i64, String>,
    cost: OnceLock<Vec<Cost>>,
}

fn model_of(s: &str) -> Model {
    match s {
        "p5" => Model::P5,
        "xenon" => Model::Xenon,
        _ => Model::P6,
    }
}

impl Sched {
    pub fn new(ws: Workspace) -> Result<Sched> {
        let b = c2core::build_name(ws.env.get("C2_BUILD").unwrap_or(""));
        let (raw, hooks) = if b == c2core::DEFAULT_BUILD {
            (Raw::default(), HashMap::new())
        } else {
            let p = PathBuf::from(&ws.root).join("tools/c2builds").join(format!("{}.json", b));
            let text = std::fs::read(&p).map_err(|_| format!("C2_BUILD={}: no build table tools/c2builds/{}.json", b, b))?;
            let bad = |e: serde_json::Error| format!("{}: {}", p.display(), e);
            let raw: Raw = serde_json::from_slice(&text).map_err(bad)?;
            let h: RawHooks = serde_json::from_slice(&text).map_err(bad)?;
            (raw, h.hooks)
        };
        let delay_cmp = match &raw.sched_delay_cmp {
            Some(v) if v.len() == 3 => Some([hex(&v[0])?, hex(&v[1])?, hex(&v[2])?]),
            _ => None,
        };
        let g6 = match &raw.sched_g6 {
            Some(g) => match &g.hwt {
                Some(w) => Some((model_of(&g.model), hwt_of(w)?)),
                None => None,
            },
            None => None,
        };
        let p5 = raw.sched_p5_ops.clone().unwrap_or_default();
        let codeless = raw.sched_codeless.iter().map(|(k, v)| Ok((hex(k)?, v.clone()))).collect::<Result<_>>()?;
        Ok(Sched {
            name: b,
            model: model_of(raw.sched_model.as_deref().unwrap_or("")),
            hwt: match &raw.sched_hwt {
                Some(w) => hwt_of(w)?,
                None => HWT_14,
            },
            g6,
            delay_cmp,
            ready_fields: raw.sched_ready.clone(),
            cyc_entry: raw.sched_cyc_entry,
            packed_flags: raw.sched_packed_flags,
            p5_paren: hex(p5.paren.as_deref().unwrap_or("263"))?,
            p5_opmax: hex(p5.opmax.as_deref().unwrap_or("246"))?,
            codeless,
            cost: OnceLock::new(),
            raw,
            hooks,
            ws,
        })
    }

    pub fn here() -> Result<Sched> {
        Sched::new(Workspace::here().map_err(|e| e.to_string())?)
    }

    pub fn core_build(&self) -> Result<c2core::Build> {
        c2core::Build::load(&self.name, std::path::Path::new(&self.ws.root))
    }

    pub fn arch(&self) -> &str {
        self.raw.arch.as_deref().unwrap_or("x86")
    }

    pub fn is_x64(&self) -> bool {
        self.raw.arch.as_deref() == Some("x64")
    }

    /// The hook texts the build table gives under `key`, else `default` (c2build.hooks).
    pub fn hooks(&self, key: &str, default: Vec<String>) -> Result<Vec<String>> {
        if self.name == c2core::DEFAULT_BUILD {
            return Ok(default);
        }
        match self.hooks.get(key) {
            Some(HookValue::Many(v)) => Ok(v.clone()),
            _ => {
                let _ = (&self.raw.hooks, self.raw.partial);
                Err(format!("c2 {}: no '{}' hooks in the build table (not ported; see docs/c2/port-1310.md)", self.name, key))
            }
        }
    }

    /// The build's c2.dll, unchanged.
    pub fn orig_c2(&self) -> String {
        self.ws.original_c2(&self.ws.build_id())
    }

    pub fn image(&self) -> Result<Pe> {
        read_pe(&self.orig_c2())
    }

    /// OpSchedInfo[op]; NO_COST past the table.
    pub fn op_cost(&self, op: i64) -> Result<Cost> {
        if self.cost.get().is_none() {
            let (va, rows) = match &self.raw.opsched {
                Some(v) if v.len() == 2 => (hex(&v[0])?, hex(&v[1])?),
                _ => (0x10cdd328, 0x273),
            };
            let pe = self.image()?;
            let mut t = vec![];
            for k in 0..rows {
                t.push(row3(&pe, va + 12 * k).ok_or_else(|| format!("{}: no OpSchedInfo row {}", self.orig_c2(), k))?);
            }
            let _ = self.cost.set(t);
        }
        let t = self.cost.get().ok_or("no cost table")?;
        Ok(usize::try_from(op).ok().and_then(|i| t.get(i)).copied().unwrap_or(NO_COST))
    }

    pub fn xenon_keys(&self) -> Option<&XenonKeys> {
        self.raw.sched_xenon.as_ref()
    }

    pub fn regnames(&self) -> Option<&HashMap<String, String>> {
        self.raw.regnames.as_ref()
    }

    pub fn opnames(&self) -> &HashMap<String, String> {
        &self.raw.opnames
    }

    /// (OpSchedInfoK8, the opcode names, their number) of an x64 build.
    pub fn opsched_k8(&self) -> Result<(i64, i64, i64)> {
        let va = self.raw.opsched_k8.clone().or_else(|| self.raw.globals.get("_OpSchedInfoK8").cloned().flatten());
        let names = self.raw.dll.opname.clone().or_else(|| self.raw.globals.get("_TupOpcodeName").cloned().flatten());
        let count = self.raw.opcount.clone().or_else(|| self.raw.dll.opcount.clone());
        Ok((hex(va.as_deref().unwrap_or("10012788"))?, hex(names.as_deref().unwrap_or("100226e8"))?,
            hex(count.as_deref().unwrap_or("4f6"))?))
    }

    pub fn opname_key(&self) -> Option<&str> {
        self.raw.dll.opname.as_deref()
    }
}

pub fn read_pe(path: &str) -> Result<Pe> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    Pe::parse(&b).ok_or_else(|| format!("{}: not a PE image", path))
}

pub fn le32(pe: &Pe, va: i64) -> Option<i64> {
    let b: [u8; 4] = pe.read(u32::try_from(va).ok()?, 4).try_into().ok()?;
    Some(u32::from_le_bytes(b) as i64)
}

/// Three unsigned words at va.
pub fn urow3(pe: &Pe, va: i64) -> Option<(i64, i64, i64)> {
    Some((le32(pe, va)?, le32(pe, va + 4)?, le32(pe, va + 8)?))
}

/// Three signed words at va.
pub fn row3(pe: &Pe, va: i64) -> Option<Cost> {
    let s = |x: i64| x as u32 as i32 as i64;
    urow3(pe, va).map(|(a, b, c)| (s(a), s(b), s(c)))
}

pub fn cstr(pe: &Pe, va: i64) -> Option<String> {
    let b = pe.read(u32::try_from(va).ok()?, 256);
    let n = b.iter().position(|&c| c == 0)?;
    Some(b[..n].iter().map(|&c| c as char).collect())
}

/// `%-7s %s` of an instruction text `OP .. | operands`.
pub fn short(text: &str) -> String {
    let (op, ops) = text.split_once('|').unwrap_or((text, ""));
    format!("{:<7} {}", op.split_whitespace().next().unwrap_or("?"), ops.trim())
}

/// DAGNODE flags: L reads memory, S writes memory, C on the critical path, B.
pub fn flags(fl: i64) -> String {
    let s: String = [(2, 'L'), (3, 'S'), (0, 'C'), (1, 'B')].iter().filter(|(b, _)| fl >> b & 1 != 0).map(|x| x.1).collect();
    if s.is_empty() { "-".into() } else { s }
}

pub fn sh(x: i64, n: i64) -> i64 {
    if n >= 0 { x.checked_shl(n as u32).unwrap_or(0) } else { x >> (-n).min(63) }
}

/// The static priority (+0x2c) of rule 3 with the build's row.
pub fn static_prio(ht: i64, ns: i64, fl: i64, w: &Hwt) -> i64 {
    sh(fl >> 1 & 1, w[0]) + sh(ht, w[1]) + sh(ns, w[2]) + sh(fl & 1, w[3]) + sh(fl >> 2 & 1, w[5])
}
