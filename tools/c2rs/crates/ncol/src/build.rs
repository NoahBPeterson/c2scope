//! What a build's table (tools/c2builds/<build>.json) says about its NColor: the probes, the record's offsets, the
//! registers whose lists are read, and how a newer build's numbers are brought to 17.00's.
use crate::record::{BitNode, RegNum};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// Blocks and tuples of the state, appearances and ranges per candidate, and nodes of each availability list read.
pub const NBLK: usize = 640;
pub const NTUP: usize = 4000;
pub const NAPP: usize = 400;
pub const NRNG: usize = 64;
pub const NAVAIL: usize = 400;
/// 17.00's dwords per block, and the one with the loop depth: every record has the blocks in this shape.
pub const BLOCK: usize = 13;
pub const DEPTH: usize = 11;

/// `ncol` of a build table: 19.29's and 19.38's NColor.
#[derive(Clone, Debug, Deserialize)]
pub struct Modern {
    pub l_tied: u32,
    pub l_prefwin: u32,
    /// bytes per lifetime
    pub l_stride: i64,
    /// what the FUNC event also reads: its flags
    pub fn_flags: String,
    pub pre_hook: String,
    pub regset_hook: String,
    pub perfunc_hook: String,
    pub covreg_hook: String,
    pub covbest_hook: String,
    pub separate_hook: String,
    pub minkept_hook: String,
    pub minrest_hook: String,
    pub dpa_hooks: Vec<String>,
    /// the candidate as NColPrioritizeCandidates sees it (19.38: it changes afterwards)
    pub prio_hook: Option<String>,
    pub avail_regs: Vec<RegNum>,
    pub prefwin_regs: Vec<RegNum>,
    /// the anti-preference sets, static there
    pub anti_rva: Vec<u32>,
    pub block_dwords: usize,
    pub ilraw: u32,
    /// the leaf flag of a volatile operand
    pub vol_flag: u32,
    pub reg_norm: RegNorm,
    pub translate_func_flags: bool,
}

/// How a build's register numbers become 17.00's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum RegNorm {
    /// by the registers' names
    #[serde(rename = "byname")]
    ByName,
    /// 19.38's ranges
    #[serde(rename = "ranges_1938")]
    Ranges1938,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct Hooks {
    ncol: Option<Vec<String>>,
    ncol_state: Option<String>,
    ncol_fn: Option<String>,
    ncol_pref: Option<String>,
    regs_cand: Option<Vec<String>>,
    il_spec: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct Dll {
    curfunctls: Option<String>,
    snum: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct Table {
    arch: Option<toolchain::builds::Arch>,
    ncol: Option<Modern>,
    #[serde(default)]
    hooks: Hooks,
    #[serde(default)]
    dll: Dll,
    /// where the anti-preference sets are, if static and the table has no `ncol` (19.16 x86)
    #[serde(default)]
    anti_rva: Vec<u32>,
    #[serde(default)]
    regnames: HashMap<String, String>,
}

/// Which NColor it is.
#[derive(Clone, Debug)]
pub enum Kind {
    /// 17.00.61030's x64-target c2.dll
    X64,
    /// its x86-target one: the same code, other register numbers, TLS words 0x38 lower
    X86,
    Modern(Box<Modern>),
}

/// The hook texts the table has for NColor.
#[derive(Clone, Debug)]
pub struct Probes {
    /// candidate, first choice, region store, spill-back, rewrite
    pub ncol: Vec<String>,
    pub state: String,
    pub func: String,
    pub pref: String,
}

/// One build's NColor.
#[derive(Clone, Debug)]
pub struct Target {
    pub build: String,
    pub kind: Kind,
    pub probes: Probes,
    /// GrgIdentifyCandidates' leaf walk (--absent), and the IL dump's entry spec
    pub leaf_walk: Option<Vec<String>>,
    pub il_spec: String,
    /// the TLS word of the current FUNC
    pub curfunc: String,
    /// offsets in a SYM: its number, its anti-preference set (struct SYM of 19.16 on, or 17.00's tagSYM)
    pub sym_offsets: (u32, u32),
    /// the static anti-preference sets; empty: they are in TLS (`anti_words`)
    pub anti_rva: Vec<u32>,
    /// a register set's node is `[next, base, low, high]`, not 17.00's `[base, low, high, next]`
    pub next_first: bool,
    /// this build's register number -> 17.00's (RegNorm::ByName)
    by_name: HashMap<u32, u32>,
}

pub const X64_1700: &str = "17.00.61030-x64";
const X86_1700: &str = "17.00.61030-x86";
/// 17.00's first state word (maxLive): the TLS words from 0xf600 on move with it
const STATE_WORD: u32 = 0xf698;

fn table(root: &Path, name: &str) -> Result<Table, String> {
    if name == c2core::DEFAULT_BUILD {
        return Ok(Table::default());
    }
    let p = root.join("tools/c2builds").join(format!("{name}.json"));
    let text = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", p.display()))
}

/// zmmN[h] is 17.00's ymmN[h].
pub(crate) fn zmm(name: &str) -> Option<(&str, bool)> {
    let t = name.strip_prefix("zmm")?;
    let (n, high) = t.strip_suffix('h').map_or((t, false), |n| (n, true));
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some((n, high))
}

/// This build's register numbers to those of the 17.00 build `like`, by name.
fn name_map(root: &Path, t: &Table, like: &str) -> Result<HashMap<u32, u32>, String> {
    let num = |k: &String| k.parse::<u32>().map_err(|_| format!("regnames: {k:?} is not a number"));
    let old: HashMap<String, u32> = table(root, like)?.regnames.iter().map(|(k, n)| Ok((n.clone(), num(k)?))).collect::<Result<_, String>>()?;
    let mut out = HashMap::new();
    for (k, n) in &t.regnames {
        let n = zmm(n).map_or(n.clone(), |(d, h)| format!("ymm{d}{}", if h { "h" } else { "" }));
        if let Some(o) = old.get(&n) {
            out.insert(num(k)?, *o);
        }
    }
    Ok(out)
}

/// How a build is named on a command line (`--c2`).
fn cli_name(b: &str) -> &str {
    if b.starts_with("19.16") { "19.16" } else if b.starts_with("19.29") { "19.29" } else { b }
}

impl Target {
    /// The NColor of the build `name` (or its alias); an error says why there is none to trace.
    pub fn load(root: &Path, name: &str) -> Result<Target, String> {
        let build = c2core::build_name(name);
        let mut t = table(root, &build)?;
        let Some(ncol) = t.hooks.ncol.take() else {
            return Err(if build.starts_with("19.16") || build.starts_with("19.29") {
                format!("c2ncol: build {build} has no internal NColor candidate-loop hooks (35 internal ncolor.obj functions are \
                    static/internal linkage with no public PDB symbols; use `c2trace.py il --c2 {} --at \
                    @NColor@4,@dop2_CodegenUpdate@4` for pass-level NColor IL diffs)", cli_name(&build))
            } else {
                format!("c2ncol: the selected c2 build ({build}) has no NColor hooks (cl 17.00.61030, 19.29, or 19.38: --c2 17.00, \
                    17.00-x86, 19.29, or 19.38)")
            });
        };
        let need = |v: Option<String>, k: &str| v.ok_or_else(|| format!("{build}.json: hooks.{k} is missing"));
        let probes = Probes {
            state: need(t.hooks.ncol_state.take(), "ncol_state")?,
            func: need(t.hooks.ncol_fn.take(), "ncol_fn")?,
            pref: need(t.hooks.ncol_pref.take(), "ncol_pref")?,
            ncol,
        };
        if probes.ncol.len() != 5 {
            return Err(format!("{build}.json: hooks.ncol has {} entries, not 5", probes.ncol.len()));
        }
        let newer = t.dll.snum.as_deref() == Some("4");
        let by_name = match &t.ncol {
            Some(m) if m.reg_norm == RegNorm::ByName => name_map(root, &t, X64_1700)?,
            None if newer && t.arch == Some(toolchain::builds::Arch::X86) => name_map(root, &t, X86_1700)?,
            _ => HashMap::new(),
        };
        let kind = match (t.ncol.take(), t.arch) {
            (Some(m), _) => Kind::Modern(Box::new(m)),
            (None, Some(toolchain::builds::Arch::X86)) => Kind::X86,
            (None, _) => Kind::X64,
        };
        let curfunc = t.dll.curfunctls.unwrap_or_else(|| "dccc".into());
        let sym_offsets = if newer { (4, 0x48) } else { (0x20, 0x44) };
        let (anti_rva, next_first) = match &kind {
            Kind::Modern(m) => (m.anti_rva.clone(), true),
            Kind::X64 | Kind::X86 => (t.anti_rva, newer),
        };
        Ok(Target { build, kind, probes, sym_offsets, anti_rva, next_first, leaf_walk: t.hooks.regs_cand, il_spec: t.hooks.il_spec.unwrap_or_default(), curfunc, by_name })
    }

    pub fn modern(&self) -> Option<&Modern> {
        match &self.kind {
            Kind::Modern(m) => Some(m),
            Kind::X64 | Kind::X86 => None,
        }
    }

    pub fn is_x86(&self) -> bool {
        matches!(self.kind, Kind::X86)
    }

    /// Registers whose initial availability lists are read, by this build's numbers: the integer registers, and the
    /// xmm registers as doubles and as floats.
    pub fn avail_regs(&self) -> Vec<RegNum> {
        match &self.kind {
            Kind::X64 => (1..17).chain(320..352).map(RegNum).collect(),
            // (19.16 has k0..k7 and zmm0..zmm7 before them)
            Kind::X86 if self.next_first => (1..9).chain(205..221).map(RegNum).collect(),
            Kind::X86 => (1..9).chain(189..205).map(RegNum).collect(),
            Kind::Modern(m) => m.avail_regs.clone(),
        }
    }

    /// Registers whose preference windows are read: one per master register.
    pub fn prefwin_regs(&self) -> Vec<RegNum> {
        match &self.kind {
            Kind::X64 => (1..17).chain(112..128).map(RegNum).collect(),
            Kind::X86 if self.next_first => (1..9).chain(93..101).map(RegNum).collect(), // zmm
            Kind::X86 => (1..9).chain(85..93).map(RegNum).collect(),
            Kind::Modern(m) => m.prefwin_regs.clone(),
        }
    }

    /// The TLS words of the anti-preference sets, which the state event reads (none where they are static).
    pub fn anti_words(&self) -> &'static [&'static str] {
        match self.kind {
            _ if !self.anti_rva.is_empty() => &[],
            Kind::X64 => &["t119c8>0", "t119cc>0", "t119d0>0"],
            Kind::X86 => &["t113cc>0"],
            Kind::Modern(_) => &[],
        }
    }

    /// NColor's TLS word `off` (17.00 x64's offset, as the docs give them) in this build.
    pub fn tls(&self, off: u32) -> u32 {
        if !(0xf600..0x10000).contains(&off) {
            return off;
        }
        let first = self.probes.state.split_once("=t").and_then(|(_, t)| t.split_once(">0")).and_then(|(x, _)| u32::from_str_radix(x, 16).ok());
        first.map_or(off, |f| off + f - STATE_WORD)
    }

    /// 17.00's number of this build's register `n`; None: 17.00 has no such register.
    pub fn reg(&self, n: u32) -> Option<RegNum> {
        if (1..=64).contains(&n) {
            return Some(RegNum(n));
        }
        let norm = match self.modern() {
            Some(m) => m.reg_norm,
            None if self.by_name.is_empty() => return Some(RegNum(n)),
            None => RegNorm::ByName,
        };
        match norm {
            RegNorm::ByName => self.by_name.get(&n).copied().map(RegNum),
            RegNorm::Ranges1938 => Some(RegNum(match n {
                120..=135 => n - 120 + 112, // zmm
                152..=167 => n - 152 + 112, // ymm
                200..=215 => n - 200 + 144, // xmm
                360..=375 => n - 360 + 320, // fxmmNl
                392..=407 => n - 392 + 336, // fxmmNs
                _ => n,
            })),
        }
    }

    /// The first node of a register set, `[base, low, high, _]` in 17.00's numbers. Here and in modern builds' `[next,
    /// base, low, high]` it covers 64 registers. (19.16 x86: both nodes where the hook reads two.)
    pub fn bits(&self, w: Vec<u32>) -> BitNode {
        if !self.next_first || w.len() < 4 {
            return BitNode(w);
        }
        let regs: Vec<u32> = w.chunks_exact(4).flat_map(|n| {
            let m = n[2] as u64 | (n[3] as u64) << 32;
            (0..64).filter(move |i| m >> i & 1 != 0).filter_map(move |i| self.reg(n[1].wrapping_add(i))).map(|r| r.0)
        }).collect();
        if self.is_x86() {
            // (its xmm banks are 189..=204 in 17.00: two nodes, which ncolsim reads one after the other)
            let mut nodes: std::collections::BTreeMap<u32, u64> = Default::default();
            for r in &regs {
                *nodes.entry(r & !63).or_default() |= 1 << (r & 63);
            }
            if nodes.is_empty() {
                return BitNode(vec![0; 4]);
            }
            return BitNode(nodes.into_iter().flat_map(|(base, b)| [base, b as u32, (b >> 32) as u32, 0]).collect());
        }
        let Some(base) = regs.first().map(|r| r & !63) else { return BitNode(vec![0; 4]) };
        let bits = regs.iter().filter(|r| (base..base + 64).contains(r)).fold(0u64, |a, r| a | 1 << (*r - base));
        BitNode(vec![base, bits as u32, (bits >> 32) as u32, 0])
    }

    /// FUNC+0xe4 as 17.00 has it: 0x80, floating point, is 0x2000 in 19.29. (19.38's bits are not read: left alone.)
    pub fn func_e4(&self, v: u32) -> u32 {
        if self.modern().is_some_and(|m| m.translate_func_flags) { v & !0x80 | if v & 0x2000 != 0 { 0x80 } else { 0 } } else { v }
    }

    pub fn func_e8(&self, v: u32) -> u32 {
        if self.modern().is_some_and(|m| m.translate_func_flags) { v & !0x1000 } else { v }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn target(name: &str) -> Target {
        Target::load(&c2core::repo_root().unwrap(), name).unwrap()
    }

    #[test]
    fn offsets_and_registers_of_1938() {
        let t = target("19.38");
        assert_eq!([t.tls(0xf640), t.tls(0xf65c), t.tls(0xf6a0)], [0xee50, 0xee6c, 0xeeb0]);
        for (n, o) in [(1, 1), (120, 112), (152, 112), (200, 144), (360, 320), (392, 336)] {
            assert_eq!(t.reg(n), Some(RegNum(o)));
        }
        // [next, base, low, high]: fxmm0l (360 = 320 + 40) is 17.00's 320
        assert_eq!(t.bits(vec![0, 320, 0, 1 << 8]), BitNode(vec![320, 1, 0, 0]));
        assert_eq!((t.func_e4(0x2000), t.func_e8(0x1000)), (0x2000, 0x1000));
    }

    #[test]
    fn registers_of_1929_by_name() {
        let t = target("19.29");
        let root = c2core::repo_root().unwrap();
        let number = |b: &str, n: &str| table(&root, b).unwrap().regnames.iter().find(|x| x.1 == n).and_then(|x| x.0.parse::<u32>().ok());
        for (new, old) in [("ixmm0", "ixmm0"), ("fxmm0l", "fxmm0l"), ("zmm0", "ymm0")] {
            assert_eq!(t.reg(number("19.29.30159-x64", new).unwrap()), number(X64_1700, old).map(RegNum), "{new}");
        }
        assert_eq!(t.reg(99999), None);
        // a set with one register 17.00 has (552 is 320) and one it has not
        assert_eq!(t.bits(vec![0, 552, 1, 1 << 18]), BitNode(vec![320, 1, 0, 0]));
        assert_eq!((t.func_e4(0x2000), t.func_e4(0x80), t.func_e8(0x1000)), (0x2080, 0, 0));
    }

    #[test]
    fn builds_without_the_probes() {
        let root = c2core::repo_root().unwrap();
        assert!(Target::load(&root, "19.16").unwrap_err().contains("ncolor.obj"));
        assert!(Target::load(&root, "").unwrap_err().contains("no NColor hooks"));
        assert!(target("17.00-x86").is_x86());
        assert_eq!(target("17.00-x86").tls(0xf65c), 0xf65c - 0x38);
        let t = target("19.16-x86");
        assert_eq!((t.is_x86(), t.tls(0xf640), t.sym_offsets), (true, 0xfde8, (4, 0x48)));
        assert_eq!((t.anti_rva.as_slice(), t.anti_words().len()), (&[0x6dfce4][..], 0));
        // xmm0, fxmm0l, fxmm0s, zmm7 (17.00's ymm7), edi, k0
        assert_eq!([117, 205, 213, 100, 8, 76].map(|n| t.reg(n).map(|r| r.0)), [Some(101), Some(189), Some(197), Some(92), Some(8), None]);
        assert_eq!(t.bits(vec![0, 0, 0x1de, 0]).0, [0, 0x1de, 0, 0]);
        // fxmm0l..fxmm7l
        assert_eq!(t.bits(vec![0, 192, 0xff << 13, 0]).0, [128, 0, 7 << 29, 0, 192, 0x1f, 0, 0]);
        // xmm0s..xmm7s: 189..=196, over two nodes
        assert_eq!(t.bits(vec![1, 128, 0, 7 << 29, 0, 192, 0x1f, 0]).0, [128, 0, 0xff << 13, 0]);
        assert_eq!(target("17.00-x86").bits(vec![0, 0x1de, 0, 0]).0, [0, 0x1de, 0, 0]);
    }
}
