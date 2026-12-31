//! What the x64 tools read of c2.dll: the K8 and Atom cost rows, the register and opcode names, and the 19.29 / 19.38
//! translations to the 17.00 model (docs/c2/port-1929.md, port-1938.md).

use super::sim::SYN_BASE;
use crate::build::{cstr, le32, read_pe, Result, Sched};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

pub const BUILD_17: &str = "17.00.61030-x64";
/// Rows of the 17.00 model tables.
const ROWS_17: i64 = 0x4f5;

pub type Row = (i64, i64, i64);

/// The VS2019 / VS2022 schedulers: the same source with the same DAGNODE, SYM and SparseBitVector layouts, on tuples /
/// leaves that sit at 17.00's offsets in 19.29 and 4 bytes lower in 19.38.
pub struct Modern {
    /// OpSchedInfoAtom (SchmdInitialize)
    atom: i64,
    /// a memory leaf's address-form pseudo-opcode minus 17.00's: the opcode tables' size difference
    pub form: i64,
    /// register number of bnd0
    pub bnd: i64,
    /// RVA of the per-opcode words of the partial-vector anti-edge rule; None: no such rule
    widen: Option<i64>,
    /// unnamed tuple opcodes the DAG builder tests by number -> 17.00's
    pseudo: &'static [(i64, i64)],
    /// probe 10 (variables sharing a stack slot with an address-taken one) is installed
    pub slot: bool,
    /// the limit of the prologue counters, where it is not 25
    pub prolog_max: Option<i64>,
    /// the probe logs after SchmdSchedulingInstr counted the node
    pub prolog_after: bool,
}

pub const M1929: Modern = Modern {
    atom: 0x10065a20,
    form: 0x705 - 0x4f6,
    bnd: 616,
    widen: None,
    pseudo: &[(0x7cf, 0x577), (0x7e8, 0x58f), (0x7f7, 0x59e)],
    slot: true,
    prolog_max: None,
    prolog_after: false,
};

/// 19.38: SchmdCheckPrologConstraint 0x102e1cf4 (limit 0x17); SchmdSchedulingInstr 0x102e224f counts the issued node
/// before the probe.
pub const M1938: Modern = Modern {
    atom: 0x1006ca68,
    form: 0x7a5 - 0x4f6,
    bnd: 424,
    widen: Some(0x890f0),
    pseudo: &[],
    slot: false,
    prolog_max: Some(23),
    prolog_after: true,
};

pub fn modern_of(build: &str) -> Option<&'static Modern> {
    match build {
        "19.29.30159-x64" => Some(&M1929),
        "19.38.33145-x64" => Some(&M1938),
        _ => None,
    }
}

pub struct C17 {
    k8: Vec<Row>,
    atom: Vec<Row>,
    /// register name -> number
    pub regs: HashMap<String, i64>,
}

#[derive(Default)]
struct Synthetic {
    atom: BTreeMap<i64, Row>,
    k8: BTreeMap<i64, Row>,
}

pub struct K8Table {
    pub rows: Vec<Row>,
    pub opcount: i64,
    pub va: i64,
    pub names: HashMap<String, usize>,
}

/// The tables of one run, each read when first asked for.
pub struct Tables<'a> {
    pub b: &'a Sched,
    c17: OnceLock<Option<C17>>,
    regnames17: OnceLock<Result<HashMap<String, i64>>>,
    leafnames: OnceLock<Result<HashMap<String, i64>>>,
    opc38: OnceLock<Result<HashMap<i64, i64>>>,
    syn: Mutex<Synthetic>,
    widen: OnceLock<Option<Vec<u8>>>,
}

fn urows(pe: &toolchain::image::Pe, va: i64, n: i64) -> Result<Vec<Row>> {
    (0..n).map(|i| crate::build::urow3(pe, va + 12 * i).ok_or_else(|| format!("no scheduler row at {:x}", va + 12 * i))).collect()
}

impl<'a> Tables<'a> {
    pub fn new(b: &'a Sched) -> Tables<'a> {
        Tables { b, c17: OnceLock::new(), regnames17: OnceLock::new(), leafnames: OnceLock::new(), opc38: OnceLock::new(),
                 syn: Default::default(), widen: OnceLock::new() }
    }

    pub fn modern(&self) -> Option<&'static Modern> {
        modern_of(&self.b.name)
    }

    /// The 17.00 x64 c2.dll the model rows are read from (C2_TOOLCHAIN_DIR counts).
    pub fn c2_1700_path(&self) -> Option<String> {
        let ws = &self.b.ws;
        let tc = ws.original_c2(&toolchain::builds::BuildId::named(BUILD_17));
        [ws.path("work/vs2012/bin/c2_x64_1700.dll"), tc].into_iter().find(|p| std::path::Path::new(p).exists())
    }

    fn c17(&self) -> Result<&C17> {
        let got = self.c17.get_or_init(|| {
            let pe = read_pe(&self.c2_1700_path()?).ok()?;
            let regs = (1..364).map(|r| Some((cstr(&pe, le32(&pe, 0x10001ff0 + 4 * r)?)?, r))).collect::<Option<_>>()?;
            Some(C17 { k8: urows(&pe, 0x10012788, ROWS_17).ok()?, atom: urows(&pe, 0x10023ac0, ROWS_17).ok()?, regs })
        });
        got.as_ref().ok_or_else(|| "the 17.00 x64 c2.dll is not set up (c2stage_vs2012.py, then c2build.py setup --c2 17.00)".into())
    }

    fn model_row(&self, atom: bool, opc: i64) -> Result<Option<Row>> {
        if 0 < opc && opc < ROWS_17 {
            let c = self.c17()?;
            return Ok((if atom { &c.atom } else { &c.k8 }).get(opc as usize).copied());
        }
        if opc >= SYN_BASE {
            let s = self.syn.lock().map_err(|_| "poisoned")?;
            return Ok((if atom { &s.atom } else { &s.k8 }).get(&opc).copied());
        }
        Ok(None)
    }

    pub fn atom_row(&self, opc: i64) -> Result<Row> {
        Ok(self.model_row(true, opc)?.unwrap_or((0, 0, 0)))
    }

    pub fn atom_row_if(&self, opc: i64) -> Result<Option<Row>> {
        self.model_row(true, opc)
    }

    pub fn k8_row(&self, opc: i64) -> Result<Option<Row>> {
        self.model_row(false, opc)
    }

    /// An export's `oprows` ({synthetic model opcode: [atom row, k8 row]}).
    pub fn install_oprows(&self, rows: &super::types::OpRows) -> Result<()> {
        let mut s = self.syn.lock().map_err(|_| "poisoned")?;
        for (k, v) in rows {
            let id: i64 = k.parse().map_err(|_| format!("oprows: opcode {:?}", k))?;
            let row = |i: usize| v.get(i).and_then(|r| Some((*r.first()?, *r.get(1)?, *r.get(2)?))).unwrap_or((0, 0, 0));
            s.atom.insert(id, row(0));
            s.k8.insert(id, row(1));
        }
        Ok(())
    }

    /// {opcode: [atom row, k8 row]} of the synthetic opcodes among `used`.
    pub fn oprows_of(&self, used: &std::collections::BTreeSet<i64>) -> Result<super::types::OpRows> {
        let s = self.syn.lock().map_err(|_| "poisoned")?;
        let v = |m: &BTreeMap<i64, Row>, op: i64| {
            let r = m.get(&op).copied().unwrap_or((0, 0, 0));
            vec![r.0, r.1, r.2]
        };
        Ok(used.iter().map(|&op| (op.to_string(), vec![v(&s.atom, op), v(&s.k8, op)])).collect())
    }

    /// Register names -> number of c2 17.00 (the build table's `regnames`, else the DLL).
    fn regnames17(&self) -> Result<&HashMap<String, i64>> {
        self.regnames17
            .get_or_init(|| {
                let p = std::path::Path::new(&self.b.ws.root).join("tools/c2builds").join(format!("{}.json", BUILD_17));
                #[derive(serde::Deserialize)]
                struct T {
                    regnames: Option<HashMap<String, String>>,
                }
                let tab: Option<T> = std::fs::read(&p).ok().and_then(|x| serde_json::from_slice(&x).ok());
                match tab.and_then(|t| t.regnames) {
                    Some(t) => t.into_iter().map(|(r, n)| Ok((n, r.parse().map_err(|_| "regnames: a number".to_string())?))).collect(),
                    None => Ok(self.c17()?.regs.clone()),
                }
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn regnames(&self) -> Result<&HashMap<String, i64>> {
        self.regnames17()
    }

    /// Register names the IL reader accepts: the 17.00 table plus 19.38's AVX-512 / mask / bounds names mapped to the
    /// model's register families (zmmN/ymmN/xmmN 0..15 -> 112+N, 16..31 -> 600+N; k0..7 -> 500..507; bnd0..3 ->
    /// 520..523; tmm0..7 -> 560..567).
    pub fn leafnames(&self) -> Result<&HashMap<String, i64>> {
        self.leafnames
            .get_or_init(|| {
                let mut r = self.regnames17()?.clone();
                let mut add = |k: String, v: i64| {
                    r.entry(k).or_insert(v);
                };
                for n in 0..32 {
                    let v = if n < 16 { 112 + n } else { 600 + n };
                    add(format!("zmm{}", n), v);
                    if n >= 16 {
                        add(format!("ymm{}", n), v);
                        add(format!("xmm{}", n), v);
                        for suf in ["h", "l", "s", "W"] {
                            add(format!("xmm{}{}", n, suf), v);
                        }
                        add(format!("fxmm{}l", n), 800 + n);
                        add(format!("fxmm{}s", n), 832 + n);
                    }
                }
                for n in 0..8 {
                    add(format!("k{}", n), 500 + n);
                    add(format!("tmm{}", n), 560 + n);
                }
                for n in 0..4 {
                    add(format!("bnd{}", n), 520 + n);
                }
                Ok(r)
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    /// A bit in a 19.29 / 19.38 register set (SparseBitVector, DagAddRegsetDef) -> the driven 17.00 model's register
    /// number: a zmm/ymm/xmm 512-bit root is vector family 112+N (zmm16..31, past the model's 16 classes, get
    /// synthetic ids), k0..7 and bnd0..3 get synthetic ids that cannot overlap GP/vector/mmx registers. A number above
    /// xmm31 (a part of a register, xmm0h) goes by its name in the build table's `regnames`.
    pub fn kill_reg(&self, r: i64, bnd: i64, names: bool) -> Result<i64> {
        let vec = |n: i64| if n < 16 { 112 + n } else { 600 + n };
        Ok(match r {
            120..=151 => vec(r - 120),
            152..=183 => vec(r - 152),
            184..=199 => 112 + (r - 184),
            200..=231 => vec(r - 200),
            104..=111 => 500 + (r - 104),
            _ if (bnd..=bnd + 3).contains(&r) => 520 + (r - bnd),
            _ if names && r > 231 => match self.b.regnames().and_then(|m| m.get(&r.to_string())) {
                Some(n) => self.leafnames()?.get(n).copied().unwrap_or(r),
                None => r,
            },
            _ => r,
        })
    }

    /// 19.38 (or 19.29) tuple opcode -> a 17.00 opcode with the same scheduler model row (or a synthetic model opcode
    /// SYN_BASE + the raw opcode, with its own rows, when there is none). 19.38's name table has duplicates (two movsd
    /// / movss / ..) and renamed entries (17.00 movsdx is 19.38 movsd); after the k-th same-name occurrence an extra
    /// one takes the 17.00 opcode `_name` or same-name entry with the same OpSchedInfoAtom + K8 row pair; movsd maps
    /// to movsdx / _movsd, a bnd-prefixed branch / call to the unprefixed one when the rows match. Everything else
    /// keeps its own rows under SYN_BASE + raw index; raw opcodes outside the name table map to 0, except the build's
    /// `pseudo` opcodes.
    pub fn opcode(&self, raw: i64) -> Result<i64> {
        let Some(m) = self.modern() else { return Ok(raw) };
        let map = self.opc38.get_or_init(|| self.map_opcodes(m)).as_ref().map_err(Clone::clone)?;
        Ok(match map.get(&raw) {
            Some(&v) if v != 0 => v,
            _ => m.pseudo.iter().find(|p| p.0 == raw).map_or(0, |p| p.1),
        })
    }

    fn map_opcodes(&self, m: &Modern) -> Result<HashMap<i64, i64>> {
        #[derive(serde::Deserialize)]
        struct Dll {
            opname: String,
            opcount: String,
        }
        #[derive(serde::Deserialize)]
        struct T {
            dll: Dll,
        }
        let h = crate::build::hex;
        let p = std::path::Path::new(&self.b.ws.root).join("tools/c2builds").join(format!("{}.json", BUILD_17));
        let t17: T = serde_json::from_slice(&std::fs::read(&p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let Some(p17) = self.c2_1700_path() else { return Ok(HashMap::new()) };
        let (pe38, pe17) = (read_pe(&self.b.orig_c2())?, read_pe(&p17)?);
        let names = |pe: &toolchain::image::Pe, va: i64, n: i64| -> Vec<String> {
            (0..n).map(|i| le32(pe, va + 4 * i).and_then(|p| cstr(pe, p)).unwrap_or_else(|| "__proto__".into())).collect()
        };
        let rows = |pe: &toolchain::image::Pe, va: i64, n: usize| -> Vec<Option<Row>> {
            (0..n as i64).map(|i| crate::build::urow3(pe, va + 12 * i)).collect()
        };
        let count = |x: &str| h(x);
        let (_, opname38, opcount38) = self.b.opsched_k8()?;
        let n38 = names(&pe38, self.b.opname_key().map(h).unwrap_or(Ok(opname38))?, opcount38);
        let k8_38 = self.b.opsched_k8().map(|x| x.0)?;
        let n17 = names(&pe17, count(&t17.dll.opname)?, count(&t17.dll.opcount)?);
        let (r38, rk38) = (rows(&pe38, m.atom, n38.len()), rows(&pe38, k8_38, n38.len()));
        let (r17, rk17) = (rows(&pe17, 0x10023ac0, n17.len()), rows(&pe17, 0x10012788, n17.len()));
        let mut occ17: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, nm) in n17.iter().enumerate() {
            occ17.entry(nm.as_str()).or_default().push(i);
        }
        let find17 = |nm: &str, pair: (Option<Row>, Option<Row>)| -> i64 {
            let mut c: Vec<usize> = occ17.get(nm).into_iter().flatten().copied().filter(|&j| (r17[j], rk17[j]) == pair).collect();
            c.dedup();
            if c.len() == 1 { c[0] as i64 } else { 0 }
        };
        let mut seen: HashMap<&str, usize> = HashMap::new();
        let mut out = HashMap::new();
        let mut syn = self.syn.lock().map_err(|_| "poisoned")?;
        for (i, nm) in n38.iter().enumerate() {
            let k = *seen.entry(nm.as_str()).or_insert(0);
            *seen.entry(nm.as_str()).or_insert(0) += 1;
            let pair = (r38[i], rk38[i]);
            let mut v = if nm == "movsd" {
                // 19.38 renamed 17.00's movsdx / _movsd
                ["movsdx", "_movsd"].get(k).map_or(0, |a| find17(a, pair))
            } else if let Some(&j) = occ17.get(nm.as_str()).and_then(|v| v.get(k)) {
                j as i64
            } else {
                match find17(nm, pair) {
                    0 => find17(&format!("_{}", nm), pair),
                    v => v,
                }
            };
            if v == 0 {
                if let Some(base) = nm.strip_prefix("bnd ") {
                    for cand in [base.to_string(), format!("_{}", base)] {
                        let c = occ17.get(cand.as_str()).into_iter().flatten().copied().filter(|&j| (r17[j], rk17[j]) == pair).min();
                        if let Some(j) = c {
                            v = j as i64;
                            break;
                        }
                    }
                }
            }
            if v == 0 && i > 0 {
                v = SYN_BASE + i as i64;
                syn.atom.insert(v, r38[i].unwrap_or((0, 0, 0)));
                syn.k8.insert(v, rk38[i].unwrap_or((0, 0, 0)));
            }
            out.insert(i as i64, v);
        }
        Ok(out)
    }

    /// 19.38 DagBuildGraph 0x102b2f1a / 0x102b35dc: for a destination register SYM whose class bits are 0xe000 /
    /// 0xf000 / 0x10000 (vector partial/full registers), the anti-edge check (destination against stored uses)
    /// replaces it by its root SYM when the per-opcode word at 0x100890f0 + 8*opcode lacks bit 0x100000. True/output
    /// edges and the stored definitions keep the partial SYM. -> True when that root replacement applies.
    pub fn widens(&self, raw: i64) -> Result<bool> {
        let Some(tab) = self.modern().and_then(|m| m.widen) else { return Ok(false) };
        let img = self.widen.get_or_init(|| {
            let pe = read_pe(&self.b.orig_c2()).ok()?;
            let base = pe.base as i64;
            let data = pe.read((base + tab) as u32, 8 * 0x1000).to_vec();
            Some(data)
        });
        let img = img.as_ref().ok_or_else(|| format!("{}: cannot be read", self.b.orig_c2()))?;
        let o = usize::try_from(8 * raw).unwrap_or(usize::MAX);
        Ok(img.get(o..o.saturating_add(8)).and_then(|x| x.try_into().ok()).is_some_and(|x: [u8; 8]| u64::from_le_bytes(x) & 0x100000 == 0))
    }

    /// The build's _OpSchedInfoK8 and opcode names.
    pub fn k8_table(&self) -> Result<K8Table> {
        let (va, opname, opcount) = self.b.opsched_k8()?;
        let pe = self.b.image()?;
        let rows = urows(&pe, va, opcount)?;
        let mut names = HashMap::new();
        for i in 0..opcount {
            if let Some(n) = le32(&pe, opname + 4 * i).and_then(|p| cstr(&pe, p)).filter(|n| !n.is_empty()) {
                names.entry(n).or_insert(i as usize);
            }
        }
        Ok(K8Table { rows, opcount, va, names })
    }

}
