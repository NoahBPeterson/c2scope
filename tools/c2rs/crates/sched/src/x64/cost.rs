//! Latency, unit, decoder class, issue port and throughput of an instruction: OpSchedInfoK8 (sched17.md 6.x) and
//! OpSchedInfoAtom with their callbacks (sched17.md 7).

use super::il::{imm, reginfo, IlTuple, Leaf, CC, RDI, RSI, RSP};
use super::tables::{Row, Tables};
use super::types::SelEntry;
use crate::build::Result;

fn s8(x: i64) -> i64 {
    x as u8 as i8 as i64
}

/// K8 decoder class of an issued node: OPSCHEDINFO K8 row +4, two bits, shifted by 2 when a source leaf is memory
/// (kind 5 / 6), by 4 when a destination leaf is; bit 6 (a callback) -> None. The build's own table.
pub fn k8_decoder(rows: &[Row], opc: Option<i64>, srck: &[i64], dstk: &[i64]) -> Option<i64> {
    let Some(opc) = opc.filter(|&o| 0 < o && (o as usize) < rows.len()) else { return Some(1) };
    decoder(rows[opc as usize].1, srck.iter().copied(), dstk.iter().copied())
}

fn decoder(d: i64, mut src: impl Iterator<Item = i64>, mut dst: impl Iterator<Item = i64>) -> Option<i64> {
    if d & 0x40 != 0 {
        return None;
    }
    let mem = |k: i64| k == 5 || k == 6;
    let shift = if src.any(mem) { 2 } else if dst.any(mem) { 4 } else { 0 };
    Some(d >> shift & 3)
}

pub fn k8_dec(tables: &Tables, t: &IlTuple) -> Result<Option<i64>> {
    Ok(match tables.k8_row(t.opc)? {
        Some(r) if t.opc != 0 => decoder(r.1, t.src.iter().map(|l| l.kind), t.dst.iter().map(|l| l.kind)),
        _ => Some(1),
    })
}

/// SchmdDagLatency (K8): OpSchedInfoK8 +0 (bit 16: SchmdLatencyCallbacks 0x100e4a70), + 1.
pub fn k8_latency(tables: &Tables, t: &IlTuple) -> Result<i64> {
    let Some(r) = tables.k8_row(t.opc)? else { return Ok(1) };
    if r.0 & 0x10000 != 0 {
        return Ok(k8_latency_callback(t) + 1);
    }
    let mem = t.has_mem(true, true);
    Ok(s8(r.0) + 1 + if mem { s8(r.0 >> 8) } else { 0 })
}

/// SchmdLatencyCallbacks, K8 cases as read (sched17.md 6.x); ms / md = a memory source / destination.
fn k8_latency_callback(t: &IlTuple) -> i64 {
    let opc = t.opc;
    let size = t.dst.first().map_or(t.ty & 0xfff, |l| l.ty & 0xfff);
    let (ms, md) = (t.has_mem(false, true) as i64, t.has_mem(true, false) as i64);
    let sz = t.ty & 0xfff;
    if opc == 0x114 {
        return 3 + (size == 2) as i64; // lea: 3, 4 when the destination size field is 2
    }
    if (0xf4..=0xf6).contains(&opc) || opc == 0x163 {
        return match sz {
            1 | 4 => 3 * (ms + 1),
            2 => 3 * ms + 4,
            _ => 3 * ms + 5,
        }; // imul / mul
    }
    if opc == 0xf3 {
        return ms + 8 * sz + 10; // idiv
    }
    if opc == 0x76 {
        return 8 * sz + 8; // div
    }
    if opc <= 0x15 && opc != 0x10 {
        return 1 + (opc != 0x12) as i64;
    }
    if opc == 0x13c {
        return md + 2;
    }
    if (0x13d..=0x157).contains(&opc) {
        const K: [i64; 27] = [0, 1, 6, 6, 0, 2, 3, 6, 4, 6, 6, 4, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 5, 5, 6, 6];
        match K[(opc - 0x13d) as usize] {
            0 => return 2 * ms + md + 2,
            1 => {
                if md != 0 {
                    return 2;
                }
                let s0 = t.src.first();
                return if s0.is_some_and(|s| s.kind == 1 && matches!(s.ty >> 12 & 0x1f, 1 | 2)) { 9 } else { 4 };
            }
            2 => return md + 2,
            3 => return 5 * ms + 2 * md + 2,
            4 => return 2 * ms + 2,
            5 => return ms + 2,
            _ => {}
        }
    }
    if 0x158 < opc && opc <= 0x15a {
        return ms + 2;
    }
    if (0x15b..=0x15f).contains(&opc) || opc == 0x32b {
        return 5 * ms + 2 * md + 2;
    }
    // default (mov, _emov, movzx ...): 4 load, 3 store, 1 register
    if ms != 0 {
        4
    } else if md != 0 {
        3
    } else {
        1
    }
}

/// SchmdInstrFuncUnitID: the first unit u with OPSCHEDINFO +8 & M[u], M = {2, 1, 4, 8, 0x10}; else 0.
pub fn k8_unit(tables: &Tables, t: &IlTuple) -> Result<i64> {
    if !t.instr {
        return Ok(0);
    }
    Ok(tables.k8_row(t.opc)?.map_or(0, |r| unit_of(r.2, &[2, 1, 4, 8, 0x10])))
}

fn unit_of(mask: i64, masks: &[i64]) -> i64 {
    masks.iter().position(|b| mask & b != 0).unwrap_or(0) as i64
}

/// A leaf as the Atom callbacks see it: kind, +0x10 & 0xfff, (+0x10 >> 12) & 0x1f, +0x28, +0x2c, +8.
#[derive(Clone, Debug, Default)]
pub struct VLeaf {
    pub kind: Option<i64>,
    pub size: Option<i64>,
    pub cls: Option<i64>,
    pub lo: Option<i64>,
    pub hi: Option<i64>,
    pub w8: Option<i64>,
    pub base: Option<i64>,
    pub index: Option<i64>,
}

/// A "tuple view" for the Atom callbacks, from the issue probe or from the IL.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub opc: i64,
    pub size: Option<i64>,
    pub kind: Option<i64>,
    pub src: Vec<VLeaf>,
    pub dst: Vec<VLeaf>,
}

impl View {
    pub fn of_sel(s: &SelEntry) -> View {
        let leaves = |kinds: &Option<Vec<i64>>, words: &Option<Vec<Vec<i64>>>| -> Vec<VLeaf> {
            kinds.iter().flatten().enumerate().map(|(i, &k)| {
                let w: &[i64] = words.as_ref().and_then(|v| v.get(i)).map_or(&[], Vec::as_slice);
                let ty = w.first().copied();
                VLeaf { kind: Some(k), size: ty.map(|t| t & 0xfff), cls: ty.map(|t| t >> 12 & 0x1f), lo: w.get(1).copied(),
                        hi: w.get(2).copied(), w8: w.get(3).copied(), base: None, index: None }
            }).collect()
        };
        View { opc: s.opc.unwrap_or(0), size: s.ttype.map(|t| t & 0xfff), kind: None, src: leaves(&s.srck, &s.srcw), dst: leaves(&s.dstk, &s.dstw) }
    }

    /// The view of an IL tuple (+0x2c and +8 are not in the IL dump: hi = 0, w8 unknown).
    pub fn of_il(t: &IlTuple) -> View {
        let lv = |l: &Leaf| {
            let lo = match imm(l) {
                Some(v) => Some(v & 0xffffffff),
                None => l.w28,
            };
            VLeaf { kind: Some(l.kind), size: Some(l.ty & 0xfff), cls: Some(l.ty >> 12 & 0x1f), lo, hi: Some(0), w8: None,
                    base: l.base, index: l.index }
        };
        View { opc: t.opc, size: Some(t.ty & 0xfff), kind: Some(t.kind), src: t.src.iter().map(lv).collect(), dst: t.dst.iter().map(lv).collect() }
    }

    /// SchmdHasMemoryAccesses: a leaf of kind 6, 3, 4 or 2.
    fn mem(&self, dst: bool, src: bool) -> bool {
        let empty: &[VLeaf] = &[];
        let d = if dst { &self.dst[..] } else { empty };
        let s = if src { &self.src[..] } else { empty };
        d.iter().chain(s).any(|l| matches!(l.kind, Some(2 | 3 | 4 | 6)))
    }

    fn src(&self, i: usize) -> VLeaf {
        self.src.get(i).cloned().unwrap_or_default()
    }

    fn dst(&self, i: usize) -> VLeaf {
        self.dst.get(i).cloned().unwrap_or_default()
    }
}

/// The src[1] test shared by several callbacks: an ICONST (7), kind 4, kind 3 unless +8 == 0x4fc, kind 5 with +8 0x502
/// / 0x503 (w8 unknown: kind 3 counts, kind 5 does not).
fn imm_kind(l: &VLeaf) -> bool {
    matches!(l.kind, Some(7 | 4)) || (l.kind == Some(3) && l.w8 != Some(0x4fc)) || (l.kind == Some(5) && matches!(l.w8, Some(0x502 | 0x503)))
}

fn imm1(l: &VLeaf) -> bool {
    l.kind == Some(7) && l.lo == Some(1) && l.hi.unwrap_or(0) == 0
}

/// SchmdDagIssuePort 0x10253ab0: 0x10 port 0, 0x20 port 1, 0x40 either, 0x30 not pairable.
pub fn atom_port(tables: &Tables, t: &View) -> Result<i64> {
    let w = tables.atom_row(t.opc)?.2;
    if w == 0 {
        return Ok(0x30);
    }
    if w & 0x20000 != 0 {
        return Ok(atom_port_callback(t));
    }
    if t.mem(true, true) && w & 0xf000 != 0 {
        return Ok((w >> 8) & 0xf0);
    }
    Ok(w & 0xf0)
}

/// SchmdPortCallbacks 0x10253cd0.
fn atom_port_callback(t: &View) -> i64 {
    let (opc, s1) = (t.opc, t.src(1));
    if opc == 0x12 {
        // bt: register 0x20; memory: by the bit operand
        if !t.mem(false, true) {
            return 0x20;
        }
        return if s1.kind == Some(1) { 0x30 } else { 0x40 };
    }
    if opc <= 0xf6 {
        return if t.size == Some(4) { 0x10 } else { 0x30 }; // _imul2 / _imul3: 32-bit on port 0, else not pairable
    }
    if opc == 0x103 {
        return if matches!(t.src(0).kind, Some(4 | 1)) { 0x20 } else { 0x30 }; // jmp
    }
    if opc == 0x1e2 || opc <= 0x1eb {
        return if imm_kind(&s1) { 0x10 } else { 0x30 }; // psll* / psr*: an immediate count on port 0
    }
    if imm1(&s1) { 0x10 } else { 0x30 } // rcl: by 1
}

/// SchmdDagThroughput 0x10253be0: OpSchedInfoAtom +4 (bit 16: SchmdThroughputCallbacks + 1), else byte 0 + 1 + byte 1
/// with a memory leaf.
pub fn atom_throughput(tables: &Tables, t: &View) -> Result<i64> {
    let w = tables.atom_row(t.opc)?.1;
    if w & 0x10000 != 0 {
        return Ok(atom_throughput_callback(t) + 1);
    }
    Ok(s8(w) + 1 + if t.mem(true, true) { s8(w >> 8) } else { 0 })
}

/// SchmdThroughputCallbacks 0x10253dc0.
fn atom_throughput_callback(t: &View) -> i64 {
    let (opc, sz) = (t.opc, t.size);
    let (s0, s1, d0) = (t.src(0), t.src(1), t.dst(0));
    let (ms, md) = (t.mem(false, true) as i64, t.mem(true, false) as i64);
    let two = (sz == Some(2)) as i64;
    match opc {
        0xf5 | 0xf6 => match sz {
            Some(2) => ms + 4, // _imul2 / _imul3
            Some(4) => 0,
            _ => if imm_kind(&s1) { 0xc } else { 9 },
        },
        0x12 => if ms != 0 && s1.kind == Some(1) { 7 } else { 0 }, // bt
        o if o <= 0x15 => {
            // btc btr bts
            if md == 0 {
                0
            } else if s1.kind == Some(1) {
                9 + two
            } else {
                1
            }
        }
        0x18 => if matches!(s0.kind, Some(4 | 1)) { 0 } else { 1 }, // call
        0x69 | 0x6f => (d0.size != Some(4)) as i64 + 6 + ms,        // cvtss2si / cvttss2si
        o if o <= 0xf6 => match s0.size {
            Some(1) => 0x1f, // div / idiv: by the operand size
            Some(2) => 0x28,
            Some(4) => 0x37,
            _ => 0xc3,
        },
        0x163 => if s0.size == Some(8) { 10 } else { ms + 4 }, // mul
        o if o <= 0x1e7 => if imm_kind(&s1) { 0 } else { ms }, // psrad / psraw
        0x200 => if imm1(&s1) { 0 } else { 0xc },              // rcl
        0x203 => if imm1(&s1) { if md != 0 { 5 } else { 3 } } else { 10 }, // rcr
        0x289 => if sz == Some(4) { if md != 0 { 2 } else { 0 } } else { 9 }, // shld
        _ => if sz == Some(4) { if md != 0 { 2 } else { 0 } } else { 7 },     // shrd
    }
}

/// SchmdDagLatency with OpSchedInfoAtom: +0 as on K8 (bit 16: the Atom half of SchmdLatencyCallbacks, + 1).
pub fn atom_latency(tables: &Tables, t: &View) -> Result<i64> {
    let w = tables.atom_row(t.opc)?.0;
    if w & 0x10000 != 0 {
        return Ok(atom_latency_callback(t) + 1);
    }
    Ok(s8(w) + 1 + if t.mem(true, true) { s8(w >> 8) } else { 0 })
}

/// SchmdLatencyCallbacks, Atom (cold 0x102df85b).
fn atom_latency_callback(t: &View) -> i64 {
    let (opc, sz) = (t.opc, t.size);
    let (s0, s1, d0) = (t.src(0), t.src(1), t.dst(0));
    let (ms, md) = (t.mem(false, true) as i64, t.mem(true, false) as i64);
    let two = (sz == Some(2)) as i64;
    match opc {
        0x143 | 0x15e => if ms != 0 { 2 } else { (md != 0) as i64 }, // movdqu / movupd
        0x15f => if md != 0 { 1 } else if ms != 0 { 2 } else { 0 },  // movups
        0x18 | 0x103 => if matches!(s0.kind, Some(4 | 1)) { 0 } else { 1 }, // call / jmp
        0x12 => if ms == 0 { 0 } else { (s0.size == Some(2)) as i64 + if s1.kind == Some(1) { 8 } else { 0 } }, // bt
        o if o <= 0x15 => if ms == 0 { 0 } else { two + if s1.kind == Some(1) { 0xa } else { 1 } }, // btc btr bts
        0x66 => if ms != 0 { 4 } else { (s0.size == Some(4)) as i64 + 5 }, // cvtsi2sd
        0x67 => if ms != 0 { 6 } else { (s0.size != Some(4)) as i64 + 5 }, // cvtsi2ss
        0x76 | 0xf3 => match s0.size {
            Some(1) => 0x20, // div / idiv
            Some(2) => 0x29,
            Some(4) => 0x38,
            _ => 0xc4,
        },
        0xf5 | 0xf6 => match sz {
            Some(2) => ms + 5, // _imul2 / _imul3
            Some(4) => 4,
            _ => if imm_kind(&s1) { 0xd } else { 0xa },
        },
        o if o <= 0x142 && o > 0x6f => {
            // movd ...: an integer register destination
            if matches!(d0.cls.unwrap_or(0), 1..=4) && d0.kind == Some(1) { 2 } else { 0 }
        }
        o if o <= 0x6f => (d0.size != Some(4)) as i64 + 7 + ms, // cvtss2si / cvttss2si
        0x15b | 0x160 => if sz == Some(2) { ms + 1 } else { 0 }, // movsx / movzx
        0x163 => if s0.size == Some(8) { 0xb } else { ms + 5 }, // mul
        0x200 => if imm1(&s1) { 0 } else { 0xd },               // rcl
        0x203 => if imm1(&s1) { if md != 0 { 6 } else { 4 } } else { 0xb }, // rcr
        0x289 | 0x28b => {
            // shld / shrd
            if sz == Some(4) {
                (if md != 0 { 2 } else { 0 }) + 1
            } else if opc == 0x289 {
                0xa
            } else {
                8
            }
        }
        _ => if imm_kind(&s1) { 0 } else { ms + 1 }, // psll* / psr*
    }
}

/// SchmdInstrFuncUnitID with the Atom masks {2, 1, 4, 0, 0} on the port word.
pub fn atom_unit(tables: &Tables, t: &View) -> Result<i64> {
    Ok(tables.atom_row_if(t.opc)?.map_or(0, |r| unit_of(r.2, &[2, 1, 4, 0, 0])))
}

/// SchAtomHasImplicitSPUpdate 0x102260a0: call, _epop/_epush/_eret, leave, pop, push, pushf, ret/fatret/retf.
fn implicit_sp(opc: i64) -> bool {
    matches!(opc, 0x18 | 0x80 | 0x81 | 0x82 | 0x115 | 0x1d4 | 0x1fd | 0x1fe | 0x212 | 0x213 | 0x214)
}

/// SchAtomAgiStall 0x10225d80 (producer / consumer views; reg: the register of the edge): 3 when the consumer computes
/// an address from reg (any memory leaf, as base or index) or reads it implicitly, 0 when the producer is a lea (or both
/// ends move rsp implicitly).
fn atom_agi(pt: &View, ct: &View, reg: i64) -> i64 {
    let fam = reginfo(reg).0;
    let lea = pt.opc == 0x114;
    let sp_p = implicit_sp(pt.opc);
    let found = || {
        if lea || (fam == RSP && sp_p) {
            0
        } else {
            3
        }
    };
    let o = ct.opc;
    if matches!(o, 0x66 | 0x67 | 0x13e | 0x151 | 0x1c8) {
        // cvtsi2sd/ss, movd, movq, pinsrw: an integer register in
        if (1..=68).contains(&reg) {
            return found();
        }
    } else if matches!(o, 0x12f | 0x130 | 0x29c) {
        // maskmovdqu, maskmovq, stos: rdi
        if fam == RDI && !lea {
            return 3;
        }
    } else if o == 0x153 && (fam == RSI || fam == RDI) && !lea {
        return 3; // movs: rsi, rdi
    }
    for l in ct.src.iter().chain(&ct.dst) {
        if matches!(l.kind, Some(5 | 6)) && (l.base == Some(reg) || l.index == Some(reg)) {
            return found();
        }
    }
    if fam != RSP || !implicit_sp(o) || sp_p || lea {
        return 0;
    }
    3
}

/// SchmdAdjustRegTrueDepStall on Atom (and its inline copy in DagBuildGraph, cold 0x10298f98): producer latency +
/// SchAtomLoadToUseStall (-1: a 32-bit mov load feeding anything but an address) + SchAtomCCFlagStall (+1: flags into a
/// non-branch) + SchAtomAgiStall.
pub fn atom_true_lat(pt: &View, ct: &View, plat: i64, reg: i64) -> i64 {
    let agi = atom_agi(pt, ct, reg);
    let load = pt.opc == 0x13b && pt.size == Some(4) && pt.src.first().is_some_and(|s| matches!(s.kind, Some(5 | 6 | 2))) && agi == 0;
    let ltu = if load { -1 } else { 0 };
    let ccf = (reginfo(reg).0 == CC && ct.kind != Some(0x11)) as i64;
    plat + ltu + ccf + agi
}
