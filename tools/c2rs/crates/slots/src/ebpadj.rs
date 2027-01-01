//! TryEbpAdjust 0x10bebd40 (15.00 0x5113a720) with EbpAdjIsLegal, WorthitEbpAdj and StkColorWeightForEBPAdj, on the
//! model's colours in their final (sorted) order (frame.md 4.9), and FixOffsetsForEbpAdj.

use crate::model::{roundup, Res};
use crate::types::*;

/// (the first candidate, the EbpAdj after WorthitEbpAdj's colour loop, w0, w, kept)
pub type Candidate = (i64, i64, i64, i64, bool);

#[derive(Clone, Debug, Default)]
pub struct Adj {
    pub adj: i64,
    /// false: the snapshot lacks the inputs (an older trace, or 13.x) and only the gates decided nothing
    pub known: bool,
    pub why: String,
    pub cand: Vec<Candidate>,
    pub alignpad: Option<i64>,
}

/// C's signed division (truncates toward zero).
fn idiv(a: i64, b: i64) -> R<i64> {
    a.checked_div(b).ok_or_else(|| Error("a colour of size 0".into()))
}

struct Try<'a> {
    s: &'a Snapshot,
    a: &'a AdjIn,
    res: &'a Res,
    e: i64,
    canon: bool,
    ebpsym: i64,
    adj: i64,
    pad: i64,
}

impl Try<'_> {
    fn get(x: Option<i64>) -> i64 {
        x.unwrap_or(0)
    }
    fn flags(&self) -> i64 {
        Self::get(self.a.fflags)
    }
    fn eflags(&self) -> i64 {
        Self::get(self.a.eflags)
    }
    fn is_ebpsym(&self, x: Option<i64>) -> bool {
        Self::get(x) & 0xffff_ffff == self.ebpsym
    }

    fn legal(&self) -> bool {
        let a = self.a;
        a.pogo != Some(1) && a.fpo != Some(0) && Self::get(a.asmebp) == 0 && self.flags() & 0x2000_0000 == 0
            && self.eflags() & 0x400 == 0 && self.is_ebpsym(a.f64) && Self::get(self.s.f.cap) == 0 && self.is_ebpsym(a.f60)
    }

    /// StkColorWeightForEBPAdj(c, end, adj)
    fn weight(&self, c: usize, end: i64, adj: i64) -> R<i64> {
        let base = self.e + adj;
        let (mut hi, lo) = (base + 0x80, base - 0x80);
        if self.canon {
            hi -= Self::get(self.a.canonsz) + self.pad;
        }
        let col = self.res.col(c);
        let start = end - col.size;
        if start >= hi || end <= lo {
            return Ok(0);
        }
        if start < lo {
            return idiv((end - lo) * col.uses, col.size);
        }
        if end > hi {
            let mut w = 0;
            for m in &col.members {
                let x = self.s.elems.get(m).ok_or_else(|| Error(format!("no element #{m}")))?;
                if Self::get(x.f37) & 0x40000 != 0 {
                    continue;
                }
                w += idiv((x.size - end + hi) * x.uses, x.size)?;
            }
            return idiv(w * 3, 4);
        }
        Ok(col.uses)
    }

    /// WorthitEbpAdj: (adjusting is worth it, w0, w)
    fn worthit(&mut self, alloc: i64) -> R<(bool, i64, i64)> {
        let (a, npar, n) = (self.a, self.res.nfixed, self.res.ncols());
        self.pad = Self::get(a.mdpad);
        if self.canon {
            let (mut ebx, mut first) = (0, true);
            if Self::get(a.f52) & 1 != 0 && !self.is_ebpsym(a.f60) && (self.eflags() & 0x1000 != 0 || self.flags() & 0x140000 != 0) {
                self.pad += 4;
            }
            if let Some(cookie) = a.cookie.filter(|_| self.s.f.is_gs()) {
                ebx = cookie; // GS on and FUNC+0x5c (__$ArrayPad) set
            }
            let mut ebp = -alloc;
            for c in npar..n {
                let col = self.res.col(c);
                if col.size + ebx > self.adj {
                    self.adj = ebx;
                    if col.gs == 0 {
                        break;
                    }
                }
                let al = if col.align != 0 { col.align } else { 1 };
                let rs = roundup(col.size, al);
                ebp = roundup(ebp + rs, al);
                ebx = roundup(ebx + rs, al);
                if ebp - ebx != Self::get(a.canonsz) + self.pad {
                    if !first {
                        return Ok((false, 0, 0));
                    }
                    self.pad = ebp - Self::get(a.canonsz) - ebx;
                    if self.pad < 0 {
                        return Ok((false, 0, 0));
                    }
                }
                first = false;
            }
            if self.adj.rem_euclid(4) != 0 {
                return Ok((false, 0, 0));
            }
        }
        let (mut w0, mut wa, mut cum) = (0, 0, 0);
        for c in 0..n {
            cum += self.res.col(c).size;
            w0 += self.weight(c, cum, 0)?;
            wa += self.weight(c, cum, self.adj)?;
        }
        if Self::get(a.globopt) != 0 && Self::get(a.wvmsafe) == 0 && self.eflags() & 0x1000 != 0 && Self::get(a.speed) == 0
            && Self::get(a.f52) & 1 == 0 && Self::get(a.stackcheck) == 0
            && (Self::get(a.e60) & 0xffff_ffff) < (Self::get(a.threshold) & 0xffff_ffff)
        {
            // and FUNC+0x4c == 0: the hook sees TryEbpAdjust's result there, not its input; it is 0 the first time a
            // function is packed
            w0 += 15; // /Os, SEH-free, small stack: the unadjusted frame gets +15
        }
        Ok((wa >= w0 + 3, w0, wa))
    }
}

pub fn ebp_adjust(s: &Snapshot, res: &Res) -> R<Adj> {
    let t = res.t;
    let mut out = Adj { known: true, ..Default::default() };
    let why = |mut o: Adj, w: &str| {
        o.why = w.to_string();
        Ok(o)
    };
    if t <= 0x80 {
        return why(out, "T <= 128: not tried");
    }
    if !s.f.is_ebp() {
        return why(out, "ESP frame: not legal");
    }
    let Some(a) = &s.f.adjin else {
        out.known = false;
        return why(out, "T > 128, EBP frame, but no TryEbpAdjust inputs in the snapshot");
    };
    let (npar, n) = (res.nfixed, res.ncols());
    let alloc = s.f.alloc.unwrap_or(0);
    let e = a.e.unwrap_or(0);
    let mut st = Try { s, a, res, e, canon: a.canon.unwrap_or(0) != 0, ebpsym: a.ebpsym.unwrap_or(0) & 0xffff_ffff,
                       adj: 0x78 - e, pad: a.mdpad.unwrap_or(0) };
    if st.adj > 0 && st.legal() {
        let c0 = st.adj;
        let (ok, w0, wa) = st.worthit(alloc)?;
        out.cand.push((c0, st.adj, w0, wa, ok));
        if ok {
            out.adj = st.adj;
            out.alignpad = Some(st.pad);
            return why(out, &format!("first candidate 0x78 - {e}"));
        }
    } else if st.adj > 0 {
        return why(out, "not legal");
    }
    if !(s.f.is_gs() || st.flags() & 1 != 0) {
        return why(out, "first candidate not worth it, no GS");
    }
    if !st.legal() {
        return why(out, "not legal");
    }
    let mut gsb = 0;
    for c in npar..n {
        gsb += roundup(res.col(c).size, 4);
        if res.col(c).gs == 0 {
            break;
        }
    }
    let cand = (gsb - alloc + 0x80).min(t - alloc - 0x80);
    st.adj = (cand + 3) & !3;
    if gsb != 0 {
        let c0 = st.adj;
        let (ok, w0, wa) = st.worthit(alloc)?;
        out.cand.push((c0, st.adj, w0, wa, ok));
        if ok {
            out.adj = st.adj;
            out.alignpad = Some(st.pad);
            return why(out, &format!("GS candidate min({gsb} - {alloc} + 128, {t} - {alloc} - 128)"));
        }
    }
    why(out, "no candidate worth it")
}

/// --ebpadj: whether the final offsets use the traced EbpAdj or the model's.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum AdjMode {
    #[default]
    Trace,
    Model,
}

/// (EbpAdj, AlignPad) the final offsets use.
pub fn used(s: &Snapshot, ea: &Adj, mode: AdjMode) -> (i64, Option<i64>) {
    let traced = s.f.adjin.as_ref().and_then(|a| a.alignpad);
    if mode == AdjMode::Model && ea.known {
        return (ea.adj, ea.alignpad.or(traced));
    }
    (s.f.ebpadj.unwrap_or(0), traced)
}

/// FixOffsetsForEbpAdj 0x10bec220 for one frame offset (an auto's SSR+0x18 or a temp's SYM+0x28).
pub fn fix_offset(off: i64, adj: i64, a: &AdjIn, alignpad: Option<i64>) -> i64 {
    if adj == 0 {
        return off;
    }
    let pad = alignpad.unwrap_or(0);
    if a.canon.unwrap_or(0) != 0 && off <= 0 && adj + off >= a.canonoff.unwrap_or(0) - pad {
        return off + a.canonsz.unwrap_or(0) + adj + pad;
    }
    off + adj
}
