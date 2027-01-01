//! The packer replay (docs/c2/slots.md 1): ColorStackElements / colorElemental / QSortColors / the offset loop for one
//! function, and the what-if edits on its inputs.

use crate::types::*;
use indexmap::IndexMap;
use std::collections::HashMap;

pub fn floordiv(a: i64, b: i64) -> R<i64> {
    if b == 0 {
        return err("a colour of size 0");
    }
    let q = a / b;
    Ok(if (a % b != 0) && ((a < 0) != (b < 0)) { q - 1 } else { q })
}

pub fn align4(n: i64) -> i64 {
    (n + 3) & !3
}

pub fn roundup(v: i64, a: i64) -> i64 {
    if a > 0 { (v + a - 1) & !(a - 1) } else { v }
}

fn shl(code: i64) -> i64 {
    if (0..63).contains(&(code - 1)) { 1i64 << (code - 1) } else { 0 }
}

// ------------------------------------------------------------------------------------------------ bit sets
#[derive(Clone, Debug, PartialEq)]
pub struct Bits(pub Vec<u64>);

impl Bits {
    pub fn new(w: usize) -> Bits {
        Bits(vec![0; w])
    }
    #[inline]
    pub fn set(&mut self, b: i64) {
        let (w, k) = ((b >> 6) as usize, b & 63);
        if w >= self.0.len() {
            self.0.resize(w + 1, 0);
        }
        self.0[w] |= 1 << k;
    }
    #[inline]
    pub fn test(&self, b: i64) -> bool {
        if b < 0 {
            return false;
        }
        let w = (b >> 6) as usize;
        w < self.0.len() && self.0[w] >> (b & 63) & 1 == 1
    }
    #[inline]
    pub fn or(&mut self, o: &Bits) {
        if o.0.len() > self.0.len() {
            self.0.resize(o.0.len(), 0);
        }
        for (a, b) in self.0.iter_mut().zip(o.0.iter()) {
            *a |= *b;
        }
    }
    #[inline]
    pub fn meets(&self, o: &Bits) -> bool {
        self.0.iter().zip(o.0.iter()).any(|(a, b)| a & b != 0)
    }
}

// ------------------------------------------------------------------------------------------------ the model
#[derive(Clone, Debug, PartialEq)]
pub enum Why {
    Size,
    Align,
    Gs,
    Conf(ElemId),
}

#[derive(Clone, Debug)]
pub struct LogE {
    pub tries: Vec<(usize, Why)>,
    pub res: usize,
    pub new: bool,
}

#[derive(Clone, Debug)]
pub struct Col {
    pub members: Vec<ElemId>,
    pub mask: Bits,
    pub interf: Bits,
    pub size: i64,
    pub uses: i64,
    pub poff: Option<i64>,
    pub align: i64,
    pub gs: i64,
}

/// Model.run's result: `arena` is res["created"] (creation order), `perm` the sorted order (res["cols"][k] =
/// arena[perm[k]]).
#[derive(Clone, Debug)]
pub struct Res {
    pub arena: Vec<Col>,
    pub perm: Vec<usize>,
    pub t: i64,
    pub undo: bool,
    pub sort: bool,
    pub bases: Vec<Option<i64>>,
    pub offs: HashMap<ElemId, Option<i64>>,
    pub log: HashMap<ElemId, LogE>,
    pub nfixed: usize,
    pub joins: i64,
}

impl Res {
    pub fn off(&self, i: ElemId) -> Option<i64> {
        self.offs.get(&i).cloned().flatten()
    }
    pub fn ncols(&self) -> usize {
        self.perm.len()
    }
    /// The colour at sorted position k.
    pub fn col(&self, k: usize) -> &Col {
        &self.arena[self.perm[k]]
    }
    pub fn cols(&self) -> impl Iterator<Item = &Col> {
        self.perm.iter().map(|&k| &self.arena[k])
    }
}

pub struct Model<'a> {
    pub e: &'a IndexMap<ElemId, Elem>,
    pub f: &'a FnInfo,
    pub lod: HashMap<ElemId, Bits>,
}

impl<'a> Model<'a> {
    pub fn new(elems: &'a IndexMap<ElemId, Elem>, lod: &Lod, f: &'a FnInfo, nall: i64) -> Model<'a> {
        let w = ((nall.max(0) as usize) + 63) / 64;
        let mut out = HashMap::new();
        for (i, x) in elems {
            let mut m = Bits::new(w);
            for &b in lod.get(i).map(|v| v.as_slice()).unwrap_or(&[]) {
                m.set(b as i64);
            }
            if x.never {
                for b in 0..nall {
                    m.set(b);
                }
            }
            out.insert(*i, m);
        }
        Model { e: elems, f, lod: out }
    }

    pub fn lodb(&self, i: ElemId) -> R<&Bits> {
        self.lod.get(&i).ok_or_else(|| Error(format!("no element #{i}")))
    }
    fn el(&self, i: ElemId) -> R<&'a Elem> {
        self.e.get(&i).ok_or_else(|| Error(format!("no element #{i}")))
    }

    fn conflict_member(&self, e: ElemId, members: &[ElemId]) -> R<Option<ElemId>> {
        let le = self.lodb(e)?;
        for &m in members {
            if le.test(m as i64) || self.lodb(m)?.test(e as i64) {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    fn amin(&self, code: i64, cap: Option<i64>) -> i64 {
        let a = if code >= 1 { shl(code) } else { 0 };
        let c = match cap.filter(|&c| c != 0) {
            Some(c) => c,
            None => Some(self.f.rules().capdef).filter(|&c| c != 0).unwrap_or(4),
        };
        if a < c { a } else { c }
    }

    fn cf(&self, e: ElemId, c: &Col) -> R<Option<ElemId>> {
        if c.interf.test(e as i64) || self.lodb(e)?.meets(&c.mask) {
            let m = self.conflict_member(e, &c.members)?;
            return Ok(Some(m.unwrap_or(c.members[0])));
        }
        Ok(None)
    }

    fn tr(&self, n: i64) -> i64 {
        roundup(n, Some(self.f.rules().tround).filter(|&x| x != 0).unwrap_or(4))
    }

    fn single(&self, e: ElemId) -> R<Bits> {
        let mut b = Bits::new(self.lodb(e)?.0.len());
        b.set(e as i64);
        Ok(b)
    }

    fn elemental(&self, ei: ElemId, cols: &mut Vec<Col>, npar: usize, mut t: i64, mut tries: Vec<(usize, Why)>,
                 log: &mut Option<HashMap<ElemId, LogE>>) -> R<i64> {
        let x = self.el(ei)?;
        let cap = self.f.cap;
        let n = cols.len();
        let mut c = n as i64 - 1;
        while c >= npar as i64 {
            let cu = c as usize;
            if x.size > 2 * cols[cu].size
                && !(self.f.rules().size_over_80 && x.size > 0x80 && cols[cu].size > 0x80)
            {
                tries.push((cu, Why::Size));
                c -= 1;
                continue;
            }
            if let Some(m) = self.cf(ei, &cols[cu])? {
                tries.push((cu, Why::Conf(m)));
                c -= 1;
                continue;
            }
            let le = self.lodb(ei)?.clone();
            let al = self.amin(x.align_or(3), cap);
            let tr = self.tr(x.size);
            let col = &mut cols[cu];
            col.members.push(ei);
            col.mask.set(ei as i64);
            col.interf.or(&le);
            col.uses += x.uses;
            if x.size > col.size {
                t += tr - col.size;
                col.size = x.size;
            }
            if x.gs != 0 {
                col.gs = x.gs;
            }
            col.align = col.align.max(al);
            if let Some(l) = log {
                l.insert(ei, LogE { tries, res: cu, new: false });
            }
            return Ok(t);
        }
        cols.push(Col {
            members: vec![ei],
            mask: self.single(ei)?,
            interf: self.lodb(ei)?.clone(),
            size: x.size,
            uses: x.uses,
            poff: None,
            align: self.amin(x.align_or(3), cap),
            gs: x.gs,
        });
        if let Some(l) = log {
            l.insert(ei, LogE { tries, res: cols.len() - 1, new: true });
        }
        Ok(t + self.tr(x.size))
    }

    fn cmp(&self, p: &Col, x: &Col, d: bool) -> R<i32> {
        if p.gs != x.gs {
            return Ok(if p.gs > x.gs { if d { 1 } else { -1 } } else if d { -1 } else { 1 });
        }
        let kp = floordiv(1000 * p.uses, p.size)?;
        let kx = floordiv(1000 * x.uses, x.size)?;
        Ok(if kp == kx { 0 } else if kp > kx { 1 } else { -1 })
    }

    fn qsort(&self, arena: &[Col], a: &mut Vec<usize>, mut lo: i64, hi: i64, d: bool) -> R<()> {
        while lo < hi {
            let mid = floordiv(lo + hi, 2)?;
            a.swap(lo as usize, mid as usize);
            let mut last = lo;
            for i in lo + 1..=hi {
                if self.cmp(&arena[a[lo as usize]], &arena[a[i as usize]], d)? < 0 {
                    last += 1;
                    a.swap(last as usize, i as usize);
                }
            }
            a.swap(lo as usize, last as usize);
            self.qsort(arena, a, lo, last - 1, d)?;
            lo = last + 1;
        }
        Ok(())
    }

    fn stdsort_less(&self, p: &Col, x: &Col, d: bool) -> R<bool> {
        if p.gs != x.gs {
            return Ok(if d { p.gs > x.gs } else { p.gs < x.gs });
        }
        Ok(floordiv(1000 * p.uses, p.size)? > floordiv(1000 * x.uses, x.size)?)
    }

    fn stdsort_med3(&self, arena: &[Col], a: &mut [usize], f: usize, mi: usize, l: usize, d: bool) -> R<()> {
        if self.stdsort_less(&arena[a[mi]], &arena[a[f]], d)? {
            a.swap(mi, f);
        }
        if self.stdsort_less(&arena[a[l]], &arena[a[mi]], d)? {
            a.swap(l, mi);
            if self.stdsort_less(&arena[a[mi]], &arena[a[f]], d)? {
                a.swap(mi, f);
            }
        }
        Ok(())
    }

    fn stdsort_part(&self, arena: &[Col], a: &mut [usize], f: usize, l: usize, d: bool) -> R<(usize, usize)> {
        let mi = f + (l - f) / 2;
        let e = l - 1;
        let c = e - f;
        if c > 40 {
            let s = (c + 1) >> 3;
            let t = s * 2;
            self.stdsort_med3(arena, a, f, f + s, f + t, d)?;
            self.stdsort_med3(arena, a, mi - s, mi, mi + s, d)?;
            self.stdsort_med3(arena, a, e - t, e - s, e, d)?;
            self.stdsort_med3(arena, a, f + s, mi, e - s, d)?;
        } else {
            self.stdsort_med3(arena, a, f, mi, e, d)?;
        }
        let (mut pf, mut pl) = (mi, mi + 1);
        while f < pf
            && !self.stdsort_less(&arena[a[pf - 1]], &arena[a[pf]], d)?
            && !self.stdsort_less(&arena[a[pf]], &arena[a[pf - 1]], d)?
        {
            pf -= 1;
        }
        while pl < l
            && !self.stdsort_less(&arena[a[pl]], &arena[a[pf]], d)?
            && !self.stdsort_less(&arena[a[pf]], &arena[a[pl]], d)?
        {
            pl += 1;
        }
        let (mut gf, mut gl) = (pl, pf);
        loop {
            while gf < l {
                if self.stdsort_less(&arena[a[pf]], &arena[a[gf]], d)? {
                } else if self.stdsort_less(&arena[a[gf]], &arena[a[pf]], d)? {
                    break;
                } else {
                    if pl != gf {
                        a.swap(pl, gf);
                    }
                    pl += 1;
                }
                gf += 1;
            }
            while f < gl {
                if self.stdsort_less(&arena[a[gl - 1]], &arena[a[pf]], d)? {
                } else if self.stdsort_less(&arena[a[pf]], &arena[a[gl - 1]], d)? {
                    break;
                } else {
                    pf -= 1;
                    if pf != gl - 1 {
                        a.swap(pf, gl - 1);
                    }
                }
                gl -= 1;
            }
            if gl == f && gf == l {
                return Ok((pf, pl));
            }
            if gl == f {
                if pl != gf {
                    a.swap(pf, pl);
                }
                pl += 1;
                a.swap(pf, gf);
                pf += 1;
                gf += 1;
            } else if gf == l {
                gl -= 1;
                pf -= 1;
                if gl != pf {
                    a.swap(gl, pf);
                }
                pl -= 1;
                a.swap(pf, pl);
            } else {
                gl -= 1;
                a.swap(gf, gl);
                gf += 1;
            }
        }
    }

    fn stdsort_range(&self, arena: &[Col], a: &mut [usize], mut f: usize, mut l: usize, mut ideal: i64, d: bool) -> R<()> {
        while l - f > 32 {
            if ideal <= 0 {
                return err("c2slots: std::sort heap fallback not modelled");
            }
            let (x, y) = self.stdsort_part(arena, a, f, l, d)?;
            ideal = (ideal >> 1) + (ideal >> 2);
            if x - f < l - y {
                self.stdsort_range(arena, a, f, x, ideal, d)?;
                f = y;
            } else {
                self.stdsort_range(arena, a, y, l, ideal, d)?;
                l = x;
            }
        }
        for i in (f + 1)..l {
            let mut j = i;
            while j > f && self.stdsort_less(&arena[a[j]], &arena[a[j - 1]], d)? {
                a.swap(j, j - 1);
                j -= 1;
            }
        }
        Ok(())
    }

    /// MSVC STL std::sort matching tools/c2slots.py Model._stdsort (insertion sort <= 32, ninther 3-way above).
    fn stdsort(&self, arena: &[Col], a: &mut [usize], start: usize, d: bool) -> R<()> {
        if start >= a.len() {
            return Ok(());
        }
        let slice = &mut a[start..];
        let n = slice.len();
        self.stdsort_range(arena, slice, 0, n, n as i64, d)
    }

    fn allotemp_up(alloc: i64, size: i64, align: i64) -> (i64, i64) {
        let align = if align != 0 { align } else { 16 };
        let size = roundup(size, align);
        let base = if size == 1 {
            alloc
        } else if size == 2 && align > 1 {
            (alloc + 1) & !1
        } else {
            roundup(alloc, align)
        };
        (base, base + size)
    }

    fn allotemp(&self, alloc: i64, mut size: i64, mut align: i64) -> i64 {
        let cap = self.f.cap_or(4);
        if align != 0 {
            align = align.min(cap);
            size = roundup(size, align);
        }
        if self.f.v13 {
            let d = if align != 0 { align } else { self.f.dalign.filter(|&c| c != 0).unwrap_or(4) };
            let mut v = size - alloc;
            if size == 2 {
                v = if d <= 1 { roundup(v, d) } else { (v + 1) & !1 };
            } else if size != 1 {
                v = roundup(v, d);
            }
            return -v;
        }
        let d = if align != 0 { align } else { 4 };
        -roundup(size - alloc, d)
    }

    fn member_off(&self, c: &Col, k: usize, nfixed: usize, base: Option<i64>, m: &Elem) -> R<Option<i64>> {
        let f = self.f;
        if !f.is_ebp() || f.rules().up {
            return Ok(base);
        }
        let base = base.ok_or_else(|| Error("a colour without a base".into()))?;
        let al = m.align_or(3);
        let a0 = if al >= 1 { shl(al) } else { 0 };
        let a = if k < nfixed {
            if a0 < 4 { a0 } else { 4 }
        } else {
            let cap = f.cap_or(4);
            if a0 < cap { a0 } else { cap }
        };
        let a = if a == 0 && f.rules().malign_def { f.dalign.filter(|&d| d != 0).unwrap_or(4) } else { a };
        let mut t = m.size - c.size - base;
        if f.v13 {
            if m.size == 2 {
                t = if a <= 1 { roundup(t, a) } else { (t + 1) & !1 };
            } else if m.size != 1 {
                t = roundup(t, a);
            }
            return Ok(Some(f.ebpadj.unwrap_or(0) - t));
        }
        Ok(Some(-roundup(t, a)))
    }

    /// Model.run
    pub fn run(&self, order: &[ElemId], record: bool) -> R<Res> {
        let sn = self.f;
        let rules = sn.rules();
        let mut params = vec![];
        let mut locs = vec![];
        for &i in order {
            if self.el(i)?.param { params.push(i) } else { locs.push(i) }
        }
        let mut log: Option<HashMap<ElemId, LogE>> = if record { Some(HashMap::new()) } else { None };
        let mut cols: Vec<Col> = vec![];
        for &p in &params {
            let x = self.el(p)?;
            cols.push(Col {
                members: vec![p],
                mask: self.single(p)?,
                interf: self.lodb(p)?.clone(),
                size: align4(x.ssize.filter(|&z| z != 0).unwrap_or(x.size)),
                uses: x.uses,
                poff: x.poff,
                align: 0,
                gs: 0,
            });
        }
        let mut npar = params.len();
        let npc = sn.npc.unwrap_or(npar as i64);
        let (mut t, mut joins) = (0i64, 0i64);
        let gsfunc = sn.is_gs() || sn.is_gscopies();
        let (palign, v13, gs) = (rules.palign, sn.v13, sn.is_gs());
        for &ei in &locs {
            let x = self.el(ei)?;
            let mut tries = vec![];
            let mut done = false;
            for c in 0..npc.max(0) as usize {
                let col = cols.get(c).ok_or_else(|| Error("more parameter colours than parameters".into()))?;
                if x.size > col.size {
                    tries.push((c, Why::Size));
                    continue;
                }
                if palign {
                    let al = x.align_or(1);
                    let a = if al >= 1 { shl(al) } else { 1 };
                    match col.poff {
                        None => {
                            tries.push((c, Why::Align));
                            continue;
                        }
                        Some(p) => {
                            if a == 0 {
                                return err("an alignment of 0");
                            }
                            if (p - 8).abs().rem_euclid(a) != 0 {
                                tries.push((c, Why::Align));
                                continue;
                            }
                        }
                    }
                }
                if v13 {
                    let fl7 = x.fl7.unwrap_or(0);
                    if gs && (fl7 & 0x20 != 0 || (x.size > 4 && x.ty != Some(0x4008))) {
                        tries.push((c, Why::Gs));
                        continue;
                    }
                } else if gsfunc {
                    tries.push((c, Why::Gs));
                    continue;
                }
                if let Some(m) = self.cf(ei, col)? {
                    tries.push((c, Why::Conf(m)));
                    continue;
                }
                let le = self.lodb(ei)?.clone();
                let col = &mut cols[c];
                col.members.push(ei);
                col.mask.set(ei as i64);
                col.interf.or(&le);
                col.uses += x.uses;
                joins += 1;
                done = true;
                if let Some(l) = log.as_mut() {
                    l.insert(ei, LogE { tries: std::mem::take(&mut tries), res: c, new: false });
                }
                break;
            }
            if !done {
                t = self.elemental(ei, &mut cols, npar, t, tries, &mut log)?;
            }
        }
        let mut undo = false;
        if rules.undo && !sn.is_ebp() && joins > 0 && t >= 0x70 {
            undo = true;
            cols.clear();
            npar = 0;
            t = 0;
            if let Some(l) = log.as_mut() {
                l.clear();
            }
            for &ei in &locs {
                t = self.elemental(ei, &mut cols, 0, t, vec![], &mut log)?;
            }
        }
        let nfixed = npar;
        let sort = t > 0x80 || gs || (sn.is_gscopies() && !v13);
        let mut perm: Vec<usize> = (0..cols.len()).collect();
        if sort {
            if rules.sort == SortKind::Stdsort {
                self.stdsort(&cols, &mut perm, nfixed, sn.is_ebp())?;
            } else {
                self.qsort(&cols, &mut perm, nfixed as i64, cols.len() as i64 - 1, sn.is_ebp())?;
            }
        }
        let mut offs: HashMap<ElemId, Option<i64>> = HashMap::new();
        let mut alloc = sn.alloc.unwrap_or(0);
        let (ebp, up) = (sn.is_ebp(), rules.up);
        let n = cols.len();
        let idxs: Vec<usize> = if ebp || up { (0..n).collect() } else { (0..n).rev().collect() };
        let mut bases = vec![None; n];
        for k in idxs {
            let col = &cols[perm[k]];
            let base: Option<i64>;
            if k < nfixed {
                base = col.poff;
            } else if up {
                let (b, a) = Model::allotemp_up(alloc, col.size, col.align);
                base = Some(b);
                alloc = a;
            } else {
                alloc = self.allotemp(alloc, col.size, col.align);
                base = Some(alloc);
            }
            bases[k] = if ebp && v13 {
                base.map(|b| b + sn.ebpadj.unwrap_or(0))
            } else {
                base
            };
            for &m in &col.members {
                let o = self.member_off(col, k, nfixed, base, self.el(m)?)?;
                offs.insert(m, o);
            }
        }
        for &p in &params {
            if !offs.contains_key(&p) {
                if let Some(po) = self.el(p)?.poff {
                    offs.insert(p, Some(po));
                }
            }
        }
        Ok(Res { arena: cols, perm, t, undo, sort, bases, offs, log: log.unwrap_or_default(), nfixed, joins })
    }
}

/// LiveOnDef per element.
pub type Lod = IndexMap<ElemId, Vec<ElemId>>;

pub fn lod_of(elems: &IndexMap<ElemId, Elem>) -> Lod {
    elems.iter().map(|(i, x)| (*i, x.lod.clone().unwrap_or_default())).collect()
}

fn nall(elems: &IndexMap<ElemId, Elem>, nstack: Option<i64>) -> i64 {
    (elems.keys().max().map_or(-1, |m| *m as i64) + 1).max(nstack.unwrap_or(0))
}

/// The snapshot's own model.
pub fn model_of<'a>(s: &'a Snapshot) -> Model<'a> {
    Model::new(&s.elems, &lod_of(&s.elems), &s.f, nall(&s.elems, s.nstack))
}

/// The model of the snapshot as it is, with the tries logged.
pub fn base_run(s: &Snapshot) -> R<Res> {
    model_of(s).run(&s.base_order(), true)
}

/// One what-if edit (usage: `uses:NAME=N[^]`, `size:`, `pos:NAME=P`, `conf+:A,B`, `conf-:A,B`,
/// `add:NAME,SIZE,USES[,POS][,conf=A;B]`, `del:NAME`), with its names resolved.
#[derive(Clone, Debug)]
pub enum Edit {
    Uses { i: ElemId, n: i64, front: bool },
    Size { i: ElemId, n: i64, front: bool },
    Pos { i: ElemId, at: i64 },
    Conf { add: bool, a: ElemId, b: ElemId },
    Add { name: String, size: i64, uses: i64, pos: Option<i64>, conf: Vec<ElemId> },
    Del { i: ElemId },
}

impl Edit {
    pub fn parse(s: &Snapshot, ed: &str) -> R<Edit> {
        let (kind, arg) = ed.split_once(':').unwrap_or((ed, ""));
        let short = || err(format!("edit '{ed}': too few parts"));
        match kind {
            "uses" | "size" => {
                let (nm, val) = arg.split_once('=').unwrap_or((arg, ""));
                let front = val.ends_with('^');
                let i = s.resolve(nm)?;
                let n = py_int(val.trim_end_matches('^'))?;
                Ok(if kind == "uses" { Edit::Uses { i, n, front } } else { Edit::Size { i, n, front } })
            }
            "pos" => {
                let (nm, val) = arg.split_once('=').unwrap_or((arg, ""));
                Ok(Edit::Pos { i: s.resolve(nm)?, at: py_int(val)? })
            }
            "conf+" | "conf-" => {
                let parts: Vec<&str> = arg.split(',').collect();
                let [a, b] = parts[..] else { return err(format!("edit '{ed}': want two names, A,B")) };
                Ok(Edit::Conf { add: kind == "conf+", a: s.resolve(a)?, b: s.resolve(b)? })
            }
            "add" => {
                let parts: Vec<&str> = arg.split(',').collect();
                if parts.len() < 3 {
                    return short();
                }
                let (mut pos, mut conf) = (None, vec![]);
                for p in &parts[3..] {
                    if let Some(c) = p.strip_prefix("conf=") {
                        conf = c.split(';').filter(|q| !q.is_empty()).map(|q| s.resolve(q)).collect::<R<_>>()?;
                    } else {
                        pos = Some(py_int(p)?);
                    }
                }
                Ok(Edit::Add { name: parts[0].to_string(), size: py_int(parts[1])?, uses: py_int(parts[2])?, pos, conf })
            }
            "del" => Ok(Edit::Del { i: s.resolve(arg)? }),
            _ => err(format!("unknown edit '{ed}' (uses: size: pos: conf+: conf-: add: del:)")),
        }
    }
}

/// The edited inputs: elements, LiveOnDef lists, visiting order, and the elements `add:` made.
pub struct Edited {
    pub elems: IndexMap<ElemId, Elem>,
    pub lod: Lod,
    pub order: Vec<ElemId>,
    pub added: Vec<(ElemId, String)>,
}

/// Where AddStackElement's order puts i: size ascending, uses descending; among equals at the end (or front).
fn slot_for(order: &[ElemId], elems: &IndexMap<ElemId, Elem>, i: ElemId, front: bool) -> usize {
    let x = &elems[&i];
    let kx = (x.size, -x.uses);
    order.iter().position(|j| {
        let y = &elems[j];
        let ky = (y.size, -y.uses);
        ky > kx || (front && ky == kx)
    }).unwrap_or(order.len())
}

/// Python's list.insert.
fn insert_at(v: &mut Vec<ElemId>, k: i64, x: ElemId) {
    let n = v.len() as i64;
    let k = if k < 0 { (k + n).max(0) } else { k.min(n) };
    v.insert(k as usize, x);
}

fn set_add(v: &mut Vec<ElemId>, b: ElemId) {
    if !v.contains(&b) {
        v.push(b);
    }
}

pub fn apply_edits(s: &Snapshot, edits: &[String]) -> R<Edited> {
    let mut e = Edited { elems: s.elems.clone(), lod: lod_of(&s.elems), order: s.base_order(), added: vec![] };
    for text in edits {
        match Edit::parse(s, text)? {
            Edit::Uses { i, n, front } => resort(&mut e, i, front, |x| x.uses = n)?,
            Edit::Size { i, n, front } => resort(&mut e, i, front, |x| x.size = n)?,
            Edit::Pos { i, at } => {
                take(&mut e.order, i)?;
                insert_at(&mut e.order, at, i);
            }
            Edit::Conf { add, a, b } => {
                for (x, y) in [(a, b), (b, a)] {
                    let l = e.lod.get_mut(&x).ok_or_else(|| Error(format!("no element #{x}")))?;
                    if add {
                        set_add(l, y);
                    } else {
                        l.retain(|&z| z != y);
                    }
                }
            }
            Edit::Del { i } => {
                take(&mut e.order, i)?;
                e.elems.shift_remove(&i);
                e.lod.shift_remove(&i);
                e.lod.values_mut().for_each(|l| l.retain(|&z| z != i));
            }
            Edit::Add { name, size, uses, pos, conf } => {
                let i = e.elems.keys().max().map_or(0, |m| m + 1);
                let align = Some(if size >= 4 { 3 } else if size == 1 { 1 } else { 2 });
                e.elems.insert(i, Elem { idx: i, size, uses, name: Some(name.clone()), align, fl7: Some(0), ..Default::default() });
                let mut l = vec![];
                conf.iter().for_each(|&c| set_add(&mut l, c));
                e.lod.insert(i, l);
                for &c in &conf {
                    set_add(e.lod.get_mut(&c).ok_or_else(|| Error(format!("no element #{c}")))?, i);
                }
                e.added.push((i, name));
                match pos {
                    Some(p) => insert_at(&mut e.order, p, i),
                    None => {
                        let k = slot_for(&e.order, &e.elems, i, false);
                        e.order.insert(k, i);
                    }
                }
            }
        }
    }
    Ok(e)
}

fn take(order: &mut Vec<ElemId>, i: ElemId) -> R<()> {
    let p = order.iter().position(|&j| j == i).ok_or_else(|| Error(format!("no element #{i}")))?;
    order.remove(p);
    Ok(())
}

/// Change an element's size or uses and move it to its new run in the visiting order.
fn resort(e: &mut Edited, i: ElemId, front: bool, change: impl FnOnce(&mut Elem)) -> R<()> {
    change(e.elems.get_mut(&i).ok_or_else(|| Error(format!("no element #{i}")))?);
    take(&mut e.order, i)?;
    let k = slot_for(&e.order, &e.elems, i, front);
    e.order.insert(k, i);
    Ok(())
}

/// The model on the edited inputs, and those.
pub fn run_edits(s: &Snapshot, edits: &[String]) -> R<(Res, Edited)> {
    let ed = apply_edits(s, edits)?;
    let res = Model::new(&ed.elems, &ed.lod, &s.f, nall(&ed.elems, s.nstack)).run(&ed.order, true)?;
    Ok((res, ed))
}

/// The snapshot with the listing names of the elements `add:` made (what a report names them by).
pub fn with_added(s: &Snapshot, ed: &Edited) -> Snapshot {
    let mut s2 = s.clone();
    for (i, nm) in &ed.added {
        s2.listing.insert(*i, Listed { lname: nm.clone(), lsize: ed.elems.get(i).map(|e| e.size), ..Default::default() });
    }
    s2
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
