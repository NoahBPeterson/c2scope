//! Reading the trace log of a slots compile: one `Record` per event, then per function what the packer saw and did
//! (`FuncTrace`), from which `snapshot` builds the snapshot.

pub use crate::build::Sbv;
use crate::build::{BuildInfo, Role};
use crate::types::*;
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, HashSet};

/// One logged value.
#[derive(Clone, Debug, PartialEq)]
enum V {
    /// `?`
    Unread,
    Num(i64),
    Str(String),
    List(Vec<Option<i64>>),
}

fn hex(v: &str) -> Option<i64> {
    let t = v.strip_prefix("0x").unwrap_or(v);
    u64::from_str_radix(t, 16).ok().map(|x| x as i64)
}

fn value(v: &str, line: usize) -> R<V> {
    let bad = || Error(format!("trace log line {line}: not a value: {v:?}"));
    if v == "?" {
        Ok(V::Unread)
    } else if v.starts_with('"') {
        Ok(V::Str(v.trim_matches('"').to_string()))
    } else if let Some(l) = v.strip_prefix('[') {
        let l = l.strip_suffix(']').ok_or_else(bad)?;
        Ok(V::List(l.split_whitespace().map(|x| if x == "?" { Ok(None) } else { hex(x).map(Some).ok_or_else(bad) }).collect::<R<_>>()?))
    } else {
        hex(v).map(V::Num).ok_or_else(bad)
    }
}

pub fn s32(x: i64) -> i64 {
    if x >= 1 << 31 { x - (1 << 32) } else { x }
}

/// The values of one event, by position.
struct Values {
    v: Vec<V>,
    line: usize,
}

impl Values {
    fn len(&self) -> usize {
        self.v.len()
    }
    fn at(&self, k: usize) -> R<&V> {
        self.v.get(k).ok_or_else(|| Error(format!("trace log line {}: value {} is missing", self.line, k)))
    }
    fn opt(&self, k: usize) -> R<Option<i64>> {
        Ok(match self.at(k)? {
            V::Num(n) => Some(*n),
            _ => None,
        })
    }
    fn signed(&self, k: usize) -> R<Option<i64>> {
        Ok(self.opt(k)?.map(s32))
    }
    /// A value the record cannot be read without.
    fn num(&self, k: usize) -> R<i64> {
        self.opt(k)?.ok_or_else(|| Error(format!("trace log line {}: value {} was not read", self.line, k)))
    }
    fn elem_id(&self, k: usize) -> R<ElemId> {
        u32::try_from(self.num(k)?).map_err(|_| Error(format!("trace log line {}: not an element number", self.line)))
    }
    fn text(&self, k: usize) -> R<Option<&str>> {
        Ok(match self.at(k)? {
            V::Str(s) => Some(s),
            _ => None,
        })
    }
    fn list(&self, k: usize) -> Option<Vec<Option<i64>>> {
        match self.v.get(k) {
            Some(V::List(l)) => Some(l.clone()),
            _ => None,
        }
    }
}

/// The fields `{SYM:x}` logs.
#[derive(Clone, Debug)]
struct Sym {
    idx: ElemId,
    size: i64,
    uses: i64,
    kind: i64,
    fl5: i64,
    fl6: i64,
    fl7: i64,
    key: Option<i64>,
    name: Option<String>,
    align: i64,
    ty: i64,
    tnum: Option<i64>,
}

impl Sym {
    fn read(v: &Values, k: usize) -> R<Sym> {
        let kf = v.opt(k + 4)?.unwrap_or(0);
        let tnum = v.opt(k + 9)?;
        let mut name = v.text(k + 6)?.map(str::to_string);
        let nameless = match v.at(k + 6)? {
            V::Str(s) => s.is_empty(),
            V::Num(n) => *n == 0,
            V::Unread => true,
            V::List(_) => false,
        };
        if nameless && kf & 0xff == 4 && v.opt(k)?.is_some() {
            if let Some(t) = tnum {
                name = Some(format!("$T{t}")); // a front-end temporary: the listing calls it $T<SSR+0x28>
            }
        }
        Ok(Sym {
            idx: v.elem_id(k + 1)?,
            size: s32(v.num(k + 2)?),
            uses: v.num(k + 3)?,
            kind: kf & 0xff,
            fl5: kf >> 8 & 0xff,
            fl6: kf >> 16 & 0xff,
            fl7: kf >> 24 & 0xff,
            key: v.opt(k + 5)?,
            name,
            align: v.opt(k + 7)?.unwrap_or(0) & 0xff,
            ty: v.opt(k + 8)?.unwrap_or(0) & 0xffff,
            tnum,
        })
    }

    fn set(&self, e: &mut Elem) {
        e.idx = self.idx;
        e.size = self.size;
        e.uses = self.uses;
        e.kind = Some(self.kind);
        let _ = self.fl5;
        e.fl6 = Some(self.fl6);
        e.fl7 = Some(self.fl7);
        e.key = self.key;
        e.name = self.name.clone();
        e.align = Some(self.align);
        e.ty = Some(self.ty);
        e.tnum = self.tnum;
    }
}

struct SortedFields(HashMap<String, Option<i64>>);

/// The values of the `sorted` role, whichever the build's layout.
#[derive(Clone, Debug, Default)]
struct Sorted {
    ncol: Option<i64>,
    t: Option<i64>,
    ebp: Option<i64>,
    nparams: Option<i64>,
    ebpadj: i64,
    gs: bool,
    gscopies: bool,
    alloc: Option<i64>,
    cap: Option<i64>,
    dalign: Option<i64>,
    /// 12.00.8966: c2 aligns this function's stack to 8, so a double's colour has alignment 8
    double_align: bool,
    adjin: Option<AdjIn>,
}

/// One event of the log.
enum Record {
    Start { name: String, nstack: Option<i64> },
    Frame { name: String, frame: Frame },
    Fend { name: String, f: i64 },
    ParamNew { sym: Sym, ssize: Option<i64>, poff: Option<i64> },
    Lod { new_colour: bool, nodes: Vec<Option<Vec<Option<i64>>>> },
    ParamTry { elem: Option<i64>, colour: i64, size: Option<i64> },
    ParamJoin { colour: i64, sym: Sym },
    Element { sym: Sym, ncol: Option<i64>, f37: Option<i64> },
    ColourTry { colour: i64, size: Option<i64> },
    ColourJoin { colour: i64 },
    Gs { level: Option<i64> },
    Done(Done),
    Redo,
    Sorted(Box<Sorted>),
    Colour { c: i64, base: Option<i64> },
    Member { idx: ElemId, off: Option<i64> },
}

/// TryEbpAdjust's inputs in their order in the `sorted` hook.
fn adj_in(v: &Values, gsopt: Option<i64>, fflags: Option<i64>) -> R<AdjIn> {
    let x = |k: usize| v.signed(10 + k);
    Ok(AdjIn {
        e: x(0)?, eflags: x(1)?, e60: x(2)?, f52: x(3)?, f60: x(4)?, f64: x(5)?, f4c: x(6)?, cookie: x(7)?,
        canon: x(8)?, canonsz: x(9)?, canonoff: x(10)?, mdpad: x(11)?, alignpad: x(12)?, pogo: x(13)?,
        fpo: x(14)?, asmebp: x(15)?, globopt: x(16)?, wvmsafe: x(17)?, speed: x(18)?, stackcheck: x(19)?,
        threshold: x(20)?, ebpsym: x(21)?, gsopt, fflags,
    })
}

const ADJ_FIELDS: usize = 22;

fn sorted_of(v: &Values, info: &BuildInfo) -> R<Sorted> {
    let and = |a: Option<i64>, b: i64| a.unwrap_or(0) & b != 0;
    let nonzero = |a: Option<i64>| a.is_some_and(|x| x != 0);
    if let Some(names) = &info.sorted {
        // named fields (x64: no EBP frame, no EbpAdj)
        let mut d = SortedFields(HashMap::new());
        for (k, n) in names.iter().enumerate().take(v.len()) {
            d.0.insert(n.clone(), v.opt(k)?);
        }
        let get = |k: &str| d.0.get(k).copied().flatten();
        let ebp = if d.0.contains_key("besp") {
            i64::from(!nonzero(get("besp")))
        } else {
            get("ebp").unwrap_or(0)
        };
        let fflags = get("fflags");
        return Ok(Sorted {
            ncol: get("ncol"),
            t: get("T"),
            ebp: Some(ebp),
            nparams: get("nparams"),
            ebpadj: s32(get("ebpadj").unwrap_or(0)),
            gs: and(get("gsopt"), info.gsbit.unwrap_or(0)) && nonzero(get("pad")),
            gscopies: and(fflags, 1),
            alloc: get("alloc").map(s32),
            cap: get("cap"),
            dalign: get("dalign"),
            double_align: ebp == 0 && and(get("dflags"), info.dbl8),
            adjin: None,
        });
    }
    let (ncol, t, ebp, nparams, pad, fflags, adj, gsopt) =
        (v.opt(0)?, v.opt(1)?, v.opt(2)?, v.opt(3)?, v.opt(4)?, v.opt(5)?, v.signed(6)?, v.opt(7)?);
    let mut s = Sorted { ncol, t, ebp, nparams, ebpadj: adj.unwrap_or(0), alloc: v.signed(8)?, cap: v.opt(9)?, ..Default::default() };
    if info.v13 {
        s.gs = and(gsopt, 1) && nonzero(pad);
        s.dalign = v.opt(10)?;
    } else {
        s.gs = and(gsopt, 0x20000) && nonzero(pad);
        s.gscopies = and(fflags, 1);
        s.dalign = Some(4);
        if v.len() >= 10 + ADJ_FIELDS {
            s.adjin = Some(adj_in(v, gsopt, fflags)?);
        }
    }
    Ok(s)
}

fn record(role: Role, exit: bool, v: &Values, regs: &[i64], info: &BuildInfo) -> R<Option<Record>> {
    let colour = |k: usize| v.num(k);
    Ok(Some(match role {
        Role::Start => Record::Start { name: v.text(0)?.unwrap_or("").to_string(), nstack: v.opt(2)? },
        Role::Frame => {
            let mut frame = Frame {
                a: s32(v.num(1)?),
                f: s32(v.num(2)?),
                pushed: v.num(3)? * info.pushed_scale.max(1),
                b: s32(v.num(4)?),
                ..Default::default()
            };
            if v.len() >= 12 {
                // + frame registers of locals / params, RegSym[5] = rsp, dynamic-alignment bit and cap, alloca bits
                let [ab0, ab1] = info.alloca_bits;
                let rsp = (v.num(7)? + 5 * info.regsym_stride) & 0xffff_ffff;
                frame.lrsp = Some(v.opt(5)? == Some(rsp));
                frame.prsp = Some(v.opt(6)? == Some(rsp));
                frame.dyn_ = Some(v.num(8)? & 1);
                frame.cap = v.opt(9)?;
                frame.alloca = Some(v.num(10)? & ab0 != 0 || v.num(11)? & ab1 != 0);
            }
            Record::Frame { name: v.text(0)?.unwrap_or("").to_string(), frame }
        }
        Role::Fend => Record::Fend { name: v.text(0)?.unwrap_or("").to_string(), f: s32(v.num(1)?) },
        Role::Pnew => Record::ParamNew { sym: Sym::read(v, 0)?, ssize: v.signed(10)?, poff: v.signed(11)? },
        Role::PnewLod | Role::PjoinLod | Role::CjoinLod | Role::CnewLod => {
            Record::Lod { new_colour: role == Role::CnewLod, nodes: (0..v.len()).map(|k| v.list(k)).collect() }
        }
        Role::Ptry => Record::ParamTry { colour: colour(0)?, elem: v.opt(1)?, size: v.signed(2)? },
        Role::Pjoin => Record::ParamJoin { colour: colour(0)?, sym: Sym::read(v, 1)? },
        Role::Elem => Record::Element {
            sym: Sym::read(v, 0)?,
            ncol: v.opt(10)?,
            f37: if v.len() > 12 { v.opt(12)? } else { None },
        },
        Role::Ctry => Record::ColourTry { colour: colour(0)?, size: v.signed(1)? },
        Role::Cjoin => Record::ColourJoin { colour: colour(0)? },
        Role::GsJoin | Role::GsNew => {
            if !(role == Role::GsNew || exit || (v.len() > 0 && info.gs_join_probe)) {
                return Ok(None);
            }
            let lvl = if exit { regs.first().copied() } else { v.opt(0)? };
            Record::Gs { level: lvl.map(|x| x & 0xff) }
        }
        Role::Done => {
            let at = |k: usize| if k < v.len() { v.opt(k) } else { Ok(None) };
            let ebp = at(2)?;
            let ebp = if info.besp { Some(i64::from(ebp.is_none_or(|x| x == 0))) } else { ebp };
            Record::Done(Done { t: at(0)?, npc: at(1)?, ebp, joins: at(3)? })
        }
        Role::Redo => Record::Redo,
        Role::Sorted => Record::Sorted(Box::new(sorted_of(v, info)?)),
        Role::Col | Role::Col2 => Record::Colour { c: colour(0)?, base: v.signed(1)? },
        Role::Mem | Role::Mem2 => {
            let mut off = v.signed(2)?;
            if role == Role::Mem2 && v.len() > 4 && v.opt(4)?.unwrap_or(0) & 0xff != 4 {
                off = v.signed(3)?; // a compiler temporary: no name record, its offset is in the SYM
            }
            Record::Member { idx: v.elem_id(1)?, off }
        }
    }))
}

/// (element indices, the last element the read nodes cover when the set has more nodes than the hook reads).
pub fn lod_bits(nodes: &[Option<Vec<Option<i64>>>], sbv: &Sbv) -> (BTreeSet<i64>, Option<i64>) {
    let (mut out, mut trunc, mut last) = (BTreeSet::new(), false, -1i64);
    let next_first = sbv.bits == 64 && sbv.next == 0;
    for (k, n) in nodes.iter().enumerate() {
        let Some(n) = n else { break };
        let at = |i: usize| n.get(i).copied().flatten();
        if at(usize::from(next_first)).is_none() {
            break;
        }
        let (nxt, base, mut bits) = if sbv.bits == 64 {
            let o = usize::from(next_first);
            let (base, lo, hi) = (at(o), at(o + 1), at(o + 2));
            let nxt = if next_first { at(0) } else { at(3) };
            (nxt, base.unwrap_or(0), lo.unwrap_or(0) as u64 | (hi.unwrap_or(0) as u64) << 32)
        } else {
            (at(1), at(0).unwrap_or(0), at(2).unwrap_or(0) as u64)
        };
        let mut i = 0;
        while bits != 0 {
            if bits & 1 != 0 {
                out.insert(base + i);
            }
            bits >>= 1;
            i += 1;
        }
        last = base + sbv.bits - 1;
        let more = nxt.is_some_and(|x| x != 0);
        if k == 11 && more {
            trunc = true;
        }
        if !more {
            break;
        }
    }
    (out, trunc.then_some(last))
}

/// One function's events.
#[derive(Default)]
pub struct FuncTrace {
    pub name: String,
    nstack: Option<i64>,
    elems: IndexMap<ElemId, Elem>,
    params: Vec<ElemId>,
    /// the colouring runs: the last one is the one that stood (the undo starts another)
    runs: Vec<Vec<(Run, i64)>>,
    cols: Vec<ObsCol>,
    pend: HashMap<i64, Vec<Try>>,
    done: Option<Done>,
    redo: bool,
    sorted: Option<Sorted>,
    pub frame: Option<Frame>,
}

/// What the next LiveOnDef / GS record is about.
#[derive(Clone, Copy)]
struct Current {
    elem: ElemId,
    /// the element's record in the last run (None: a parameter's own colour)
    run: Option<usize>,
}

#[derive(Clone, Copy, Default)]
struct Thread {
    func: Option<usize>,
    cur: Option<Current>,
    col: Option<usize>,
}

/// Per function, in the order met.
pub fn parse(log: &str, info: &BuildInfo) -> R<Vec<FuncTrace>> {
    let mut funcs: Vec<FuncTrace> = vec![];
    let mut st = Thread::default();
    let mut ctx: HashMap<String, Thread> = HashMap::new(); // c2 17.00 compiles on worker threads
    let mut thread = "0".to_string();
    for (n, ln) in log.lines().enumerate() {
        let line = n + 1;
        if ln.starts_with("# thread ") {
            ctx.insert(thread, st);
            thread = ln.split_whitespace().nth(2).unwrap_or("").to_string();
            st = ctx.get(&thread).copied().unwrap_or(st);
            continue;
        }
        if !(ln.starts_with("E ") || ln.starts_with("X ")) {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else { continue };
        let f: Vec<&str> = head.split_whitespace().collect();
        let role = f.get(3).and_then(|x| x.parse::<usize>().ok()).and_then(|k| info.roles.get(k).copied())
            .ok_or_else(|| Error(format!("trace log line {line}: no hook of that number")))?;
        let v = Values { v: trace::split(rest).iter().map(|x| value(x, line)).collect::<R<_>>()?, line };
        let regs: Vec<i64> = f[4..].iter().filter_map(|x| hex(x)).collect();
        let Some(rec) = record(role, f[0] == "X", &v, &regs, info)? else { continue };
        if let Record::Start { name, nstack } = rec {
            funcs.push(FuncTrace { name, nstack, runs: vec![vec![]], ..Default::default() });
            st = Thread { func: Some(funcs.len() - 1), cur: None, col: None };
            continue;
        }
        let Some(k) = st.func else { continue };
        apply(&mut funcs[k], &mut st, rec, info);
    }
    Ok(funcs)
}

fn apply(f: &mut FuncTrace, st: &mut Thread, rec: Record, info: &BuildInfo) {
    let last_run = f.runs.len() - 1;
    match rec {
        Record::Start { .. } => {}
        Record::Frame { name, frame } => {
            if name == f.name && f.frame.is_none() {
                f.frame = Some(frame);
            }
        }
        Record::Fend { name, f: end } => {
            if let Some(fr) = f.frame.as_mut().filter(|fr| name == f.name && fr.fend.is_none()) {
                fr.fend = Some(end);
            }
        }
        Record::ParamNew { sym, ssize, poff } => {
            let mut e = Elem { ssize, poff, param: true, ..Default::default() };
            sym.set(&mut e);
            f.elems.insert(sym.idx, e);
            f.params.push(sym.idx);
            st.cur = Some(Current { elem: sym.idx, run: None });
        }
        Record::Lod { new_colour, nodes } => {
            if let Some(cur) = st.cur {
                let (bits, cut) = lod_bits(&nodes, &info.sbv);
                if let Some(e) = f.elems.get_mut(&cur.elem) {
                    e.lod = Some(bits.into_iter().filter_map(|b| u32::try_from(b).ok()).collect());
                    e.lodtrunc = cut.map_or(Truncated::No, Truncated::After);
                }
                if let (true, Some(r)) = (new_colour, cur.run) {
                    let r = &mut f.runs[last_run][r].0;
                    r.res = r.ncol.map(|c| Placed(ColourKind::Local, c));
                }
            }
        }
        Record::ParamTry { elem, colour, size } => {
            f.pend.entry(elem.unwrap_or(-1)).or_default().push(Try(ColourKind::Home, colour, size));
        }
        Record::ParamJoin { colour, sym } => {
            let e = f.elems.entry(sym.idx).or_default();
            sym.set(e);
            e.param = false;
            let tries = f.pend.remove(&(sym.idx as i64)).unwrap_or_default();
            f.runs[last_run].push((Run { idx: sym.idx, tries, res: Some(Placed(ColourKind::Home, colour)), ncol: None }, 0));
            st.cur = Some(Current { elem: sym.idx, run: Some(f.runs[last_run].len() - 1) });
        }
        Record::Element { sym, ncol, f37 } => {
            let e = f.elems.entry(sym.idx).or_default();
            sym.set(e);
            e.param = false;
            if f37.is_some() {
                e.f37 = f37;
            }
            let tries = f.pend.remove(&(sym.idx as i64)).unwrap_or_default();
            f.runs[last_run].push((Run { idx: sym.idx, tries, res: None, ncol }, 0));
            st.cur = Some(Current { elem: sym.idx, run: Some(f.runs[last_run].len() - 1) });
        }
        Record::ColourTry { colour, size } => {
            if let Some(r) = st.cur.and_then(|c| c.run) {
                f.runs[last_run][r].0.tries.push(Try(ColourKind::Local, colour, size));
            }
        }
        Record::ColourJoin { colour } => {
            if let Some(r) = st.cur.and_then(|c| c.run) {
                f.runs[last_run][r].0.res = Some(Placed(ColourKind::Local, colour));
            }
        }
        Record::Gs { level } => {
            if let Some(r) = st.cur.and_then(|c| c.run) {
                f.runs[last_run][r].1 = if info.v13 { 1 } else { level.unwrap_or(0) };
            }
        }
        Record::Done(d) => {
            f.done = Some(d);
            st.cur = None;
        }
        Record::Redo => {
            f.redo = true;
            f.runs.push(vec![]);
            st.cur = None;
        }
        Record::Sorted(s) => {
            if s.double_align {
                for x in f.elems.values_mut() {
                    if x.ty == Some(0x4008) && !x.param {
                        x.align = Some(4); // an alignment code: 1 << (4 - 1)
                    }
                }
            }
            f.sorted = Some(*s);
            st.cur = None;
        }
        Record::Colour { c, base } => {
            f.cols.push(ObsCol { c, base, members: vec![] });
            st.col = Some(f.cols.len() - 1);
        }
        Record::Member { idx, off } => {
            if let Some(c) = st.col.and_then(|k| f.cols.get_mut(k)) {
                c.members.push((idx, off));
            }
        }
    }
}

/// LiveOnDef sets cut at 12 nodes lose bits, never add any. Where the trace refused a colour for a conflict that the
/// recorded sets do not show, the conflict is with a member whose set (or the element's) was cut: those pairs are
/// added to `lod` (and listed in `inferred`), except for elements that end in one colour (they are compatible).
fn infer(f: &FuncTrace, elems: &mut IndexMap<ElemId, Elem>, info: &BuildInfo, gsfunc: bool) {
    if !elems.values().any(|x| matches!(x.lodtrunc, Truncated::After(_))) {
        return;
    }
    let mut sets: HashMap<ElemId, BTreeSet<ElemId>> =
        elems.iter().map(|(i, x)| (*i, x.lod.iter().flatten().copied().collect())).collect();
    let mut added: HashSet<ElemId> = HashSet::new();
    let size_over_80 = info.rules.size_over_80;
    for (k, run) in f.runs.iter().enumerate() {
        if run.is_empty() {
            continue;
        }
        let params: &[ElemId] = if k == 0 { &f.params } else { &[] };
        let mut members: HashMap<i64, Vec<ElemId>> = params.iter().enumerate().map(|(c, &p)| (c as i64, vec![p])).collect();
        let mut fin: HashMap<ElemId, i64> = run.iter().filter_map(|(r, _)| r.res.as_ref().map(|p| (r.idx, p.1))).collect();
        fin.extend(params.iter().enumerate().map(|(c, &p)| (p, c as i64)));
        for (r, _) in run {
            let e = r.idx;
            if !elems.contains_key(&e) {
                continue;
            }
            for &Try(kind, c, csz) in &r.tries {
                if r.res.as_ref().is_some_and(|p| (kind == p.0 || kind == ColourKind::Local) && c == p.1) {
                    continue;
                }
                let x = &elems[&e];
                let limit = |csz: i64| if kind == ColourKind::Home { csz } else { 2 * csz };
                if csz.is_some_and(|z| x.size > limit(z) && !(kind != ColourKind::Home && size_over_80 && x.size > 0x80 && z > 0x80)) {
                    continue;
                }
                if kind == ColourKind::Home && gsfunc && !info.v13 {
                    continue;
                }
                if kind == ColourKind::Home && info.rules.palign && (c as usize) < f.params.len() {
                    let po = elems.get(&f.params[c as usize]).and_then(|p| p.poff);
                    let al = x.align_or(1);
                    let al = if (1..62).contains(&al) { 1i64 << (al - 1) } else { 1 };
                    if po.is_none_or(|p| (p - 8).abs() % al != 0) {
                        continue; // refused for the home's alignment, not a conflict
                    }
                }
                let m: &[ElemId] = members.get(&c).map_or(&[], |v| v);
                let never = |i: ElemId| elems.get(&i).is_some_and(|x| x.never);
                let has = |a: ElemId, b: ElemId| sets.get(&a).is_some_and(|s| s.contains(&b));
                if m.iter().any(|&m| never(e) || never(m) || has(e, m) || has(m, e)) {
                    continue;
                }
                let unknown = |x: ElemId, b: ElemId| matches!(elems.get(&x).map(|e| e.lodtrunc), Some(Truncated::After(t)) if b as i64 > t);
                let cand: Vec<ElemId> = m.iter().copied()
                    .filter(|&m| (unknown(e, m) || unknown(m, e)) && fin.get(&m) != fin.get(&e)).collect();
                for m in cand {
                    sets.entry(e).or_default().insert(m);
                    sets.entry(m).or_default().insert(e);
                    for (a, b) in [(e, m), (m, e)] {
                        if let Some(x) = elems.get_mut(&a) {
                            x.inferred.get_or_insert_with(Vec::new).push(b);
                        }
                        added.insert(a);
                    }
                }
            }
            if let Some(p) = &r.res {
                members.entry(p.1).or_default().push(e);
            }
        }
    }
    for i in added {
        if let (Some(x), Some(s)) = (elems.get_mut(&i), sets.get(&i)) {
            x.lod = Some(s.iter().copied().collect());
        }
    }
}

/// The snapshot of one function: everything the model needs plus the observed result.
pub fn snapshot(f: &FuncTrace, info: &BuildInfo) -> Snapshot {
    let empty = vec![];
    let run = f.runs.last().unwrap_or(&empty);
    let mut elems = f.elems.clone();
    for x in elems.values_mut() {
        x.never = x.fl6.unwrap_or(0) & 4 != 0;
        x.gs = 0;
    }
    for (r, gs) in run {
        if let Some(x) = elems.get_mut(&r.idx) {
            x.gs = *gs;
        }
    }
    let s = f.sorted.clone();
    let get = |k: fn(&Sorted) -> Option<i64>| s.as_ref().and_then(k);
    let gs = s.as_ref().map(|s| s.gs);
    let gscopies = s.as_ref().map(|s| s.gscopies);
    let gsfunc = gs == Some(true) || (gscopies == Some(true) && !info.v13);
    infer(f, &mut elems, info, gsfunc);
    let fn_ = FnInfo {
        npc: f.done.as_ref().and_then(|d| d.npc),
        ebp: get(|s| s.ebp),
        nparams: get(|s| s.nparams),
        gs,
        gscopies,
        alloc: get(|s| s.alloc),
        cap: match &s {
            Some(s) if s.double_align => Some(8),
            _ => get(|s| s.cap),
        },
        dalign: get(|s| s.dalign),
        ebpadj: s.as_ref().map(|s| s.ebpadj),
        v13: info.v13,
        t: get(|s| s.t),
        ncol: get(|s| s.ncol),
        adjin: s.as_ref().and_then(|s| s.adjin.clone()),
        // x64 and later: the rules of the build table
        rules: RulesField(info.rules, info.rules != Rules::default()),
        frame: f.frame.clone(),
    };
    Snapshot {
        build: info.name.clone(),
        func: f.name.clone(),
        nstack: f.nstack,
        params: f.params.clone(),
        elems,
        f: fn_,
        obs: Observed {
            run: run.iter().map(|(r, _)| r.clone()).collect(),
            undo: f.redo,
            cols: f.cols.clone(),
            done: f.done.clone(),
        },
        listing: IndexMap::new(),
        unit: None,
    }
}
