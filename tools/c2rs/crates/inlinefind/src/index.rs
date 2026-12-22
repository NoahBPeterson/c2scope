//! The functions of an image, analysed: their constants (features), how common each is, and the cache on disk.
//! tools/inlinefind.py's `features`, `read_list`, `Index`, `default_bits`.
use crate::code::image_insns;
use crate::expr::{cc_neg, Arena, Arg, Id, Key, Node, M32};
use crate::flow::{analyse, Callee, Func};
use crate::image::Img;
use crate::slim::{byte, get, num, Event, Slim, Term, Val};
use crate::sym::{s, Sym};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// Where a constant stands: the first element of a Python feature.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Ctx {
    Op,
    Cc,
    Cmp,
    Mask,
    Off,
    Add,
    Coef,
    Term,
    Sh,
    Opnd,
    Arg,
    St,
    Val,
    Fk,
    Call,
    Addr,
}

impl Ctx {
    pub const ALL: [Ctx; 16] = [Ctx::Op, Ctx::Cc, Ctx::Cmp, Ctx::Mask, Ctx::Off, Ctx::Add, Ctx::Coef, Ctx::Term, Ctx::Sh, Ctx::Opnd,
                                Ctx::Arg, Ctx::St, Ctx::Val, Ctx::Fk, Ctx::Call, Ctx::Addr];

    pub fn name(self) -> &'static str {
        ["op", "cc", "cmp", "mask", "off", "add", "coef", "term", "sh", "opnd", "arg", "st", "val", "fk", "call", "addr"][self as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum FKey {
    I(u32),
    S(Sym),
}

/// (context, constant) or (context, name).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Feature {
    pub ctx: Ctx,
    pub k: FKey,
}

impl Feature {
    pub fn int(ctx: Ctx, k: u32) -> Feature {
        Feature { ctx, k: FKey::I(k) }
    }
    pub fn name(ctx: Ctx, k: Sym) -> Feature {
        Feature { ctx, k: FKey::S(k) }
    }
}

/// inlinefind.ccname: a condition and its negation have one name.
pub fn ccname(cc: Sym) -> Sym {
    match cc_neg(cc) {
        Some(n) if n.as_str() < cc.as_str() => n,
        _ => cc,
    }
}

/// inlinefind.subexprs((e, ctx)), appended to `out`.
pub fn subexprs(ar: &Arena, e: Id, ctx: Ctx, out: &mut Vec<Feature>) {
    match ar.node(e) {
        Node::C(k) => out.push(Feature::int(ctx, k)),
        Node::K(t) => out.push(Feature::name(Ctx::Fk, t)),
        Node::A(..) => {}
        Node::Sum(c, _) => {
            out.push(Feature::name(Ctx::Op, s::SUM));
            if c != 0 {
                out.push(Feature::int(if ctx == Ctx::Addr { Ctx::Off } else { Ctx::Add }, c));
            }
            for (k, t) in ar.terms(e) {
                if *k != 1 {
                    out.push(Feature::int(Ctx::Coef, *k));
                }
                subexprs(ar, *t, Ctx::Term, out);
            }
        }
        Node::Ld(_, a) => {
            out.push(Feature::name(Ctx::Op, s::LD));
            subexprs(ar, a, Ctx::Addr, out);
        }
        Node::Op(name, _) => {
            out.push(Feature::name(Ctx::Op, name));
            let ctx = match name {
                s::AND | s::OR | s::XOR => Ctx::Mask,
                s::SHL | s::SHR | s::SAR => Ctx::Sh,
                _ => Ctx::Opnd,
            };
            for x in ar.args(e).iter().filter_map(|x: &Arg| x.id()) {
                subexprs(ar, x, ctx, out);
            }
        }
        Node::Cond(cc, _, _) => {
            out.push(Feature::name(Ctx::Cc, ccname(cc)));
            for x in ar.args(e).iter().filter_map(|x| x.id()) {
                subexprs(ar, x, Ctx::Cmp, out);
            }
        }
    }
}

/// inlinefind.features: the (context, constant) pairs of a stretch of code.
pub fn features(ar: &Arena, events: &[Event], vals: &[Val], term: &Term) -> Vec<Feature> {
    let mut out = vec![];
    for e in events {
        match e {
            Event::St { a, v, .. } => {
                out.push(Feature::name(Ctx::Op, s::ST));
                subexprs(ar, *a, Ctx::Addr, &mut out);
                subexprs(ar, *v, Ctx::St, &mut out);
            }
            Event::Call { target, args, .. } => {
                out.push(match ar.node(*target) {
                    Node::C(k) => Feature::int(Ctx::Call, k),
                    Node::A(s::SYM | s::IMP, Key::Str(n)) => Feature::name(Ctx::Call, n),
                    _ => Feature::name(Ctx::Op, s::ICALL),
                });
                if let Node::Ld(..) = ar.node(*target) {
                    subexprs(ar, *target, Ctx::Val, &mut out);
                }
                for a in args.iter() {
                    subexprs(ar, *a, Ctx::Arg, &mut out);
                }
            }
            Event::Rep { kind, .. } => out.push(Feature::name(Ctx::Op, *kind)),
        }
    }
    for v in vals {
        subexprs(ar, v.v, Ctx::Val, &mut out);
    }
    match term {
        Term::Cond { c, .. } => subexprs(ar, *c, Ctx::Val, &mut out),
        Term::Switch { .. } => out.push(Feature::name(Ctx::Op, s::SWITCH)),
        _ => {}
    }
    out
}

/// The most bits one constant, address or callee can add (inlinefind.CAP).
pub const CAP: f64 = 12.0;

/// How often each constant occurs, and all constants of a context.
#[derive(Clone, Default, Debug)]
pub struct Stats {
    pub count: HashMap<Feature, u32>,
    pub total: [u64; Ctx::ALL.len()],
}

impl Stats {
    /// Index.bits: how surprising constant k is in this context: -log2 of its share there, 0.3 .. CAP.
    pub fn bits(&self, ctx: Ctx, k: FKey) -> f64 {
        let n = self.count.get(&Feature { ctx, k }).copied().unwrap_or(0);
        let t = self.total[ctx as usize];
        if t > 50 {
            (-((n as f64 + 1.0) / (t as f64 + 2.0)).log2()).max(0.3).min(CAP)
        } else {
            default_bits(ctx, k)
        }
    }

    /// Set the contexts' totals from the counts.
    pub fn sum(&mut self) {
        self.total = Default::default();
        for (f, n) in &self.count {
            self.total[f.ctx as usize] += *n as u64;
        }
    }
}

/// Without an image's statistics (a draft checked alone): small round numbers are common, others are not.
pub fn default_bits(ctx: Ctx, k: FKey) -> f64 {
    match (ctx, k) {
        (Ctx::Op | Ctx::Cc, _) => 2.0,
        (Ctx::Call, _) => 9.0,
        (_, FKey::I(0 | 1 | M32) | FKey::S(s::F0 | s::F1)) => 1.0,
        (_, FKey::I(k)) if k < 64 => 4.0,
        _ => 8.0,
    }
}

// the function list ----------------------------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Row {
    /// the low 32 bits of the address
    pub va: u32,
    pub size: u32,
    pub name: String,
}

fn number(t: &str, base: u32) -> Result<u64, String> {
    let t = t.trim();
    let r = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => u64::from_str_radix(t, base),
    };
    r.map_err(|_| format!("{:?} is not a number", t))
}

/// inlinefind.read_list on the text of a function list: JSONL, CSV with a header, or `VA SIZE [NAME]` lines; sorted by
/// address, the last line of an address counts.
pub fn read_rows(text: &str) -> Result<Vec<(u64, u32, String)>, String> {
    let mut rows: Vec<(u64, u64, String)> = vec![];
    let first = text.lines().next().unwrap_or("");
    if text.trim_start().starts_with('{') {
        let value = |v: &Value, base: u32| match v {
            Value::String(t) => number(t, base),
            v => v.as_u64().ok_or_else(|| format!("{} is not a number", v)),
        };
        for ln in text.lines().filter(|l| !l.trim().is_empty()) {
            let r: Value = serde_json::from_str(ln).map_err(|e| format!("a line that is no JSON: {}", e))?;
            let va = r.get("va").or_else(|| r.get("address")).filter(|v| !v.is_null());
            let size = r.get("size").or_else(|| r.get("size_bytes"));
            if let (Some(va), Some(size)) = (va, size.filter(|v| !v.is_null() && v.as_u64() != Some(0) && v.as_str() != Some(""))) {
                let name = |k: &str| r.get(k).and_then(|v| v.as_str()).filter(|t| !t.is_empty());
                rows.push((value(va, 16)?, value(size, 10)?, name("name").or_else(|| name("sym")).unwrap_or("").into()));
            }
        }
    } else if first.contains(',') {
        let head = csv_fields(first);
        for ln in text.lines().skip(1).filter(|l| !l.is_empty()) {
            let f = csv_fields(ln);
            let col = |names: [&str; 2]| {
                names.iter().find_map(|n| head.iter().position(|h| h == n).and_then(|k| f.get(k)).filter(|t| !t.is_empty()))
            };
            if let (Some(va), Some(size)) = (col(["address", "va"]), col(["size_bytes", "size"])) {
                rows.push((number(va, 16)?, number(size, 10)?, col(["name", "symbol"]).cloned().unwrap_or_default()));
            }
        }
    } else {
        for ln in text.lines() {
            let f: Vec<&str> = ln.split('#').next().unwrap_or("").split_whitespace().collect();
            if let [va, size, name @ ..] = &f[..] {
                rows.push((number(va, 16)?, number(size, 10)?, name.join(" ")));
            }
        }
    }
    if rows.is_empty() {
        return Err("no function read (want VA SIZE [NAME] lines, CSV or JSONL)".into());
    }
    let mut last: std::collections::BTreeMap<u64, (u32, String)> = Default::default();
    for (va, size, name) in rows {
        last.insert(va, (size.min(u32::MAX as u64) as u32, name));
    }
    Ok(last.into_iter().map(|(va, (size, name))| (va, size, name)).collect())
}

fn csv_fields(ln: &str) -> Vec<String> {
    let (mut out, mut f, mut quoted) = (vec![], String::new(), false);
    let mut it = ln.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                it.next();
                f.push('"');
            }
            '"' if quoted => quoted = false,
            '"' if f.is_empty() => quoted = true,
            ',' if !quoted => out.push(std::mem::take(&mut f)),
            c => f.push(c),
        }
    }
    out.push(f);
    out
}

// the index ------------------------------------------------------------------------------------------------------

/// The version of the cache file and of what is in it. Raise it with every change to the bytes written here or in
/// slim.rs, and with every change to flow.rs, code.rs or expr.rs that gives a function another analysis.
pub const FORMAT: u32 = 1;
const MAGIC: &[u8; 8] = b"c2ifidx\n";

/// The image's functions analysed: tools/inlinefind.py's Index.
pub struct Index {
    pub img: Img,
    /// the functions in the image's code, by address
    pub rows: Vec<Row>,
    pub by_va: HashMap<u32, usize>,
    /// names this index: another one for another image, list or format
    pub hash: String,
    pub path: PathBuf,
    pub tables: Tables,
}

/// What the index file holds besides the functions themselves.
pub struct Tables {
    pub stats: Stats,
    /// what each function pops, from its `ret N`
    pub pop: HashMap<u32, u32>,
    feat: HashMap<u32, Box<[Feature]>>,
    at: HashMap<u32, (u64, u32)>,
    file: File,
}

/// What one function gives while the index is made: its features (sorted) and how often it has each.
struct Made {
    va: u32,
    bytes: Vec<u8>,
    count: Vec<(Feature, u32)>,
}

fn fnv(parts: &[&[u8]]) -> u64 {
    parts.iter().flat_map(|p| p.iter().chain(&[0xff])).fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3))
}

fn read_at(f: &File, at: u64, n: usize) -> std::io::Result<Vec<u8>> {
    let mut b = vec![0; n];
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_exact_at(f, &mut b, at)?;
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < n {
            match std::os::windows::fs::FileExt::seek_read(f, &mut b[done..], at + done as u64)? {
                0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                k => done += k,
            }
        }
    }
    Ok(b)
}

impl Index {
    /// The index of the functions of `list` in `image`, from its file in `dir` or made and written there. Making it uses
    /// the rayon pool it is called in: call it in one of flow::pool.
    pub fn open(image: &str, list: &str, dir: &Path, quiet: bool) -> Result<Index, String> {
        let img = Img::open(image)?;
        let text = std::fs::read(list).map_err(|e| format!("{}: {}", list, e))?;
        let rows = read_rows(&String::from_utf8_lossy(&text)).map_err(|e| format!("{}: {}", list, e))?;
        let rows: Vec<Row> =
            rows.into_iter().map(|(va, size, name)| Row { va: va as u32, size, name }).filter(|r| img.is_code(r.va)).collect();
        let full = std::fs::canonicalize(image).map_err(|e| format!("{}: {}", image, e))?;
        let st = std::fs::metadata(&full).map_err(|e| format!("{}: {}", image, e))?;
        let when = st.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |t| t.as_nanos());
        let which = fnv(&[full.to_string_lossy().as_bytes()]) as u32;
        let state = fnv(&[&FORMAT.to_le_bytes(), &st.len().to_le_bytes(), &when.to_le_bytes()]) as u32;
        let places: Vec<u8> = rows.iter().flat_map(|r| [r.va.to_le_bytes(), r.size.to_le_bytes()].concat()).collect();
        let base = full.file_name().map_or("image".into(), |n| n.to_string_lossy().replace('&', "_"));
        let image_part = format!("index_{}_{:08x}_", base, which);
        let state_part = format!("{}{:08x}_", image_part, state);
        let hash = format!("{:08x}{:08x}{:016x}", which, state, fnv(&[&places]));
        let path = dir.join(format!("{}{:016x}.ifx", state_part, fnv(&[&places])));
        let tables = match Tables::load(&path) {
            Some(t) => t,
            None => {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
                let t0 = std::time::Instant::now();
                if !quiet {
                    eprintln!("inlinefind: indexing {} functions of {} (once) ...", rows.len(), image);
                }
                build(&img, &rows, &path).map_err(|e| format!("{}: {}", path.display(), e))?;
                clean(dir, &image_part, &state_part, &path);
                if !quiet {
                    eprintln!("inlinefind: index written in {:.1} s", t0.elapsed().as_secs_f64());
                }
                Tables::load(&path).ok_or_else(|| format!("{}: written and not readable", path.display()))?
            }
        };
        let by_va = rows.iter().enumerate().map(|(n, r)| (r.va, n)).collect();
        Ok(Index { img, rows, by_va, hash, path, tables })
    }

    /// The function at va, its expressions in `ar`; None when it is not in the index (or could not be analysed).
    pub fn slim(&self, va: u32, ar: &mut Arena) -> Option<Slim> {
        let (at, n) = *self.tables.at.get(&va)?;
        let b = read_at(&self.tables.file, at, n as usize).ok()?;
        Slim::read(&mut &b[..], ar)
    }

    /// The function's features except the operation names, each once, sorted.
    pub fn feat(&self, va: u32) -> Option<&[Feature]> {
        self.tables.feat.get(&va).map(|f| &f[..])
    }

    /// Was the function analysed?
    pub fn has(&self, va: u32) -> bool {
        self.tables.at.contains_key(&va)
    }

    pub fn len(&self) -> usize {
        self.tables.at.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tables.at.is_empty()
    }

    pub fn bits(&self, ctx: Ctx, k: FKey) -> f64 {
        self.tables.stats.bits(ctx, k)
    }

    /// Any stretch of the image's code analysed with its states kept, and its instructions.
    pub fn analyse(&self, ar: &mut Arena, va: u32, size: u32) -> (crate::code::Insns, Option<Func>) {
        let ins = image_insns(ar, &self.img, va, size);
        let f = analyse(ar, &ins, va, self.img.arch, Some(&self.img), &|c| pop_of(&self.tables.pop, c), &HashMap::new());
        (ins, f)
    }
}

fn pop_of(pop: &HashMap<u32, u32>, c: Callee) -> Option<i64> {
    match c {
        Callee::Va(v) => pop.get(&v).map(|n| *n as i64),
        Callee::Name(_) => None,
    }
}

/// Remove the indexes of an earlier state of this image or another format, and of its state now all but the three newest.
fn clean(dir: &Path, image: &str, state: &str, keep: &Path) {
    let Ok(all) = std::fs::read_dir(dir) else { return };
    let mut same = vec![];
    for e in all.flatten() {
        let (name, path) = (e.file_name().to_string_lossy().into_owned(), e.path());
        if !name.starts_with(image) || !name.ends_with(".ifx") || path == keep {
            continue;
        }
        if name.starts_with(state) {
            same.push((e.metadata().and_then(|m| m.modified()).ok(), path));
        } else {
            let _ = std::fs::remove_file(path);
        }
    }
    same.sort();
    for (_, p) in same.iter().rev().skip(2) {
        let _ = std::fs::remove_file(p);
    }
}

/// Analyse the functions and write the file: the magic, the place of the tables, the functions, the tables.
fn build(img: &Img, rows: &[Row], path: &Path) -> std::io::Result<()> {
    let pop: HashMap<u32, u32> = rows
        .par_iter()
        .map_init(Arena::new, |ar, r| {
            ar.reset();
            let n = image_insns(ar, img, r.va, r.size).pops(ar)?;
            Some((r.va, n as u32))
        })
        .flatten()
        .collect();
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut f = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
    f.write_all(MAGIC)?;
    f.write_all(&[0; 8])?;
    let mut pos = 16u64;
    let mut stats = Stats::default();
    let mut fns: Vec<(u32, u64, u32, Vec<Feature>)> = vec![];
    for part in rows.chunks(1024) {
        let made: Vec<Made> = part
            .par_iter()
            .with_max_len(16) // (sizes differ a lot)
            .map_init(Arena::new, |ar, r| {
                ar.reset();
                make(ar, img, r, &pop)
            })
            .flatten()
            .collect();
        for m in made {
            f.write_all(&m.bytes)?;
            for (x, n) in &m.count {
                *stats.count.entry(*x).or_default() += n;
            }
            let own = m.count.iter().map(|x| x.0).filter(|x| x.ctx != Ctx::Op).collect();
            fns.push((m.va, pos, m.bytes.len() as u32, own));
            pos += m.bytes.len() as u64;
        }
    }
    if fns.len() < 200 {
        // of a few functions: in how many a callee is called, not how often
        let mut calls: HashMap<Feature, u32> = HashMap::new();
        for x in fns.iter().flat_map(|x| &x.3).filter(|x| x.ctx == Ctx::Call) {
            *calls.entry(*x).or_default() += 1;
        }
        stats.count.extend(calls);
    }
    f.write_all(&table_bytes(&pop, &stats, &fns))?;
    let mut f = f.into_inner().map_err(|e| e.into_error())?;
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(MAGIC.len() as u64))?;
    f.write_all(&pos.to_le_bytes())?;
    drop(f);
    std::fs::rename(&tmp, path)
}

fn make(ar: &mut Arena, img: &Img, r: &Row, pop: &HashMap<u32, u32>) -> Option<Made> {
    let ins = image_insns(ar, img, r.va, r.size);
    let f = analyse(ar, &ins, r.va, img.arch, Some(img), &|c| pop_of(pop, c), &HashMap::new())?;
    let mut fs: Vec<Feature> = f.blocks.iter().flat_map(|b| features(ar, &b.events, &b.vals, &b.term)).collect();
    fs.sort_unstable();
    let count = fs.chunk_by(|a, b| a == b).map(|c| (c[0], c.len() as u32)).collect();
    let mut bytes = vec![];
    f.slim(r.size).write(ar, &mut bytes);
    Some(Made { va: r.va, bytes, count })
}

fn table_bytes(pop: &HashMap<u32, u32>, stats: &Stats, fns: &[(u32, u64, u32, Vec<Feature>)]) -> Vec<u8> {
    let mut o = vec![];
    let mut pops: Vec<_> = pop.iter().collect();
    pops.sort();
    num(&mut o, pops.len() as u64);
    for (va, n) in pops {
        num(&mut o, *va as u64);
        num(&mut o, *n as u64);
    }
    let text = |x: &Feature| match x.k {
        FKey::I(k) => (x.ctx, k, ""),
        FKey::S(t) => (x.ctx, 0, t.as_str()),
    };
    let mut counts: Vec<_> = stats.count.iter().collect();
    counts.sort_by_cached_key(|(x, n)| (std::cmp::Reverse(**n), text(x))); // (short numbers for the common ones)
    num(&mut o, counts.len() as u64);
    let mut number: HashMap<Feature, u64> = HashMap::new();
    for (k, (x, n)) in counts.into_iter().enumerate() {
        number.insert(*x, k as u64);
        match x.k {
            FKey::I(k) => {
                o.push(x.ctx as u8);
                num(&mut o, k as u64);
            }
            FKey::S(t) => {
                o.push(x.ctx as u8 | 128);
                num(&mut o, t.as_str().len() as u64);
                o.extend_from_slice(t.as_str().as_bytes());
            }
        }
        num(&mut o, *n as u64);
    }
    num(&mut o, fns.len() as u64);
    for (va, at, n, fs) in fns {
        num(&mut o, *va as u64);
        num(&mut o, *at);
        num(&mut o, *n as u64);
        num(&mut o, fs.len() as u64);
        for x in fs {
            num(&mut o, number.get(x).copied().unwrap_or(0));
        }
    }
    o
}

impl Tables {
    fn load(path: &Path) -> Option<Tables> {
        let file = File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        let head = read_at(&file, 0, 16).ok()?;
        let at = u64::from_le_bytes(head[8..].try_into().ok()?);
        if head[..8] != MAGIC[..] || at < 16 || at >= len {
            return None;
        }
        let bytes = read_at(&file, at, (len - at) as usize).ok()?;
        let d = &mut &bytes[..];
        let mut t = Tables { stats: Stats::default(), pop: HashMap::new(), feat: HashMap::new(), at: HashMap::new(), file };
        for _ in 0..get(d)? {
            t.pop.insert(get(d)? as u32, get(d)? as u32);
        }
        let mut all = vec![];
        for _ in 0..get(d)? {
            let c = byte(d)?;
            let ctx = *Ctx::ALL.get(c as usize & 127)?;
            let k = get(d)?;
            let k = if c & 128 == 0 {
                FKey::I(k as u32)
            } else {
                let name = d.get(..k as usize)?;
                *d = &d[k as usize..];
                FKey::S(Sym::new(std::str::from_utf8(name).ok()?))
            };
            all.push(Feature { ctx, k });
            t.stats.count.insert(Feature { ctx, k }, get(d)? as u32);
        }
        for _ in 0..get(d)? {
            let (va, at, n) = (get(d)? as u32, get(d)?, get(d)? as u32);
            let mut fs = (0..get(d)?).map(|_| all.get(get(d)? as usize).copied()).collect::<Option<Box<[Feature]>>>()?;
            fs.sort_unstable();
            t.at.insert(va, (at, n));
            t.feat.insert(va, fs);
        }
        t.stats.sum();
        Some(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        let want = vec![(0x401000, 16, "a b".to_string()), (0x401010, 32, String::new())];
        for t in [
            "# head\n401010 32\n0x401000 0x10 a  b # c\n",
            "{\"va\": \"0x401010\", \"size\": 32}\n\n{\"address\": 4198400, \"size_bytes\": 16, \"sym\": \"a b\"}\n{\"corpus\": 1}\n",
            "address,name,size\n401010,,32\n0x401000,\"a b\",16\n,x,1\n",
        ] {
            assert_eq!(read_rows(t).unwrap(), want, "{}", t);
        }
        assert_eq!(read_rows("1 2 x\n1 3 y\n").unwrap(), [(1, 3, "y".to_string())]);
        assert!(read_rows("# nothing\n").is_err());
        assert!(read_rows("zz 3\n").is_err());
        assert_eq!(csv_fields("a,\"b,\"\"c\"\"\",d"), ["a", "b,\"c\"", "d"]);
    }

    #[test]
    fn bits() {
        let mut st = Stats::default();
        assert_eq!(st.bits(Ctx::Add, FKey::I(M32)), 1.0);
        assert_eq!(st.bits(Ctx::Add, FKey::I(63)), 4.0);
        assert_eq!(st.bits(Ctx::Fk, FKey::S(s::F1)), 1.0);
        assert_eq!(st.bits(Ctx::Call, FKey::I(0)), 9.0);
        st.count.insert(Feature::int(Ctx::Add, 4), 61);
        st.count.insert(Feature::int(Ctx::Add, 8), 1);
        st.sum();
        assert_eq!(st.bits(Ctx::Add, FKey::I(8)), 5.0);
        assert_eq!(st.bits(Ctx::Add, FKey::I(4)), 0.3);
    }
}
