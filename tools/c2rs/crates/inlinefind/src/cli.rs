//! `c2scope inlinefind`: the engine of tools/inlinefind.py, which is the program to call (it compiles the units and
//! prints the hits as text). Everything here comes out as JSON lines.
//!
//!   index --image EXE --functions LIST
//!   lib OBJ.. | @LIST --out FILE [--max-size N]
//!   scan --image EXE --functions LIST [--lib FILE ..] [--names FILE ..] [--va VA[:SIZE] .. | --vas FILE]
//!        [--draft OBJ --func F | --drafts JSONL] [--df] [--out FILE] [--jobs N] [--max-size N] [--no-image-helpers]
//!        [--min-evidence BITS] [--min-ratio R] [--only TEXT]
//!
//! A line of --drafts: {va, obj, func, ob0, unit}: the draft's object, its function, the unit's /Ob0 object (whose calls are what
//! the source calls) and its source; {va, unit, error} for a draft that does not compile.
//! A line of `scan`: {va, name, size, limited, cut_short, hits: [..], not_compared: why the draft was not}; the last line:
//! {searched, generic, missing_units, not_compared: [{va, unit, why}]}. Exit status 3 when one of these lists is not empty,
//! unless --allow-missing.
use crate::candidates::{make, Collector, Raw};
use crate::code::{Obj, Op};
use crate::expr::{Arena, Key, Node};
use crate::flow::{analyse, pool, Callee};
use crate::image::Img;
use crate::index::{features, Index};
use crate::library::{self, Entry, Library};
use crate::pattern::{Alias, Names, Source};
use crate::report::{confidence, missing, Caller};
use crate::search::{round_to, Candidates, Hit, Image, Limits, Matcher, Stopped, Target, WORK_EACH};
use crate::slim::{Event, Slim};
use crate::sym::{s, Sym};
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

impl Image for Img {
    fn inside(&self, va: u32) -> bool {
        Img::inside(self, va)
    }
    fn read(&self, va: u32, n: usize) -> Vec<u8> {
        Img::read(self, va, n).into_owned()
    }
}

#[derive(Default)]
struct Opts {
    image: String,
    functions: String,
    libs: Vec<String>,
    names: Vec<String>,
    vas: Vec<String>,
    vas_file: Option<String>,
    draft: Option<(String, String)>,
    drafts: Option<String>,
    df: bool,
    out: Option<String>,
    jobs: usize,
    max_size: u32,
    no_image: bool,
    lim: Limits,
    only: Option<String>,
    cache: Option<String>,
    missing: Vec<String>,
    allow_missing: bool,
    rest: Vec<String>,
}

fn options(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { max_size: 300, ..Opts::default() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut v = || it.next().cloned().ok_or(format!("{a} wants a value"));
        let num = |t: String| t.parse::<f64>().map_err(|_| format!("{a}: {t} is not a number"));
        match a.as_str() {
            "--image" => o.image = v()?,
            "--functions" => o.functions = v()?,
            "--lib" => o.libs.push(v()?),
            "--names" => o.names.push(v()?),
            "--va" => o.vas.push(v()?),
            "--vas" => o.vas_file = Some(v()?),
            "--draft" => o.draft = Some((v()?, o.draft.map_or(String::new(), |d| d.1))),
            "--func" => o.draft = Some((o.draft.map_or(String::new(), |d| d.0), v()?)),
            "--drafts" => o.drafts = Some(v()?),
            "--df" => o.df = true,
            "--out" => o.out = Some(v()?),
            "--jobs" => o.jobs = num(v()?)? as usize,
            "--max-size" => o.max_size = num(v()?)? as u32,
            "--no-image-helpers" => o.no_image = true,
            "--min-evidence" => o.lim.evidence = num(v()?)?,
            "--min-ratio" => o.lim.ratio = num(v()?)?,
            "--only" => o.only = Some(v()?),
            "--cache" => o.cache = Some(v()?),
            "--missing" => o.missing.push(v()?),
            "--allow-missing" => o.allow_missing = true,
            t if t.starts_with("--") => return Err(format!("unknown option {t}")),
            t => o.rest.push(t.to_string()),
        }
    }
    Ok(o)
}

pub fn run(args: Vec<String>) -> i32 {
    let (cmd, rest) = match args.split_first() {
        Some((c, r)) => (c.as_str(), r),
        None => ("", &[][..]),
    };
    let r = options(rest).and_then(|o| {
        let p = pool(o.jobs)?;
        p.install(|| match cmd {
            "index" => index(&o).map(|ix| println!("{}: {} functions", ix.path.display(), ix.len())).map(|_| true),
            "lib" => lib(&o),
            "scan" => scan(&o),
            _ => Err("usage: c2scope inlinefind index|lib|scan .. (tools/inlinefind.py --help)".into()),
        })
    });
    match r {
        Ok(true) => 0,
        Ok(false) => INCOMPLETE,
        Err(e) => {
            eprintln!("inlinefind: {e}");
            2
        }
    }
}

fn index(o: &Opts) -> Result<Index, String> {
    if o.image.is_empty() || o.functions.is_empty() {
        return Err("--image and --functions are needed".into());
    }
    let dir = o.cache.clone().unwrap_or("work/inlinefind".into());
    Index::open(&o.image, &o.functions, &PathBuf::from(dir), false)
}

/// The exit status of a run that left something out (and was not told to).
const INCOMPLETE: i32 = 3;

/// Every unit and row left out, on stderr. Is the run complete, or was it allowed not to be?
fn told(o: &Opts, units: &[String], rows: &[Value]) -> bool {
    for u in units {
        eprintln!("inlinefind: not in the library, it did not compile: {u}");
    }
    for r in rows {
        let t = |k: &str| r[k].as_str().unwrap_or("").to_string();
        eprintln!("inlinefind: {} not compared with its draft: {} {}", t("va"), t("why"), t("unit"));
    }
    if !units.is_empty() || !rows.is_empty() {
        let end = if o.allow_missing { "" } else { " (--allow-missing accepts this)" };
        eprintln!("inlinefind: INCOMPLETE: {} units missing, {} rows not compared{end}", units.len(), rows.len());
    }
    o.allow_missing || units.is_empty() && rows.is_empty()
}

fn lib(o: &Opts) -> Result<bool, String> {
    let out = o.out.as_ref().ok_or("lib wants --out FILE")?;
    let mut objs = vec![];
    for x in &o.rest {
        match x.strip_prefix('@') {
            Some(f) => {
                let t = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
                objs.extend(t.lines().filter(|l| !l.trim().is_empty()).map(|l| l.to_string()));
            }
            None => objs.push(x.clone()),
        }
    }
    let mut ar = Arena::new();
    let mut l = library::make(&mut ar, &objs, o.max_size);
    l.missing.clone_from(&o.missing);
    l.save(&ar, out)?;
    println!("{out}: {} functions of up to {} bytes from {} objects", l.fns.len(), o.max_size, objs.len());
    Ok(told(o, &o.missing, &[]))
}

/// inlinefind.read_names: `VA NAME ..` lines, the first name of an address.
fn read_names(paths: &[String]) -> Result<Vec<(u32, String)>, String> {
    let (mut out, mut seen) = (vec![], HashSet::new());
    for p in paths {
        let t = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
        for l in String::from_utf8_lossy(&t).lines() {
            let l = l.strip_prefix("0x").unwrap_or(l);
            let n = l.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            let rest = &l[n..];
            let name = rest.trim_start();
            if !(5..=8).contains(&n) || name.is_empty() || name.len() == rest.len() {
                continue;
            }
            let name = name.split_whitespace().next().unwrap_or("");
            let name = name.rsplit("lib_crt::").next().unwrap_or(name);
            if let Ok(va) = u32::from_str_radix(&l[..n], 16) {
                if seen.insert(va) {
                    out.push((va, name.to_string()));
                }
            }
        }
    }
    Ok(out)
}

/// The first argument of a template as short text: `PAUmesh@rgl` -> rgl::mesh*, H -> int; `..` for one of several parts.
fn template_arg(t: &str) -> String {
    let plain = match t {
        "H" => "int",
        "I" => "unsigned",
        "M" => "float",
        "N" => "double",
        "D" => "char",
        "E" => "unsigned char",
        "_J" => "__int64",
        "_N" => "bool",
        _ => "",
    };
    if !plain.is_empty() {
        return plain.into();
    }
    let (con, ptr, rest) = match (t.strip_prefix("PA").or(t.strip_prefix("PEA")), t.strip_prefix("PB").or(t.strip_prefix("PEB"))) {
        (Some(r), _) => ("", "*", r),
        (_, Some(r)) => ("const ", "*", r),
        _ => ("", "", t),
    };
    let word = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    match rest.strip_prefix(['U', 'V']) {
        Some(r) if r.split('@').all(word) => format!("{con}{}{ptr}", r.split('@').rev().collect::<Vec<_>>().join("::")),
        _ => "..".into(),
    }
}

/// `?name@?$class@..`: a member of a class template, class<argument>::name.
fn member_of_template(n: &str) -> Option<String> {
    let word = |t: &str| t.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
    let r = n.strip_prefix('?')?;
    let (name, r) = r.split_at(word(r));
    let r = r.strip_prefix("@?$")?;
    let (cls, r) = r.split_at(word(r));
    let r = r.strip_prefix('@')?;
    if name.is_empty() || cls.is_empty() {
        return None;
    }
    let arg = match r.bytes().next() {
        Some(b'P' | b'U' | b'V') => r.split("@@").next().unwrap_or(""),
        Some(b'_') => r.get(..2).unwrap_or(r),
        _ => r.get(..1).unwrap_or(""),
    };
    Some(format!("{cls}<{}>::{name}", template_arg(arg)))
}

/// inlinefind.undecorate: a short readable form of a decorated name.
pub fn undecorate(n: &str) -> String {
    if let Some(t) = member_of_template(n) {
        return t;
    }
    if !n.starts_with('?') {
        return n.trim_start_matches('_').to_string();
    }
    if let Some(r) = n.strip_prefix("??") {
        let Some(code) = r.chars().next() else { return n.into() };
        let head = r[code.len_utf8()..].split("@@").next().unwrap_or("");
        let p: Vec<&str> = head.split('@').filter(|x| !x.is_empty()).collect();
        let cls = p.iter().rev().copied().collect::<Vec<_>>().join("::");
        if cls.contains('$') {
            return n.into();
        }
        if let (true, Some(own)) = (matches!(code, '0' | '1'), p.first()) {
            return format!("{cls}::{}{own}", if code == '1' { "~" } else { "" });
        }
        let op = match code {
            '4' => "operator=",
            '8' => "operator==",
            '9' => "operator!=",
            'A' => "operator[]",
            'D' => "operator*",
            'G' => "operator-",
            'H' => "operator+",
            'M' => "operator<",
            'O' => "operator>",
            'Y' => "operator+=",
            'Z' => "operator-=",
            'X' => "operator*=",
            'R' => "operator()",
            'C' => "operator->",
            _ => return n.into(),
        };
        return if cls.is_empty() { op.into() } else { format!("{cls}::{op}") };
    }
    let head = n[1..].split("@@").next().unwrap_or("");
    if n.split("@@").next().unwrap_or("").contains('$') || !n.contains("@@") || head.is_empty() || head.starts_with('@') {
        return n.into();
    }
    head.split('@').filter(|x| !x.is_empty()).rev().collect::<Vec<_>>().join("::")
}

struct Draft {
    name: Option<Sym>,
    slim: Slim,
    calls: Vec<Sym>,
    /// what the source calls, also through functions the compiler inlined; None when no /Ob0 object was given
    source: Option<Unit>,
}

/// What a draft's unit says.
struct Unit {
    calls: HashSet<Sym>,
    /// the functions with a body in its /Ob0 object
    unit: HashSet<Sym>,
}

/// One line of --drafts.
#[derive(Clone, Default)]
struct DraftOf {
    obj: String,
    func: String,
    ob0: String,
    unit: String,
    error: String,
}

/// `calls`: every function that `func` calls in an /Ob0 object, directly or through one with a body there.
fn source_of(ar: &mut Arena, path: &str, func: Sym) -> Result<Unit, String> {
    let o = Obj::open(path)?;
    if o.function(func).is_none() {
        return Err(format!("{path} has no {}", func.as_str()));
    }
    let (mut seen, mut todo) = (HashSet::new(), vec![func]);
    while let Some(n) = todo.pop() {
        let Some(ins) = o.insns(ar, n) else { continue };
        for i in ins.iter().filter(|i| matches!(i.mn.as_str(), "call" | "jmp")) {
            if let Some(Op::I(Some(t))) = i.ops.first() {
                if let Some(t) = ar.as_sym(*t) {
                    if seen.insert(t) {
                        todo.push(t);
                    }
                }
            }
        }
    }
    Ok(Unit { calls: seen, unit: o.fns.iter().map(|f| f.0).collect() })
}

fn pick_name(names: &[Sym], func: &str) -> Result<Sym, String> {
    if let Some(n) = names.iter().find(|n| n.as_str() == func) {
        return Ok(*n);
    }
    let hit: Vec<Sym> =
        names.iter().copied().filter(|n| !func.is_empty() && (n.as_str().contains(func) || undecorate(n.as_str()) == func)).collect();
    let exact: Vec<Sym> = hit.iter().copied().filter(|n| undecorate(n.as_str()) == func).collect();
    let hit = if exact.is_empty() { hit } else { exact };
    match hit[..] {
        [one] => Ok(one),
        [] => Err(format!("--func {func}: not found")),
        _ => {
            let mut t: Vec<&str> = hit.iter().map(|n| n.as_str()).collect();
            t.sort_unstable();
            Err(format!("--func {func}: matches {}", t[..t.len().min(6)].join(", ")))
        }
    }
}

fn load_draft(ar: &mut Arena, d: &DraftOf) -> Result<Draft, String> {
    let (path, func) = (d.obj.as_str(), d.func.as_str());
    if !d.error.is_empty() {
        return Err(d.error.clone());
    }
    if path.ends_with(".slim.json") {
        // a listing, read by inlinefind.py
        let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let v: Value = serde_json::from_str(&t).map_err(|e| format!("{path}: {e}"))?;
        let slim = crate::replay::slim(ar, &v["slim"]).ok_or_else(|| format!("{path}: not a draft"))?;
        let calls = v["calls"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).map(Sym::new).collect();
        return Ok(Draft { name: None, slim, calls, source: None });
    }
    let o = Obj::open(path)?;
    let names: Vec<Sym> = o.fns.iter().map(|f| f.0).collect();
    let n = pick_name(&names, func)?;
    let bad = || format!("{path}: {func} could not be analysed");
    let ins = o.insns(ar, n).ok_or_else(bad)?;
    let entry = ins.iter().next().map(|i| i.addr).ok_or_else(bad)?;
    let f = analyse(ar, &ins, entry, o.arch, None, &|_: Callee| None, &o.data).ok_or_else(bad)?;
    let calls = f
        .blocks
        .iter()
        .flat_map(|b| &b.events)
        .filter_map(|e| match e {
            Event::Call { target, .. } => match ar.node(*target) {
                Node::A(s::SYM, Key::Str(n)) => Some(n),
                _ => None,
            },
            _ => None,
        })
        .collect();
    let source = if d.ob0.is_empty() { None } else { Some(source_of(ar, &d.ob0, n)?) };
    Ok(Draft { name: Some(n), slim: f.slim(ins.len() as u32), calls, source })
}

/// Functions made into candidates at a time.
const PART: usize = 128;

/// What a scan shares between its threads.
struct Shared<'a> {
    ix: &'a Index,
    cand: Candidates,
    names: Names,
    data: HashMap<Sym, Vec<u8>>,
    base: Arc<Arena>,
    only: Option<HashSet<usize>>,
    lim: Limits,
    df: bool,
    /// candidate -> in how many functions of the image it is found
    counted: Mutex<HashMap<usize, u32>>,
}

struct Job {
    va: u32,
    size: u32,
    name: String,
    draft: Option<DraftOf>,
}

fn scan(o: &Opts) -> Result<bool, String> {
    let t0 = std::time::Instant::now();
    let ix = index(o)?;
    let known = read_names(&o.names)?;
    let mut names = Names::new();
    for r in &ix.rows {
        if !r.name.is_empty() && !r.name.starts_with("FUN_") {
            names.insert(Sym::new(&r.name), r.va);
        }
    }
    for (va, n) in &known {
        names.entry(Sym::new(n)).or_insert(*va);
        names.entry(Sym::new(&format!("_{n}"))).or_insert(*va);
    }
    let known: HashMap<u32, String> = known.into_iter().collect();
    let mut ar = Arena::new();
    let mut col = Collector::default();
    let mut data = HashMap::new();
    let mut units = vec![];
    // the candidates are made in parts, each in an arena of its own, and taken in the order of their sources
    let none = HashMap::new(); // (a candidate matched with itself needs no string's bytes: the symbol is the same)
    let matcher = || Matcher::new(&ix.tables.stats, Some(&ix.img), &names, &none);
    let fits = |size: u32| 5 < size && size <= o.max_size;
    if !o.no_image {
        let rows: Vec<_> = ix.rows.iter().filter(|r| fits(r.size)).collect();
        let made = rows.par_chunks(PART).map(|part| {
            let (mut own, mut m) = (Arena::new(), matcher());
            let mut out = vec![];
            for r in part {
                let Some(slim) = ix.slim(r.va, &mut own) else { continue };
                let name = known.get(&r.va).cloned().or((!r.name.is_empty()).then(|| r.name.clone()));
                let name = Sym::new(&name.unwrap_or_else(|| format!("FUN_{:08x}", r.va)));
                let raw = Raw { src: Source::Image, name, va: Some(r.va), size: r.size, slim, spliced: vec![] };
                out.push(make(&mut own, &mut m, &names, raw));
            }
            (own, out)
        });
        made.collect::<Vec<_>>().into_iter().for_each(|(own, x)| col.take(&mut ar, &own, x));
    }
    let project = |own: &mut Arena, m: &mut Matcher, out: &mut Vec<_>, e: Entry| {
        let va = names.get(&e.name).copied();
        let raw = |slim, spliced| Raw { src: Source::Project, name: e.name, va, size: e.size, slim, spliced };
        out.push(make(own, m, &names, raw(e.raw, vec![])));
        if let Some(w) = e.whole {
            out.push(make(own, m, &names, raw(w, e.spliced)));
        }
    };
    for l in &o.libs {
        let own = |n: Sym, size: u32| fits(size) && !skipped(n.as_str());
        if l.to_lowercase().ends_with(".obj") || l.to_lowercase().ends_with(".o") {
            let mut a = Arena::new();
            let l = library::make(&mut a, std::slice::from_ref(l), o.max_size);
            let mut out = vec![];
            l.fns.into_iter().filter(|e| own(e.name, e.size)).for_each(|e| project(&mut a, &mut matcher(), &mut out, e));
            col.take(&mut ar, &a, out);
            data.extend(l.data);
            continue;
        }
        let mut st = Library::open(l)?;
        units.append(&mut st.missing);
        st.fns.retain(|e| own(e.name, e.size));
        let made = st.fns.par_chunks(PART).map(|part| {
            let (mut a, mut m) = (Arena::new(), matcher());
            let mut out = vec![];
            for e in part {
                match e.unpack(&mut a) {
                    Some(e) => project(&mut a, &mut m, &mut out, e),
                    None => return Err(format!("{l} is damaged: run `inlinefind.py lib` again")),
                }
            }
            Ok((a, out))
        });
        for (a, x) in made.collect::<Result<Vec<_>, String>>()? {
            col.take(&mut ar, &a, x);
        }
        data.extend(st.data);
    }
    if std::env::var_os("INLINEFIND_TIME").is_some() {
        eprintln!("candidates after {:.2} s, {} nodes", t0.elapsed().as_secs_f64(), ar.len());
    }
    let (seen, generic) = col.counts();
    let only = o.only.as_ref().map(|t| {
        let hex = t.to_lowercase().replace("0x", "");
        let fits = |n: Sym, va: Option<u32>| n.as_str().contains(t.as_str()) || format!("{:08x}", va.unwrap_or(0)).contains(&hex);
        let it = col.list.iter().enumerate();
        it.filter(|(_, h)| fits(h.name, h.va) || h.same.iter().any(|x| fits(x.name, x.va))).map(|x| x.0).collect()
    });
    let sh = Shared {
        ix: &ix,
        cand: Candidates::new(col.list, &ix.tables.stats),
        names,
        data,
        base: Arc::new(ar),
        only,
        lim: o.lim,
        df: o.df,
        counted: Mutex::default(),
    };
    let jobs = jobs(o, &ix)?;
    let mut out: Box<dyn Write> = match &o.out {
        Some(f) if f != "-" => Box::new(std::io::BufWriter::new(std::fs::File::create(f).map_err(|e| format!("{f}: {e}"))?)),
        _ => Box::new(std::io::stdout().lock()),
    };
    let mut skipped = vec![];
    for part in jobs.chunks(256) {
        let lines: Vec<Value> =
            part.par_iter().with_max_len(1).map_init(|| Arena::over(sh.base.clone()), |ar, j| one(&sh, ar, j)).collect();
        for (l, j) in lines.iter().zip(part) {
            let why = l.get("error").or(l.get("not_compared")).and_then(|x| x.as_str());
            if let Some(why) = why {
                skipped.push(json!({"va": l["va"], "unit": j.draft.as_ref().map_or("", |d| &d.unit), "why": why}));
            }
            writeln!(out, "{l}").map_err(|e| e.to_string())?;
        }
    }
    let last = json!({"searched": seen - generic, "generic": generic, "missing_units": units, "not_compared": skipped});
    writeln!(out, "{last}").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;
    Ok(told(o, &units, &skipped))
}

/// Functions no source calls by name: deleting destructors, dynamic initialisers, the entry points.
fn skipped(n: &str) -> bool {
    let at = |t: &str| n.starts_with(t);
    n.strip_prefix("??_").is_some_and(|r| r.starts_with(['E', 'G', 'C']))
        || at("$E")
        || at("_$E")
        || at("__$E")
        || n.ends_with("_main") && n.len() == 5
        || at("_WinMain")
}

fn hex(t: &str) -> Result<u32, String> {
    let d = t.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(d, 16).map(|x| x as u32).map_err(|_| format!("{t} is not an address"))
}

fn jobs(o: &Opts, ix: &Index) -> Result<Vec<Job>, String> {
    let mut vas: Vec<(u32, Option<u32>)> = vec![];
    for x in &o.vas {
        let (va, size) = x.split_once(':').map_or((x.as_str(), None), |(a, b)| (a, Some(b)));
        let size = size.map(|t| t.parse().map_err(|_| format!("{x}: want VA:SIZE"))).transpose()?;
        vas.push((hex(va)?, size));
    }
    if let Some(f) = &o.vas_file {
        let t = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
        for l in t.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
            vas.push((hex(l.split_whitespace().next().unwrap_or(""))?, None));
        }
    } else if vas.is_empty() {
        vas = ix.rows.iter().map(|r| (r.va, None)).collect();
    }
    let mut drafts: HashMap<u32, DraftOf> = HashMap::new();
    if let Some(f) = &o.drafts {
        for l in std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?.lines() {
            let v: Value = serde_json::from_str(l).map_err(|e| format!("{f}: {e}"))?;
            let t = |k: &str| v[k].as_str().unwrap_or("").to_string();
            let mut d = DraftOf { obj: t("obj"), func: t("func"), ob0: t("ob0"), unit: t("unit"), error: t("error") };
            if d.obj.is_empty() && d.error.is_empty() {
                d.error = "no object".into();
            }
            drafts.insert(hex(&t("va"))?, d);
        }
    }
    let mut out = vec![];
    for (va, size) in vas {
        let row = ix.by_va.get(&va).map(|n| &ix.rows[*n]);
        let Some(size) = size.or(row.map(|r| r.size)) else {
            if o.vas_file.is_none() {
                return Err(format!("{va:x} is not in --functions: give its size, VA:SIZE"));
            }
            continue;
        };
        let name = row.map_or(String::new(), |r| r.name.clone());
        let one = |(p, f): (String, String)| DraftOf { obj: p, func: if f.is_empty() { name.clone() } else { f }, ..DraftOf::default() };
        let none = || o.drafts.is_some().then(|| DraftOf { error: "no draft given".into(), ..DraftOf::default() });
        let draft = o.draft.clone().map(one).or(drafts.remove(&va)).or_else(none);
        out.push(Job { va, size, name, draft });
    }
    Ok(out)
}

fn one(sh: &Shared, ar: &mut Arena, j: &Job) -> Value {
    ar.reset();
    let va = format!("{:08x}", j.va);
    let mut m = Matcher::new(&sh.ix.tables.stats, Some(&sh.ix.img), &sh.names, &sh.data);
    let (draft, not) = match j.draft.as_ref().map(|d| load_draft(ar, d)) {
        Some(Err(e)) => (None, Some(e)),
        Some(Ok(d)) => (Some(d), None),
        None => (None, None),
    };
    let (ins, f) = sh.ix.analyse(ar, j.va, j.size);
    let Some(mut f) = f else { return json!({"va": va, "error": "could not be analysed"}) };
    let slim = f.slim(j.size);
    let feats: HashSet<_> = slim.blocks.iter().flat_map(|b| features(ar, &b.events, &b.vals, &b.term)).collect();
    // a function the list has no name for has its draft's: it is no candidate for itself
    let name = (!j.name.is_empty()).then(|| Sym::new(&j.name)).or(draft.as_ref().and_then(|d| d.name));
    let mut c = Caller::new(&mut f, &slim, &ins);
    let mut t = Target::new(&slim);
    let (hits, stop) = sh.cand.find(ar, &mut m, &mut t, &feats, Some(j.va), name, sh.only.as_ref(), &sh.lim, |ar, w| c.result(ar, w).1);
    let state = draft.as_ref().map(|d| draft_state(sh, ar, &hits, d)).unwrap_or_default();
    let source = draft.as_ref().and_then(|d| d.source.as_ref());
    let rows: Vec<Value> = hits.iter().map(|x| describe(sh, ar, &mut c, x, state.get(&x.h), draft.as_ref().zip(source))).collect();
    let Stopped { limited, cut_short } = stop;
    let mut r = json!({"va": va, "name": name.map_or("", |n| n.as_str()), "size": j.size, "blocks": slim.blocks.len(), "limited": limited.map(|x| [x.0, x.1]), "cut_short": cut_short, "hits": rows});
    if let Some(e) = not {
        r["not_compared"] = json!(e);
    }
    r
}

fn others<'a>(sh: &'a Shared, x: &'a Hit) -> impl Iterator<Item = Alias> + 'a {
    let alias = |n: usize| {
        let h = &sh.cand.list[n];
        std::iter::once(Alias { name: h.name, va: h.va, src: h.src })
    };
    let same = |n: usize| sh.cand.list[n].same.iter().cloned();
    same(x.h).chain(x.also.iter().flat_map(move |n| alias(*n))).chain(x.also.iter().flat_map(move |n| same(*n)))
}

type DraftHas = (usize, usize, String);

fn describe(sh: &Shared, ar: &mut Arena, c: &mut Caller, x: &Hit, draft: Option<&DraftHas>, own: Option<(&Draft, &Unit)>) -> Value {
    let h = &sh.cand.list[x.h];
    let (result, clash) = c.result(ar, &x.w);
    let ranges = c.ranges(ar, &x.w);
    let twin = c.twin(&ranges);
    let mut also: Vec<Value> = vec![];
    for a in others(sh, x) {
        let v = json!([a.name.as_str(), a.va, a.src.name()]);
        if !also.contains(&v) {
            also.push(v);
        }
    }
    let mut r = json!({
        "helper": h.name.as_str(),
        "va": h.va,
        "size": h.size,
        "source": h.src.name(),
        "kind": if x.second { "second copy" } else { "first" },
        "ranges": ranges.iter().map(|r| [r.0, r.1]).collect::<Vec<_>>(),
        "args": c.args(ar, &x.w),
        "result": result,
        "bits": round_to(x.w.bits, 1),
        "evidence": round_to(x.evidence, 1),
        "ratio": round_to(x.w.ratio, 3),
        "missing": missing(h, x),
        "folded": x.w.folded.len(),
        "confidence": confidence(x.evidence, x.w.ratio, clash, twin),
        "twin": twin,
        "also": also,
        "spliced": h.spliced.iter().map(|n| n.as_str()).collect::<Vec<_>>(),
    });
    if sh.df {
        r["others"] = json!(count(sh, x.h));
    }
    if let Some((inlined, calls, text)) = draft {
        r["draft_inlined"] = json!(inlined);
        r["draft_calls"] = json!(calls);
        r["draft"] = json!(text);
    }
    let mut names: Vec<Sym> = std::iter::once(h.name).chain(others(sh, x).map(|a| a.name)).collect();
    if let Some((d, s)) = own {
        let has = names.iter().any(|n| s.calls.contains(n));
        r["source_has"] = json!(has);
        let mut vas: HashSet<u32> = h.va.into_iter().chain(others(sh, x).filter_map(|a| a.va)).collect();
        if !has && r["confidence"] == "high" {
            let twin = source_twin(sh, ar, c.slim, x, s, &names);
            if let Some((t, va)) = twin {
                let n = d.calls.iter().filter(|c| **c == t || va.is_some() && sh.names.get(c).copied() == va).count();
                r["source_twin"] = json!(t.as_str());
                r["twin_calls"] = json!(n);
                names.insert(0, t);
                vas.extend(va); // (the linker folds equal code: a call of any of these may be this one)
            }
        }
        let calls = c.slim.blocks.iter().flat_map(|b| &b.events).filter(|e| match e {
            Event::Call { target, .. } => ar.as_c(*target).is_some_and(|t| vas.contains(&t)),
            _ => false,
        });
        r["original_calls"] = json!(calls.count());
    }
    r["shown"] = json!(shown_name(&names, own.map(|x| x.1)).as_str());
    r
}

/// What the instances of one template have in common: `?push_back@?$vector` of vector<A> and vector<B>, `??$copy`.
fn family(n: &str) -> Option<&str> {
    let word = |t: &str| t.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
    if let Some(t) = n.strip_prefix("??$") {
        return (word(t) > 0).then(|| &n[..3 + word(t)]);
    }
    let b = n.as_bytes();
    if b.first() != Some(&b'?') {
        return None;
    }
    // `?name@?$template`, `??0?$template`
    let own = n[1..].bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$').count();
    let at = if own > 0 && n[1 + own..].starts_with("@?$") {
        1 + own + 3
    } else if b.get(1) == Some(&b'?') && b.get(2).is_some_and(|c| c.is_ascii_digit() || c.is_ascii_uppercase() || *c == b'_') && n[3..].starts_with("?$") {
        5
    } else {
        return None;
    };
    (word(&n[at..]) > 0).then(|| &n[..at + word(&n[at..])])
}

/// The function the draft's source calls that is a twin of hit x: another instance of a template that fits the place (names:
/// all that do), or one whose code lies there under looser limits. Their own callees differ, so they are no "fits as well".
fn source_twin(sh: &Shared, ar: &mut Arena, f: &Slim, x: &Hit, s: &Unit, names: &[Sym]) -> Option<(Sym, Option<u32>)> {
    let fam: HashSet<&str> = names.iter().filter_map(|n| family(n.as_str())).collect();
    let same = s.calls.iter().map(|n| n.as_str()).filter(|n| family(n).is_some_and(|f| fam.contains(f))).min();
    if let Some(n) = same.map(Sym::new) {
        return Some((n, sh.names.get(&n).copied()));
    }
    let lim = Limits { evidence: 3.0, ratio: 0.5, second_evidence: 3.0, second_ratio: 0.5 };
    let mut m = Matcher::new(&sh.ix.tables.stats, Some(&sh.ix.img), &sh.names, &sh.data);
    let mut t = Target::new(f);
    let size = sh.cand.list[x.h].size as f64;
    let mut best: Option<(usize, (Sym, Option<u32>))> = None;
    for (no, h) in sh.cand.list.iter().enumerate() {
        let own = std::iter::once((h.name, h.va)).chain(h.same.iter().map(|a| (a.name, a.va))).find(|n| s.calls.contains(&n.0));
        let Some(own) = own else { continue };
        if no == x.h || !(0.6 * size <= h.size as f64 && h.size as f64 <= 1.7 * size) {
            continue;
        }
        m.stop = m.work + WORK_EACH;
        let k = m.place(ar, h, no, &mut t, false, &lim).iter().map(|y| crate::search::overlap(&y.w.at, &x.w.at)).max().unwrap_or(0);
        if k * 2 > x.w.at.len() && best.is_none_or(|b| k > b.0) {
            best = Some((k, own));
        }
    }
    best.map(|b| b.1)
}

/// Of the names that fit a place, the one to show: what the draft's source calls, what its unit has, a library template.
fn shown_name(names: &[Sym], s: Option<&Unit>) -> Sym {
    let of = |set: &HashSet<Sym>| names.iter().copied().find(|n| set.contains(n));
    s.and_then(|s| of(&s.calls).or_else(|| of(&s.unit)))
        .or_else(|| names.iter().copied().find(|n| n.as_str().contains("@std@@")))
        .unwrap_or(names[0])
}

/// Finder.df: in how many functions of the image the candidate's code is found, itself left out, up to 400.
fn count(sh: &Shared, no: usize) -> u32 {
    let lock = || sh.counted.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = lock().get(&no) {
        return *n;
    }
    let h = &sh.cand.list[no];
    let n = sh
        .ix
        .rows
        .par_iter()
        .with_max_len(16)
        .map_init(
            || Arena::over(sh.base.clone()),
            |ar, r| {
                let Some(fs) = sh.ix.feat(r.va) else { return 0 };
                if h.va == Some(r.va) {
                    return 0;
                }
                let set: HashSet<_> = fs.iter().copied().collect();
                if !sh.cand.could(no, &set, 0.8) {
                    return 0;
                }
                ar.reset();
                let Some(f) = sh.ix.slim(r.va, ar) else { return 0 };
                let mut m = Matcher::new(&sh.ix.tables.stats, Some(&sh.ix.img), &sh.names, &sh.data);
                m.stop = WORK_EACH;
                !m.place(ar, h, no, &mut Target::new(&f), false, &sh.lim).is_empty() as u32
            },
        )
        .sum::<u32>()
        .min(400);
    lock().insert(no, n);
    n
}

/// inlinefind.draft_state: what the draft has of each reported candidate.
fn draft_state(sh: &Shared, ar: &mut Arena, hits: &[Hit], d: &Draft) -> HashMap<usize, DraftHas> {
    let mut out: HashMap<usize, DraftHas> = HashMap::new();
    let lim = Limits { evidence: 6.0, ratio: 0.75, second_evidence: 6.0, second_ratio: 0.5 };
    let mut m = Matcher::new(&sh.ix.tables.stats, Some(&sh.ix.img), &sh.names, &sh.data);
    let mut t = Target::new(&d.slim);
    t.open = true;
    for x in hits {
        if out.contains_key(&x.h) {
            continue;
        }
        let h = &sh.cand.list[x.h];
        let (mut names, mut vas) = (HashSet::from([h.name]), HashSet::new());
        vas.extend(h.va);
        for a in others(sh, x) {
            names.insert(a.name);
            vas.extend(a.va);
        }
        let want = hits.iter().filter(|y| y.h == x.h).count();
        let calls = d.calls.iter().filter(|c| names.contains(c) || sh.names.get(c).is_some_and(|v| vas.contains(v))).count();
        let mut have = m.place(ar, h, x.h, &mut t, false, &lim);
        if !have.is_empty() {
            let more = m.place(ar, h, x.h, &mut t, true, &lim);
            let more: Vec<Hit> = more.into_iter().filter(|y| !have.iter().any(|z| crate::search::overlap(&y.w.at, &z.w.at) > 0)).collect();
            have.extend(more);
        }
        let n = have.len();
        let short = undecorate(h.name.as_str());
        let text = if n >= want {
            format!("the draft has the same code{}", if n > 1 { format!(" {n} times") } else { String::new() })
        } else if calls > 0 {
            let s = if calls > 1 { "s" } else { "" };
            format!("the draft CALLS it ({calls} call{s}){}", if n > 0 { format!(", and has {n} inlined") } else { String::new() })
        } else if n > 0 {
            format!("the draft has {n} of the {want} copies")
        } else {
            format!("the code of {short} is here; the draft has no such code")
        };
        out.insert(x.h, (n, if n >= want || calls > 0 { calls } else { 0 }, text));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (n, want) in [
            ("?f@C@ns@@QAEHXZ", "ns::C::f"),
            ("??0C@ns@@QAE@XZ", "ns::C::C"),
            ("??1C@@QAE@XZ", "C::~C"),
            ("??YV2@@QAEXABU0@@Z", "V2::operator+="),
            ("_memcpy", "memcpy"),
            ("??$f@H@@YAXH@Z", "??$f@H@@YAXH@Z"),
            ("?push_back@?$vector@PAUmesh@rgl@@V?$allocator@PAUmesh@rgl@@@std@@@std@@QAEXABQAUmesh@rgl@@@Z", "vector<rgl::mesh*>::push_back"),
            ("?size@?$vector@HV?$allocator@H@std@@@std@@QBEIXZ", "vector<int>::size"),
            ("?a@?$v@V?$l@H@@@@QAEXXZ", "v<..>::a"),
            ("?a@?$v@PEBUn@@@@QEAAXXZ", "v<const n*>::a"),
        ] {
            assert_eq!(undecorate(n), want);
        }
        assert!(skipped("??_GC@@UAEPAXI@Z") && skipped("_$E12") && !skipped("??0C@@QAE@XZ") && !skipped("__main2"));
    }

    #[test]
    fn options_and_addresses() {
        let o = options(&["--va", "0x4b3910:688", "--func", "f", "--draft", "a.obj"].map(String::from)).unwrap();
        assert_eq!((o.vas, o.draft), (vec!["0x4b3910:688".to_string()], Some(("a.obj".into(), "f".into()))));
        assert!(options(&["--nope".to_string()]).is_err());
        assert_eq!((hex("0x4b3910").unwrap(), hex("14001f0c0").unwrap()), (0x4b3910, 0x4001f0c0));
    }
}
