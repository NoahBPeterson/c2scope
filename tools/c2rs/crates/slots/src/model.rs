//! The packer replay of tools/c2slots.py: snapshot, Model.run, apply_edits / run_edits (docs/c2/slots.md 1).
//! Every rule here is a line of c2slots.py's Model; the comments name the Python they follow.

use serde_json::{Map, Value};
use std::collections::HashMap;

/// An error of a what-if edit: `Exit` is c2slots.py's sys.exit (a message for the user), `Crash` an exception of the
/// Python code (KeyError, ValueError, ...), which the search loops skip as they do.
#[derive(Debug, Clone)]
pub enum Err {
    Exit(String),
    Crash(String),
}

pub type R<T> = Result<T, Err>;

fn crash<T>(m: &str) -> R<T> {
    Err(Err::Crash(m.to_string()))
}

/// Python truthiness of a JSON value.
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

pub fn int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|x| x as i64)),
        Some(Value::Bool(b)) => Some(*b as i64),
        _ => None,
    }
}

/// Python's str() of a JSON scalar.
pub fn py_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".into(),
        Some(Value::Bool(b)) => if *b { "True".into() } else { "False".into() },
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                if f == f.trunc() { format!("{:.1}", f) } else { format!("{}", f) }
            }
        }
        Some(Value::String(s)) => s.clone(),
        Some(x) => x.to_string(),
    }
}

pub fn opt(o: Option<i64>) -> String {
    o.map(|x| x.to_string()).unwrap_or_else(|| "None".into())
}

/// Python's repr() of a str.
pub fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::new();
    o.push(q);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == q => {
                o.push('\\');
                o.push(c)
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\x{:02x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

pub fn floordiv(a: i64, b: i64) -> R<i64> {
    if b == 0 {
        return crash("integer division or modulo by zero");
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

/// One frame element (snapshot `elems`).
#[derive(Clone, Debug)]
pub struct Elem {
    pub size: i64,
    pub uses: i64,
    pub param: bool,
    pub never: bool,
    /// None: the key is missing (x.get("align", default)); a null align is an error where it is used
    pub align: Option<Option<i64>>,
    pub ssize: Option<i64>,
    pub poff: Option<i64>,
    pub gs: i64,
    pub fl7: Option<i64>,
    pub ty: Option<i64>,
    pub name: Option<String>,
    pub key: String,
}

impl Elem {
    fn align_or(&self, d: i64) -> R<i64> {
        match self.align {
            None => Ok(d),
            Some(Some(a)) => Ok(a),
            Some(None) => crash("align is None"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ListEntry {
    pub lname: Option<String>,
    pub line: Value,
    pub nonempty: bool,
}

/// A c2slots snapshot (c2slots.load): elements in their JSON order, LiveOnDef lists, the listing names, `fn`.
#[derive(Clone, Debug)]
pub struct Snap {
    pub order: Vec<i64>,
    pub elems: HashMap<i64, Elem>,
    pub lod: HashMap<i64, Vec<i64>>,
    pub listing: HashMap<i64, ListEntry>,
    pub func: Map<String, Value>,
    pub nstack: Option<i64>,
}

fn elem_of(x: &Value) -> Elem {
    let g = |k: &str| x.get(k);
    Elem {
        size: int(g("size")).unwrap_or(0),
        uses: int(g("uses")).unwrap_or(0),
        param: truthy(g("param")),
        never: truthy(g("never")),
        align: match g("align") {
            None => None,
            Some(v) => Some(int(Some(v))),
        },
        ssize: int(g("ssize")),
        poff: int(g("poff")),
        gs: int(g("gs")).unwrap_or(0),
        fl7: match g("fl7") {
            None => Some(0),
            Some(v) => int(Some(v)),
        },
        ty: int(g("ty")),
        name: g("name").and_then(|v| v.as_str()).map(|s| s.to_string()),
        key: py_str(g("key")),
    }
}

impl Snap {
    /// `order`: the elements' keys in the JSON's order (serde_json's Map sorts them; c2slots.resolve walks the
    /// dict's order), else `_order` in the value, else the Map's order
    pub fn from_value_ordered(s: &Value, order: Option<Vec<i64>>) -> Snap {
        let order = order.or_else(|| s.get("_order").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_i64()).collect()));
        let mut sn = Snap {
            order: vec![],
            elems: HashMap::new(),
            lod: HashMap::new(),
            listing: HashMap::new(),
            func: s.get("fn").and_then(|v| v.as_object()).cloned().unwrap_or_default(),
            nstack: int(s.get("nstack")),
        };
        if let Some(es) = s.get("elems").and_then(|v| v.as_object()) {
            for (k, x) in es {
                let i: i64 = k.parse().unwrap_or_else(|_| c2core::die(&format!("snapshot: element key {:?}", k)));
                if order.is_none() {
                    sn.order.push(i);
                }
                sn.elems.insert(i, elem_of(x));
                let l = x.get("lod").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|b| b.as_i64()).collect())
                    .unwrap_or_default();
                sn.lod.insert(i, l);
            }
        }
        if let Some(o) = order {
            sn.order = o.into_iter().filter(|i| sn.elems.contains_key(i)).collect();
        }
        if let Some(ls) = s.get("listing").and_then(|v| v.as_object()) {
            for (k, x) in ls {
                if let Ok(i) = k.parse::<i64>() {
                    sn.listing.insert(i, ListEntry {
                        lname: x.get("lname").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        line: x.get("line").cloned().unwrap_or(Value::Null),
                        nonempty: x.as_object().map(|o| !o.is_empty()).unwrap_or(false),
                    });
                }
            }
        }
        sn
    }

    pub fn from_value(s: &Value) -> Snap {
        Snap::from_value_ordered(s, None)
    }

    pub fn load(path: &str) -> Snap {
        let text = std::fs::read(path).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
        let v: Value = serde_json::from_slice(&text).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
        let o: ElemOrder = serde_json::from_slice(&text).unwrap_or(ElemOrder { elems: None });
        let order = o.elems.map(|k| k.0.iter().filter_map(|x| x.parse().ok()).collect());
        Snap::from_value_ordered(&v, order)
    }

    pub fn fget(&self, k: &str) -> Option<&Value> {
        self.func.get(k)
    }
    pub fn ftrue(&self, k: &str) -> bool {
        truthy(self.func.get(k))
    }
    pub fn fint(&self, k: &str) -> Option<i64> {
        int(self.func.get(k))
    }

    /// c2slots.ename
    pub fn ename(&self, i: i64) -> String {
        if let Some(l) = self.listing.get(&i) {
            if l.nonempty {
                return l.lname.clone().unwrap_or_else(|| "None".into());
            }
        }
        match self.elems.get(&i) {
            Some(e) => match &e.name {
                Some(n) if !n.is_empty() => n.clone(),
                _ => format!("tv{}", e.key),
            },
            None => format!("#{}", i),
        }
    }

    /// c2slots.eline (no composed unit: unitcompose.label is str())
    pub fn eline(&self, i: i64) -> String {
        match self.listing.get(&i) {
            Some(l) if l.nonempty && truthy(Some(&l.line)) => format!("L{}", py_str(Some(&l.line))),
            _ => String::new(),
        }
    }

    /// c2slots.base_order
    pub fn base_order(&self) -> Vec<i64> {
        let mut o = self.order.clone();
        o.sort();
        o
    }

    pub fn max_elem(&self) -> i64 {
        self.order.iter().cloned().max().unwrap_or(-1)
    }

    /// c2slots.resolve
    pub fn resolve(&self, name: &str) -> R<i64> {
        if let Some(n) = name.strip_prefix('#') {
            return py_int(n);
        }
        let mut hits: Vec<i64> = self.order.iter().cloned().filter(|&i| self.ename(i) == name).collect();
        if hits.is_empty() {
            hits = self.order.iter().cloned().filter(|&i| {
                self.elems[&i].name.as_deref().unwrap_or("") == name || self.ename(i).split('$').next() == Some(name)
            }).collect();
        }
        if hits.is_empty() && name.len() >= 2 && name.starts_with('L') && !name.chars().any(|c| c.is_whitespace()) {
            hits = self.order.iter().cloned().filter(|&i| self.eline(i) == name).collect();
        }
        if hits.len() != 1 {
            let mut hint = "";
            if hits.is_empty() && name.starts_with("$T") {
                hint = " ($T numbers can change between compiles of the same source: name the element by its idx column, #N, or by its source line, L<line>)";
            }
            let lst = if hits.is_empty() {
                String::new()
            } else {
                format!(": {}", hits.iter().take(8).map(|&i| format!("#{}={}", i, self.ename(i))).collect::<Vec<_>>().join(", "))
            };
            return Err(Err::Exit(format!("what-if: {} names {} elements{}{}", py_repr(name), hits.len(), lst, hint)));
        }
        Ok(hits[0])
    }
}

/// Python int() of a decimal string (surrounding blanks, a sign and `_` separators allowed).
pub fn py_int(t: &str) -> R<i64> {
    let s = t.trim();
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') || body.contains("__")
        || !body.chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        return crash(&format!("invalid literal for int() with base 10: {:?}", t));
    }
    let v: i64 = body.replace('_', "").parse().map_err(|_| Err::Crash("int".into()))?;
    Ok(if neg { -v } else { v })
}

/// The keys of a JSON object in their order (serde_json's Map does not keep it without its preserve_order feature,
/// which would change the other crates of the workspace).
struct Keys(Vec<String>);

impl<'de> serde::Deserialize<'de> for Keys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Keys, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Keys;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Keys, A::Error> {
                let mut out = vec![];
                while let Some((k, _)) = m.next_entry::<String, serde::de::IgnoredAny>()? {
                    out.push(k);
                }
                Ok(Keys(out))
            }
        }
        d.deserialize_map(V)
    }
}

#[derive(serde::Deserialize)]
struct ElemOrder {
    #[serde(default)]
    elems: Option<Keys>,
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
    Conf(i64),
}

#[derive(Clone, Debug)]
pub struct LogE {
    pub tries: Vec<(usize, Why)>,
    pub res: usize,
    pub new: bool,
}

#[derive(Clone, Debug)]
pub struct Col {
    pub members: Vec<i64>,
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
    pub offs: HashMap<i64, Option<i64>>,
    pub log: HashMap<i64, LogE>,
    pub nfixed: usize,
    pub joins: i64,
}

impl Res {
    pub fn off(&self, i: i64) -> Option<i64> {
        self.offs.get(&i).cloned().flatten()
    }
    pub fn ncols(&self) -> usize {
        self.perm.len()
    }
}

pub struct Model<'a> {
    pub e: &'a HashMap<i64, Elem>,
    pub snap: &'a Snap,
    pub lod: HashMap<i64, Bits>,
}

impl<'a> Model<'a> {
    pub fn new(elems: &'a HashMap<i64, Elem>, lod: &HashMap<i64, Vec<i64>>, snap: &'a Snap, nall: i64) -> Model<'a> {
        let w = ((nall.max(0) as usize) + 63) / 64;
        let mut out = HashMap::new();
        for (i, x) in elems {
            let mut m = Bits::new(w);
            for &b in lod.get(i).map(|v| v.as_slice()).unwrap_or(&[]) {
                if b >= 0 {
                    m.set(b);
                }
            }
            if x.never {
                for b in 0..nall {
                    m.set(b);
                }
            }
            out.insert(*i, m);
        }
        Model { e: elems, snap, lod: out }
    }

    fn lodb(&self, i: i64) -> R<&Bits> {
        self.lod.get(&i).ok_or_else(|| Err::Crash(format!("KeyError: {}", i)))
    }
    fn el(&self, i: i64) -> R<&Elem> {
        self.e.get(&i).ok_or_else(|| Err::Crash(format!("KeyError: {}", i)))
    }

    fn conflict_member(&self, e: i64, members: &[i64]) -> R<Option<i64>> {
        let le = self.lodb(e)?;
        for &m in members {
            if le.test(m) || self.lodb(m)?.test(e) {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    fn amin(&self, code: i64, cap: Option<i64>) -> i64 {
        let a = if code >= 1 { shl(code) } else { 0 };
        let c = match cap.filter(|&c| c != 0) {
            Some(c) => c,
            None => self.snap.fint("capdef").filter(|&c| c != 0).unwrap_or(4),
        };
        if a < c { a } else { c }
    }

    fn cf(&self, e: i64, c: &Col) -> R<Option<i64>> {
        if c.interf.test(e) || self.lodb(e)?.meets(&c.mask) {
            let m = self.conflict_member(e, &c.members)?;
            return Ok(Some(m.unwrap_or(c.members[0])));
        }
        Ok(None)
    }

    fn tr(&self, n: i64) -> i64 {
        roundup(n, self.snap.fint("tround").filter(|&x| x != 0).unwrap_or(4))
    }

    fn single(&self, e: i64) -> R<Bits> {
        let mut b = Bits::new(self.lodb(e)?.0.len());
        b.set(e);
        Ok(b)
    }

    fn elemental(&self, ei: i64, cols: &mut Vec<Col>, npar: usize, mut t: i64, mut tries: Vec<(usize, Why)>,
                 log: &mut Option<HashMap<i64, LogE>>) -> R<i64> {
        let x = self.el(ei)?;
        let cap = self.snap.fint("cap");
        let n = cols.len();
        let mut c = n as i64 - 1;
        while c >= npar as i64 {
            let cu = c as usize;
            if x.size > 2 * cols[cu].size {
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
            let al = self.amin(x.align_or(3)?, cap);
            let tr = self.tr(x.size);
            let col = &mut cols[cu];
            col.members.push(ei);
            col.mask.set(ei);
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
            align: self.amin(x.align_or(3)?, cap),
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
        let cap = self.snap.fint("cap").filter(|&c| c != 0).unwrap_or(4);
        if align != 0 {
            align = align.min(cap);
            size = roundup(size, align);
        }
        if self.snap.ftrue("v13") {
            let d = if align != 0 { align } else { self.snap.fint("dalign").filter(|&c| c != 0).unwrap_or(4) };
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
        let sn = self.snap;
        if !sn.ftrue("ebp") || sn.ftrue("up") {
            return Ok(base);
        }
        let base = base.ok_or_else(|| Err::Crash("unsupported operand type(s): None".into()))?;
        let al = m.align_or(3)?;
        let a0 = if al >= 1 { shl(al) } else { 0 };
        let a = if k < nfixed {
            if a0 < 4 { a0 } else { 4 }
        } else {
            let cap = sn.fint("cap").filter(|&c| c != 0).unwrap_or(4);
            if a0 < cap { a0 } else { cap }
        };
        let a = if a == 0 && sn.ftrue("malign_def") { sn.fint("dalign").filter(|&d| d != 0).unwrap_or(4) } else { a };
        let mut t = m.size - c.size - base;
        if sn.ftrue("v13") {
            if m.size == 2 {
                t = if a <= 1 { roundup(t, a) } else { (t + 1) & !1 };
            } else if m.size != 1 {
                t = roundup(t, a);
            }
            return Ok(Some(sn.fint("ebpadj").unwrap_or(0) - t));
        }
        Ok(Some(-roundup(t, a)))
    }

    /// Model.run
    pub fn run(&self, order: &[i64], record: bool) -> R<Res> {
        let sn = self.snap;
        let mut params = vec![];
        let mut locs = vec![];
        for &i in order {
            if self.el(i)?.param { params.push(i) } else { locs.push(i) }
        }
        let mut log: Option<HashMap<i64, LogE>> = if record { Some(HashMap::new()) } else { None };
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
        let npc = match sn.fget("npc") {
            Some(v) if !v.is_null() => int(Some(v)).unwrap_or(0),
            _ => npar as i64,
        };
        let (mut t, mut joins) = (0i64, 0i64);
        let gsfunc = sn.ftrue("gs") || sn.ftrue("gscopies");
        let (palign, v13, gs) = (sn.ftrue("palign"), sn.ftrue("v13"), sn.ftrue("gs"));
        for &ei in &locs {
            let x = self.el(ei)?;
            let mut tries = vec![];
            let mut done = false;
            for c in 0..npc.max(0) as usize {
                let col = cols.get(c).ok_or_else(|| Err::Crash("IndexError: list index out of range".into()))?;
                if x.size > col.size {
                    tries.push((c, Why::Size));
                    continue;
                }
                if palign {
                    let al = x.align_or(1)?;
                    let a = if al >= 1 { shl(al) } else { 1 };
                    match col.poff {
                        None => {
                            tries.push((c, Why::Align));
                            continue;
                        }
                        Some(p) => {
                            if a == 0 {
                                return crash("integer division or modulo by zero");
                            }
                            if (p - 8).abs().rem_euclid(a) != 0 {
                                tries.push((c, Why::Align));
                                continue;
                            }
                        }
                    }
                }
                if v13 {
                    let fl7 = x.fl7.ok_or_else(|| Err::Crash("fl7 is None".into()))?;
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
                col.mask.set(ei);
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
        let undo_rule = match sn.fget("undo") {
            None => true,
            v => truthy(v),
        };
        if undo_rule && !sn.ftrue("ebp") && joins > 0 && t >= 0x70 {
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
        let sort = t > 0x80 || gs || (sn.ftrue("gscopies") && !v13);
        let mut perm: Vec<usize> = (0..cols.len()).collect();
        if sort {
            self.qsort(&cols, &mut perm, nfixed as i64, cols.len() as i64 - 1, sn.ftrue("ebp"))?;
        }
        let mut offs: HashMap<i64, Option<i64>> = HashMap::new();
        let mut alloc = sn.fint("alloc").unwrap_or(0);
        let (ebp, up) = (sn.ftrue("ebp"), sn.ftrue("up"));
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
                base.map(|b| b + sn.fint("ebpadj").unwrap_or(0))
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

/// c2slots.model_of(s).run(base_order(s), record=True)
pub fn base_run(s: &Snap) -> R<Res> {
    let n = s.max_elem().max(s.nstack.unwrap_or(0)) + 1;
    let nall = n.max(s.nstack.unwrap_or(0));
    Model::new(&s.elems, &s.lod, s, nall).run(&s.base_order(), true)
}

/// The edited inputs (apply_edits): elements, LiveOnDef lists, visiting order, and the listing names `add:` gives.
pub struct Edited {
    pub elems: HashMap<i64, Elem>,
    pub lod: HashMap<i64, Vec<i64>>,
    pub order: Vec<i64>,
    pub added: Vec<(i64, String)>,
}

fn slot_for(order: &[i64], elems: &HashMap<i64, Elem>, i: i64, front: bool) -> usize {
    let x = &elems[&i];
    let kx = (x.size, -x.uses);
    for (k, j) in order.iter().enumerate() {
        let y = &elems[j];
        let ky = (y.size, -y.uses);
        if ky > kx || (front && ky == kx) {
            return k;
        }
    }
    order.len()
}

fn py_insert(v: &mut Vec<i64>, k: i64, x: i64) {
    let n = v.len() as i64;
    let k = if k < 0 { (k + n).max(0) } else { k.min(n) };
    v.insert(k as usize, x);
}

fn lod_mut(lod: &mut HashMap<i64, Vec<i64>>, a: i64) -> R<&mut Vec<i64>> {
    lod.get_mut(&a).ok_or_else(|| Err::Crash(format!("KeyError: {}", a)))
}

fn set_add(v: &mut Vec<i64>, b: i64) {
    if !v.contains(&b) {
        v.push(b);
    }
}

/// c2slots.apply_edits
pub fn apply_edits(s: &Snap, edits: &[String]) -> R<Edited> {
    let mut elems = s.elems.clone();
    let mut lod = s.lod.clone();
    let mut order = s.base_order();
    let mut added = vec![];
    for ed in edits {
        let (kind, arg) = match ed.find(':') {
            Some(k) => (&ed[..k], &ed[k + 1..]),
            None => (ed.as_str(), ""),
        };
        match kind {
            "uses" | "size" => {
                let (nm, val) = match arg.find('=') {
                    Some(k) => (&arg[..k], &arg[k + 1..]),
                    None => (arg, ""),
                };
                let front = val.ends_with('^');
                let i = s.resolve(nm)?;
                let v = py_int(val.trim_end_matches('^'))?;
                let e = elems.get_mut(&i).ok_or_else(|| Err::Crash(format!("KeyError: {}", i)))?;
                if kind == "uses" { e.uses = v } else { e.size = v }
                let p = order.iter().position(|&j| j == i).ok_or_else(|| Err::Crash("ValueError: remove".into()))?;
                order.remove(p);
                let k = slot_for(&order, &elems, i, front);
                order.insert(k, i);
            }
            "pos" => {
                let (nm, val) = match arg.find('=') {
                    Some(k) => (&arg[..k], &arg[k + 1..]),
                    None => (arg, ""),
                };
                let i = s.resolve(nm)?;
                let p = order.iter().position(|&j| j == i).ok_or_else(|| Err::Crash("ValueError: remove".into()))?;
                order.remove(p);
                let k = py_int(val)?;
                py_insert(&mut order, k, i);
            }
            "conf+" | "conf-" => {
                let parts: Vec<&str> = arg.split(',').collect();
                let mut r = vec![];
                for p in &parts {
                    r.push(s.resolve(p)?);
                    if r.len() > 2 {
                        return crash("ValueError: too many values to unpack");
                    }
                }
                if r.len() != 2 {
                    return crash("ValueError: not enough values to unpack");
                }
                let (a, b) = (r[0], r[1]);
                if kind == "conf+" {
                    set_add(lod_mut(&mut lod, a)?, b);
                    set_add(lod_mut(&mut lod, b)?, a);
                } else {
                    lod_mut(&mut lod, a)?.retain(|&x| x != b);
                    lod_mut(&mut lod, b)?.retain(|&x| x != a);
                }
            }
            "add" => {
                let parts: Vec<&str> = arg.split(',').collect();
                if parts.len() < 3 {
                    return crash("IndexError: list index out of range");
                }
                let nm = parts[0].to_string();
                let size = py_int(parts[1])?;
                let uses = py_int(parts[2])?;
                let mut pos = None;
                let mut confs = vec![];
                for p in &parts[3..] {
                    if let Some(c) = p.strip_prefix("conf=") {
                        confs.clear();
                        for q in c.split(';').filter(|q| !q.is_empty()) {
                            confs.push(s.resolve(q)?);
                        }
                    } else {
                        pos = Some(py_int(p)?);
                    }
                }
                let i = elems.keys().cloned().max().ok_or_else(|| Err::Crash("ValueError: max() arg is an empty sequence".into()))? + 1;
                elems.insert(i, Elem {
                    size,
                    uses,
                    param: false,
                    never: false,
                    align: Some(Some(if size >= 4 { 3 } else if size == 1 { 1 } else { 2 })),
                    ssize: None,
                    poff: None,
                    gs: 0,
                    fl7: Some(0),
                    ty: None,
                    name: Some(nm.clone()),
                    key: "None".into(),
                });
                let mut l = vec![];
                for &c in &confs {
                    set_add(&mut l, c);
                }
                lod.insert(i, l);
                for &c in &confs {
                    set_add(lod_mut(&mut lod, c)?, i);
                }
                added.push((i, nm));
                match pos {
                    Some(p) => py_insert(&mut order, p, i),
                    None => {
                        let k = slot_for(&order, &elems, i, false);
                        order.insert(k, i);
                    }
                }
            }
            _ => return Err(Err::Exit(format!("unknown edit {} (uses: size: pos: conf+: conf-: add:)", py_repr(ed)))),
        }
    }
    Ok(Edited { elems, lod, order, added })
}

/// c2slots.run_edits -> (result, edited elements)
pub fn run_edits(s: &Snap, edits: &[String]) -> R<(Res, Edited)> {
    let ed = apply_edits(s, edits)?;
    let mx = ed.elems.keys().cloned().max().unwrap_or(-1);
    let nall = (mx + 1).max(s.nstack.unwrap_or(0));
    let res = Model::new(&ed.elems, &ed.lod, s, nall).run(&ed.order, true)?;
    Ok((res, ed))
}
