//! The frame derives of tools/c2force.py that need no compile: from the packer's snapshot of our compile (c2slots)
//! and the original's offset per element (c2slots.orig_map's votes), which `slot`, `corder`, `cwidth`, `csplit` and
//! `cjoin` lines to propose (docs/c2/c2force.md "Slots", "Colours", "Frame elements").
//!
//! IN = {"op": "slots"|"colours"|"members", "s": the snapshot's fn, elems {index: element}, listing {index: row},
//!       obs.cols, params; "om": [[index, the original's offset, votes, total]] in the map's order, ..}
//!   slots    {offs: {index: model offset}|null, frame: the original's frame size|null}
//!            -> {"out": [[name, offset, note]], "agree": N, "conflicts": [[a, b, offset, [slotwant wants]]]}
//!   colours  {fname, widths, up, names: {index: directive name}|null}  -> [[fname, kind, rest, note]]
//!   members  {fname}                                                    -> [[kind, rest, note]]

use crate::directive::{CjoinLine, CorderLine, CsplitLine, CwidthLine, Directive, Elem};
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};

/// A flag as the snapshot has it: true, a number other than 0, a text.
fn flag<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Null => false,
        Value::Bool(b) => b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    })
}

/// A frame element of our compile.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Element {
    name: Option<String>,
    key: Option<Key>,
    size: Option<i64>,
    align: Option<i64>,
    #[serde(deserialize_with = "flag")]
    param: bool,
    /// it shares with nothing
    #[serde(deserialize_with = "flag")]
    never: bool,
    /// the elements live at the same time
    lod: Option<Vec<Option<i64>>>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum Key {
    Number(i64),
    Text(String),
}
impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Key::Number(n) => write!(f, "{n}"),
            Key::Text(s) => f.write_str(s),
        }
    }
}
impl Key {
    fn number(&self) -> Option<i64> {
        match self {
            Key::Number(n) => Some(*n),
            Key::Text(s) => s.parse().ok(),
        }
    }
}
/// Where our listing has an element.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Listed {
    lname: Option<String>,
    loff: Option<i64>,
}
#[derive(Clone, Debug, Deserialize)]
struct Colour {
    c: Option<i64>,
    base: Option<i64>,
    /// (element, its offset)
    #[serde(default)]
    members: Vec<(Key, Option<i64>)>,
}
#[derive(Clone, Debug, Default, Deserialize)]
struct Observed {
    #[serde(default)]
    cols: Vec<Colour>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Fn {
    nparams: Option<i64>,
    /// the function's alignment cap
    cap: Option<i64>,
    capdef: Option<i64>,
}

/// The packer's snapshot of our compile (c2slots).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Snap {
    #[serde(rename = "fn")]
    f: Fn,
    elems: IndexMap<i64, Element>,
    listing: IndexMap<i64, Listed>,
    obs: Observed,
    params: Vec<serde::de::IgnoredAny>,
}

/// The original's offset of one of our elements: the most voted one, its votes, all votes.
#[derive(Clone, Copy, Debug)]
pub struct Voted {
    pub off: i64,
    pub votes: i64,
    pub of: i64,
}
impl Voted {
    fn most(&self) -> bool {
        2 * self.votes > self.of
    }
}
/// By element, in the order of the reading.
pub type Om = IndexMap<i64, Voted>;

/// (index, offset, votes, all votes) rows, as c2slots.orig_map gives them.
pub fn om_of(rows: &[(i64, i64, i64, i64)]) -> Om {
    rows.iter().map(|&(i, off, votes, of)| (i, Voted { off, votes, of })).collect()
}

type Members = Vec<(i64, Option<i64>)>;

impl Snap {
    fn elem(&self, i: i64) -> &Element {
        static NONE: std::sync::OnceLock<Element> = std::sync::OnceLock::new();
        self.elems.get(&i).unwrap_or_else(|| NONE.get_or_init(Element::default))
    }
    fn loff(&self, i: i64) -> Option<i64> {
        self.listing.get(&i)?.loff
    }
    /// The listing's name, else the element's, else tv<key>.
    fn ename(&self, i: i64) -> String {
        if let Some(l) = self.listing.get(&i).filter(|l| l.lname.is_some() || l.loff.is_some()) {
            return l.lname.clone().unwrap_or_default();
        }
        let e = self.elem(i);
        match e.name.as_ref().filter(|n| !n.is_empty()) {
            Some(n) => n.clone(),
            None => e.key.as_ref().map_or("tvNone".into(), |k| format!("tv{k}")),
        }
    }
    /// `@IDX` when the name would match another element as well.
    fn uname(&self, i: i64) -> String {
        let nm = self.ename(i);
        if self.elems.keys().filter(|&&j| fsmatch(&nm, &self.ename(j))).count() > 1 { format!("@{i}") } else { nm }
    }
    fn size4(&self, i: i64) -> i64 {
        self.elem(i).size.filter(|&x| x != 0).unwrap_or(4)
    }
    fn npar(&self) -> i64 {
        self.f.nparams.filter(|&x| x != 0).unwrap_or(self.params.len() as i64)
    }
    /// our local colours that have a base: (colour, base, [(member, its offset)])
    fn cols(&self) -> Vec<(i64, i64, Members)> {
        let npar = self.npar();
        self.obs.cols.iter().filter_map(|c| Some((c.c?, c.base?, c))).filter(|c| c.0 >= npar)
            .map(|(cc, base, c)| (cc, base, c.members.iter().map(|m| (m.0.number().unwrap_or(-1), m.1)).collect())).collect()
    }
}

/// The DLL's element-name test (c2force.py fsmatch).
pub fn fsmatch(want: &str, nm: &str) -> bool {
    if want == nm {
        return true;
    }
    if want.contains('$') && !(want.ends_with('$') && want.find('$') == Some(want.len() - 1) && !want.starts_with('$')) {
        return false;
    }
    let a = want.strip_prefix('_').unwrap_or(want).split('$').next().unwrap_or("");
    let b = nm.strip_prefix('_').unwrap_or(nm);
    b.split('$').next().unwrap_or("") == a && b[a.len().min(b.len())..].starts_with('$')
}

/// Counter.most_common(1): the first key (in insertion order) with the highest count.
fn most_common(v: &IndexMap<i64, i64>) -> (i64, i64) {
    let mut best = (0, i64::MIN);
    for (&k, &n) in v {
        if n > best.1 {
            best = (k, n);
        }
    }
    best
}

/// A slot line to propose, or (not `derived`) an element left where it is, with why.
#[derive(Clone, Debug)]
pub struct Move {
    pub name: String,
    pub off: i64,
    pub note: String,
    pub derived: bool,
}
/// Two elements the original has in one slot, live at the same time in ours; slotwant's other wants.
#[derive(Clone, Debug)]
pub struct Conflict {
    pub a: String,
    pub b: String,
    pub off: i64,
    pub wants: Vec<String>,
}
#[derive(Clone, Debug, Default)]
pub struct Slots {
    pub moves: Vec<Move>,
    /// elements at the original's offset already
    pub agree: usize,
    pub conflicts: Vec<Conflict>,
}

/// offs: the packer model's offsets (None: not asked); frame: the original's frame size.
pub fn derive_slots(s: &Snap, om: &Om, offs: Option<&HashMap<i64, i64>>, frame: Option<i64>) -> Slots {
    let frame = frame.filter(|&x| x != 0);
    let mut order: Vec<(i64, Voted)> = om.iter().map(|(&i, &v)| (i, v)).collect();
    order.sort_by_key(|x| x.1.off);
    let mut out: Vec<Move> = vec![];
    let mut agree = 0;
    let mut moves: Vec<(usize, i64, i64, i64)> = vec![];
    for (i, v) in order {
        let (nm, o) = (s.uname(i), v.off);
        if offs.and_then(|m| m.get(&i)) == Some(&o) || s.loff(i) == Some(o) {
            agree += 1;
            continue;
        }
        if s.elem(i).param {
            out.push(Move { name: nm, off: o, note: "a parameter: its home is fixed, not derived".into(), derived: false });
            continue;
        }
        out.push(Move { name: nm, off: o, note: format!("{} of {} votes{}", v.votes, v.of, if v.most() { "" } else { ": split, not derived" }), derived: v.most() });
        if v.most() {
            moves.push((out.len() - 1, i, o, v.votes));
        }
    }
    let lod = |x: i64, y: i64| s.elem(x).lod.iter().flatten().any(|v| *v == Some(y));
    let conf = |x: i64, y: i64| s.elem(x).never || s.elem(y).never || lod(x, y) || lod(y, x);
    moves.sort_by_key(|m| (-m.3, m.0));
    let mut kept: Vec<(usize, i64, i64, i64)> = vec![];
    let mut conflicts: Vec<Conflict> = vec![];
    for (k, i, o, n) in moves {
        let sz = s.size4(i);
        let hit = kept.iter().find(|&&(_, j, oj, _)| o < oj + s.size4(j) && oj < o + sz && conf(i, j)).map(|&(_, j, oj, _)| (j, oj));
        let Some((hj, ho)) = hit else {
            kept.push((k, i, o, n));
            continue;
        };
        let nm = out[k].name.clone();
        let (hn, hs) = (s.uname(hj), s.size4(hj));
        let why = if ho == o {
            conflicts.push(Conflict { a: nm.clone(), b: hn.clone(), off: o, wants: vec![] });
            format!("the original has it at {} with {} ({} bytes at {}), which ours keeps live at the same time (the original shares that slot: \
                     one variable or a scope there, a source lever; `cjoin` is refused conflict; slotwant --want with:{},{})", o, hn, hs, ho, nm, hn)
        } else {
            let (lo, lo_o, lo_s) = if o < ho { (nm.clone(), o, sz) } else { (hn.clone(), ho, hs) };
            let gap = (ho - o).abs();
            let mates: Vec<String> = om.iter().filter(|(_, v)| v.off == lo_o).map(|(&j, _)| s.uname(j)).filter(|m| *m != lo).collect();
            let mut w = vec![];
            if let Some(f) = frame {
                w.push(format!("--want frame={}", f));
            }
            if let Some(m) = mates.first() {
                w.push(format!("--want with:{},{}", lo, m));
                conflicts.push(Conflict { a: lo.clone(), b: m.clone(), off: lo_o, wants: frame.map(|f| format!("frame={f}")).into_iter().collect() });
            }
            let wants = if w.is_empty() { "--diag".to_string() } else { w.join(" ") };
            format!("the original has it at {} and {} ({} bytes) at {}: their bytes overlap at different offsets, which no colouring makes (a \
                     colour's members share its base; not a `cjoin`, and ours keeps them live at the same time); the original's {} is at most \
                     {} bytes (ours {}): its type or size differs, a source question: slotwant {} (its model's size:{} edits)",
                    o, hn, hs, ho, lo, gap, lo_s, wants, lo)
        };
        out[k].note = format!("{}; not derived: {}", out[k].note, why);
        out[k].derived = false;
    }
    Slots { moves: out, agree, conflicts }
}

/// A corder, cwidth, csplit or cjoin line to propose, with why; or why none.
#[derive(Clone, Debug)]
pub enum Proposal {
    Line { line: Directive, note: String },
    Skip(String),
}

/// up: the packer goes up from the frame's low end (x64); names: the directive names of the elements where they are not
/// the listing's.
pub fn derive_colours(s: &Snap, om: &Om, fname: &str, widths: &[i64], up: bool, names: Option<&HashMap<i64, String>>) -> Vec<Proposal> {
    let name = |i: i64| names.and_then(|m| m.get(&i)).cloned().unwrap_or_else(|| s.uname(i));
    let cols = s.cols();
    let mut est: IndexMap<i64, i64> = IndexMap::new();
    let mut rep: HashMap<i64, i64> = HashMap::new();
    for (c, cbase, mem) in &cols {
        let mut votes: IndexMap<i64, i64> = IndexMap::new();
        let mut best: Option<(i64, i64)> = None;
        for &(i, off) in mem {
            let (Some(v), Some(off)) = (om.get(&i), off) else { continue };
            if !v.most() {
                continue;
            }
            *votes.entry(v.off - (off - cbase)).or_insert(0) += v.votes;
            if best.map_or(true, |b| v.votes > b.1) {
                best = Some((i, v.votes));
            }
        }
        if !votes.is_empty() {
            let (b, n) = most_common(&votes);
            if 2 * n > votes.values().sum::<i64>() {
                est.insert(*c, b);
                rep.insert(*c, best.unwrap().0);
            }
        }
    }
    let mut out: Vec<Proposal> = vec![];
    let size: HashMap<i64, i64> = cols.iter().map(|(c, _, m)| (*c, m.iter().map(|&(i, _)| s.elem(i).size.unwrap_or(0)).max().unwrap_or(0))).collect();
    let base: HashMap<i64, i64> = cols.iter().map(|(c, b, _)| (*c, *b)).collect();
    let mut shift = 0i64;
    let cap = s.f.cap.filter(|&x| x != 0).or(s.f.capdef.filter(|&x| x != 0)).unwrap_or(4);
    let mut skipped: Vec<String> = vec![];
    let mut order: Vec<(i64, i64)> = est.iter().map(|(&c, &b)| (c, b)).collect();
    order.sort_by_key(|&(c, _)| if up { base[&c] } else { c });
    for (c, b) in order {
        let mut ob = base[&c];
        if up {
            let mem = &cols.iter().find(|x| x.0 == c).unwrap().2;
            let al = mem.iter().map(|&(i, _)| 1i64 << (s.elem(i).align.filter(|&x| x != 0).unwrap_or(1) - 1)).max().unwrap_or(1);
            ob = -((-(base[&c] + shift)).div_euclid(al)) * al;
        }
        for &n in widths {
            if size[&c] < n && b.rem_euclid(n) == 0 && ob.rem_euclid(n) != 0 && (if up { b - n < ob && ob < b } else { b < ob && ob < b + n }) {
                let nm = name(rep[&c]);
                if n > cap {
                    skipped.push(format!("{} {}: not derived, {} is above the function's alignment cap {} (colour {} at {}, the original's at {})",
                                         nm, n, n, cap, c, base[&c], b));
                    est.insert(c, base[&c]);
                    break;
                }
                out.push(Proposal::Line { line: CwidthLine { func: fname.into(), var: Elem(nm), width: n as u32 }.into(),
                    note: format!("colour {} ({} bytes) at {}, the original's at {}", c, size[&c], base[&c], b) });
                if up {
                    shift = b - base[&c];
                }
                est.insert(c, if up { b } else { base[&c] });
                break;
            }
        }
    }
    let mut dup: HashMap<i64, i64> = HashMap::new();
    for v in est.values() {
        *dup.entry(*v).or_insert(0) += 1;
    }
    let ok: Vec<i64> = est.keys().copied().filter(|c| dup[&est[c]] == 1).collect();
    let mut ours = ok.clone();
    ours.sort_by_key(|c| base[c]);
    let mut want = ok.clone();
    want.sort_by_key(|c| est[c]);
    if ours != want {
        let mut i = 0;
        while i < want.len() && want[i] == ours[i] {
            i += 1;
        }
        let mut j = 0;
        while j < want.len() - i && want[want.len() - 1 - j] == ours[ours.len() - 1 - j] {
            j += 1;
        }
        let ch = &want[i..want.len() - j];
        if ch.len() >= 2 {
            let sp = |f: &dyn std::ops::Fn(i64) -> String| ch.iter().map(|&c| f(c)).collect::<Vec<_>>();
            out.push(Proposal::Line { line: CorderLine { func: fname.into(), chain: ch.iter().map(|c| Elem(name(rep[c]))).collect() }.into(),
                            note: format!("colours {} by the original's offsets {} (ours {})", sp(&|c| c.to_string()).join(" "),
                                    sp(&|c| est[&c].to_string()).join(" "), sp(&|c| base[&c].to_string()).join(" ")) });
        }
    }
    out.extend(skipped.into_iter().map(|x| Proposal::Skip(format!("cwidth {x}"))));
    out
}

/// (csplit or cjoin line, why)
pub fn derive_members(s: &Snap, om: &Om, fname: &str) -> Vec<(Directive, String)> {
    let mut out: Vec<(Directive, String)> = vec![];
    let mut est: IndexMap<i64, (i64, i64)> = IndexMap::new();
    for (c, cbase, mem) in s.cols() {
        let good: Vec<(i64, i64)> = mem.iter().filter_map(|&(i, off)| {
            let (off, v) = (off?, om.get(&i)?);
            v.most().then_some((i, v.off - (off - cbase)))
        }).collect();
        if good.is_empty() {
            continue;
        }
        let mut votes: IndexMap<i64, i64> = IndexMap::new();
        for &(_, b) in &good {
            *votes.entry(b).or_insert(0) += 1;
        }
        let (b, n) = most_common(&votes);
        if votes.len() == 1 {
            est.insert(c, (b, good[0].0));
        } else if 2 * n > good.len() as i64 {
            est.insert(c, (b, good.iter().find(|x| x.1 == b).unwrap().0));
        }
        if votes.len() > 1 {
            let first = mem.iter().map(|x| x.0).min().unwrap();
            let stay = good.iter().find(|x| x.0 == first).map_or(b, |x| x.1);
            let others: BTreeSet<i64> = votes.keys().copied().filter(|&x| x != stay).collect();
            for x in others {
                let i = good.iter().filter(|g| g.1 == x).map(|g| g.0).min().unwrap();
                let nm = s.uname(i);
                let note = format!("{} is at {} in the original, colour {}'s first member at {}", nm, om[&i].off, c, stay);
                out.push((CsplitLine { func: fname.into(), var: Elem(nm) }.into(), note));
            }
        }
    }
    let mut by: IndexMap<i64, Vec<(i64, i64)>> = IndexMap::new();
    for (&c, &(b, i)) in &est {
        by.entry(b).or_default().push((c, i));
    }
    by.sort_keys();
    for (b, cs) in by {
        for w in cs.windows(2) {
            out.push((CjoinLine { func: fname.into(), a: Elem(s.uname(w[0].1)), b: Elem(s.uname(w[1].1)) }.into(),
                format!("colours {} and {} both at {} in the original", w[0].0, w[1].0, b)));
        }
    }
    out
}

/// A colour line's words after FUNC.
fn rest(d: &Directive) -> String {
    d.to_string().splitn(3, ' ').nth(2).unwrap_or("").to_string()
}

/// The same for tools/c2force.py's x64 run.
pub fn answer(inp: &Value) -> Result<Value, String> {
    fn field<T: serde::de::DeserializeOwned>(inp: &Value, k: &str) -> Result<T, String> {
        serde_json::from_value(inp[k].clone()).map_err(|e| format!("frame: {k}: {e}"))
    }
    let s: Snap = field(inp, "s")?;
    let om = om_of(&field::<Vec<(i64, i64, i64, i64)>>(inp, "om")?);
    let fname = inp["fname"].as_str().unwrap_or("");
    Ok(match inp["op"].as_str().unwrap_or("") {
        "slots" => {
            let r = derive_slots(&s, &om, field::<Option<HashMap<i64, i64>>>(inp, "offs")?.as_ref(), inp["frame"].as_i64());
            json!({"out": r.moves.iter().map(|m| json!([m.name, m.off, m.note])).collect::<Vec<_>>(), "agree": r.agree,
                "conflicts": r.conflicts.iter().map(|c| json!([c.a, c.b, c.off, c.wants])).collect::<Vec<_>>()})
        }
        "colours" => {
            let widths = field::<Option<Vec<i64>>>(inp, "widths")?.unwrap_or(vec![2, 4, 8]);
            let names = field::<Option<HashMap<i64, String>>>(inp, "names")?;
            json!(derive_colours(&s, &om, fname, &widths, inp["up"].as_bool().unwrap_or(false), names.as_ref()).iter().map(|p| match p {
                Proposal::Line { line, note } => json!([fname, line.kind(), rest(line), note]),
                Proposal::Skip(why) => json!([fname, "skip", why, ""]),
            }).collect::<Vec<_>>())
        }
        "members" => json!(derive_members(&s, &om, fname).iter().map(|(d, note)| json!([d.kind(), rest(d), note])).collect::<Vec<_>>()),
        op => return Err(format!("frame: unknown op {}", op)),
    })
}
