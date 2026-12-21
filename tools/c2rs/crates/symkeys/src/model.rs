//! The export (`symkeys.py export`) as tools/symkeys.py's from_json reads it: functions, symbols, events.

use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Cls {
    Tmp = 0,
    Frame = 1,
    Glob = 2,
    Other = 3,
    Hash = 4,
}

pub const CLASSES: [Cls; 5] = [Cls::Tmp, Cls::Frame, Cls::Glob, Cls::Other, Cls::Hash];

impl Cls {
    pub fn parse(s: &str) -> Option<Cls> {
        Some(match s {
            "tmp" => Cls::Tmp,
            "frame" => Cls::Frame,
            "glob" => Cls::Glob,
            "other" => Cls::Other,
            "hash" => Cls::Hash,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        ["tmp", "frame", "glob", "other", "hash"][self as usize]
    }
}

pub struct Sym {
    pub idx: i64,
    pub cls: Cls,
    pub kind: i64,
    pub key: i64,
    pub name: String,
    pub creator: String,
    pub line: i64,
    pub inl: Option<String>,
    pub base: Option<usize>,
    pub off: Option<i64>,
    pub phase: String,
    pub freed: Option<i64>,
    pub user: bool,
    pub fe: Option<String>,
    pub hph: Option<String>,
    // derived
    pub label: String,
    pub inl_base: Option<String>,
}

/// A memory operand: base key, displacement (an int, '?' as logged on 17.00, or none), base symbol.
#[derive(Clone)]
pub struct Mem {
    pub bkey: Option<i64>,
    pub disp: Disp,
    pub sym: Option<usize>,
}

#[derive(Clone)]
pub enum Disp {
    Int(i64),
    Str(String),
    None,
}

#[derive(Clone)]
pub struct Op {
    pub kind: i64,
    pub w: Option<i64>,
    pub key: Option<i64>,
    pub dkey: Option<i64>,
    pub sym: Option<usize>,
    pub dsym: Option<usize>,
    pub dsym2: Option<usize>,
    pub mem: Option<Mem>,
    pub mem2: Option<Mem>,
    /// 17.00 x64: what a temporary operand stands for (OPARG x, OPARG(OPINTRINSIC(..))), symkeys.py `_def_tree`
    pub tree: Option<Tree>,
    /// 17.00 x64: the operand's weight tree (index into Func::wn), only when op_weight hashes it (symkeys.py
    /// `wt_used`: ok, a key under it, the operand's weight), with the symbols under it
    pub wt: Option<usize>,
    /// Xbox 360: the text of a call's result (symkeys.py `call_name`)
    pub what: Option<String>,
    pub wt_syms: Vec<usize>,
}

/// A node of a weight tree (symkeys.py `_wt_record`, export `wn`): a symbol leaf (hash function 0 h16, 1 64*key,
/// 2 the folded key), a fixed or unknown hash, a memory leaf c + (hash(base) << 8), an instruction
/// c + sum(hash(src_i) << (i & 7)) whose sources a sort ordered (`srt`: re-sorted by their new weights).
#[derive(Clone)]
pub enum WNode {
    Sym { s: usize, f: u8 },
    Fix,
    Unk,
    Mem { c: i64, a: usize },
    Op { c: i64, a: Vec<usize>, srt: bool },
}

#[derive(Clone)]
pub struct WN {
    pub n: WNode,
    pub w: Option<i64>,
    pub ok: bool,
    pub kd: bool,
}

/// A def tree (symkeys.py `tree` of an operand): a leaf symbol, or an instruction with its hash constant
/// (opcode - 0x4f6), result temp key, arguments, more than two arguments (`more`), and the event index of the sort
/// that ordered its arguments (`sev`, a commutative intrinsic).
#[derive(Clone)]
pub enum Tree {
    Leaf { key: Option<i64>, sym: Option<usize> },
    Node { op: Option<String>, c: i64, t: Option<i64>, args: Vec<Tree>, more: bool, sev: Option<usize> },
}

impl Tree {
    /// _tkey: a leaf's symbol key, an instruction's result temporary.
    pub fn tkey(&self) -> Option<i64> {
        match self {
            Tree::Leaf { key, .. } => *key,
            Tree::Node { t, .. } => *t,
        }
    }
    pub fn leaves(&self, out: &mut Vec<usize>) {
        match self {
            Tree::Leaf { sym, .. } => out.extend(sym.iter().copied()),
            Tree::Node { args, .. } => args.iter().for_each(|a| a.leaves(out)),
        }
    }
}

impl Op {
    /// op_syms: the symbols the operand's weight reads (leaf, first / second source, memory bases, tree leaves).
    pub fn syms(&self) -> Vec<usize> {
        let mut out: Vec<usize> = [self.sym, self.dsym, self.dsym2, self.mem.as_ref().and_then(|x| x.sym),
                                   self.mem2.as_ref().and_then(|x| x.sym)].into_iter().flatten().collect();
        if let Some(t) = &self.tree {
            t.leaves(&mut out);
        }
        out.extend(self.wt_syms.iter().copied());
        out
    }
}

fn load_tree(v: &Value) -> Option<Tree> {
    let o = v.as_object()?;
    let g = |k: &str| o.get(k).unwrap_or(&Value::Null);
    if !o.contains_key("op") {
        return Some(Tree::Leaf { key: opt_i(g("key")), sym: sym_ix(g("sym")) });
    }
    let empty = vec![];
    Some(Tree::Node {
        op: opt_s(g("op")),
        c: opt_i(g("c")).unwrap_or(0),
        t: opt_i(g("t")),
        args: g("args").as_array().unwrap_or(&empty).iter().filter_map(load_tree).collect(),
        more: truthy(g("more")),
        sev: sym_ix(g("sev")),
    })
}

pub struct Sort {
    pub pass: i64,
    pub opn: String,
    pub line: i64,
    pub ops: Vec<Op>,
    /// the exported operand list, for Python's value equality of two sort events (levers' `x not in fixed`)
    pub raw: Value,
}

pub enum Ev {
    Alloc(usize),
    Free { key: i64, cls: Option<Cls> },
    Pool(i64),
    InlPlus { name: String, cnt: i64, line: i64 },
    InlMinus,
    Sort(usize),
    Other,
}

pub struct Func {
    pub name: Option<String>,
    pub optidx: Option<i64>,
    pub line0: i64,
    pub syms: Vec<Sym>,
    pub events: Vec<Ev>,
    pub sorts: Vec<Sort>,
    /// event index of each sort
    pub sort_ev: Vec<usize>,
    /// alloc/free events before event i (an `#E` anchor's op index)
    pub ops_before: Vec<usize>,
    pub label_count: HashMap<String, usize>,
    /// weight tree nodes (export `wn`, children before parents)
    pub wn: Vec<WN>,
}

fn opt_i(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_f64().map(|x| x as i64))
}

fn opt_s(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.to_string())
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map_or(false, |x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn sym_ix(v: &Value) -> Option<usize> {
    v.as_u64().map(|x| x as usize)
}

fn load_mem(v: Option<&Value>) -> Option<Mem> {
    let v = v?;
    if !truthy(v) {
        return None;
    }
    let a = v.as_array()?;
    let disp = match a.get(1) {
        Some(Value::String(s)) => Disp::Str(s.clone()),
        Some(x) if opt_i(x).is_some() => Disp::Int(opt_i(x).unwrap()),
        _ => Disp::None,
    };
    Some(Mem { bkey: a.first().and_then(opt_i), disp, sym: a.get(2).and_then(sym_ix) })
}

fn wn_leaves(wn: &[WN], i: usize, out: &mut Vec<usize>) {
    match &wn[i].n {
        WNode::Sym { s, .. } => out.push(*s),
        WNode::Mem { a, .. } => wn_leaves(wn, *a, out),
        WNode::Op { a, .. } => a.iter().for_each(|&x| wn_leaves(wn, x, out)),
        _ => {}
    }
}

fn load_op(o: &Value, wn: &[WN]) -> Op {
    let g = |k: &str| o.get(k).unwrap_or(&Value::Null);
    let w = opt_i(g("w"));
    let wt = sym_ix(g("wt")).filter(|&i| i < wn.len() && wn[i].ok && wn[i].kd && wn[i].w == w && w.is_some());
    let mut wt_syms = vec![];
    if let Some(i) = wt {
        wn_leaves(wn, i, &mut wt_syms);
    }
    Op {
        wt,
        wt_syms,
        what: opt_s(g("what")),
        kind: opt_i(g("kind")).unwrap_or(0),
        w,
        key: opt_i(g("key")),
        dkey: opt_i(g("dkey")),
        sym: sym_ix(g("sym")),
        dsym: sym_ix(g("dsym")),
        dsym2: sym_ix(g("dsym2")),
        mem: load_mem(o.get("mem")),
        mem2: load_mem(o.get("mem2")),
        tree: o.get("tree").and_then(load_tree),
    }
}

/// `short()`: an inline expansion's decorated name as `Class::method#k`.
pub fn short(inl: &str) -> String {
    use std::sync::OnceLock;
    static R1: OnceLock<Regex> = OnceLock::new();
    static R2: OnceLock<Regex> = OnceLock::new();
    let r1 = R1.get_or_init(|| Regex::new(r"^\?\?([0-9A-Z])([^@?]+)@").unwrap());
    let r2 = R2.get_or_init(|| Regex::new(r"^\?([^@?]+)@(?:([^@]+)@)?").unwrap());
    let tail = inl.rfind('#').map(|i| &inl[i..]).unwrap_or("");
    if let Some(m) = r1.captures(inl) {
        let (c, cls) = (&m[1], &m[2]);
        let what = if c == "0" {
            cls.to_string()
        } else if c == "1" {
            format!("~{}", cls)
        } else {
            crate::text::lookup(crate::text::OPS, c).map(|s| s.to_string()).unwrap_or_else(|| format!("operator{}", c))
        };
        return format!("{}::{}{}", cls, what, tail);
    }
    if let Some(m) = r2.captures(inl) {
        let n = match m.get(2) {
            Some(g2) => format!("{}::{}", g2.as_str(), &m[1]),
            None => m[1].to_string(),
        };
        return n + tail;
    }
    inl.to_string()
}

fn is_unnamed(name: &str) -> bool {
    // re.match(r"\$[tfgo]\d", name)
    let b = name.as_bytes();
    b.len() >= 3 && b[0] == b'$' && b"tfgo".contains(&b[1]) && b[2].is_ascii_digit()
}

pub fn load(data: &Value) -> Vec<Func> {
    let mut out = vec![];
    let empty = vec![];
    for d in data.as_array().unwrap_or(&empty) {
        let g = |k: &str| d.get(k).unwrap_or(&Value::Null);
        let mut syms = vec![];
        let mut nopt = 0;
        let mut wn: Vec<WN> = vec![];
        for n in g("wn").as_array().unwrap_or(&empty) {
            let ng = |k: &str| n.get(k).unwrap_or(&Value::Null);
            let (mut ok, mut kd) = (truthy(ng("ok")), truthy(ng("kd")));
            let a: Vec<usize> = ng("a").as_array().map(|v| v.iter().filter_map(sym_ix).collect()).unwrap_or_default();
            let node = match ng("t").as_str().unwrap_or("") {
                "sym" => match sym_ix(ng("s")) {
                    Some(s) => WNode::Sym { s, f: match ng("f").as_str().unwrap_or("") { "t6" => 1, "fold" => 2, _ => 0 } },
                    None => {
                        ok = false;
                        kd = false;
                        WNode::Unk
                    }
                },
                "fix" => WNode::Fix,
                "mem" => WNode::Mem { c: opt_i(ng("c")).unwrap_or(0), a: a.first().copied().unwrap_or(0) },
                "op" => WNode::Op { c: opt_i(ng("c")).unwrap_or(0), a, srt: truthy(ng("srt")) },
                _ => WNode::Unk,
            };
            wn.push(WN { n: node, w: opt_i(ng("w")), ok, kd });
        }
        let rx_old = Regex::new(r"^\$[tfg]\d+$").unwrap();
        for s in g("syms").as_array().unwrap_or(&empty) {
            let sg = |k: &str| s.get(k).unwrap_or(&Value::Null);
            let phase = opt_s(sg("phase")).unwrap_or_default();
            let mut name = opt_s(sg("name")).unwrap_or_default();
            if phase == "opt" {
                nopt += 1;
                if rx_old.is_match(&name) {
                    name = format!("$o{}", nopt);
                }
            }
            let inl = opt_s(sg("inl"));
            let label = match &inl {
                Some(i) if !i.is_empty() && !is_unnamed(&name) => format!("{}@{}", name, short(i)),
                _ => name.clone(),
            };
            let inl_base = inl.as_ref().filter(|i| !i.is_empty()).map(|i| match i.rfind('#') {
                Some(k) => i[..k].to_string(),
                None => i.clone(),
            });
            syms.push(Sym {
                idx: opt_i(sg("idx")).unwrap_or(0),
                cls: Cls::parse(sg("cls").as_str().unwrap_or("tmp")).unwrap_or(Cls::Tmp),
                kind: opt_i(sg("kind")).unwrap_or(0),
                key: opt_i(sg("key")).unwrap_or(0),
                name,
                creator: opt_s(sg("creator")).unwrap_or_default(),
                line: opt_i(sg("line")).unwrap_or(0),
                inl: inl.filter(|i| !i.is_empty()),
                base: sym_ix(sg("base")),
                off: opt_i(sg("off")),
                phase,
                freed: opt_i(sg("freed")),
                user: truthy(sg("user")),
                fe: opt_s(sg("fe")),
                hph: opt_s(sg("hph")).filter(|h| !h.is_empty()),
                label,
                inl_base,
            });
        }
        let mut events = vec![];
        let mut sorts = vec![];
        let mut sort_ev = vec![];
        let mut ops_before = vec![];
        let mut nops = 0;
        for e in g("events").as_array().unwrap_or(&empty) {
            ops_before.push(nops);
            let a = e.as_array().unwrap_or(&empty);
            let tag = a.first().and_then(|x| x.as_str()).unwrap_or("");
            let ev = match tag {
                "alloc" => {
                    nops += 1;
                    Ev::Alloc(a.get(1).and_then(sym_ix).unwrap_or(0))
                }
                "free" => {
                    nops += 1;
                    Ev::Free {
                        key: a.get(1).and_then(opt_i).unwrap_or(0),
                        cls: a.get(2).and_then(|x| x.as_str()).and_then(Cls::parse),
                    }
                }
                "pool" => Ev::Pool(a.get(1).and_then(opt_i).unwrap_or(0)),
                "inl+" => Ev::InlPlus {
                    name: a.get(1).and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    cnt: a.get(2).and_then(opt_i).unwrap_or(0),
                    line: a.get(3).and_then(opt_i).unwrap_or(0),
                },
                "sort" => {
                    let raw = a.get(4).cloned().unwrap_or(Value::Null);
                    let ops = raw.as_array().map(|v| v.iter().map(|o| load_op(o, &wn)).collect()).unwrap_or_default();
                    sorts.push(Sort {
                        pass: a.get(1).and_then(opt_i).unwrap_or(0),
                        opn: a.get(2).and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        line: a.get(3).and_then(opt_i).unwrap_or(0),
                        ops,
                        raw,
                    });
                    sort_ev.push(events.len());
                    Ev::Sort(sorts.len() - 1)
                }
                "inl-" => Ev::InlMinus,
                _ => Ev::Other,
            };
            events.push(ev);
        }
        let mut label_count = HashMap::new();
        for s in &syms {
            *label_count.entry(s.label.clone()).or_insert(0) += 1;
        }
        out.push(Func {
            name: opt_s(g("name")),
            optidx: opt_i(g("optidx")),
            line0: opt_i(g("line0")).unwrap_or(0),
            syms,
            events,
            sorts,
            sort_ev,
            ops_before,
            label_count,
            wn,
        });
    }
    out
}
