//! The x86 (and Xbox 360) scheduler trace of c2sched.py's hooks, as records.

use crate::build::{hex, Sched};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub use crate::build::Result;

/// A tuple's address: how the trace names a node.
pub type Tid = i64;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Node {
    pub prio: i64,
    pub ht: i64,
    pub lex: i64,
    pub ns: i64,
    pub np: i64,
    pub fl: i64,
    pub est: i64,
    pub rdy: i64,
    pub lat: i64,
    pub unit: i64,
    pub op: i64,
    /// tuple kind/type word and the kind words of the first two sources (the 15.00 and 13.00 tables log them)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<[i64; 3]>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Edge {
    pub from: Tid,
    pub to: Tid,
    pub lat: i64,
    pub typ: i64,
    /// the producer's latency (0 where the table logs four fields)
    pub plat: i64,
    /// SchmdDepIsBreakable's break kind (the latency word above bit 16)
    pub kind: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Event {
    Add(Tid),
    Select(i64),
    Issue(i64, Vec<Tid>),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Region {
    pub nodes: IndexMap<Tid, Node>,
    pub issue: Vec<(i64, Vec<Tid>)>,
    pub events: Vec<Event>,
    pub edges: Vec<Edge>,
    pub cpu: Option<i64>,
    /// the edges carry SchmdDepIsBreakable's break kinds (hook 6)
    pub marked: bool,
    /// Xbox 360: the issue rate traced per cycle
    #[serde(default)]
    pub rates: HashMap<i64, i64>,
}

impl Region {
    /// The issued tuples in order (the exit node left out).
    pub fn order(&self) -> Vec<Tid> {
        self.issue.iter().flat_map(|(_, ts)| ts.iter().copied()).filter(|&t| t != 0).collect()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Func {
    pub name: String,
    pub pre: Vec<String>,
    pub post: Vec<String>,
    pub regions: Vec<Region>,
}

enum Sink {
    None,
    Pre(usize),
    Post(usize),
}

fn num(x: Option<&String>) -> Result<i64> {
    match x {
        Some(x) if x == "?" => Ok(0),
        Some(x) => hex(x),
        None => Err("too few values".into()),
    }
}

/// c2sched.parse: the functions whose name `func` selects, in event order.
pub fn parse(log: &str, func: &str, b: &Sched) -> Result<Vec<Func>> {
    let mut funcs: Vec<Func> = vec![];
    let mut cur: Option<usize> = None;
    let mut sink = Sink::None;
    // the last region started: (function, region); it outlives its function's post-schedule dump
    let mut region: Option<(usize, usize)> = None;
    let mut pend_edges: Vec<Edge> = vec![];
    let mut pend_marks: HashMap<(Tid, Tid), i64> = HashMap::new();
    let mut sel_cyc: Option<i64> = None;
    for (ln_no, ln) in log.lines().enumerate() {
        let ln = ln.strip_suffix('\r').unwrap_or(ln);
        if let Some(rest) = ln.strip_prefix("T ") {
            match sink {
                Sink::Pre(f) => funcs[f].pre.push(rest.to_string()),
                Sink::Post(f) => funcs[f].post.push(rest.to_string()),
                Sink::None => {}
            }
            continue;
        }
        if ln.starts_with('#') {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else { continue };
        let at = |e: String| format!("log line {}: {}", ln_no + 1, e);
        let f: Vec<&str> = head.split_whitespace().collect();
        if f.len() < 4 {
            return Err(at("not an event line".into()));
        }
        let ev = f[0];
        let hk: i64 = f[3].parse().map_err(|_| at(format!("hook number {:?}", f[3])))?;
        let v = trace::split(rest);
        sink = Sink::None;
        let name = || v.first().map(|s| s.trim_matches('"').to_string()).unwrap_or_default();
        let n = |k: usize| num(v.get(k)).map_err(at);
        if hk == 0 && ev == "E" {
            let name = name();
            if c2core::func_match(func, &name) {
                funcs.push(Func { name, ..Default::default() });
                cur = Some(funcs.len() - 1);
                sink = Sink::Pre(funcs.len() - 1);
            } else {
                cur = None;
            }
            continue;
        }
        if hk == 4 && ev == "E" {
            if let Some(c) = cur {
                if funcs[c].name == name() {
                    sink = Sink::Post(c);
                }
            }
            cur = None;
            continue;
        }
        let Some(c) = cur else { continue };
        let reg = region.filter(|_| true);
        match hk {
            5 => {
                // from, to, latency word, type, producer latency; the Xbox 360 tables log the first four
                let mut x = [0i64; 5];
                for (k, slot) in x.iter_mut().enumerate().take(v.len().min(5)) {
                    *slot = n(k)?;
                }
                pend_edges.push(Edge { from: x[0], to: x[1], lat: x[2] & 0xffff, typ: x[3], plat: x[4] & 0xff, kind: x[2] >> 16 & 0xff });
            }
            6 => {
                // the edge's break kind after the marking pass; a split lea edge's second half comes later, unmarked
                let (a, to, lat) = (n(0)?, n(1)?, n(2)?);
                let e = pend_marks.entry((a, to)).or_insert(0);
                if *e == 0 {
                    *e = lat >> 16 & 0xff;
                }
            }
            1 => {
                let mut edges = std::mem::take(&mut pend_edges);
                for e in &mut edges {
                    if let Some(&k) = pend_marks.get(&(e.from, e.to)) {
                        e.kind = k;
                    }
                }
                let cpu = match v.get(1) {
                    Some(x) if x != "?" => Some(hex(x).map_err(at)?),
                    _ => None,
                };
                funcs[c].regions.push(Region { edges, cpu, marked: !pend_marks.is_empty(), ..Default::default() });
                region = Some((c, funcs[c].regions.len() - 1));
                sel_cyc = None;
                pend_marks.clear();
            }
            2 => {
                let Some((rf, ri)) = reg else { continue };
                let (t, node, first_stays) = match &b.ready_fields {
                    Some(fields) => {
                        // a build table's own field layout (sched_ready)
                        let mut d: HashMap<&str, i64> = HashMap::new();
                        for (k, field) in fields.iter().enumerate().take(v.len()) {
                            d.insert(field.as_str(), n(k)?);
                        }
                        let g = |k: &str| d.get(k).copied().unwrap_or(0);
                        let t = g("t");
                        let node = Node { prio: g("prio"), ht: g("ht") & 0xffff, lex: g("lex") & 0xffff, ns: g("ns") & 0xffff,
                                          np: g("np") & 0xffff, fl: g("fl") & 0xff, est: g("est"),
                                          rdy: sel_cyc.unwrap_or_else(|| g("cyc")), lat: g("lat") & 0xff, unit: g("unit"),
                                          op: g("op"), x: None };
                        // re-added (the Xbox scheduler re-sorts its list every cycle): the first ready cycle stays
                        (t, node, true)
                    }
                    None => {
                        let mut x = [0i64; 9];
                        for (k, slot) in x.iter_mut().enumerate() {
                            *slot = n(k)?;
                        }
                        let [t, prio, hl, pn, fl, est, cyc, lu, op] = x;
                        let fl = if b.packed_flags { ((fl >> 6) & 0xf) | (fl >> 11 & 1) << 5 } else { fl & 0xff };
                        let unit = if b.packed_flags { (lu >> 8) & 7 } else { lu >> 16 };
                        let extra = if v.len() >= 12 { Some([n(9)?, n(10)?, n(11)?]) } else { None };
                        (t, Node { prio, ht: hl & 0xffff, lex: hl >> 16, ns: pn >> 16, np: pn & 0xffff, fl, est, rdy: cyc,
                                   lat: lu & 0xff, unit, op, x: extra }, false)
                    }
                };
                let r = &mut funcs[rf].regions[ri];
                let mut node = node;
                if first_stays {
                    if let Some(old) = r.nodes.get(&t) {
                        node.rdy = old.rdy;
                    }
                }
                r.nodes.insert(t, node);
                r.events.push(Event::Add(t));
            }
            3 => {
                let Some((rf, ri)) = reg else { continue };
                let r = &mut funcs[rf].regions[ri];
                if ev == "E" {
                    let c = n(0)?;
                    r.events.push(Event::Select(c));
                    if b.cyc_entry {
                        sel_cyc = Some(c);
                        // the Xbox 360 tables: this cycle's issue rate (a word)
                        if v.len() > 1 && v[1] != "?" {
                            r.rates.insert(c, n(1)? & 0xffff);
                        }
                    }
                } else if ev == "X" {
                    let count = n(0)?.clamp(0, 64) as usize;
                    // the cycle is SchSelectInstrs' argument on the Xbox 360, else a global
                    let (cyc, first) = if b.cyc_entry { (sel_cyc.unwrap_or(0), 1) } else { (n(1)?, 2) };
                    let mut ts = vec![];
                    for x in v.iter().skip(first).take(count) {
                        ts.push(hex(x).map_err(at)?);
                    }
                    r.issue.push((cyc, ts.clone()));
                    r.events.push(Event::Issue(cyc, ts));
                }
            }
            _ => {}
        }
    }
    Ok(funcs)
}

/// tuple -> instruction text of an IL dump.
pub fn il_text(il: &[String]) -> HashMap<Tid, String> {
    let mut out = HashMap::new();
    for l in il {
        if let Some(rest) = l.strip_prefix("I ") {
            let mut p = rest.trim_start().splitn(2, char::is_whitespace);
            let (Some(a), Some(b)) = (p.next(), p.next()) else { continue };
            if let Ok(t) = hex(a) {
                out.insert(t, b.trim_start().to_string());
            }
        }
    }
    out
}

/// il_text, and a code-less node of an opcode the build table names (sched_codeless) gets `NAME | (no code)`.
pub fn instr_text(il: &[String], regions: &[Region], b: &Sched) -> HashMap<Tid, String> {
    let mut out = il_text(il);
    for r in regions {
        for (&t, n) in &r.nodes {
            if t != 0 && !out.contains_key(&t) {
                if let Some(name) = b.codeless.get(&n.op) {
                    // 6251's OPUSERLABEL opcode is also what `__annotation(...)` leaves
                    let note = if name == "OPUSERLABEL" { "no code: an unused C label, or __annotation" } else { "no code" };
                    out.insert(t, format!("{} | ({})", name, note));
                }
            }
        }
    }
    out
}
