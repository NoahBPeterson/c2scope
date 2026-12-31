//! `c2sched_x64.py diff`: what Schedule did, block by block, from the IL at its entry and at Encode's (any x64 build,
//! no scheduler probes).

use super::tables::{K8Table, Tables};
use crate::build::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

#[derive(Clone, Debug)]
struct Tup {
    addr: String,
    op: String,
    dst: String,
    src: String,
    mem_dst: bool,
    mem_src: bool,
}

struct Block {
    label: String,
    tuples: Vec<Tup>,
}

#[derive(Serialize, Clone)]
pub struct K8Info {
    opc: usize,
    op: String,
    lat: Option<i64>,
    lat_cb: bool,
    dec: Option<i64>,
    dec_cb: bool,
    unit_mask: i64,
}

#[derive(Serialize)]
struct Moved {
    addr: String,
    op: String,
    pre_idx: usize,
    post_idx: usize,
    delta: i64,
    k8: Option<K8Info>,
    dst: String,
    src: String,
}

#[derive(Serialize)]
struct BlockRow {
    index: usize,
    label: String,
    common: usize,
    inversions: usize,
    moved: usize,
    displaced: usize,
    moved_tuples: Vec<Moved>,
}

#[derive(Serialize)]
struct Changed {
    addr: String,
    op: String,
    pre_op: String,
    pre_dst: String,
    post_dst: String,
    pre_src: String,
    post_src: String,
}

#[derive(Serialize)]
struct FuncRow {
    func: String,
    blocks: usize,
    reordered_blocks: usize,
    common_tuples: usize,
    inversions: usize,
    moved_tuples: usize,
    displaced_tuples: usize,
    added_tuples: usize,
    removed_tuples: usize,
    operand_changes: usize,
    changed_tuples: Vec<Changed>,
    added_addrs: Vec<String>,
    removed_addrs: Vec<String>,
    block_details: Vec<BlockRow>,
}

#[derive(Serialize)]
struct Report {
    build: String,
    src: String,
    opsched_k8: String,
    opcount: i64,
    functions: Vec<FuncRow>,
}

fn parse_blocks(lines: &[&str]) -> Vec<Block> {
    const TERM: [&str; 9] = ["jmp", "_jcc", "ret", "_ret", "OPBRANCH", "OPGOTO", "OPRET", "OPSWITCH", "ud2"];
    let mut blocks: Vec<Block> = vec![];
    let mut cur: Option<usize> = None;
    for ln in lines {
        if let Some(rest) = ln.strip_prefix("L ") {
            let lab = format!("L{}", rest.split_whitespace().next().unwrap_or("").to_lowercase());
            match cur.filter(|&c| blocks[c].tuples.is_empty()) {
                Some(c) => blocks[c].label = lab,
                None => {
                    blocks.push(Block { label: lab, tuples: vec![] });
                    cur = Some(blocks.len() - 1);
                }
            }
            continue;
        }
        // I <tuple> <op> <line> <len> |<dsts> <-<srcs>
        let Some((head, body)) = ln.split_once('|') else { continue };
        let w: Vec<&str> = head.split_whitespace().collect();
        if w.len() != 4 || w[0] != "I" || !w[1].bytes().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let Some((dst, src)) = body.split_once(" <-") else { continue };
        let src = src.split_once(" ; ").map_or(src, |x| x.0).trim();
        if cur.is_none() {
            blocks.push(Block { label: "entry".into(), tuples: vec![] });
            cur = Some(blocks.len() - 1);
        }
        if let Some(c) = cur {
            blocks[c].tuples.push(Tup { addr: w[1].to_lowercase(), op: w[2].into(), dst: dst.trim().into(), src: src.into(),
                                        mem_dst: dst.contains('['), mem_src: src.contains('[') });
        }
        if TERM.contains(&w[2]) || w[2].starts_with('j') {
            cur = None;
        }
    }
    blocks.retain(|b| !b.tuples.is_empty());
    blocks
}

fn k8_info(t: &K8Table, op: &str, mem_src: bool, mem_dst: bool) -> Option<K8Info> {
    let &opc = t.names.get(op)?;
    let &(w0, w1, w2) = t.rows.get(opc)?;
    let (lat_cb, dec_cb) = (w0 & 0x10000 != 0, w1 & 0x40 != 0);
    let s8 = |x: i64| x as u8 as i8 as i64;
    let shift = if mem_src { 2 } else if mem_dst { 4 } else { 0 };
    Some(K8Info {
        opc,
        op: op.to_string(),
        lat: (!lat_cb).then(|| s8(w0) + 1 + if mem_src || mem_dst { s8(w0 >> 8) } else { 0 }),
        lat_cb,
        dec: (!dec_cb).then_some((w1 >> shift) & 3),
        dec_cb,
        unit_mask: w2 & 0xff,
    })
}

fn longest_increasing(perm: &[usize]) -> usize {
    let mut tails: Vec<usize> = vec![];
    for &x in perm {
        let p = tails.partition_point(|&t| t < x);
        if p == tails.len() {
            tails.push(x);
        } else {
            tails[p] = x;
        }
    }
    tails.len()
}

fn func_row(t: &K8Table, func: &str, pre: &[&str], post: &[&str]) -> FuncRow {
    let (pre_blocks, post_blocks) = (parse_blocks(pre), parse_blocks(post));
    let post_all: Vec<&Tup> = post_blocks.iter().flat_map(|b| &b.tuples).collect();
    let pre_by: HashMap<&str, &Tup> = pre_blocks.iter().flat_map(|b| &b.tuples).map(|x| (x.addr.as_str(), x)).collect();
    let post_by: HashMap<&str, &Tup> = post_all.iter().map(|x| (x.addr.as_str(), *x)).collect();
    let mut common: Vec<&str> = pre_by.keys().copied().filter(|a| post_by.contains_key(a)).collect();
    common.sort();
    let changed: Vec<Changed> = common
        .iter()
        .filter(|a| (&pre_by[**a].dst, &pre_by[**a].src) != (&post_by[**a].dst, &post_by[**a].src))
        .map(|a| {
            let (x, y) = (pre_by[*a], post_by[*a]);
            Changed { addr: a.to_string(), op: y.op.clone(), pre_op: x.op.clone(), pre_dst: x.dst.clone(), post_dst: y.dst.clone(),
                      pre_src: x.src.clone(), post_src: y.src.clone() }
        })
        .collect();
    let mut rows = vec![];
    let (mut tc, mut ti, mut tm, mut td, mut rb) = (0, 0, 0, 0, 0);
    for (bi, pb) in pre_blocks.iter().enumerate() {
        let set: HashSet<&str> = pb.tuples.iter().map(|x| x.addr.as_str()).collect();
        let pre_c: Vec<&Tup> = pb.tuples.iter().filter(|x| post_by.contains_key(x.addr.as_str())).collect();
        let post_c: Vec<&Tup> = post_all.iter().copied().filter(|x| set.contains(x.addr.as_str())).collect();
        let rank: HashMap<&str, usize> = pre_c.iter().enumerate().map(|(i, x)| (x.addr.as_str(), i)).collect();
        let perm: Vec<usize> = post_c.iter().map(|x| rank[x.addr.as_str()]).collect();
        let inv: usize = (0..perm.len()).map(|i| perm[i + 1..].iter().filter(|&&y| perm[i] > y).count()).sum();
        let mov = perm.len() - longest_increasing(&perm);
        let disp = perm.iter().enumerate().filter(|(i, &x)| *i != x).count();
        rb += (inv > 0) as usize;
        tc += pre_c.len();
        ti += inv;
        tm += mov;
        td += disp;
        let mtups = if inv > 0 {
            post_c.iter().enumerate().filter(|(pi, x)| rank[x.addr.as_str()] != *pi).map(|(pi, x)| {
                let r = rank[x.addr.as_str()];
                Moved { addr: x.addr.clone(), op: x.op.clone(), pre_idx: r, post_idx: pi, delta: pi as i64 - r as i64,
                        k8: k8_info(t, &x.op, x.mem_src, x.mem_dst), dst: x.dst.clone(), src: x.src.clone() }
            }).collect()
        } else {
            vec![]
        };
        rows.push(BlockRow { index: bi, label: pb.label.clone(), common: pre_c.len(), inversions: inv, moved: mov, displaced: disp,
                             moved_tuples: mtups });
    }
    let mut added: Vec<String> = post_by.keys().filter(|a| !pre_by.contains_key(*a)).map(|a| a.to_string()).collect();
    let mut removed: Vec<String> = pre_by.keys().filter(|a| !post_by.contains_key(*a)).map(|a| a.to_string()).collect();
    added.sort();
    removed.sort();
    FuncRow { func: func.to_string(), blocks: rows.len(), reordered_blocks: rb, common_tuples: tc, inversions: ti, moved_tuples: tm,
              displaced_tuples: td, added_tuples: added.len(), removed_tuples: removed.len(), operand_changes: changed.len(),
              changed_tuples: changed, added_addrs: added, removed_addrs: removed, block_details: rows }
}

/// (the text, the report as JSON) from a log with the dumps of @Schedule@8 (hook 0) and @Encode@4 (hook 1).
pub fn diff(tables: &Tables, log: &str, func: &str, src: &str, verbose: bool) -> Result<(String, String)> {
    let table = tables.k8_table()?;
    let passes = trace::eventlog::dumps(log, func).map_err(|e| e.to_string())?;
    if passes.is_empty() {
        return Err(format!("c2sched_x64 diff: no functions matched '{}' at @Schedule@8 / @Encode@4", func));
    }
    let mut order: Vec<&str> = vec![];
    let mut by: HashMap<&str, [Vec<Vec<&str>>; 2]> = HashMap::new();
    for d in passes {
        if d.hook > 1 {
            continue;
        }
        if !by.contains_key(d.func) {
            order.push(d.func);
        }
        by.entry(d.func).or_default()[d.hook].push(d.lines);
    }
    let fns: Vec<FuncRow> = order.iter().flat_map(|f| {
        let [pre, post] = &by[f];
        pre.iter().zip(post).map(|(a, b)| func_row(&table, f, a, b)).collect::<Vec<_>>()
    }).collect();
    let build = tables.b.name.clone();
    let rep = Report { build: build.clone(), src: src.to_string(), opsched_k8: format!("0x{:x}", table.va), opcount: table.opcount,
                       functions: fns };
    let fns = &rep.functions;
    let mut out = String::new();
    let _ = writeln!(out, "# c2sched_x64 diff ({}): {}  (_OpSchedInfoK8=0x{:x}, opcount=0x{:x}/{})", build, src, table.va, table.opcount, table.opcount);
    let sum = |f: &dyn Fn(&FuncRow) -> usize| fns.iter().map(f).sum::<usize>();
    let _ = writeln!(out, "# summary: {} functions, {}/{} blocks reordered, {} common tuples, {} inversions, {} moved tuples, {} operand changes",
                     fns.len(), sum(&|f| f.reordered_blocks), sum(&|f| f.blocks), sum(&|f| f.common_tuples), sum(&|f| f.inversions),
                     sum(&|f| f.moved_tuples), sum(&|f| f.operand_changes));
    for f in fns {
        let _ = writeln!(out, "## {}: {}/{} blocks reordered, common={} inv={} moved={} displaced={} (+{}/-{}) changes={}", f.func,
                         f.reordered_blocks, f.blocks, f.common_tuples, f.inversions, f.moved_tuples, f.displaced_tuples, f.added_tuples,
                         f.removed_tuples, f.operand_changes);
        for b in &f.block_details {
            if b.inversions == 0 && !verbose {
                continue;
            }
            let _ = writeln!(out, "  BB#{} ({}): common={} inv={} moved={} displaced={}", b.index, b.label, b.common, b.inversions, b.moved, b.displaced);
            if verbose {
                for m in &b.moved_tuples {
                    let k8 = match &m.k8 {
                        Some(k) => format!("opc=0x{:03x} lat={} dec={} unit=0x{:02x}", k.opc,
                                           k.lat.map_or("cb".to_string(), |x| x.to_string()), k.dec.map_or("cb".to_string(), |x| x.to_string()), k.unit_mask),
                        None => "opc=?".into(),
                    };
                    let _ = writeln!(out, "    tuple={} {:<10} {:>2}->{:<2} ({:+2})  [K8: {}]  {} <- {}", m.addr, m.op, m.pre_idx, m.post_idx,
                                     m.delta, k8, m.dst, m.src);
                }
            }
        }
        if verbose {
            for c in &f.changed_tuples {
                let _ = writeln!(out, "    operand={} {:<10}  {} <- {}  (was {} <- {})", c.addr, c.op, c.post_dst, c.post_src, c.pre_dst, c.pre_src);
            }
            for a in &f.added_addrs {
                let _ = writeln!(out, "    added tuple={}", a);
            }
            for a in &f.removed_addrs {
                let _ = writeln!(out, "    removed tuple={}", a);
            }
        }
    }
    let json = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
    Ok((out, json))
}
