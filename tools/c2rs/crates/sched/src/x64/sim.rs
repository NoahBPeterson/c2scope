//! c2sched_x64.simulate: the x64 scheduler of cl 17.00 and later (K8 and Atom models, breakable edges),
//! docs/c2/sched17.md 1.6-1.8, 6.x, 7.

use super::types::{Model, SelEntry};
use std::collections::{HashMap, HashSet};

/// The prologue limit of 19.29 (19.38 gives its own): prologue instructions, issued of them, others issued before the
/// region. While prologue instructions wait, another one is issued only when the first and the last add up to fewer.
pub const PROLOG_MAX: i64 = 25;
/// Synthetic model opcodes of unmapped 19.29 / 19.38 opcodes start here.
pub const SYN_BASE: i64 = 0x1000;

#[derive(Clone, Copy)]
pub struct SimOpts {
    pub model: Model,
    pub breaks: bool,
    /// the macro-fusion hold stays on under the Atom model
    pub fusion: bool,
    pub prolog: [i64; 3],
    pub prolog_max: i64,
    /// take the traced dynamic priorities instead of computing them
    pub traced_bonus: bool,
}

impl SimOpts {
    pub fn new(model: Model) -> SimOpts {
        SimOpts { model, breaks: false, fusion: false, prolog: [0; 3], prolog_max: PROLOG_MAX, traced_bonus: false }
    }
}

const FUSIBLE: [&str; 7] = ["cmp", "test", "add", "sub", "and", "inc", "dec"];

/// c2sched_x64.fusible: the operand and condition tests of SchmdShouldDelayForMacroFusion 0x100e5a30
pub fn fusible(s: &SelEntry, cc: Option<i64>) -> bool {
    let op = s.op.as_str();
    if let Some(k) = s.srck.as_ref().filter(|k| !k.is_empty()) {
        let k1 = k.first().cloned();
        let k2 = k.get(1).cloned();
        let sk = |i: usize| s.srcsk.as_ref().and_then(|v| v.get(i)).copied().flatten();
        let bad = |i: usize, kind: Option<i64>| kind == Some(2) && matches!(sk(i), Some(7) | Some(8));
        if matches!(op, "add" | "and" | "sub") && (k1 != Some(1) || bad(1, k2)) {
            return false;
        }
        if matches!(op, "cmp" | "test") && ((k1 != Some(1) && k2 != Some(1)) || bad(0, k1) || bad(1, k2)) {
            return false;
        }
        if matches!(op, "inc" | "dec") && k1 != Some(1) {
            return false;
        }
    }
    let hi = match op {
        "inc" | "dec" => 6,
        "add" | "cmp" | "sub" => 10,
        _ => 16,
    };
    match cc {
        None => true,
        Some(c) => 1 <= c && c <= hi,
    }
}

fn caps(u: i64) -> i64 {
    match u {
        0 => 10,
        1 => 4,
        2 | 3 | 4 => 5,
        _ => 10,
    }
}

fn atom_caps(u: i64) -> i64 {
    match u {
        0 => 1,
        1 => 5,
        2 => 1,
        _ => 0,
    }
}

/// c2sched_x64.atom_can_pair
pub fn atom_can_pair(pa: i64, pb: i64) -> bool {
    match pa {
        0x10 => pb == 0x40 || pb == 0x20,
        0x20 => pb == 0x40 || pb == 0x10,
        0x30 => false,
        _ => pb == 0x40 || pb == 0x10 || pb == 0x20,
    }
}

struct Pe {
    p: i64,
    kb: i64,
    live: bool,
}

/// The scheduling-time edge changes `simulate` makes with `breaks`: the (producer, consumer) pairs SchmdBreakDep
/// removes and the (producer, next control point) pairs DagMakeForwardControlDep adds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EdgeLog {
    pub removed: Vec<(i64, i64)>,
    pub added: Vec<(i64, i64)>,
}

/// The lexical indices in the order the model issues them (None: a node has no address). `edge_log`: the
/// scheduling-time edge changes.
pub fn simulate(sel: &[SelEntry], o: SimOpts, edge_log: Option<&mut EdgeLog>) -> Option<Vec<i64>> {
    let SimOpts { model, breaks, fusion, prolog, prolog_max: pmax, traced_bonus } = o;
    let mut pro = prolog;
    let atom = model == Model::Atom;
    let hold = !atom || fusion;
    let issue_rate = if atom { 2 } else { 3 };
    if sel.is_empty() || sel.iter().any(|s| s.node.is_none()) {
        return None;
    }
    // by = {node: entry} (the last entry of a node wins; the order is the first insertion's)
    let mut keys: Vec<i64> = vec![];
    let mut by: HashMap<i64, &SelEntry> = HashMap::new();
    for s in sel {
        let n = s.node.unwrap();
        if by.insert(n, s).is_none() {
            keys.push(n);
        }
    }
    let mut npred: HashMap<i64, i64> = keys.iter().map(|&n| (n, 0)).collect();
    let mut nbreak: HashMap<i64, i64> = keys.iter().map(|&n| (n, 0)).collect();
    let mut preds: HashMap<i64, Vec<Pe>> = keys.iter().map(|&n| (n, vec![])).collect();
    for s in sel {
        for &(to, lat) in &s.succ {
            if npred.contains_key(&to) {
                *npred.get_mut(&to).unwrap() += 1;
                let kb = if breaks { lat >> 16 & 0x1f } else { 0 };
                *nbreak.get_mut(&to).unwrap() += (kb != 0) as i64;
                preds.get_mut(&to).unwrap().push(Pe { p: s.node.unwrap(), kb, live: true });
            }
        }
    }
    let mut est: HashMap<i64, i64> = keys.iter().map(|&n| (n, 0)).collect();
    let mut dyn_: HashMap<i64, i64> = keys.iter().map(|&n| (n, by[&n].stat)).collect();
    let port: HashMap<i64, i64> = if atom { keys.iter().map(|&n| (n, by[&n].port.unwrap_or(0))).collect() } else { HashMap::new() };
    let thr: HashMap<i64, i64> = if atom { keys.iter().map(|&n| (n, by[&n].thr.unwrap_or(0))).collect() } else { HashMap::new() };
    let dec: HashMap<i64, Option<i64>> = if !atom { keys.iter().map(|&n| (n, by[&n].dec.unwrap_or(None))).collect() } else { HashMap::new() };
    let mut busy: HashMap<i64, i64> = HashMap::new();
    let mut ready: Vec<i64> = keys.iter().cloned().filter(|n| npred[n] == nbreak[n]).collect();
    let mut nlive: HashMap<i64, i64> = keys.iter().map(|&n| (n, by[&n].succ.len() as i64)).collect();
    let mut extra: HashMap<i64, Vec<(i64, i64)>> = keys.iter().map(|&n| (n, vec![])).collect();
    let mut lexorder = keys.clone();
    lexorder.sort_by_key(|n| by[n].lex);
    let mut issued_set: HashSet<i64> = HashSet::new();
    let mut out = vec![];
    let mut removed: Vec<(i64, i64)> = vec![];
    let mut added: Vec<(i64, i64)> = vec![];
    let mut cycle: i64 = 0;
    let jcc: HashSet<i64> = keys.iter().cloned().filter(|n| by[n].op == "_jcc" && matches!(by[n].opc, None | Some(0xff))).collect();
    let can_pair = |port: &HashMap<i64, i64>, a: i64, b: i64| atom_can_pair(port[&a], port[&b]);
    let mut guard = 0;
    // a ready list that issues nothing for 1000 cycles never will (every latency is far shorter): a held flag setter
    // waiting on a node that waits on it. Same output as running on to the 100000 guard, much sooner
    let mut idle = 0;
    while !ready.is_empty() && guard < 100000 {
        guard += 1;
        let mut issued: Vec<i64> = vec![];
        let sortkey = |dyn_: &HashMap<i64, i64>, n: &i64| -> (i64, i64) {
            if traced_bonus { (-by[n].dyn_.unwrap_or(0), by[n].lex) } else { (-dyn_[n], by[n].lex) }
        };
        ready.sort_by_key(|n| sortkey(&dyn_, n));
        if !traced_bonus {
            if atom {
                // pairing(cycle)
                if ready.len() >= 2 {
                    if let Some(ai) = ready.iter().position(|x| est[x] <= cycle) {
                        let a = ready[ai];
                        if port[&a] != 0x30 {
                            let pa = port[&a];
                            let mut b: Option<i64> = None;
                            for &x in &ready[ai + 1..] {
                                if est[&x] > cycle || !can_pair(&port, a, x) {
                                    continue;
                                }
                                let px = port[&x];
                                if pa == 0x40 && px == 0x20 {
                                    if b.is_none() || port[&b.unwrap()] == 0x40 {
                                        b = Some(x);
                                    }
                                    continue;
                                }
                                let want = match pa {
                                    0x40 => 0x10,
                                    0x10 => 0x20,
                                    _ => 0x10,
                                };
                                if px == want {
                                    b = Some(x);
                                    break;
                                }
                                if b.is_none() && px == 0x40 {
                                    b = Some(x);
                                }
                            }
                            if b.is_none() {
                                b = by[&a].succ.iter().map(|&(to, lat)| (to, lat)).find(|&(to, lat)| {
                                    npred.get(&to) == Some(&1) && (lat & 0xffff) == 0 && est[&to] <= cycle && can_pair(&port, a, to)
                                }).map(|(to, _)| to);
                            }
                            if let Some(b) = b {
                                dyn_.insert(a, by[&a].stat + (1 << 25));
                                dyn_.insert(b, by[&b].stat + (1 << 25));
                            }
                        }
                    }
                }
            } else if ready.len() >= 2 {
                // dynamic(cycle)
                let snap = ready.clone();
                for &a in &snap {
                    dyn_.insert(a, by[&a].stat);
                    if est[&a] > cycle {
                        continue;
                    }
                    if ["bswap", "rcl", "rcr", "rol", "ror"].contains(&by[&a].op.as_str()) {
                        dyn_.insert(a, by[&a].stat + (1 << 30));
                        continue;
                    }
                    let mut b = ready.iter().cloned().find(|&x| x != a && est[&x] <= cycle);
                    if b.is_none() {
                        b = by[&a].succ.iter().find(|&&(to, lat)| {
                            npred.get(&to) == Some(&1) && (lat & 0xffff) == 0 && est[&to] <= cycle
                        }).map(|&(to, _)| to);
                    }
                    let b = match b {
                        Some(b) => b,
                        None => continue,
                    };
                    if (dec[&a] == Some(3)) != (dec[&b] == Some(3)) {
                        continue;
                    }
                    dyn_.insert(a, by[&a].stat + 8);
                    dyn_.insert(b, by[&b].stat + 8);
                }
            }
        }
        for slot in 0..issue_rate {
            ready.sort_by_key(|n| sortkey(&dyn_, n));
            let mut pick: Option<(i64, i64)> = None;
            for &n in &ready {
                let s = by[&n];
                if pro[1] < pro[0] && !s.pro && pro[0] + pro[2] >= pmax {
                    continue;
                }
                let u = s.u.filter(|&u| u != 0).unwrap_or(0);
                let bu = *busy.get(&u).unwrap_or(&0);
                let d = bu.max(0);
                let full = if atom {
                    // atom_unit_busy
                    let av = |k: i64| *busy.get(&k).unwrap_or(&0) < atom_caps(k);
                    if !av(u) {
                        true
                    } else if u == 0 {
                        if *busy.get(&1).unwrap_or(&0) > 0 || (!av(2) && s.lat > 1) {
                            true
                        } else {
                            slot != 0 && !can_pair(&port, issued[0], n)
                        }
                    } else if !(av(0) && av(if u == 1 { 2 } else { 1 })) {
                        true
                    } else {
                        slot != 0 && !can_pair(&port, issued[0], n)
                    }
                } else {
                    bu >= caps(u)
                };
                if full {
                    continue;
                }
                // held(n): SchmdShouldDelayForMacroFusion; inc / dec / add / sub / and write src1, so one that writes
                // memory (flag 0x08) never fuses and is not held for the branch; then the operand forms and the
                // branch's condition code (fusible)
                if hold && FUSIBLE.contains(&s.op.as_str()) && s.flags & 8 == 0 && s.succ.len() == 1 {
                    let to = s.succ[0].0;
                    if jcc.contains(&to) && *npred.get(&to).unwrap_or(&0) != 1 && fusible(s, by[&to].cc) {
                        continue;
                    }
                }
                // waits(n, cycle)
                if breaks && preds[&n].iter().any(|pe| pe.live && pe.kb >= 0x10 && !issued_set.contains(&pe.p)
                    && npred[&pe.p] == nbreak[&pe.p] && est[&pe.p] <= cycle + 1)
                {
                    continue;
                }
                if est[&n] > cycle + d {
                    continue;
                }
                pick = Some((n, d));
                break;
            }
            let (n, d) = match pick {
                Some(p) => p,
                None => break,
            };
            let pos = ready.iter().position(|&x| x == n).unwrap();
            ready.remove(pos);
            out.push(by[&n].lex);
            pro[if by[&n].pro { 1 } else { 2 }] += 1;
            issued.push(n);
            issued_set.insert(n);
            if breaks && npred[&n] > 0 {
                let mut k = 0;
                while k < preds[&n].len() {
                    let (live, p0, kb) = {
                        let pe = &preds[&n][k];
                        (pe.live, pe.p, pe.kb)
                    };
                    if live && !issued_set.contains(&p0) {
                        preds.get_mut(&n).unwrap()[k].live = false;
                        *npred.get_mut(&n).unwrap() -= 1;
                        *nbreak.get_mut(&n).unwrap() -= (kb != 0) as i64;
                        let p = p0;
                        if edge_log.is_some() && kb != 0 {
                            removed.push((p, n));
                        }
                        *nlive.get_mut(&p).unwrap() -= 1;
                        if nlive[&p] == 0 {
                            let lp = by[&p].lex;
                            // never the node issuing now (or one issued): its own predecessor list would grow while
                            // this loop walks it (a jcc issued before such a producer looped forever)
                            let cp = lexorder.iter().cloned().find(|m| by[m].lex > lp && by[m].flags & 0x20 != 0)
                                .filter(|m| *m != n && !issued_set.contains(m));
                            if let Some(cp) = cp {
                                extra.get_mut(&p).unwrap().push((cp, 0));
                                if edge_log.is_some() {
                                    added.push((p, cp));
                                }
                                *npred.get_mut(&cp).unwrap() += 1;
                                preds.get_mut(&cp).unwrap().push(Pe { p, kb: 0, live: true });
                                *nlive.get_mut(&p).unwrap() += 1;
                            }
                        }
                    }
                    k += 1;
                }
            }
            let mut succs: Vec<(i64, i64)> = by[&n].succ.clone();
            succs.extend(extra[&n].iter().cloned());
            for (to, lat) in succs {
                if !npred.contains_key(&to) {
                    continue;
                }
                let pi = match preds[&to].iter().position(|x| x.p == n && x.live) {
                    Some(i) => i,
                    None => continue,
                };
                let kb = preds[&to][pi].kb;
                preds.get_mut(&to).unwrap()[pi].live = false;
                let e = est.get_mut(&to).unwrap();
                *e = (*e).max((lat & 0xffff) + d + cycle);
                let was = npred[&to] == nbreak[&to];
                if kb != 0 {
                    *nbreak.get_mut(&to).unwrap() -= 1;
                }
                *npred.get_mut(&to).unwrap() -= 1;
                if !was && npred[&to] == nbreak[&to] {
                    ready.push(to);
                }
            }
        }
        for &n in &issued {
            let s = by[&n];
            let u = s.u.filter(|&u| u != 0).unwrap_or(0);
            if atom {
                if let Some(o) = s.opc {
                    if 0 < o && (o < 0x4f5 || o >= SYN_BASE) {
                        let b = (*busy.get(&u).unwrap_or(&0)).max(thr[&n]);
                        busy.insert(u, b);
                    }
                }
                continue;
            }
            let b = (*busy.get(&u).unwrap_or(&0)).max(0) + s.lat;
            busy.insert(u, b);
        }
        idle = if issued.is_empty() { idle + 1 } else { 0 };
        if idle > 1000 {
            break;
        }
        cycle += 1;
        for v in busy.values_mut() {
            *v -= 1;
        }
    }
    if let Some(log) = edge_log {
        log.removed = removed;
        log.added = added;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sel(lex: i64, op: &str, stat: i64, flags: i64, succ: Vec<(i64, i64)>) -> SelEntry {
        SelEntry { node: Some(lex), lex, stat, dyn_: Some(stat), succ, op: op.into(), u: Some(0), lat: 1, flags, dec: Some(Some(1)), ..Default::default() }
    }

    fn run(sel: &[SelEntry], prolog: [i64; 3], prolog_max: i64) -> Option<Vec<i64>> {
        simulate(sel, SimOpts { breaks: true, prolog, prolog_max, ..SimOpts::new(Model::K8) }, None)
    }

    /// An anti edge broken at issue leaves the store without successors, so it gets a control edge to the jcc; a
    /// register dec is then held for the branch, a memory dec (`dec qword ptr [rsp+..]`) never fuses and is not held.
    #[test]
    fn memory_dec_is_not_held_for_the_branch() {
        let region = |dec_flags| vec![
            sel(1, "mov", 0x900, 4, vec![(2, 6)]),            // load feeding the store, latency 6
            sel(2, "movss", 0x100, 8, vec![(3, 0x10 << 16)]), // store through rbx; anti edge to `add rbx, 4`, breakable (kind 0x10)
            sel(3, "add", 0x800, 0, vec![(4, 0)]),
            sel(4, "dec", 0x800000, dec_flags, vec![(5, 1)]),
            sel(5, "_jcc", 0x10, 0x20, vec![]),
        ];
        assert_eq!(run(&region(0), [0; 3], PROLOG_MAX), Some(vec![1, 3, 2, 4, 5]));
        assert_eq!(run(&region(0xc), [0; 3], PROLOG_MAX), Some(vec![1, 3, 4, 2, 5]));
    }

    /// SchmdBreakDep on a breakable edge (kind 5) whose consumer issues first: the edge is removed and the
    /// producer left without successors (DagMakeForwardControlDep) gets a control edge to the next control point.
    #[test]
    fn break_dep_logs_removed_edge_and_forward_control_edge() {
        let region = vec![
            sel(1, "lea", 0x100, 1, vec![(2, (5 << 16) | 1)]),
            sel(2, "mov", 0x900, 0, vec![(3, 0)]),
            sel(3, "_jcc", 0x10, 0x20, vec![]),
        ];
        let mut log = EdgeLog::default();
        let out = simulate(&region, SimOpts { breaks: true, fusion: true, ..SimOpts::new(Model::Atom) }, Some(&mut log));
        assert_eq!(out, Some(vec![2, 1, 3]));
        assert_eq!(log, EdgeLog { removed: vec![(1, 2)], added: vec![(1, 3)] });
    }

    /// 19.29: with 24 prologue instructions, one of them (lex 3) still waiting, only one other is issued before it.
    #[test]
    fn prologue_limit() {
        let region = || {
            let mut v = vec![sel(1, "mov", 0x900, 0, vec![]), sel(2, "mov", 0x800, 0, vec![]), sel(3, "mov", 0x100, 0, vec![])];
            v[2].pro = true;
            v
        };
        assert_eq!(run(&region(), [0; 3], PROLOG_MAX), Some(vec![1, 2, 3]));
        assert_eq!(run(&region(), [24, 23, 0], PROLOG_MAX), Some(vec![1, 3, 2]));
        // 19.38's limit is 23 (0x17): 20 old prologue instructions + 3 others already reached it, so only the
        // waiting prologue instruction (lex 3) may issue
        assert_eq!(run(&region(), [20, 19, 3], 23), Some(vec![3, 1, 2]));
    }
}
