//! opsites: tools/opsites.py in Rust (docs/c2/symkeys.md section 13): the wanted commutative operand orders read off the
//! original's code. A register-independent value graph over the original's code and ours pairs each commutative
//! instruction by its operand values; the original's operand order against ours is the verdict of our sort.
//!
//! `c2scope opsites IN.json|-`: IN is what tools/opsites.py hands over after its traced compile:
//!   {"build": NAME, "x64": bool, "x87_var_first": bool, "export": the function's `symkeys.py export` record,
//!    "bundle": {"listing": [[offset, mnemonic, operands, listing operands, imm reloc, mem reloc]], "final": [IL lines],
//!               "codegen": [..], "lowered": [..], "ptrs": [tuple pointer per sort]},
//!    "orig": {"rows": [[mnemonic, operands]], "addrs": [..] | null}}
//! It prints one JSON object: the report's text, every sort's record (one complete shape per record and per site
//! kind), the --site specs and the tally (`report`: every sort; `report_wrong`: without the right, constant and either rows). tests/opsites_saved.py holds its answers.

pub mod analyse;
pub mod column;
pub mod vals;

use analyse::{nonconst, Analysis, Input, Listing, Rec, Status};
use column::Ctx;
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use symkeys::cmd::{ordinals, parse_site, site_events, PLACE};
use symkeys::engine::{Model, Params};

fn int_of(v: &Value) -> i128 {
    v.as_i64().map(|x| x as i128).or_else(|| v.as_u64().map(|x| x as i128)).unwrap_or(0)
}

fn lines_of(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default()
}

/// The (first, second) operand pairs that say a read order: neighbours of the original's order; where its first two
/// terms are not told apart (loose), each of them before the third.
fn order_pairs(r: &Rec) -> Vec<(usize, usize)> {
    let w = r.want.as_ref().unwrap();
    let ps: Vec<(usize, usize)> = w.windows(2).map(|x| (x[0], x[1])).collect();
    if r.loose.is_some() && w.len() > 2 {
        let mut out = vec![(w[0], w[2]), (w[1], w[2])];
        out.extend(ps.into_iter().skip(2));
        return out;
    }
    ps
}

/// [(--site spec, [rec index])] per read order (opsites.py site_specs).
pub fn site_specs(m: &Model, recs: &[Rec]) -> Vec<(String, Vec<usize>)> {
    let f = m.f;
    let mut by: IndexMap<String, Vec<usize>> = IndexMap::new();
    let ordk: HashMap<usize, usize> = ordinals(m).into_iter().enumerate().map(|(k, si)| (si, k)).collect();
    let rec_of: HashMap<usize, usize> = recs.iter().enumerate().map(|(i, r)| (r.si, i)).collect();
    for (ri, r) in recs.iter().enumerate() {
        if r.want.is_none() {
            continue;
        }
        let e = &f.sorts[r.si];
        let nm: Vec<String> = e.ops.iter().map(|o| m.opname(o)).collect();
        for (i, j) in order_pairs(r) {
            let mut sp = format!("{}:{}>{}", e.line, nm[i], nm[j]);
            let cnt = |x: &String| nm.iter().filter(|y| *y == x).count();
            let mut ok = cnt(&nm[i]) == 1 && cnt(&nm[j]) == 1 && !nm[i].contains('>');
            if ok {
                for (si, ia, ib) in site_events(m, &parse_site(&sp), 2) {
                    match rec_of.get(&si) {
                        Some(&q) if q == ri => ok = ok && (ia, ib) == (i, j),
                        q => {
                            let w = q.and_then(|&q| recs[q].want.as_ref());
                            ok = ok && w.map_or(false, |w| {
                                match (w.iter().position(|&x| x == ia), w.iter().position(|&x| x == ib)) {
                                    (Some(a), Some(b)) => a < b,
                                    _ => false,
                                }
                            });
                        }
                    }
                }
            }
            if !ok {
                sp = format!("K{}:{}>{}", ordk[&r.si], PLACE[i], PLACE[j]);
            }
            by.entry(sp).or_default().push(ri);
        }
    }
    by.into_iter().collect()
}

/// (right, WRONG, constant, not compared, one-line text)
pub fn tally(m: &Model, recs: &[Rec]) -> (usize, usize, usize, usize, String) {
    let cnt = |st: Status| recs.iter().filter(|r| r.status == st).count();
    let mut open: BTreeMap<(&'static str, String, usize), usize> = BTreeMap::new();
    for r in recs {
        if !r.status.settled() {
            let e = &m.f.sorts[r.si];
            *open.entry((r.status.name(), e.opn.clone(), nonconst(e).len())).or_insert(0) += 1;
        }
    }
    let nopen: usize = open.values().sum();
    let mut rows: Vec<(&(&'static str, String, usize), &usize)> = open.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let kinds: Vec<String> = rows.iter().map(|((st, op, k), n)| format!("{} {} {}{}", n, st, op, if *k > 2 { format!(" of {} operands", k) } else { String::new() })).collect();
    let (same, swap, fixed, either) = (cnt(Status::Same), cnt(Status::Swap), cnt(Status::Fixed), cnt(Status::Either));
    let text = format!("{} operand orders: {} right, {} WRONG, {}{}", recs.len() - fixed, same, swap,
                       if nopen > 0 { format!("{} NOT COMPARED ({})", nopen, kinds.join(", ")) } else { "0 not compared".to_string() },
                       if either > 0 { format!(", {} that change no code (`either`)", either) } else { String::new() });
    (same, swap, fixed, nopen, text)
}

/// The word a verdict is printed as in a report row.
fn word(st: Status) -> &'static str {
    match st {
        Status::Same => "right",
        Status::Swap => "WRONG",
        Status::Unknown | Status::Fixed | Status::Nary | Status::Forced | Status::Gone | Status::Ambiguous | Status::Equal | Status::Hidden
        | Status::Memory | Status::Either | Status::Unpaired | Status::Part => st.name(),
    }
}

/// A term's own sort, in the line under a sum.
fn inner_word(st: Status) -> &'static str {
    match st {
        Status::Same => "right",
        Status::Swap => "WRONG",
        Status::Fixed => "constant",
        Status::Either => "either order",
        Status::Unknown | Status::Nary | Status::Forced | Status::Gone | Status::Ambiguous | Status::Equal | Status::Hidden | Status::Memory
        | Status::Unpaired | Status::Part => "not compared",
    }
}

pub fn report(m: &Model, an: &Analysis, inp: &Input, show_all: bool) -> String {
    let f = m.f;
    let recs = &an.recs;
    let name = f.name.as_deref().unwrap_or("None");
    let mut w = String::new();
    let (_r, _w, nfix, _o, text) = tally(m, recs);
    let _ = writeln!(w, "#### {}: {}", name, text);
    let _ = writeln!(w, "# read off the original's code (opsites; DovaSinS's value pairing), pass 2; {} more sorts against a constant, which \
                         sorts last", nfix);
    let _ = writeln!(w, "# K = the sort's ordinal as `swap FUNC K` takes it (c2force; every pass counted, 0-based): a WRONG row of two \
                         operands is `swap {} K`", name);
    let ordk: HashMap<usize, usize> = ordinals(m).into_iter().enumerate().map(|(k, si)| (si, k)).collect();
    let kof = |si: Option<&usize>| si.and_then(|si| ordk.get(si)).map(|k| k.to_string()).unwrap_or_else(|| "?".to_string());
    let of_ev: HashMap<usize, usize> = recs.iter().enumerate().map(|(i, r)| (r.idx, i)).collect();
    let ev_si: HashMap<usize, usize> = f.sort_ev.iter().enumerate().map(|(si, &ev)| (ev, si)).collect();
    let pad = " ".repeat(34);
    for r in recs {
        if !show_all && matches!(r.status, Status::Same | Status::Fixed | Status::Either) {
            continue;
        }
        let e = &f.sorts[r.si];
        let names: Vec<String> = e.ops.iter().map(|o| m.opname(o)).collect();
        let _ = write!(w, "K {:>4} line {:>4} {:<11} {:<9} ours: {}", kof(Some(&r.si)), e.line, e.opn, word(r.status), names.join(", "));
        if let Some(want) = &r.want {
            let all: Vec<usize> = want.iter().copied().chain((0..names.len()).filter(|j| !want.contains(j))).collect();
            let _ = write!(w, "   want: {}", all.iter().map(|&i| names[i].clone()).collect::<Vec<_>>().join(", "));
        }
        w.push('\n');
        if r.status == Status::Swap && r.want.as_ref().map_or(false, |x| x.len() > 2) {
            let places = r.want.as_ref().unwrap().iter().map(|&i| PLACE[i]).collect::<Vec<_>>().join(", then ");
            let _ = writeln!(w, "{} the original {} our {}", pad, if e.opn == "OPADD" { "adds" } else { "takes" }, places);
        }
        if let Some(l) = &r.loose {
            let _ = writeln!(w, "{} (which of the first two leads is not read: {})", pad, l);
        }
        if let Some(inner) = &r.inner {
            if inner.iter().any(|i| i.is_some()) {
                // both levels: the order of each term's own operands is a sort of its own
                let mut t = vec![];
                for (j, i) in inner.iter().enumerate() {
                    if let Some(q) = i.and_then(|i| of_ev.get(&i)) {
                        t.push(format!("{} = K {} {}", PLACE[j], kof(i.and_then(|i| ev_si.get(&i))), inner_word(recs[*q].status)));
                    }
                }
                if !t.is_empty() {
                    let _ = writeln!(w, "{} its terms' own operands: {}", pad, t.join(", "));
                }
            }
        }
        if let Some(o) = r.ours {
            let s = an.site(o);
            let _ = writeln!(w, "{} ours +0x{:x} {}", pad, inp.listing[s.k].off, s.text);
        }
        if let Some(t) = r.theirs {
            let s = an.site(t);
            let at = match &inp.orig_addrs {
                Some(a) if !a.is_empty() => match a.get(s.k) {
                    Some(x) => format!("0x{:x}", x),
                    None => format!("#{}", s.k),
                },
                _ => if s.k < inp.orig.len() { format!("0x{:x}", s.k) } else { format!("#{}", s.k) },
            };
            let _ = writeln!(w, "{} orig {} {}", pad, at, s.text);
        }
        if !r.why.is_empty() && !matches!(r.status, Status::Same | Status::Swap) {
            let _ = writeln!(w, "{} ({})", pad, r.why.trim());
        }
    }
    w
}

fn rec_json(an: &Analysis, r: &Rec) -> Value {
    json!({
        "idx": r.idx, "ptr": r.ptr, "status": r.status.name(), "why": r.why, "want": r.want, "order": r.order, "loose": r.loose,
        "chain": r.chain, "inner": r.inner,
        "ours": r.ours.map(|s| analyse::site_json(an.site(s))), "theirs": r.theirs.map(|s| analyse::site_json(an.site(s))),
    })
}

/// c2force's swap derive (tools/c2force.py derive_swaps): the `swap FUNC K` lines the records give, [K, note], and
/// the verdict counts in first-seen order (a sum of three or more in another order is no `swap`: counted apart).
pub fn swap_lines(m: &Model, an: &Analysis) -> (Vec<(usize, String)>, Vec<(String, i64)>) {
    let f = m.f;
    let ordk: HashMap<usize, usize> = ordinals(m).into_iter().enumerate().map(|(k, si)| (si, k)).collect();
    let mut cnt: IndexMap<String, i64> = IndexMap::new();
    for r in &an.recs {
        *cnt.entry(r.status.name().to_string()).or_insert(0) += 1;
    }
    let mut out = vec![];
    for r in &an.recs {
        if r.status != Status::Swap {
            continue;
        }
        let want = r.want.clone().unwrap_or_default();
        let x87 = r.ours.map_or(false, |s| an.site(s).kind_name() == "x87");
        let plain: Vec<usize> = [1usize, 0].into_iter().chain(2..want.len()).collect();
        if want.len() > 2 && (x87 || r.loose.as_deref().map_or(false, |l| !l.is_empty()) || want != plain) {
            *cnt.entry("swap".into()).or_insert(0) -= 1;
            *cnt.entry("wrong sum of 3+ (symkeys levers)".into()).or_insert(0) += 1;
            continue;
        }
        let e = &f.sorts[r.si];
        let ops: Vec<String> = e.ops.iter().take(2).map(|o| m.opshort(o)).collect();
        out.push((ordk.get(&r.si).copied().unwrap_or(0), format!("line {} {}: {}", e.line, e.opn, ops.join(", "))));
    }
    (out, cnt.into_iter().collect())
}

/// What tools/opsites.py hands over (rust_payload) as the analysis reads it; `m` is the model of its `export`.
pub fn input<'a>(data: &Value, m: &'a Model<'a>) -> Input<'a> {
    let g = |k: &str| data.get(k).unwrap_or(&Value::Null);
    let b = g("bundle");
    let listing: Vec<Listing> = b.get("listing").and_then(|x| x.as_array()).map(|rows| {
        rows.iter().filter_map(|r| r.as_array()).map(|r| {
            let s = |i: usize| r.get(i).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let t = |i: usize| r.get(i).map_or(false, |x| x.as_bool().unwrap_or(!x.is_null() && x.as_i64() != Some(0)));
            Listing { off: r.first().map(int_of).unwrap_or(0), mn: s(1), ops: s(2), lops: s(3), ir: t(4), mr: t(5) }
        }).collect()
    }).unwrap_or_default();
    let ptrs: Vec<Option<u64>> = b.get("ptrs").and_then(|x| x.as_array()).map(|a| a.iter().map(|x| x.as_u64()).collect()).unwrap_or_default();
    let orig = g("orig");
    let rows: Vec<(String, String)> = orig.get("rows").and_then(|x| x.as_array()).map(|a| {
        a.iter().filter_map(|r| r.as_array()).map(|r| {
            (r.first().and_then(|x| x.as_str()).unwrap_or("").to_string(), r.get(1).and_then(|x| x.as_str()).unwrap_or("").to_string())
        }).collect()
    }).unwrap_or_default();
    let addrs: Option<Vec<i128>> = orig.get("addrs").and_then(|x| x.as_array()).map(|a| a.iter().map(int_of).collect());
    Input {
        listing,
        final_: lines_of(b.get("final")),
        codegen: lines_of(b.get("codegen")),
        lowered: lines_of(b.get("lowered")),
        ptrs,
        orig: rows,
        orig_addrs: addrs,
        ctx: Ctx { x64: g("x64").as_bool().unwrap_or(false), x87_var_first: g("x87_var_first").as_bool().unwrap_or(false) },
        m,
    }
}

pub fn run(argv: Vec<String>) -> i32 {
    let Some(path) = argv.first() else {
        eprintln!("usage: c2scope opsites IN.json|-   (tools/opsites.py writes IN; see crates/opsites/src/lib.rs)");
        return 2;
    };
    let data: Value = if path == "-" {
        serde_json::from_reader(std::io::stdin().lock()).unwrap_or_else(|e| c2core::die(&format!("c2scope opsites: stdin: {}", e)))
    } else {
        c2core::read_json(path)
    };
    let g = |k: &str| data.get(k).unwrap_or(&Value::Null);
    let build = c2core::Build::select(g("build").as_str());
    let funcs = symkeys::model::load(&Value::Array(vec![g("export").clone()]));
    let Some(f) = funcs.first() else { c2core::die("c2scope opsites: no function in `export`") };
    let m = Model::new(f, Params::from_build(&build));
    let inp = input(&data, &m);
    let an = analyse::analyse(&inp);
    let specs = site_specs(&m, &an.recs);
    let (same, swap, fixed, nopen, text) = tally(&m, &an.recs);
    let (swaps, swap_counts) = swap_lines(&m, &an);
    let out = json!({
        "name": f.name,
        "report": report(&m, &an, &inp, true),
        "report_wrong": report(&m, &an, &inp, false),
        "recs": an.recs.iter().map(|r| rec_json(&an, r)).collect::<Vec<_>>(),
        "specs": specs.iter().map(|(sp, rs)| json!([sp, rs.iter().map(|&i| an.recs[i].idx).collect::<Vec<_>>()])).collect::<Vec<_>>(),
        "tally": [json!(same), json!(swap), json!(fixed), json!(nopen), json!(text)],
        "swaps": swaps.iter().map(|(k, t)| json!([k, t])).collect::<Vec<_>>(),
        "swap_counts": swap_counts.iter().map(|(k, n)| json!([k, n])).collect::<Vec<_>>(),
    });
    println!("{}", out);
    0
}
