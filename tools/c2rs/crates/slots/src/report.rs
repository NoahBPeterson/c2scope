//! The reports: the packer's decisions of one function (`c2trace.py slots`), what a what-if moves, ours against the
//! original's offsets, the single edits that bring elements to the original's.

use crate::ebpadj::{self, ebp_adjust, Adj, AdjMode};
use crate::listing::frame_deltas;
use crate::model::{base_run, floordiv, model_of, run_edits, with_added, Res, Why};
use crate::orig::{OrigInfo, OrigMap};
use crate::types::*;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::LazyLock;

static NUMBERED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#\d+").unwrap());

/// The names of the elements a list of edits numbers.
pub fn numbered(s: &Snapshot, edits: &str) -> String {
    NUMBERED.find_iter(edits).filter_map(|m| m.as_str()[1..].parse().ok()).map(|i| s.ename(i)).collect::<Vec<_>>().join(", ")
}

/// Differences between a model run and the trace (empty = exact). `ea`: the model's EbpAdj.
pub fn check(s: &Snapshot, res: &Res, ea: &Adj) -> Vec<String> {
    let obs = &s.obs;
    if obs.cols.is_empty() {
        return vec!["no offset events in the trace".into()];
    }
    let mut bad = vec![];
    let b = |x: bool| if x { "True" } else { "False" };
    if obs.undo != res.undo {
        bad.push(format!("undo: trace {}, model {}", b(obs.undo), b(res.undo)));
    }
    // colouring decisions (last run)
    for r in &obs.run {
        let Some(m) = res.log.get(&r.idx) else {
            bad.push(format!("element {}: not coloured by the model", r.idx));
            continue;
        };
        if let Some(p) = &r.res {
            if p.1 != m.res as i64 {
                bad.push(format!("element {}: trace colour {}, model {}", r.idx, p.1, m.res));
            }
        }
        let accepted = r.res.as_ref().map_or(-1, |p| p.1);
        let tt: Vec<i64> = r.tries.iter().map(|t| t.1).filter(|c| *c != accepted).collect();
        let mt: Vec<i64> = m.tries.iter().map(|t| t.0 as i64).collect();
        if tt != mt {
            bad.push(format!("element {}: tried {tt:?} in the trace, {mt:?} in the model", r.idx));
        }
    }
    // sorted order, bases, member offsets
    let sorted = |mut v: Vec<ElemId>| {
        v.sort_unstable();
        v
    };
    let mut by_c: Vec<&ObsCol> = obs.cols.iter().collect();
    by_c.sort_by_key(|c| c.c);
    let tc: Vec<Vec<ElemId>> = by_c.iter().map(|c| sorted(c.members.iter().map(|m| m.0).collect())).collect();
    let mc: Vec<Vec<ElemId>> = res.cols().map(|c| sorted(c.members.clone())).collect();
    if tc != mc {
        let k = tc.iter().zip(&mc).position(|(a, b)| a != b).unwrap_or(tc.len().min(mc.len()));
        bad.push(format!("colour order differs from sorted position {k} ({} colours in the trace, {} in the model)",
                         tc.len(), mc.len()));
    }
    for c in &obs.cols {
        if let Some(mine) = usize::try_from(c.c).ok().and_then(|k| res.bases.get(k)) {
            if *mine != c.base {
                bad.push(format!("colour {}: base {} in the trace, {} in the model", c.c, opt(c.base), opt(*mine)));
            }
        }
        for &(i, off) in &c.members {
            if res.off(i) != off {
                bad.push(format!("element {i}: offset {} in the trace, {} in the model", opt(off), opt(res.off(i))));
            }
        }
    }
    if let (true, Some(traced)) = (ea.known, s.f.ebpadj) {
        if ea.adj != traced {
            bad.push(format!("EbpAdj {traced} in the trace, {} in the model ({})", ea.adj, ea.why));
        }
    }
    bad
}

/// One model run of a snapshot and what belongs to it.
pub struct Modelled {
    pub res: Res,
    pub adj: Adj,
    pub bad: Vec<String>,
}

pub fn modelled(s: &Snapshot) -> R<Modelled> {
    let res = model_of(s).run(&s.base_order(), true)?;
    let adj = ebp_adjust(s, &res)?;
    let bad = check(s, &res, &adj);
    Ok(Modelled { res, adj, bad })
}

/// {element: the offset at the end}: x64 (`argarea`): [rsp+N] from the model's packed offsets and the frame
/// (MdmInsertEntryExit adds A to every local and F + the pushed bytes to the parameters and whatever shares their
/// homes); an x86 EBP frame (14.00, 15.00): [ebp+N] after FixOffsetsForEbpAdj. None otherwise.
pub fn final_offsets(s: &Snapshot, m: &Modelled, mode: AdjMode) -> Option<HashMap<ElemId, i64>> {
    let res = &m.res;
    let argarea = s.f.rules().argarea;
    if !argarea && s.f.is_ebp() && !s.f.v13 {
        if let Some(a) = &s.f.adjin {
            let (adj, pad) = ebpadj::used(s, &m.adj, mode);
            return Some(res.offs.iter().filter_map(|(i, o)| o.map(|o| (*i, ebpadj::fix_offset(o, adj, a, pad)))).collect());
        }
    }
    let fr = s.f.frame.as_ref().filter(|_| argarea)?;
    let (d, dp) = frame_deltas(fr);
    let mut out = HashMap::new();
    for (k, c) in res.cols().enumerate() {
        for &e in &c.members {
            if let Some(o) = res.off(e) {
                out.insert(e, o + if k < res.nfixed { dp } else { d });
            }
        }
    }
    for p in &s.params {
        if let (false, Some(o)) = (out.contains_key(p), res.off(*p)) {
            out.insert(*p, o + dp);
        }
    }
    Some(out)
}

/// (agree, compared, [(name, ours, the listing's)]) over the elements the listing names.
pub fn listing_agree(s: &Snapshot, fin: &HashMap<ElemId, i64>) -> (usize, usize, Vec<(String, i64, i64)>) {
    let (mut ok, mut n, mut miss) = (0, 0, vec![]);
    for (i, l) in &s.listing {
        let (Some(loff), Some(&mine)) = (l.loff, fin.get(i)) else { continue };
        n += 1;
        if mine == loff {
            ok += 1;
        } else {
            miss.push((l.lname.clone(), mine, loff));
        }
    }
    (ok, n, miss)
}

fn misses(miss: &[(String, i64, i64)], n: usize) -> String {
    miss.iter().take(n).map(|m| format!("{} {}/{}", m.0, m.1, m.2)).collect::<Vec<_>>().join(", ")
}

/// The one line of `--quiet`.
pub fn summary(s: &Snapshot, m: &Modelled, mode: AdjMode) -> String {
    let lst = final_offsets(s, m, mode).map_or_else(String::new, |fin| {
        let (ok, n, miss) = listing_agree(s, &fin);
        format!("; listing {ok}/{n}{}", if miss.is_empty() { String::new() } else { format!(" ({})", misses(&miss, 4)) })
    });
    let model = if m.bad.is_empty() {
        "exact".to_string()
    } else {
        format!("{} differences: {}", m.bad.len(), m.bad.iter().take(4).cloned().collect::<Vec<_>>().join("; "))
    };
    format!("# {}: {} elements, {} colours, T={}; model: {model}{lst}\n", s.func, s.elems.len(), m.res.ncols(), m.res.t)
}

/// ', EbpAdj ...' for the report header: the traced value and the model's.
fn adj_note(s: &Snapshot, m: &Modelled) -> String {
    let (ea, traced) = (&m.adj, s.f.ebpadj);
    if traced.unwrap_or(0) == 0 && ea.adj == 0 && (m.res.t <= 0x80 || !s.f.is_ebp()) {
        return String::new();
    }
    if !ea.known {
        return format!(", EbpAdj {} (traced; model: inputs not traced)", opt(traced));
    }
    let cands: Vec<String> = ea.cand.iter()
        .map(|(c0, _, w0, wa, ok)| format!("{c0}: w0 {w0}, w {wa}{}", if *ok { " ok" } else { "" })).collect();
    format!(", EbpAdj {} traced, {} model ({}{})", opt(traced), ea.adj, ea.why,
            if cands.is_empty() { String::new() } else { format!("; {}", cands.join(", ")) })
}

/// One line per compiler temporary (`$T..`, `tv..`) with a listing row: its first referencing instruction, the first
/// call after it (the call it is an argument or the result of), and the listing's size where it is not the packer's.
fn temp_lines(s: &Snapshot) -> Vec<String> {
    let mut order: Vec<(&ElemId, &Listed)> = s.listing.iter().collect();
    order.sort_by_key(|(i, l)| (l.line.unwrap_or(0), i.to_string()));
    let mut out = vec![];
    for (i, l) in order {
        let nm = &l.lname;
        let Some(first) = l.first.as_ref().filter(|x| !x.is_empty() && (nm.starts_with("$T") || nm.starts_with("tv"))) else {
            continue;
        };
        let size = s.elems.get(i).map_or(0, |e| e.size);
        let other = match l.lsize {
            Some(ls) if ls != 0 && ls != size => format!(
                "(the listing says size = {ls}: its `size` is the front end's type of the symbol; the packer's is the \
width of the widest access c2 makes to the slot, and decides the layout) "),
            _ => String::new(),
        };
        let call = l.call.as_ref().filter(|c| !c.is_empty()).map_or_else(String::new, |c| format!("; then call {c}"));
        out.push(format!("{nm:<14} {:<6} size {size:<3} {other} first: {first}{call}", s.eline(*i)));
    }
    out
}

fn spaced(x: &str) -> String {
    if x.is_empty() { String::new() } else { format!(" {x}") }
}

/// The report of one function.
pub fn report(s: &Snapshot, m: &Modelled, mode: AdjMode, tried_max: usize) -> R<String> {
    let (res, f, e) = (&m.res, &s.f, &s.elems);
    let argarea = f.rules().argarea;
    let mut w = String::new();
    let why = if res.sort { if res.t > 0x80 { "T > 128" } else { "GS" } } else { "" };
    let _ = writeln!(w, "# {}  (c2 {})", s.func, s.build);
    let kind = if argarea {
        let fr = f.frame.as_ref();
        let field = |g: fn(&Frame) -> i64| fr.map_or_else(|| "?".to_string(), |fr| g(fr).to_string());
        let mut kind = format!("rsp frame, A={} F={} pushed={}", field(|f| f.a), field(|f| f.f), field(|f| f.pushed));
        if fr.is_some_and(|fr| fr.fend == Some(0) && fr.f != 0) {
            kind += ", argument area removed (no sub rsp; homes - F)";
        }
        if let Some(fr) = fr.filter(|fr| fr.alloca == Some(true) || fr.dyn_.unwrap_or(0) != 0) {
            let reg = |r: Option<bool>| if r == Some(true) { "rsp" } else { "the frame register" };
            kind = format!("{}, B={}{}{}; locals from {}, homes from {}", &kind[4..], fr.b,
                           if fr.alloca == Some(true) { ", alloca" } else { "" },
                           if fr.dyn_.unwrap_or(0) != 0 { format!(", dynamic alignment {}", fr.cap.unwrap_or(0)) } else { String::new() },
                           reg(fr.lrsp), reg(fr.prsp));
        }
        kind
    } else {
        format!("{} frame", if f.is_ebp() { "EBP" } else { "ESP" })
    };
    let _ = writeln!(w, "# {} elements ({} params), {} colours, T={}{}, {kind}{}{}", e.len(), s.params.len(), res.ncols(), res.t,
                     if res.sort { format!(" sorted ({why})") } else { " (creation order: T <= 128, no GS)".into() },
                     adj_note(s, m), if res.undo { ", undo: param homes dropped (T >= 112)" } else { "" });
    let _ = writeln!(w, "model: {}", if m.bad.is_empty() {
        "reproduces the trace exactly (decisions, colour order, offsets)".to_string()
    } else {
        format!("{} differences: {}", m.bad.len(), m.bad.iter().take(6).cloned().collect::<Vec<_>>().join("; "))
    });
    let fin = final_offsets(s, m, mode);
    if let Some(fin) = &fin {
        let (ok, n, miss) = listing_agree(s, fin);
        let _ = writeln!(w, "listing: {ok} of {n} named elements at the model's final offset ({}){}",
                         if argarea { "packed + A; param homes + F + pushed" } else { "packed + EbpAdj, FixOffsetsForEbpAdj" },
                         if miss.is_empty() { String::new() } else { format!("; differ: {}", misses(&miss, 6)) });
    }
    let what = match &fin {
        Some(_) if argarea => "; `final` = the [rsp+N] of the listing",
        Some(_) => "; `final` = [ebp+N] after FixOffsetsForEbpAdj",
        None => "",
    };
    let _ = writeln!(w, "\n## colours, in final (sorted) order; offsets as the packer gave them{what}");
    let at = |e: Option<i64>| opt(e);
    let _ = writeln!(w, "{:>4} {:>4} {:>7}{} {:>5} {:>6} {:>8}  members (name:packer uses/listing refs line)", "pos", "made",
                     "offset", if fin.is_some() { "  final" } else { "" }, "size", "uses", "key");
    for (k, c) in res.cols().enumerate() {
        let key = if c.size != 0 { floordiv(1000 * c.uses, c.size)? } else { 0 };
        let mut mem = vec![];
        for &i in &c.members {
            let refs = s.listing.get(&i).map_or_else(|| "-".to_string(), |l| opt(l.lrefs));
            let uses = e.get(&i).map_or(0, |x| x.uses);
            mem.push(format!("{}:{uses}/{refs}{}", s.ename(i), spaced(&s.eline(i))));
        }
        let made = format!("{}{}", if k < res.nfixed { "p" } else { "" }, res.perm[k]);
        let fin_col = fin.as_ref().map_or_else(String::new, |fin| format!(" {:>6}", at(c.members.first().and_then(|i| fin.get(i)).copied())));
        let more = if mem.len() > 12 { format!(" ... +{}", mem.len() - 12) } else { String::new() };
        mem.truncate(12);
        let _ = writeln!(w, "{k:>4} {made:>4} {:>7}{fin_col} {:>5} {:>6} {key:>8}  {}{more}", at(res.bases[k]), c.size, c.uses,
                         mem.join(", "));
    }
    let _ = writeln!(w, "\n## elements in visiting order (size asc, uses desc, first to reach the count)");
    let _ = writeln!(w, "{:>4} {:>5} {:>4} {:>5} {:>5}  {:<26} {:<14} tried (newest first): reason", "vis", "idx", "size",
                     "uses", "lst", "name", "-> colour/off");
    for (v, i) in s.base_order().into_iter().enumerate() {
        let x = &e[&i];
        let l = s.listing.get(&i);
        let (mut dest, mut tr) = (String::from("?"), String::new());
        if x.param {
            dest = "param home".into();
        } else if let Some(lg) = res.log.get(&i) {
            let at = if lg.res < res.arena.len() { format!("@{}", opt(res.off(i))) } else { String::new() };
            dest = format!("{}{}{at}", if lg.new { "new " } else { "" }, lg.res);
            let mut parts = vec![];
            for (c, r) in lg.tries.iter().take(tried_max) {
                let p = if *c < res.nfixed { "p" } else { "" };
                parts.push(match r {
                    Why::Size => format!("{p}{c}:size"),
                    Why::Gs => format!("{p}{c}:gs"),
                    Why::Align => format!("{p}{c}:align"),
                    Why::Conf(m) => format!("{p}{c}:conf {}", s.ename(*m)),
                });
            }
            if lg.tries.len() > tried_max {
                parts.push(format!("+{} more", lg.tries.len() - tried_max));
            }
            tr = parts.join(" ");
        }
        let nm: String = format!("{}{}", s.ename(i), spaced(&s.eline(i))).chars().take(26).collect();
        let cut = match x.lodtrunc {
            Truncated::After(t) => format!("  [LOD cut at #{t}{}]", x.inferred.as_ref().filter(|v| !v.is_empty())
                .map_or_else(String::new, |v| format!(", {} inferred", v.len()))),
            _ => String::new(),
        };
        let refs = l.map_or_else(|| "-".to_string(), |l| opt(l.lrefs));
        let _ = writeln!(w, "{v:>4} {i:>5} {:>4} {:>5} {refs:>5}  {nm:<26} {dest:<14} {tr}{cut}", x.size, x.uses);
    }
    let tl = temp_lines(s);
    if !tl.is_empty() {
        let _ = writeln!(w, "\n## compiler temporaries: the first instruction that references each (and the next call)");
        for t in tl {
            let _ = writeln!(w, "{t}");
        }
    }
    Ok(w)
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// What a set of edits moves.
pub fn what(s: &Snapshot, edits: &[String]) -> R<String> {
    let base = base_run(s)?;
    let (res, ed) = run_edits(s, edits)?;
    let s2 = with_added(s, &ed);
    let keys: BTreeSet<ElemId> = base.offs.keys().chain(res.offs.keys()).copied().collect();
    let moved: Vec<ElemId> = keys.into_iter().filter(|&i| base.off(i) != res.off(i)).collect();
    let mut w = String::new();
    // the sort state always (an add: or size: edit that keeps T on its side of 128 included)
    let sort = if base.sort == res.sort {
        format!(" (sorted {})", py_bool(base.sort))
    } else {
        format!(" (sorted {} -> {})", py_bool(base.sort), py_bool(res.sort))
    };
    let _ = writeln!(w, "# what-if {}: T {} -> {}, {} colours -> {}{sort}; {} elements moved", edits.join(" "), base.t, res.t,
                     base.ncols(), res.ncols(), moved.len());
    // the elements the edits name by number, spelled out (the source edit should not need the ranked list)
    let named: BTreeSet<ElemId> =
        edits.iter().flat_map(|e| NUMBERED.find_iter(e).filter_map(|m| m.as_str()[1..].parse().ok()).collect::<Vec<_>>()).collect();
    for i in named {
        match s.elems.get(&i) {
            None => {
                let _ = writeln!(w, "  #{i:<3} (no such element)");
            }
            Some(e) => {
                let ln = s2.eline(i);
                let _ = writeln!(w, "  #{i:<3} = {}  (size {}, uses {}{}{})", s2.ename(i), e.size, e.uses,
                                 if e.param { ", param" } else { "" }, if ln.is_empty() { String::new() } else { format!(", {ln}") });
            }
        }
    }
    for i in moved {
        let _ = writeln!(w, "  {:<28} {:>6} -> {}", s2.ename(i), opt(base.off(i)), opt(res.off(i)));
    }
    Ok(w)
}

/// The `## search` section: single edits ranked by how many elements end at the original's offset.
pub fn search(s: &Snapshot, target: &OrigMap, top: usize, limit: usize) -> R<String> {
    let base = base_run(s)?;
    let score = |r: &Res| target.iter().filter(|(i, o)| r.off(**i) == Some(o.0)).count() as i64;
    let b0 = score(&base);
    let e = &s.elems;
    let wrong: BTreeSet<ElemId> = target.iter().filter(|(i, o)| base.off(**i) != Some(o.0)).map(|(i, _)| *i).collect();
    let mates: BTreeSet<ElemId> = base.cols().filter(|c| c.members.iter().any(|m| wrong.contains(m)))
        .flat_map(|c| c.members.iter().copied()).collect();
    let nonp = |i: &ElemId| e.get(i).is_some_and(|x| !x.param);
    let mut focus: Vec<ElemId> = wrong.iter().copied().filter(nonp).collect(); // the misplaced elements first
    focus.extend(mates.difference(&wrong).copied().filter(nonp));
    let order = s.base_order();
    let mut cands: Vec<Vec<String>> = vec![];
    for &i in &focus {
        let nm = format!("#{i}");
        let x = &e[&i];
        for d in [-3, -2, -1, 1, 2, 3] {
            let u = x.uses + d;
            if u >= 1 {
                cands.push(vec![format!("uses:{nm}={u}")]);
                cands.push(vec![format!("uses:{nm}={u}^")]);
            }
        }
        let run: Vec<usize> = order.iter().enumerate().filter(|(_, j)| e[*j].size == x.size).map(|(k, _)| k).collect();
        for k in run.iter().step_by((run.len() / 24).max(1)) {
            cands.push(vec![format!("pos:{nm}={k}")]);
        }
        if let Some(lg) = base.log.get(&i) {
            for (_, why) in &lg.tries {
                if let Why::Conf(m) = why {
                    cands.push(vec![format!("conf-:{nm},#{m}")]);
                }
            }
            if !lg.new {
                for &m in base.arena[lg.res].members.iter().take(4) {
                    if m != i {
                        cands.push(vec![format!("conf+:{nm},#{m}")]);
                    }
                }
            }
        }
    }
    cands.truncate(limit);
    let mut w = String::new();
    let _ = write!(w, "\n## search: {} single edits over {} elements (base: {b0} of {} at the original's offset)\n", cands.len(),
                   focus.len(), target.len());
    let mut rows: Vec<(i64, &Vec<String>)> = cands.iter()
        .filter_map(|ed| run_edits(s, ed).ok().map(|(r, _)| (score(&r), ed))).filter(|r| r.0 > b0).collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    for (sc, ed) in rows.iter().take(top) {
        let j = ed.join(" ");
        let _ = writeln!(w, "  {:+4}  {sc:>4}  {j}   ({})", sc - b0, numbered(s, &j));
    }
    if rows.is_empty() {
        let _ = writeln!(w, "  no single edit improves the match");
    }
    Ok(w)
}

pub fn orig_info(oi: &OrigInfo) -> String {
    if let Some(body) = oi.body {
        // x64
        let fregs = oi.fregs.as_ref().filter(|f| !f.is_empty()).map_or_else(String::new, |f| format!(", frame registers {}", f.join(" ")));
        let other = match oi.absolute {
            Some(a) if a != oi.shift => format!(" (the best-fitting shift differs by {:+}: another argument area or frame?)", oi.shift - a),
            _ => String::new(),
        };
        return format!("\n# original: {} instructions, {} reached ({} depth conflicts), {} aligned with ours; frame: {} pushed, \
sub rsp {}, body depth {body}{fregs}; locals: packed = key + {body} - A{other}\n", oi.total, oi.reached, oi.conflicts, oi.pairs,
                       oi.pushed.unwrap_or(0), opt(oi.frame));
    }
    format!("\n# original: {} instructions, {} reached ({} depth conflicts), {} aligned with ours, shift {} (locals) {} (params)\n",
            oi.total, oi.reached, oi.conflicts, oi.pairs, oi.shift, oi.pshift)
}

/// Ours against the original, element by element (diff: only the elements whose offset differs where the original's
/// uses agree).
pub fn side_by_side(s: &Snapshot, om: &OrigMap, res: &Res, diff: bool) -> String {
    let mut w = String::new();
    let agree = om.iter().filter(|(i, o)| res.off(**i) == Some(o.0)).count();
    let name = |i: ElemId| s.ename(i).chars().take(28).collect::<String>();
    let size_uses = |i: ElemId| s.elems.get(&i).map_or((0, 0), |e| (e.size, e.uses));
    let header = |w: &mut String| {
        let _ = writeln!(w, "{:<28} {:>5} {:>5} {:>7} {:>7} votes", "element", "size", "uses", "ours", "orig");
    };
    let by_offset = |v: &mut Vec<ElemId>| v.sort_by_key(|i| res.off(*i).unwrap_or(0));
    if diff {
        // a weak vote is no evidence of a difference
        let sure_of = |o: &(i64, usize, usize)| o.1 >= 2 && o.1 == o.2;
        let mut sure: Vec<ElemId> = om.iter().filter(|(i, o)| res.off(**i) != Some(o.0) && sure_of(o)).map(|x| *x.0).collect();
        let weak = om.iter().filter(|(i, o)| res.off(**i) != Some(o.0) && !sure_of(o)).count();
        let unpaired = s.elems.len().saturating_sub(om.len());
        let _ = writeln!(w, "\n## differences from the original (confident rows: every vote for one offset, 2 or more)");
        if sure.is_empty() {
            let _ = writeln!(w, "# nothing to list: no element is at another offset than the original's on agreeing votes \
({agree} at the original's offset, {weak} differ on weak votes, {unpaired} of our {} elements not paired). {}: \
`slots --orig` without --diff", s.elems.len(), if weak > 0 { "The weak rows are in the full table" } else { "The full table" });
            return w;
        }
        header(&mut w);
        by_offset(&mut sure);
        for i in sure {
            let (o, n, t) = om[&i];
            let (size, uses) = size_uses(i);
            let _ = writeln!(w, "{:<28} {size:>5} {uses:>5} {:>7} {o:>7} {n}/{t}", name(i), opt(res.off(i)));
        }
        let _ = writeln!(w, "# {agree} element(s) at the original's offset, {weak} more differ on weak votes (one vote, or votes \
for several offsets) and are not listed, {unpaired} of our {} elements were not paired with the original (no use aligned); \
the full table: without --diff", s.elems.len());
        return w;
    }
    let _ = writeln!(w, "\n## ours against the original (offsets in our packer's coordinates)");
    let _ = writeln!(w, "# {agree} of {} elements seen in both are at the original's offset", om.len());
    header(&mut w);
    let mut all: Vec<ElemId> = om.keys().copied().collect();
    by_offset(&mut all);
    for i in all {
        let (o, n, t) = om[&i];
        let mine = res.off(i);
        let (size, uses) = size_uses(i);
        let _ = writeln!(w, "{:<28} {size:>5} {uses:>5} {:>7} {o:>7} {n}/{t}{}", name(i), opt(mine),
                         if mine == Some(o) { "" } else { "  <-" });
    }
    w
}
