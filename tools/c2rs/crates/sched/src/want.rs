//! schedwant.py's analysis of one region whose original order differs: the DAG edits replayed and ranked against the
//! wanted order (sched.md, sched17.md 6.3), and --dagdiff.

use crate::build::{short, Result, Sched};
use crate::region64::Graph64;
use crate::replay::{Graph, E4, PSEUDO, Replay};
use crate::x64::tables::Tables;
use crate::x86log::Tid;
use rayon::prelude::*;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::sync::LazyLock;

const ETYPE: [(i64, &str); 8] = [(1, "true"), (2, "anti"), (4, "output"), (0x20, "mem-true"), (0x40, "mem-anti"),
                                 (0x80, "mem-output"), (0x2000, "volatile"), (0x80000, "control")];
/// DAG edge type bits of the memory dependences
pub const MEM: i64 = 0xe0;

pub fn etype(t: i64) -> String {
    let v: Vec<&str> = ETYPE.iter().filter(|(b, _)| t & b != 0).map(|(_, n)| *n).collect();
    if v.is_empty() { format!("{:x}", t) } else { v.join("+") }
}

fn meaning(kind: &str, x64: bool) -> &'static str {
    match (kind, x64) {
        ("unalias", false) => "X stops aliasing the region's other memory accesses: read/write a stack parameter or a local whose \
            address is not taken instead (e.g. copy from the parameters, not from an address-taken struct local built from them), \
            or reach both accesses through the same base register at disjoint offsets (sched.md rule 4)",
        ("unalias", true) => "X stops interfering with the region's other memory accesses (x64: their points-at sets do not meet, \
            sched17.md 6.1 / 6.2): reach both through the same base pointer at disjoint offsets, read a local whose address is \
            never taken, or memory through a pointer argument against a local",
        ("alias", false) => "X becomes a store the scheduler cannot separate from the object's other stores, which pins the earlier \
            stores above it and the later ones below it (sched.md rule 4a). Natural spellings: an index that is not a literal \
            before the global optimiser, e.g. VC8's `s->buf[s->size = 0] = 0` (R1270; 14.00/15.00), `int n = 0; s->size = n; \
            s->buf[n] = 0;`, `s->buf[s->size] = 0` after `s->size = 0`; a store through a pointer copy `char* q = s->buf; q[0] = 0;`; \
            or, for a vtable store in a constructor, a member subobject with its own (inlined) constructor, `struct Handle { \
            unsigned v; Handle() : v(0) {} };` (R1275: the inlinee's `this` is another pointer symbol)",
        ("alias", true) => "X becomes a store whose points-at set meets the region's other stores: through another pointer variable \
            (a copy loaded from memory, a pointer advanced in a loop) or an index that is not a constant, which pins the earlier \
            stores above it and the later ones below it",
        ("cut-memory", _) => "as unalias, for this pair only",
        ("cut-anti", _) => "a register reuse: another allocation (c2trace regs / scratch), not a source edit as such",
        ("cut-output", _) => "a register reuse: another allocation",
        ("cut-true", _) => "X does not feed Y: Y computes from another value",
        ("lat0", _) => "the reload Y of X's store gets latency 0 instead of the store's 1: the stored variable is also referenced \
            through its address (DagChkMemrefDefs, not DagChkSymDefs; puzzle 1oA5o, cl 13.00.9466: a partial aggregate initializer \
            `unsigned char r[4] = {0};`, whose tail is a memset of &r[1], gives every r[1..3] reload latency 0)",
        ("ns+1", _) => "one more use of X's result inside the region (or X feeding a push)",
        ("ns-1", _) => "one use fewer of X's result inside the region",
        ("dep", _) => "(Xbox 360) Y waits for X: a memory dependence the disambiguation cannot rule out (both through one pointer \
            it cannot place, a volatile access, an operand of a call), latency 0",
        ("barrier", _) => "(Xbox 360) `_ReadWriteBarrier();` after X's statement: a code-less pseudo-op (op2f5) every earlier \
            memory operation of the region precedes and every later one waits for",
        ("slot", _) => "(Xbox 360) a code-less pseudo-op after X with no predecessor (>Y: Y waits for it, which gives it Y's \
            height): unit 0 has no capacity in a region's first cycle, so it issues in the second and takes a slot a later node of \
            another unit would have had there (port-x360-6251.md 5.1). In source: an unused C label after X's statement (`skip:` \
            with no goto; its OPUSERLABEL marker is such a node, GTA IV 829F9A40 72/72); a slot too many in ours: remove an unused \
            label (82696690 343/343)",
        ("noslot", _) => "(Xbox 360) the code-less OPUSERLABEL node X removed: delete the unused C label it marks (a label whose \
            goto is gone; a tail merge can carry its marker into another block). GTA IV 82696690: 341 -> 343 of 343 words (LSC4)",
        ("move", _) => "(x64) the statement of X moved to just before (<) / after (>) Y in the source: the DAG is rebuilt from the \
            moved IL; only moves that cross none of X's register dependences are tried",
        _ => "",
    }
}

/// A region with its scheduler.
pub enum Reg<'a> {
    X86(Graph, HashMap<Tid, String>),
    X64(Box<Graph64>, &'a Tables<'a>),
}

#[derive(Clone, Copy)]
pub struct WantOpts {
    pub depth: i64,
    pub top: usize,
    pub edges: bool,
}

impl Default for WantOpts {
    fn default() -> WantOpts {
        WantOpts { depth: 2, top: 12, edges: false }
    }
}

impl Reg<'_> {
    pub fn x64(&self) -> bool {
        matches!(self, Reg::X64(..))
    }

    /// The nodes in the region's own order (readiness on x86, lex on x64).
    pub fn keys(&self) -> Vec<Tid> {
        match self {
            Reg::X86(g, _) => g.nodes.keys().copied().collect(),
            Reg::X64(g, _) => g.nodes.keys().copied().collect(),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Reg::X86(g, _) => g.nodes.len(),
            Reg::X64(g, _) => g.nodes.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn has(&self, t: Tid) -> bool {
        match self {
            Reg::X86(g, _) => g.nodes.contains_key(&t),
            Reg::X64(g, _) => g.nodes.contains_key(&t),
        }
    }

    pub fn lex(&self, t: Tid) -> i64 {
        match self {
            Reg::X86(g, _) => g.nodes.get(&t).map_or(t, |n| n.lex),
            Reg::X64(..) => t,
        }
    }

    fn fl(&self, t: Tid) -> i64 {
        match self {
            Reg::X86(g, _) => g.nodes.get(&t).map_or(0, |n| n.fl),
            Reg::X64(g, _) => g.nodes.get(&t).map_or(0, |n| n.fl),
        }
    }

    /// (ht, ns, fl, prio) as the report's rows show them.
    pub fn facts(&self, t: Tid) -> (i64, i64, i64, i64) {
        match self {
            Reg::X86(g, _) => g.nodes.get(&t).map(|n| (n.ht, n.ns, n.fl, n.prio)).unwrap_or_default(),
            Reg::X64(g, _) => g.nodes.get(&t).map(|n| (n.ht, n.ns, n.fl, n.prio)).unwrap_or_default(),
        }
    }

    pub fn txt(&self) -> &HashMap<Tid, String> {
        match self {
            Reg::X86(_, t) => t,
            Reg::X64(g, _) => &g.txt,
        }
    }

    pub fn text(&self, t: Tid) -> &str {
        self.txt().get(&t).map_or("?", String::as_str)
    }

    pub fn edges(&self) -> &[E4] {
        match self {
            Reg::X86(g, _) => &g.edges,
            Reg::X64(g, _) => &g.edges,
        }
    }

    pub fn order(&self) -> &[Tid] {
        match self {
            Reg::X86(g, _) => &g.order,
            Reg::X64(g, _) => &g.order,
        }
    }

    fn breakable(&self, e: &E4) -> bool {
        match self {
            Reg::X86(g, _) => g.brk.contains(&(e.0, e.1)),
            Reg::X64(..) => false,
        }
    }

    pub fn name(&self, t: Tid) -> String {
        let s = short(self.text(t));
        let s = s.split("<-").next().unwrap_or("").trim();
        format!("{}:{}", self.lex(t), s.chars().take(28).collect::<String>())
    }

    pub fn replay(&self, edges: &[E4], nsd: &HashMap<Tid, i64>) -> Result<Replay> {
        match self {
            Reg::X86(g, _) => g.replay(edges, nsd),
            Reg::X64(g, _) => Ok(g.replay(edges, nsd)),
        }
    }

    pub fn by_lex(&self) -> Vec<Tid> {
        let mut v = self.keys();
        v.sort_by_key(|&t| self.lex(t));
        v
    }
}

pub fn prefix(a: &[Tid], b: &[Tid]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

#[derive(Default)]
struct Edit {
    label: String,
    kind: &'static str,
    drop: Vec<E4>,
    nsd: Vec<(Tid, i64)>,
    extra: Vec<E4>,
    /// an extra or a removed node (Xbox 360): replayed on this copy; the removed node is left out of the comparison
    copy: Option<(std::sync::Arc<Graph>, Option<Tid>)>,
}

/// The Xbox 360 perturbations, single edits only:
///   dep:X>Y     one more memory edge (latency 0) between two memory operations X before Y (loads, stores, calls)
///   barrier@X   `_ReadWriteBarrier()` after X's statement: the pseudo-op op2f5 (unit 0, no code), with memory edges from
///               every memory operation up to X and to every one after it
///   slot@X[>Y]  a pseudo-op (unit 0, no code) after X with no predecessor (and Y waiting for it): it cannot issue in the
///               region's first cycle (unit 0 has no capacity there) and takes the first free slot after it, so a later
///               node of another unit goes a cycle later; Y gives it the height of Y's path
///   noslot:X    the code-less node X (an OPUSERLABEL: an unused C label) removed: the label deleted
fn xenon_edits(g: &Graph, b: &Sched, nodes: &[Tid], istore: &dyn Fn(Tid) -> bool) -> Vec<Edit> {
    let lex = |t: Tid| g.nodes.get(&t).map_or(0, |n| n.lex);
    let memop = |t: Tid| g.edges.iter().any(|e| (e.0 == t || e.1 == t) && e.3 & MEM != 0) || istore(t);
    let have: HashSet<(Tid, Tid)> = g.edges.iter().map(|e| (e.0, e.1)).collect();
    let mut out = vec![];
    let mem: Vec<Tid> = nodes.iter().copied().filter(|&t| memop(t)).collect();
    for (i, &x) in mem.iter().enumerate() {
        for &y in &mem[i + 1..] {
            if !have.contains(&(x, y)) {
                out.push(Edit { label: format!("dep:{}>{}", lex(x), lex(y)), kind: "dep", extra: vec![(x, y, 0, 0x80)], ..Default::default() });
            }
        }
    }
    let starts = std::iter::once(None).chain(nodes[..nodes.len().saturating_sub(1)].iter().map(|&x| Some(x)));
    for x in starts {
        let pos = x.map_or(0, lex);
        let name = x.map_or("start".to_string(), |_| pos.to_string());
        let r2 = std::sync::Arc::new(g.with_pseudo(pos));
        let copy = Some((r2, None));
        let bar: Vec<E4> = mem.iter().filter(|&&t| lex(t) <= pos).map(|&t| (t, PSEUDO, 0, 0x80))
            .chain(mem.iter().filter(|&&t| lex(t) > pos).map(|&t| (PSEUDO, t, 0, 0x80))).collect();
        let alone = vec![(PSEUDO, 0, 0, 0x80000)];
        out.push(Edit { label: format!("barrier@{}", name), kind: "barrier", extra: if bar.is_empty() { alone.clone() } else { bar }, copy: copy.clone(), ..Default::default() });
        out.push(Edit { label: format!("slot@{}", name), kind: "slot", extra: alone, copy: copy.clone(), ..Default::default() });
        for &y in nodes.iter().filter(|&&y| lex(y) > pos) {
            out.push(Edit { label: format!("slot@{}>{}", name, lex(y)), kind: "slot", extra: vec![(PSEUDO, y, 0, 0x80000)], copy: copy.clone(), ..Default::default() });
        }
    }
    for &x in nodes {
        if b.codeless.get(&g.nodes[&x].op).is_some_and(|n| n == "OPUSERLABEL") {
            out.push(Edit { label: format!("noslot:{}", lex(x)), kind: "noslot",
                            drop: g.edges.iter().copied().filter(|e| e.0 == x || e.1 == x).collect(),
                            copy: Some((std::sync::Arc::new(g.without(x)), Some(x))), ..Default::default() });
        }
    }
    out
}

static LOCAL_STORE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^_?(?:mov|fstp?)\s+(?:s\d+|_\w+)[:+ ]").expect("a constant pattern"));

/// Under the answers: a WANTED unalias:X whose X is a store to a local, or a load such a store pins.
fn local_store_note(reg: &Reg, lexes: &[i64], out: &mut String) {
    let bylex: HashMap<i64, Tid> = reg.keys().into_iter().map(|t| (reg.lex(t), t)).collect();
    let store = |t: Tid| reg.txt().get(&t).is_some_and(|x| !x.is_empty() && LOCAL_STORE.is_match(&short(x)));
    let mut loc: Vec<i64> = vec![];
    for x in lexes {
        let Some(&t) = bylex.get(x) else { continue };
        let us: Vec<Tid> = if store(t) {
            vec![t]
        } else {
            reg.edges().iter().filter(|e| e.1 == t && e.3 & MEM != 0 && reg.has(e.0) && store(e.0)).map(|e| e.0).collect()
        };
        for u in us {
            if !loc.contains(&reg.lex(u)) {
                loc.push(reg.lex(u));
            }
        }
    }
    if !loc.is_empty() {
        let l: Vec<String> = loc.iter().map(i64::to_string).collect();
        let _ = writeln!(out, "   node {} is a store to a local with memory edges to loads through pointers because the local's scope holds an address-taken variable that escaped (points-at sets count scopes, not variables: sched.md). If the local's address is the next call's argument, the original most likely called an inline wrapper that takes the value by value: `f(K)` with `inline void f(T v) {{ real_f(&v); }}` (the store then belongs to the wrapper's scope; M&B 0x49bbb0). A `const T&` parameter or a block in the caller does not do it.", l.join(", "));
    }
}

/// The perturbation search of one region.
pub fn analyse(b: &Sched, reg: &Reg, want: &[Tid], o: WantOpts, out: &mut String) -> Result<()> {
    let l = |t: Tid| reg.lex(t);
    let lj = |v: &[Tid]| v.iter().map(|&t| l(t).to_string()).collect::<Vec<_>>().join(" ");
    let none = HashMap::new();
    let Replay { order: base, prio } = reg.replay(reg.edges(), &none)?;
    let _ = writeln!(out, "   traced order : {}", lj(reg.order()));
    let _ = writeln!(out, "   replayed     : {}{}", lj(&base), if base == reg.order() {
        "  (= traced)"
    } else {
        "  (model differs from the trace: its answers are not reliable)"
    });
    let _ = writeln!(out, "   wanted       : {}", lj(want));
    let p0 = prefix(&base, want);
    if base == want {
        out.push_str("   the replay already gives the wanted order\n");
        return Ok(());
    }
    if p0 >= base.len() || p0 >= want.len() {
        let _ = writeln!(out, "   the replay stops after {} of {} nodes", base.len(), want.len());
        return Ok(());
    }
    let (x, y) = (base[p0], want[p0]);
    let pr = |t: Tid| prio.get(&t).copied().unwrap_or(0);
    let _ = writeln!(out, "   first difference at position {}: the scheduler issues {} (prio {:x}), the original {} (prio {:x})",
                     p0, reg.name(x), pr(x), reg.name(y), pr(y));
    if pr(x) == pr(y) {
        out.push_str("   equal priority: the lexical (pre-schedule) order decides. Besides the perturbations below, the fix is\n   that order itself: statement order, or for register-allocator reloads / spill stores (operands like\n   `t883` with no source name) the order the allocator inserts them (regalloc.md 3.6.9, rasim --predict)\n");
    }
    let nodes = reg.by_lex();
    let istore = |t: Tid| reg.fl(t) >> 3 & 1 != 0 && reg.txt().get(&t).is_some_and(|x| x.split("<-").next().unwrap_or("").contains('['));
    let es = reg.edges();
    let mut edits: Vec<Edit> = vec![];
    for &t in &nodes {
        let mem: Vec<E4> = es.iter().copied().filter(|e| (e.0 == t || e.1 == t) && e.3 & MEM != 0).collect();
        if !mem.is_empty() {
            edits.push(Edit { label: format!("unalias:{}", l(t)), kind: "unalias", drop: mem, ..Default::default() });
        }
        if istore(t) {
            // a store through a pointer: pinned against the others
            let have: HashSet<(Tid, Tid)> = es.iter().map(|e| (e.0, e.1)).collect();
            let add: Vec<E4> = nodes.iter().copied().filter(|&o| o != t && istore(o))
                .map(|o| if l(o) < l(t) { (o, t, 0, 0x80) } else { (t, o, 0, 0x80) })
                .filter(|e| !have.contains(&(e.0, e.1))).collect();
            if !add.is_empty() {
                edits.push(Edit { label: format!("alias:{}", l(t)), kind: "alias", extra: add, ..Default::default() });
            }
        }
        edits.push(Edit { label: format!("ns:{}+1", l(t)), kind: "ns+1", nsd: vec![(t, 1)], ..Default::default() });
        edits.push(Edit { label: format!("ns:{}-1", l(t)), kind: "ns-1", nsd: vec![(t, -1)], ..Default::default() });
    }
    let nsingles = edits.len();
    for e in es.iter().filter(|e| reg.has(e.0) && reg.has(e.1)) {
        let kind = if e.3 & MEM != 0 { "cut-memory" } else if e.3 & 1 != 0 { "cut-true" } else if e.3 & 2 != 0 { "cut-anti" } else { "cut-output" };
        edits.push(Edit { label: format!("cut:{}>{}({})", l(e.0), l(e.1), etype(e.3)), kind, drop: vec![*e], ..Default::default() });
        if e.3 & 0x20 != 0 && e.2 > 0 && !reg.x64() {
            // a store -> reload edge with latency 0 (a variable also referenced through its address)
            edits.push(Edit { label: format!("lat0:{}>{}", l(e.0), l(e.1)), kind: "lat0", drop: vec![*e], extra: vec![(e.0, e.1, 0, e.3)], ..Default::default() });
        }
    }
    if let Reg::X86(g, _) = reg {
        if g.model == crate::build::Model::Xenon {
            edits.extend(xenon_edits(g, b, &nodes, &istore));
        }
    }
    let mut combos: Vec<Vec<usize>> = (0..edits.len()).map(|k| vec![k]).collect();
    if o.depth >= 2 {
        let after = |s: &str| s.split_once(':').map_or(String::new(), |x| x.1.to_string());
        for a in 0..nsingles {
            for c in a + 1..nsingles {
                let (x, y) = (&edits[a], &edits[c]);
                let pair = [x.kind, y.kind];
                let alias_unalias = pair.contains(&"alias") && pair.contains(&"unalias");
                if !alias_unalias || after(&x.label) != after(&y.label) {
                    combos.push(vec![a, c]);
                }
            }
        }
    }
    // (ok, prefix, edits, order)
    let replays: Vec<Result<(bool, usize, Vec<Tid>)>> = combos
        .par_iter()
        .map(|c| {
            let mut drop: HashSet<E4> = HashSet::new();
            let mut nsd: HashMap<Tid, i64> = HashMap::new();
            let mut extra: Vec<E4> = vec![];
            for &k in c {
                let x = &edits[k];
                drop.extend(x.drop.iter().copied());
                extra.extend(x.extra.iter().copied());
                for &(t, v) in &x.nsd {
                    *nsd.entry(t).or_insert(0) += v;
                }
            }
            let mut new: Vec<E4> = reg.edges().iter().copied().filter(|e| !drop.contains(e)).collect();
            new.extend(extra);
            let copy = c.iter().find_map(|&k| edits[k].copy.as_ref());
            let (order, gone) = match copy {
                Some((g, gone)) => {
                    let got = g.replay(&new, &nsd)?.order;
                    (got.into_iter().filter(|&t| t != PSEUDO).collect::<Vec<_>>(), *gone)
                }
                None => (reg.replay(&new, &nsd)?.order, None),
            };
            let w: Vec<Tid> = want.iter().copied().filter(|&t| Some(t) != gone).collect();
            Ok((order == w, prefix(&order, &w), order))
        })
        .collect();
    let mut res: Vec<(bool, usize, usize, Vec<String>, Vec<&'static str>, Vec<Tid>)> = vec![];
    for (c, r) in combos.iter().zip(replays) {
        let (ok, pf, order) = r?;
        res.push((ok, pf, c.len(), c.iter().map(|&k| edits[k].label.clone()).collect(), c.iter().map(|&k| edits[k].kind).collect(), order));
    }
    if let Reg::X64(g, tables) = reg {
        if base != want && p0 < base.len() {
            for (label, order) in g.moves(tables)? {
                res.push((order == want, prefix(&order, want), 1, vec![label], vec!["move"], order));
            }
        }
    }
    res.sort_by_key(|r| (!r.0, std::cmp::Reverse(r.1), r.2));
    let nfull = res.iter().filter(|r| r.0).count();
    let _ = writeln!(out, "   {} of {} perturbations give the wanted order; best partial: {} of {} positions (traced DAG: {})",
                     nfull, res.len(), res.iter().map(|r| r.1).max().unwrap_or(0), want.len(), p0);
    if nfull == 0 {
        out.push_str("   (no DAG change of this size explains it: the pre-schedule order itself may differ, i.e. an operand sort\n    (symkeys.py sites, sulever.py) or the front end's statement order; compare c2trace.py il --at @Schedule@8)\n");
    }
    let mut shown = 0;
    for r in &res {
        if shown >= o.top || (!r.0 && r.1 <= p0) {
            break;
        }
        shown += 1;
        let tag = if r.0 { "WANTED".to_string() } else { format!("{:2}/{:<3}", r.1, want.len()) };
        let tail = if r.0 { String::new() } else { format!("-> {}", lj(&r.5)) };
        let _ = writeln!(out, "   {} {:<40} {}", tag, r.3.join(" + "), tail);
    }
    let mut kinds: Vec<&str> = vec![];
    for r in res.iter().take(shown) {
        for k in &r.4 {
            if !kinds.contains(k) {
                kinds.push(k);
            }
        }
    }
    if !kinds.is_empty() {
        out.push_str("   meaning:\n");
        for k in &kinds {
            let _ = writeln!(out, "     {:<11} {}", k, meaning(k, reg.x64()));
        }
    }
    if o.edges {
        out.push_str("   edges (from > to: type, latency):\n");
        for e in reg.edges().iter().filter(|e| reg.has(e.0)) {
            let to = if reg.has(e.1) { reg.name(e.1) } else { "exit".to_string() };
            let _ = writeln!(out, "     {} > {}: {}, {}", reg.name(e.0), to, etype(e.3), e.2);
        }
    }
    let lexes: Vec<i64> = res.iter().take(shown).filter(|r| r.0).flat_map(|r| r.3.iter())
        .filter_map(|x| x.strip_prefix("unalias:")?.parse().ok()).collect();
    local_store_note(reg, &lexes, out);
    Ok(())
}

/// Our DAG against the original's order (--dagdiff). The original issues `want`; every edge of ours from X to Y where
/// the original issues Y before X is an edge the original's DAG does not have, so these are exactly the edges that block
/// its order: a memory edge is an alias the original's source did not have, a register edge (anti / output) a register
/// reuse, i.e. allocation, a true edge a different value. A breakable true edge (rule 8) does not hold its consumer back
/// and is marked. Then the replay with the blocking edges cut. -> the blocking edges
pub fn dagdiff(reg: &Reg, want: &[Tid], at: Option<(&str, usize)>, out: &mut String) -> Result<Vec<E4>> {
    let l = |t: Tid| reg.lex(t);
    let lj = |v: &[Tid]| v.iter().map(|&t| l(t).to_string()).collect::<Vec<_>>().join(" ");
    let pos: HashMap<Tid, usize> = want.iter().enumerate().map(|(k, &t)| (t, k)).collect();
    let at_of = |t: Tid| pos.get(&t).copied().unwrap_or(1 << 30);
    let edges: Vec<E4> = reg.edges().iter().copied().filter(|e| reg.has(e.0) && reg.has(e.1)).collect();
    let back: Vec<E4> = edges.iter().copied().filter(|e| at_of(e.1) < at_of(e.0)).collect();
    let mut block: Vec<E4> = back.iter().copied().filter(|e| !reg.breakable(e)).collect();
    block.sort_by_key(|e| (e.3 & MEM == 0, l(e.0), l(e.1)));
    let brk: Vec<E4> = back.iter().copied().filter(|e| reg.breakable(e)).collect();
    let _ = writeln!(out, "   traced order : {}", lj(reg.order()));
    let _ = writeln!(out, "   wanted       : {}", lj(want));
    let mem_note = if block.is_empty() { String::new() } else { format!(" (memory: {})", block.iter().filter(|e| e.3 & MEM != 0).count()) };
    let brk_note = if brk.is_empty() {
        String::new()
    } else {
        format!("; {} more point backwards but are breakable (rule 8: they do not hold the consumer)", brk.len())
    };
    let _ = writeln!(out, "   DAG diff: {} edges of ours, {} consistent with the original's order, {} block it{}{}", edges.len(),
                     edges.len() - back.len(), block.len(), mem_note, brk_note);
    for (tag, es) in [("BLOCKS ", &block), ("breaks ", &brk)] {
        for e in es {
            let _ = writeln!(out, "     {} cut:{}>{}  {:<11} lat {}   {}  ->  {}", tag, l(e.0), l(e.1), etype(e.3), e.2,
                             short(reg.text(e.0)), short(reg.text(e.1)));
        }
    }
    let mem: Vec<&E4> = edges.iter().filter(|e| e.3 & MEM != 0 && !back.contains(e)).collect();
    if !mem.is_empty() {
        let row: Vec<String> = mem.iter().take(16).map(|e| format!("{}>{}({})", l(e.0), l(e.1), etype(e.3))).collect();
        let _ = writeln!(out, "   memory edges the original's order keeps ({}): {}{}", mem.len(), row.join(" "), if mem.len() > 16 { " .." } else { "" });
    }
    let none = HashMap::new();
    if block.is_empty() {
        let o = reg.replay(&edges, &none)?.order;
        let p = prefix(&o, want);
        let why = if p >= want.len() || p >= o.len() {
            String::new()
        } else {
            format!(" (replay first differs at position {}: {}, the original {})", p, reg.name(o[p]), reg.name(want[p]))
        };
        let _ = writeln!(out, "   no edge of ours blocks the original's order: the difference is priority or the lexical order{}", why);
        if let Some((name, region)) = at.filter(|_| p < want.len()) {
            // want is a topological order of our DAG (no edge points backwards), so an order chain holds every pair
            out.push_str("   priority only: no DAG change is needed; force it with\n");
            let _ = writeln!(out, "     order {} {} {}", name, region, want.iter().map(|&t| l(t).to_string()).collect::<Vec<_>>().join(" < "));
            out.push_str("     (c2force --minimize shortens it)\n");
        }
        return Ok(block);
    }
    if reg.replay(reg.edges(), &none)?.order != reg.order() {
        out.push_str("   (the replay of our DAG differs from the trace: the verdict below is the model's)\n");
    }
    let rest: Vec<E4> = reg.edges().iter().copied().filter(|e| !block.contains(e)).collect();
    let o = reg.replay(&rest, &none)?.order;
    if o == want {
        let _ = writeln!(out, "   cutting the {} blocking edge(s) gives the original's order: they are the whole difference", block.len());
    } else {
        let p = prefix(&o, want);
        let n = |v: &[Tid]| v.get(p).map_or("-".to_string(), |&t| reg.name(t));
        let _ = writeln!(out, "   cutting them: {} of {} positions in the original's order; then {} where the original has {} (priority)",
                         p, want.len(), n(&o), n(want));
    }
    Ok(block)
}

/// The x86 DAG's holding edges, for c2force's order derive.
pub fn holds_of(reg: &Reg) -> Vec<(Tid, Tid)> {
    match reg {
        Reg::X86(g, _) => {
            let mut v: Vec<(Tid, Tid)> = g.holds().into_iter().collect();
            v.sort();
            v
        }
        Reg::X64(..) => vec![],
    }
}

