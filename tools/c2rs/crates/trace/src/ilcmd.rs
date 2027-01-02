//! `c2trace.py il` on a kept trace log: one function's IL at each traced pass, what the passes changed, and the hooks
//! such a trace needs. Usage: cmd.rs.

use crate::events::{dumps, DumpText, LogError};
use crate::il::{Arch, Block, Instr, Line, Stream};
use crate::symtab;
use c2core::Build;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write;

/// The passes `il` dumps when none are named, 14.00's spelling.
const DEFAULT_14: &str = "@dop2_PreLowerGlobalOpts@4 @dop2_Codegen@4 @dop2_PostLowerPreRegAllocGlobalOpts@4 @FgEarlyTailDup@4 \
@Globregs@4 @Color@4 @dop2_CodegenUpdate@4 @dop2_PostCodegenFlowOpts@4 @dop2_CodegenFinish@4 @LateGlobalOptimize@16 \
@dop2_FinalFlowOpts@4 @FgCodeMotion@4 @FgCoalesceLabels@4 @dop2_PreEncode@4 @MscClean@4 @MdmSuperHack@4 \
@dop2_EncodeAndRelated@4 @EncEmitFunc@4";
/// The current function's name and its IL (`%+`: the extended dump), 14.00.
const SPEC_14: &str = "=g10d123ac>0>0>4$,g10d123ac>0>8>0>0x1c%+";
/// Words of the FUNC and attribute records `--funcraw` reads.
const FUNC_WORDS: u32 = 0x30;

/// Where `--funcraw` reads a build's FUNC record and globals (the table's hooks "il_func"; hex).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuncAt {
    pub curfunc: String,
    pub flags: String,
    pub ebp: String,
    pub ebx: String,
}

/// What a trace for `il` hooks: a pass's hook text is its name and one of the specs.
#[derive(Clone, Debug, Serialize)]
pub struct IlHooks {
    pub default: Vec<String>,
    /// The dump the tools that read IL lines ask for (x64: the plain one).
    pub spec: String,
    /// The dump `il` prints.
    pub cli_spec: String,
    /// The specs `--funcraw` puts between the name and the dump (None: not known for this build).
    pub func_specs: Option<Vec<String>>,
}

fn func_at(b: &Build) -> Result<Option<FuncAt>, String> {
    match b.get("hooks").and_then(|h| h.get("il_func")) {
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| format!("c2 {}: hooks.il_func: {}", b.name, e)),
        None if b.table.is_none() => Ok(Some(FuncAt { curfunc: "10d123ac".into(), flags: "ac".into(), ebp: "10d0fa08".into(), ebx: "10d0fa00".into() })),
        None => Ok(None),
    }
}

impl IlHooks {
    pub fn of(b: &Build) -> Result<IlHooks, String> {
        let hooks = b.get("hooks");
        let text = |k: &str| hooks.and_then(|h| h.get(k)).and_then(|v| v.as_str()).map(String::from);
        let missing = |k: &str| format!("c2 {}: no '{}' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name, k);
        let (default, spec) = if b.table.is_none() {
            (DEFAULT_14.split_whitespace().map(String::from).collect(), SPEC_14.to_string())
        } else {
            let d = hooks.and_then(|h| h.get("il_default")).ok_or_else(|| missing("il_default"))?;
            let d = serde_json::from_value(d.clone()).map_err(|e| format!("c2 {}: hooks.il_default: {}", b.name, e))?;
            (d, text("il_spec").ok_or_else(|| missing("il_spec"))?)
        };
        let func_specs = func_at(b)?.map(|t| {
            let f = format!("g{}>0", t.curfunc);
            let a = format!("{}>0>0x88", f);
            vec![f.clone(), format!("{}>0x{}", f, t.flags), format!("{}#0x{:x}", f, FUNC_WORDS), a.clone(), format!("{}>0xb3", a),
                 format!("{}#0x{:x}", a, FUNC_WORDS), format!("g{}>0", t.ebp), format!("g{}>0", t.ebx)]
        });
        Ok(IlHooks { cli_spec: text("il_xspec").unwrap_or_else(|| spec.clone()), default, spec, func_specs })
    }
}

/// What `il` was asked for.
#[derive(Default)]
pub struct IlOptions {
    pub func: String,
    /// The traced passes, by hook number.
    pub names: Vec<String>,
    pub grep: Option<Regex>,
    pub count: Option<Regex>,
    pub diff: bool,
    /// The conditional branches of the first pass that are folded in a later one.
    pub folded: bool,
    pub addr: bool,
    pub leaf_kinds: bool,
    pub symtab: bool,
    pub sym_words: bool,
    pub func_raw: bool,
}

/// `--funcraw`'s line: the FUNC record and c2's register globals when the pass is entered.
fn func_line(values: &str, flags_at: u32) -> String {
    let v = crate::split(values);
    let [_, func, flags, words, attrs, attr, attr_words, ebp, ebx, ..] = &v[..] else { return "F ?".to_string() };
    let hex = |x: &str| u32::from_str_radix(x, 16).ok();
    let list = |x: &str| -> Vec<String> { x.trim_matches(['[', ']']).split_whitespace().map(String::from).collect() };
    let bit = |x: Option<u32>, m: u32| x.map_or("?".to_string(), |x| ((x & m != 0) as u8).to_string());
    let w = list(words);
    let (fl, fl2) = (hex(flags), w.get(flags_at as usize / 4 + 1).and_then(|x| hex(x)));
    let of_attr = |s: String| if hex(attrs).unwrap_or(0) == 0 { "-".to_string() } else { s };
    format!("F {} fl={} fpo={} al={} fl2={} da={} a48={} attr={} a8={} a2={} ebp={} ebx={} w={} aw={}", func, flags, bit(fl, 0x40),
            bit(fl, 0x2000_0000), fl2.map_or("?".to_string(), |x| format!("{:x}", x)), bit(fl2, 0x100),
            w.get(0x12).map_or("?", |s| s.as_str()), of_attr(attr.clone()), of_attr(bit(hex(attr), 0x80000)),
            of_attr(bit(hex(attr), 0x200000)), ebp, ebx, w.join(","), of_attr(list(attr_words).join(",")))
}

/// A line as `il` prints it, and whether --grep looks at it.
struct Shown {
    text: String,
    searched: bool,
    instr: bool,
}

/// One pass's dump, ready to print.
struct Pass<'a> {
    name: &'a str,
    func: &'a str,
    stream: Stream,
    /// Printed after the instruction of that number.
    kinds: Vec<Option<String>>,
    /// Printed after the dump.
    tail: Vec<String>,
}

impl Pass<'_> {
    fn lines(&self) -> impl Iterator<Item = Shown> + '_ {
        let mut k = 0;
        let kinds = &self.kinds;
        self.stream.0.iter().flat_map(move |l| {
            let instr = matches!(l, Line::Instr(_));
            let searched = match l {
                Line::Instr(_) | Line::Unwind(_) | Line::Case(_) | Line::Marker(_) | Line::Alias(_) => true,
                Line::Block(_) | Line::Label(_) | Line::Kind { .. } | Line::Raw(_) | Line::SymWords(_) | Line::Number { .. }
                | Line::SwitchWords { .. } => false,
            };
            let kind = if instr { kinds.get(k).cloned().flatten() } else { None };
            k += instr as usize;
            std::iter::once(Shown { text: format!("{:#}", l), searched, instr })
                .chain(kind.map(|text| Shown { text, searched: false, instr: false }))
        }).chain(self.tail.iter().map(|t| Shown { text: t.clone(), searched: false, instr: false }))
    }

    /// What `--diff` compares: the lines without what always differs between two passes (addresses, line, length).
    fn diff_keys(&self, addr: bool) -> Vec<String> {
        fn key(l: &Line, addr: bool) -> Option<String> {
            match l {
                Line::Block(_) => None,
                Line::Unwind(u) => key(u, addr).map(|k| format!("A {}", k)),
                Line::Instr(i) if !addr && i.notes.is_empty() => Some(format!("I {} | {}", i.op, i.operands())),
                Line::Instr(i) if !addr => Some(format!("I {} | {} ; {:#}", i.op, i.operands(), i.notes)),
                _ => Some(format!("{:#}", l)),
            }
        }
        self.stream.0.iter().filter_map(|l| key(l, addr)).chain(self.tail.iter().cloned()).collect()
    }
}

/// `il`'s report on `log`; `raw`: the second compile's log (--leafkind, --symtab).
pub fn report(log: &str, raw: Option<&str>, o: &IlOptions, b: &Build) -> Result<String, String> {
    let arch = Arch::of(b);
    let say = |e: LogError| e.to_string();
    let found = dumps(log, &o.func).map_err(say)?;
    let hook = |d: &DumpText| o.names.get(d.hook).map(|s| s.as_str()).ok_or_else(|| format!("line {} of the trace log: hook {} was not asked for", d.first_line - 1, d.hook));
    let flags_at = match func_at(b)? {
        Some(t) => u32::from_str_radix(&t.flags, 16).map_err(|e| format!("c2 {}: hooks.il_func.flags: {}", b.name, e))?,
        None if o.func_raw => return Err(format!("c2 {}: no 'il_func' hooks in the build table: --funcraw is not ported", b.name)),
        None => 0,
    };
    let mut passes: Vec<Pass> = found.iter().map(|d| Ok(Pass {
        name: hook(d)?, func: d.func, stream: d.parse(arch).map_err(say)?, kinds: vec![],
        tail: if o.func_raw { vec![func_line(d.values, flags_at)] } else { vec![] },
    })).collect::<Result<_, String>>()?;
    if let Some(raw) = raw {
        let second = dumps(raw, &o.func).map_err(say)?;
        if second.len() != passes.len() {
            return Err(format!("--{}: the two compiles saw {} and {} dumps", if o.symtab { "symtab" } else { "leafkind" }, passes.len(), second.len()));
        }
        let streams: Vec<Stream> = second.iter().map(|d| d.parse(arch)).collect::<Result<_, _>>().map_err(say)?;
        if o.leaf_kinds {
            for (p, r) in passes.iter_mut().zip(&streams) {
                p.kinds = symtab::leaf_kinds(&p.stream, r);
            }
        }
        if o.symtab {
            let mut by_func: HashMap<&str, Vec<usize>> = HashMap::new();
            for (k, d) in second.iter().enumerate() {
                by_func.entry(d.func).or_default().push(k);
            }
            let mut streams: Vec<Option<Stream>> = streams.into_iter().map(Some).collect();
            for at in by_func.values() {
                let own: Vec<Stream> = at.iter().filter_map(|k| streams[*k].take()).collect();
                for (k, lines) in at.iter().zip(symtab::symtab(&own, o.sym_words)) {
                    passes[*k].tail.extend(lines);
                }
            }
        }
    }
    if passes.is_empty() {
        return Err(format!("function {:?} not seen at any of the passes", o.func));
    }
    if o.diff {
        return Ok(diff(&passes, &o.names, o.addr));
    }
    if o.folded {
        return folded(&passes, &o.names);
    }
    let mut out = String::new();
    for p in &passes {
        if let Some(rx) = &o.count {
            let n = p.stream.instrs().filter(|i| rx.is_match(&i.to_string())).count();
            let _ = writeln!(out, "{:<44} {:4}  (of {} instrs)  {}", p.name, n, p.stream.instrs().count(), p.func);
            continue;
        }
        let _ = writeln!(out, "== {}  {}", p.name, p.func);
        for l in p.lines().filter(|l| o.grep.as_ref().is_none_or(|rx| (l.searched || l.instr) && rx.is_match(&l.text))) {
            let _ = writeln!(out, "  {}", l.text);
        }
    }
    Ok(out)
}

/// Unified diffs between each two consecutive passes of `order`, per function, and per occurrence when a function is
/// compiled several times (inline expansions, EH funclets).
fn diff(passes: &[Pass], order: &[String], addr: bool) -> String {
    let mut funcs: Vec<&str> = vec![];
    for p in passes {
        if !funcs.contains(&p.func) {
            funcs.push(p.func);
        }
    }
    let mut out = String::new();
    for f in funcs {
        let of = |name: &str| -> Vec<Vec<String>> { passes.iter().filter(|p| p.func == f && p.name == name).map(|p| p.diff_keys(addr)).collect() };
        for w in order.windows(2) {
            let (a, b) = (&w[0], &w[1]);
            let (x, y) = (of(a), of(b));
            if x.is_empty() || y.is_empty() {
                let gone: Vec<&str> = [(a, &x), (b, &y)].iter().filter(|p| p.1.is_empty()).map(|p| p.0.as_str()).collect();
                let _ = writeln!(out, "#### {}: {} -> {}: not seen at {}", f, a, b, gone.join(" and "));
                continue;
            }
            let last = x.len() - 1;
            let pairs: Vec<(&[String], &[String], String)> = if x.len() != y.len() {
                let _ = writeln!(out, "#### {}: compiled {} times at {}, {} times at {}; comparing the last of each", f, x.len(), a, y.len(), b);
                vec![(&x[last], &y[y.len() - 1], String::new())]
            } else {
                x.iter().zip(&y).enumerate().map(|(k, (p, q))| (&p[..], &q[..], if last > 0 { format!(" (#{})", k + 1) } else { String::new() })).collect()
            };
            for (p, q, tag) in pairs {
                let d = unified(p, q);
                let what = if d.is_empty() { "identical".to_string() } else { format!("{} -> {} lines", p.len(), q.len()) };
                let _ = writeln!(out, "#### {}{}: {} -> {}: {}", f, tag, a, b, what);
                out += &d;
            }
        }
    }
    out
}

/// A block by its first instruction, and the first function it calls when that is not it.
fn block_text(b: Option<&Block>) -> String {
    let Some(b) = b else { return "the end of the function".to_string() };
    let show = |i: &Instr| format!("line {}: {} {}", i.line, i.op, [i.operands().trim(), &format!("{:#}", i.notes)].join(" ; ").trim_end_matches([' ', ';']));
    let Some(first) = b.instrs().next() else { return "a block without instructions".to_string() };
    match b.instrs().find(|i| i.op.to_string() == "OPCALL").filter(|c| c.tuple != first.tuple) {
        Some(c) => format!("{} .. {}", show(first), show(c)),
        None => show(first),
    }
}

/// `--folded`: each conditional branch of a function's first dump that a later dump no longer has as one, and the path
/// that went with it. Tuples keep their address up to Lower, which replaces every OPBRANCH: the dumps are read up to the
/// first one of the last pass named, the entry of code generation.
fn folded(passes: &[Pass], names: &[String]) -> Result<String, String> {
    let branch = |i: &Instr| i.op.to_string() == "OPBRANCH";
    let mut funcs: Vec<&str> = vec![];
    for p in passes {
        if !funcs.contains(&p.func) {
            funcs.push(p.func);
        }
    }
    let mut out = String::new();
    for f in funcs {
        let all: Vec<&Pass> = passes.iter().filter(|p| p.func == f).collect();
        let first = all[0];
        let Some(end_at) = names.last().and_then(|n| all.iter().position(|p| p.name == n)).filter(|k| *k > 0) else {
            return Err(format!("--folded: {} was not seen at {} after {}: nothing to compare with", f, names.last().map_or("?", |n| n), first.name));
        };
        let later = &all[1..=end_at];
        let at: Vec<HashMap<u32, &Instr>> = later.iter().map(|p| p.stream.instrs().map(|i| (i.tuple.0, i)).collect()).collect();
        let blocks = first.stream.blocks();
        let to = |t: u32| blocks.iter().position(|b| b.labels().any(|l| l.tuple.0 == t));
        // through blocks that are only a jump, to where they lead
        let end = |mut b: Option<usize>| {
            for _ in 0..blocks.len() {
                let Some(x) = b.and_then(|k| blocks.get(k)) else { break };
                let mut is = x.instrs();
                match (is.next(), is.next()) {
                    (Some(g), None) if g.op.to_string() == "OPGOTO" => match g.target().and_then(|t| to(t.0)) {
                        Some(n) => b = Some(n),
                        None => break,
                    },
                    (None, _) => b = b.map(|k| k + 1),
                    _ => break,
                }
            }
            block_text(b.and_then(|k| blocks.get(k)))
        };
        let (mut total, mut rows) = (0, vec![]);
        for (k, b) in blocks.iter().enumerate() {
            for i in b.instrs().filter(|i| branch(i)) {
                total += 1;
                let Some(n) = at.iter().position(|d| !d.get(&i.tuple.0).is_some_and(|x| branch(x))) else { continue };
                let (target, next) = (end(i.target().and_then(|t| to(t.0))), end(Some(k + 1)));
                let (what, gone) = if at[n].contains_key(&i.tuple.0) {
                    ("always taken", format!("gone: the fall-through path to   {}", next))
                } else if b.instrs().any(|x| x.tuple != i.tuple && at[n].contains_key(&x.tuple.0)) {
                    ("never taken, or both ways lead to one place", format!("gone: the jump to   {}", target))
                } else {
                    ("its whole block is gone", format!("it went to   {}\n      or on to   {}", target, next))
                };
                let test = b.instrs().take_while(|x| x.tuple != i.tuple).last().map_or(String::new(), |x| format!("{} {}, ", x.op, x.operands().trim()));
                rows.push(format!("  line {}: {}{:#}\n      {} (seen at dump {} of {}); {}", i.line, test, i.notes, what, n + 2, later.len() + 1, gone));
            }
        }
        let _ = writeln!(out, "== {}: {} of {} conditional branches at the first {} are folded before {}", f, rows.len(), total, first.name, all[end_at].name);
        for r in rows {
            let _ = writeln!(out, "{}", r);
        }
    }
    Ok(out)
}

/// A unified diff with one line of context, without the file header; "" when equal.
fn unified(a: &[String], b: &[String]) -> String {
    use metrics::Tag;
    const CONTEXT: usize = 1;
    let (ia, ib) = metrics::intern(a, b);
    let ops = metrics::opcodes(&ia, &ib);
    let mut hunks: Vec<Vec<(Tag, usize, usize, usize, usize)>> = vec![];
    let mut open = false;
    for (k, (tag, i1, i2, j1, j2)) in ops.iter().cloned().enumerate() {
        if !matches!(tag, Tag::Equal) {
            if !open {
                hunks.push(vec![]);
                open = true;
            }
            if let Some(h) = hunks.last_mut() {
                h.push((tag, i1, i2, j1, j2));
            }
            continue;
        }
        let last = k + 1 == ops.len();
        if open && !last && i2 - i1 <= 2 * CONTEXT {
            if let Some(h) = hunks.last_mut() {
                h.push((tag, i1, i2, j1, j2));
            }
            continue;
        }
        if let Some(h) = hunks.last_mut().filter(|_| open) {
            let n = CONTEXT.min(i2 - i1);
            h.push((Tag::Equal, i1, i1 + n, j1, j1 + n));
            open = false;
        }
        if !last {
            let n = CONTEXT.min(i2 - i1);
            hunks.push(vec![(Tag::Equal, i2 - n, i2, j2 - n, j2)]);
            open = true;
        }
    }
    let range = |from: usize, to: usize| match to - from {
        1 => format!("{}", from + 1),
        0 => format!("{},0", from),
        n => format!("{},{}", from + 1, n),
    };
    let mut out = String::new();
    for h in hunks.iter().filter(|h| h.iter().any(|x| !matches!(x.0, Tag::Equal))) {
        let (f, l) = (&h[0], &h[h.len() - 1]);
        let _ = writeln!(out, "@@ -{} +{} @@", range(f.1, l.2), range(f.3, l.4));
        for (tag, i1, i2, j1, j2) in h {
            if matches!(tag, Tag::Equal) {
                a[*i1..*i2].iter().for_each(|x| out += &format!(" {}\n", x));
                continue;
            }
            a[*i1..*i2].iter().for_each(|x| out += &format!("-{}\n", x));
            b[*j1..*j2].iter().for_each(|x| out += &format!("+{}\n", x));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unified_diff() {
        let v = |s: &str| s.chars().map(|c| c.to_string()).collect::<Vec<_>>();
        assert_eq!(unified(&v("abcdefgh"), &v("abXdefgh")), "@@ -2,3 +2,3 @@\n b\n-c\n+X\n d\n");
        assert_eq!(unified(&v("abc"), &v("abc")), "");
        assert_eq!(unified(&v("abcde"), &v("bcdeZ")), "@@ -1,2 +1 @@\n-a\n b\n@@ -5 +4,2 @@\n e\n+Z\n");
    }
}
