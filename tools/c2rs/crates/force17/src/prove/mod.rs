//! `c2scope prove-layout` (tools/prove_layout.py): prove that a function of MSVC-2012-Decomp differs from the original only by
//! the block order a profile chose, or by other choices of c2's (usage.txt).
mod cli;
pub mod code;
pub mod host;
pub mod order;

pub use cli::{main, number, BUILD};

use crate::compile::Compiler;
use crate::events::Said;
use crate::line::Line;
use crate::names::{expand_sswaps, names};
use crate::numbers::{blocks, numbers, End, Target};
use crate::stop::{rx, stop, Result};
use crate::Status;
use code::{copies, end_of, inverse, jcc, lineups, lineups_by_jumps, pulled, Row, Starts};
use host::{Build, Code, Function, Host, Mark, Pairing, Verdict};
use order::{orders, Place, RoundRobin};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;
use toolchain::error::io;
use toolchain::paths::{join, read_text};

const UNREADABLE: &str = "a block order with a `~` needs markers.ORDER to allow one after each number";

/// A `forced` marker's other parts as c2force lines. `KIND ARGS` -> `KIND FUNC ARGS`, except `conv CALLEE ARGS`, which names
/// its callee, and `lines PATH`, a directives file in the project, its lines as they are (a marker too long to write inline).
pub fn given_lines(repo: &str, func: &str, extra: &[String]) -> Result<Vec<Line>> {
    let mut out = vec![];
    for x in extra {
        let (kind, args) = x.split_once(' ').unwrap_or((x, ""));
        match kind {
            "conv" => out.push(Line::read(x)),
            "lines" => {
                let p = join(repo, args.trim());
                out.extend(io(&p, read_text(&p))?.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(Line::read));
            }
            _ if args.is_empty() => out.push(Line::read(&format!("{kind} {func}"))),
            _ => out.push(Line::read(&format!("{kind} {func} {args}"))),
        }
    }
    Ok(out)
}

/// A c2force line as a marker writes it: without our function's name.
fn marker_text(l: &Line) -> String {
    let text = l.text.trim();
    if l.kind() == "conv" {
        return text.into();
    }
    let rest = text.split_once(char::is_whitespace).map_or("", |x| x.1.trim_start());
    let args = rest.split_once(char::is_whitespace).map_or("", |x| x.1.trim_start());
    format!("{} {args}", l.kind()).trim().into()
}

/// What a run says about one function, as --json has it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Record {
    pub va: String,
    pub file: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol: Option<String>,
    /// the verdict without the order (with --with's lines)
    #[serde(skip_serializing_if = "Option::is_none")]
    unforced: Option<Verdict>,
    /// addresses of the original's instructions our unforced code lacks
    #[serde(skip_serializing_if = "Option::is_none")]
    lacks: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocks: Option<usize>,
    /// each way the blocks line up: where the original has them
    #[serde(skip_serializing_if = "Option::is_none")]
    places: Option<Vec<Vec<Option<String>>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_order: Option<String>,
    /// the problems of the first forced build
    #[serde(skip_serializing_if = "Option::is_none")]
    first: Option<Vec<String>>,
    pub result: String,
    /// the c2force lines of the proof
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<String>,
    /// ... and as the marker has them
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compiles: Option<usize>,
}

impl Record {
    pub fn proven(&self) -> bool {
        self.result == "proven"
    }
}

/// One function of the project, and what builds and judges it.
pub struct Work<'a> {
    pub host: &'a mut Host,
    pub compiler: &'a Compiler<'a>,
    pub repo: &'a str,
    pub va: u32,
    pub path: &'a str,
    pub keep: String,
}

fn joined(l: &[Line]) -> String {
    l.iter().map(|x| x.text.as_str()).collect::<Vec<_>>().join("; ")
}

fn first(mut l: Vec<String>, n: usize) -> Vec<String> {
    l.truncate(n);
    l
}

impl Work<'_> {
    /// Build the file with these lines -> the log, and the object unless the project's own link made the code.
    fn compile(&mut self, lines: &[Line], tag: &str) -> Result<(String, Option<String>)> {
        let keep = join(&self.keep, tag);
        let s = self.host.source(self.path)?;
        if s.ltcg {
            return Ok((self.host.link(self.path, lines.iter().map(|l| l.text.as_str()).collect(), &keep)?, None));
        }
        let c = self.compiler.compile(&join(self.repo, self.path), &s.cl, &keep, lines)?;
        Ok((c.log, Some(c.obj)))
    }

    fn build(&mut self, lines: &[Line], tag: &str, b: Build) -> Result<(String, Option<Code>)> {
        let (log, obj) = self.compile(lines, tag)?;
        Ok((log, self.host.pick(self.va, b, obj.as_deref())?))
    }

    /// The forced build's problems against the original.
    fn problems(&mut self, lines: &[Line]) -> Result<Vec<String>> {
        match self.build(lines, "forced", Build::Forced)?.1 {
            Some(_) => self.host.exact(self.va, Build::Forced),
            None => Ok(vec!["the function is gone".into()]),
        }
    }

    /// --with's lines, and as a marker has them; `lines:PATH`: a directives file of the project, as a marker names one.
    fn withs(&self, func: &str, withs: &[String]) -> Result<(Vec<Line>, Vec<String>)> {
        let (mut lines, mut marks) = (vec![], vec![]);
        for x in withs {
            if let Some(p) = x.strip_prefix("lines:") {
                let m = format!("lines {p}");
                lines.extend(given_lines(self.repo, func, std::slice::from_ref(&m))?);
                marks.push(m);
            } else {
                let l = Line::from_force(x, func)?;
                marks.push(marker_text(&l));
                lines.push(l);
            }
        }
        Ok((lines, marks))
    }

    fn sswaps(&mut self, lines: Vec<Line>, func: &str) -> Result<Vec<Line>> {
        expand_sswaps(&lines, func, &mut |l| Ok(self.compile(l, "frame")?.0))
    }

    /// The original's instructions our code lacks, when only that keeps the two from pairing: each the original's side of the
    /// first problem the comparison meets, an instruction that neither jumps, calls nor returns and holds no address (c2 drops
    /// a second `xor eax, eax` in a block that the test which proved eax zero falls through to; with the original's order the
    /// block is not a fall-through and keeps it). At most `most`; None: the two still do not pair. With them the last pairing.
    fn missing(&mut self, b: Build, over: &[i64], most: usize) -> Result<Option<(Vec<i64>, Pairing)>> {
        let mut extra = vec![];
        loop {
            let p = self.host.pairing(self.va, b, over, &extra)?;
            let Some(bad) = p.problems.first() else { return Ok(Some((extra, p))) };
            let at = rx!(r"^\+[0-9a-f]+ / ([0-9a-f]+): ").captures(bad).and_then(|m| i64::from_str_radix(&m[1], 16).ok());
            let Some(at) = at.filter(|a| extra.len() < most && !extra.contains(a)) else { return Ok(None) };
            let plain = self.host.original(self.va, at)?.filter(|i| {
                !i.address && !["j", "call", "ret", "loop", "int"].iter().any(|x| i.mnemonic.starts_with(x))
            });
            if plain.is_none() {
                return Ok(None);
            }
            extra.push(at);
        }
    }

    /// Where the original has each of our blocks; starts: their offsets in our code. gone: blocks of one instruction the
    /// original may lack (c2 drops an `xor eax, eax` where eax is already 0, which depends on the block before it): they are
    /// passed over and have no place. lack: the reverse, at most this many one-instruction blocks our code lost whose
    /// instruction the original has: each such block gets the place of one of those instructions (one Place per assignment).
    fn places(&mut self, f: &Function, code: &Code, starts: &Starts, gone: &[usize], rows: &[Row], lack: usize) -> Result<Vec<Place>> {
        let over: Vec<i64> = gone.iter().filter_map(|&k| starts[k]).collect();
        let Some((extra, p)) = self.missing(Build::Pinned, &over, lack)? else { return Ok(vec![]) };
        let place = place_of(f, code, starts, rows, &p.pairs);
        if lack == 0 {
            return Ok(vec![place]);
        }
        // (an instruction lost from a longer block leaves the block a start of its own)
        let lost: Vec<usize> = (0..rows.len()).filter(|&k| starts[k].is_none() && rows[k].instrs == 1 && !gone.contains(&k)).collect();
        let mut out: Vec<Place> = vec![];
        for ks in permutations(&lost, lost.len().min(extra.len())) {
            let mut p = place.clone();
            for (k, y) in ks.into_iter().zip(&extra) {
                p.at[k] = Some(*y);
            }
            if !out.contains(&p) {
                out.push(p);
            }
        }
        Ok(out)
    }

    /// Every set of places for our blocks, from the code of our own order pinned.
    fn candidates(&mut self, f: &Function, func: &str, pre: &[Line], rows: &[Row], to: &BTreeMap<usize, i64>, exits: &[usize], lack: usize) -> Result<Vec<Place>> {
        // without a line c2 may still move or merge a block after it counted them. A block that ends in a call that does not
        // return (its jump to the end is c2's `int 3` at a section's end, else nothing) goes last: the project's pairing ends
        // a path at such a call only where the code ends or an `int 3` follows
        let last: Vec<usize> = if rows.last().is_some_and(|r| r.end != End::Falls) { exits.iter().copied().filter(|k| *k > 0).collect() } else { vec![] };
        let pin: Vec<usize> = (0..rows.len()).filter(|k| !last.contains(k)).chain(last.iter().copied()).collect();
        let text = pin.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
        let lines = [pre, &[Line::read(&format!("layout {func} {text}"))]].concat();
        let (log, Some(mine)) = self.build(&lines, "pinned", Build::Pinned)? else { return stop("the function is gone with our own order pinned") };
        let (seq, prow) = pulled(&log, &pin, rows);
        let pos: BTreeMap<usize, usize> = seq.iter().enumerate().map(|(i, b)| (*b, i)).collect();
        let (ins, in_code): (_, Vec<Row>) = (mine.rows(), seq.iter().map(|&b| prow[b]).collect());
        let mut ups = lineups(&ins, &in_code, lack);
        if ups.is_empty() {
            let place = |t: i64| usize::try_from(t).ok().and_then(|t| pos.get(&t)).map_or(t, |p| *p as i64);
            ups = lineups_by_jumps(&ins, &in_code, &to.iter().map(|(b, t)| (pos[b], place(*t))).collect());
        }
        let ups: Vec<Starts> = ups.into_iter().map(|s| (0..rows.len()).map(|b| s[pos[&b]]).collect()).collect();
        let ones: Vec<usize> = (1..rows.len()).filter(|&k| rows[k] == Row { instrs: 1, end: End::Falls }).collect();
        let (mut out, mut more): (Vec<Place>, Vec<Place>) = (vec![], vec![]);
        for many in 0..3 {
            for st in &ups {
                let here: Vec<usize> = ones.iter().copied().filter(|&k| st[k].is_some()).collect();
                for gone in combinations(&here, many) {
                    for p in self.places(f, &mine, st, &gone, rows, lack)? {
                        if out.contains(&p) {
                            continue;
                        }
                        // a return block at the place of one of its copies in the original
                        for k in (0..rows.len()).filter(|&k| rows[k].end == End::Ends && p.at[k].is_some()) {
                            for y in st[k].map(|lo| copies(f, &mine, lo, end_of(st, lo, &mine))).unwrap_or_default() {
                                let mut alt = p.clone();
                                alt.at[k] = Some(y);
                                if alt != p && !more.contains(&alt) {
                                    more.push(alt);
                                }
                            }
                        }
                        out.push(p);
                    }
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        more.retain(|m| !out.contains(m));
        out.extend(more);
        Ok(out)
    }

    /// given: the order and lines of a `forced` marker, checked as they are; else the order is searched, with at most `tries`
    /// compiles. withs: --with lines, in every compile of the search and in the marker with the order found.
    pub fn prove(&mut self, tries: usize, given: Option<&str>, withs: &[String]) -> Record {
        let mut r = Record { va: format!("{:08x}", self.va), file: self.path.into(), ..Default::default() };
        r.result = match self.proof(&mut r, tries, given, withs) {
            Ok(s) => s,
            Err(e) => {
                let s = e.to_string();
                format!("error: {}", &s[s.char_indices().rev().nth(199).map_or(0, |x| x.0)..])
            }
        };
        r
    }

    fn proof(&mut self, r: &mut Record, tries: usize, given: Option<&str>, withs: &[String]) -> Result<String> {
        let f = self.host.function(self.va)?;
        r.name = f.name.clone();
        let Some(mut code) = self.build(&[], "base", Build::Base)?.1 else { return Ok("no such function without /LTCG".into()) };
        let func = code.name.clone();
        let (pre, marks) = self.withs(&func, withs)?;
        if !pre.is_empty() {
            // (gone with them: the plain build's is judged)
            code = self.build(&pre, "with", Build::Base)?.1.unwrap_or(code);
        }
        let (state, why) = self.host.judge(self.va, Build::Base)?;
        (r.symbol, r.unforced) = (Some(code.name.clone()), Some(state));
        let func = code.name;
        if let Some(note) = given {
            let Some((order, extra)) = self.host.forced_parts(note)? else {
                return Ok(format!("NOT TRUE: the project's markers.py cannot read this marker ({note})"));
            };
            let mut lines = vec![];
            if !order.is_empty() {
                lines.push(Line::read(&format!("layout {func} {order}")));
            }
            lines.extend(given_lines(self.repo, &func, &extra)?);
            lines.extend(pre);
            let e = self.problems(&lines)?;
            (r.line, r.order) = (Some(joined(&lines)), Some(note.into()));
            let result = if e.is_empty() { "proven" } else { "NOT TRUE" };
            r.first = Some(first(e, 2));
            return Ok(result.into());
        }
        let mut lack = 0;
        match state {
            Verdict::Exact if pre.is_empty() => return Ok("byte-exact already, no order needed".into()),
            Verdict::Exact => {
                (r.line, r.order, r.compiles) = (Some(joined(&pre)), Some(marks.join("; ")), Some(0));
                return Ok("proven".into());
            }
            Verdict::Layout => {}
            Verdict::Differs => {
                // an order can also restore an instruction c2 drops in ours: the search places our blocks of one instruction
                // that lack it where the original has it
                let lost = self.missing(Build::Base, &[], 2)?.map(|x| x.0).unwrap_or_default();
                if lost.is_empty() {
                    return Ok(format!("not a layout function in this build: {}", first(why, 2).join("; ")));
                }
                lack = lost.len();
                r.lacks = Some(lost.iter().map(|a| format!("{a:x}")).collect());
            }
        }
        let with = |l: Line| [&pre[..], &[l]].concat();
        let (log, _) = self.compile(&with(Line::read(&format!("blocks {func}"))), "blocks")?;
        let list = blocks(&log, &func);
        if list.is_empty() {
            return stop("c2 listed no blocks for the function");
        }
        let rows: Vec<Row> = list.iter().map(|b| Row { instrs: b.instrs, end: b.end }).collect();
        let to: BTreeMap<usize, i64> = list.iter().enumerate().filter_map(|(k, b)| Some((k, b.to.number()?))).collect();
        let exits: Vec<usize> = (0..list.len()).filter(|&k| matches!(list[k].to, Target::Exit(_))).collect();
        let jcc: BTreeMap<usize, usize> = to.iter().filter(|(k, _)| rows[**k].end == End::Jcc).filter_map(|(k, t)| Some((*k, usize::try_from(*t).ok()?))).collect();
        r.blocks = Some(rows.len());
        let cands = self.candidates(&f, &func, &pre, &rows, &to, &exits, lack)?;
        if cands.is_empty() {
            return Ok("our blocks do not line up with our code".into());
        }
        r.places = Some(cands.iter().map(|p| p.at.iter().map(|a| a.map(|a| format!("{a:x}"))).collect()).collect());
        let mut seen: Vec<String> = vec![];
        for order in RoundRobin(cands.iter().map(|p| orders(&f, p, &jcc)).collect()).take(tries) {
            if seen.contains(&order) {
                continue;
            }
            seen.push(order.clone());
            let lines = with(Line::read(&format!("layout {func} {order}")));
            let e = self.problems(&lines)?;
            if seen.len() == 1 {
                (r.first_order, r.first) = (Some(order.clone()), Some(first(e.clone(), 2)));
            }
            if e.is_empty() {
                let mark = [&[order][..], &marks].concat().join("; ");
                (r.line, r.order, r.compiles) = (Some(joined(&lines)), Some(mark), Some(seen.len()));
                return Ok("proven".into());
            }
        }
        Ok(format!("not proven in {} orders", seen.len()))
    }

    /// --force: any c2force lines in the function: what c2 said to each, and the project's verdict before and after. record:
    /// write them into the marker when they make it byte-exact, and prove it again as a later run reads it.
    pub fn force(&mut self, texts: &[String], record: bool, say: &mut dyn FnMut(&str)) -> Result<()> {
        let va = self.va;
        let Some(code) = self.build(&[], "base", Build::Base)?.1 else {
            return stop(format!("{} compiles no function that stands for 0x{va:08x}", self.path));
        };
        let lines: Vec<Line> = texts.iter().map(|x| Line::from_force(x, &code.name)).collect::<std::result::Result<_, _>>()?;
        let lines = self.sswaps(lines, &code.name)?;
        let (log, forced) = self.build(&lines, "forced", Build::Forced)?;
        let mut out = String::new();
        let said = Said::read(&log);
        for (k, l) in lines.iter().enumerate() {
            let _ = writeln!(out, "  {:<12} {l}", Status::of(l, said.of(k)));
            said.of(k).iter().for_each(|e| {
                let _ = writeln!(out, "      {e}");
            });
        }
        said.rows.iter().for_each(|x| {
            let _ = writeln!(out, "  {x}");
        });
        say(&out);
        if forced.is_none() {
            return stop("the function is gone with these lines");
        }
        let mut state = Verdict::Differs;
        for (tag, b) in [("unforced", Build::Base), ("forced", Build::Forced)] {
            let (s, why) = self.host.judge(va, b)?;
            say(&format!("{tag:<9} {s}{}\n", if s == Verdict::Exact { String::new() } else { format!(": {}", first(why, 3).join("; ")) }));
            state = s;
        }
        if state == Verdict::Differs {
            say(&self.host.show(va, Build::Forced)?);
        }
        if !record {
            return Ok(());
        }
        if state != Verdict::Exact {
            return stop("--record: not byte-exact with these lines; the marker is unchanged");
        }
        let (mut order, mut rest) = (None, vec![]);
        for l in lines.iter().filter(|l| !l.is_list()) {
            let text = marker_text(l);
            if let Some(o) = text.strip_prefix("layout ") {
                order = Some(o.trim().to_string());
            } else if self.host.forced_parts(&text)?.is_none() {
                // the project's markers.py says which lines a forced marker may hold
                return stop(format!("--record: `{text}` changes what the code does or how it is called (docs/acceptance.md); not recorded"));
            } else {
                rest.push(text);
            }
        }
        let note = order.into_iter().chain(rest).collect::<Vec<_>>().join("; ");
        if self.host.forced_parts(&note)?.is_none() {
            return stop(format!("--record: the project's markers.py cannot read `forced {note}` ({UNREADABLE}); the marker is unchanged"));
        }
        let src = join(self.repo, self.path);
        let before = io(&src, std::fs::read(&src))?;
        self.host.set_state(self.path, va, &note)?;
        self.keep = join(&self.keep, "again");
        let r = self.prove(1, Some(&note), &[]);
        if !r.proven() {
            io(&src, std::fs::write(&src, before))?;
            return stop(format!("--record: the marker `forced {note}` does not prove again ({}); the file is unchanged", r.result));
        }
        say(&format!("recorded and proven again: // @ 0x{va:08x} forced {note}\n"));
        Ok(())
    }

    /// --names / --numbers: the lists of the function in the build its `forced` marker proves (its order, its lines, --with's
    /// lines), or with the --force lines `texts` instead of the marker's.
    pub fn lists(&mut self, mark: &Mark, texts: &[String], withs: &[String], want: (bool, bool)) -> Result<String> {
        let head = format!("# 0x{:08x} {}", self.va, self.path);
        let Some(code) = self.build(&[], "base", Build::Base)?.1 else { return Ok(format!("{head}: compiles no function that stands for it\n")) };
        let func = code.name;
        let mut lines = vec![];
        if !texts.is_empty() {
            for x in texts.iter().filter(|x| !matches!(x.split(':').next(), Some("names" | "numbers"))) {
                lines.push(Line::from_force(x, &func)?);
            }
        } else if let Some(note) = mark.given() {
            let Some((order, extra)) = self.host.forced_parts(note)? else {
                return Ok(format!("{head}: the project's markers.py cannot read this marker ({note})\n"));
            };
            if !order.is_empty() {
                lines.push(Line::read(&format!("layout {func} {order}")));
            }
            lines.extend(given_lines(self.repo, &func, &extra)?);
        }
        lines.extend(self.withs(&func, withs)?.0);
        let lines = self.sswaps(lines, &func)?;
        let all: String = lines.iter().map(marker_text).collect::<Vec<_>>().join("; ").chars().take(300).collect();
        let mut out = format!("{head}  {} line(s) of the build: {all}\n", lines.len());
        let mut compile = |l: &[Line], tag: &str| Ok(self.compile(l, tag)?.0);
        if want.0 {
            out += &names(&func, &lines, &mut compile)?.to_string();
        }
        if want.1 {
            out += &numbers(&func, &lines, &mut compile)?.to_string();
        }
        Ok(out)
    }
}

/// Where the original has our blocks, from the pairs the comparison walked.
fn place_of(f: &Function, code: &Code, starts: &Starts, rows: &[Row], pairs: &[(i64, i64)]) -> Place {
    // our offset -> the lowest address it was paired with
    let mut at: BTreeMap<i64, i64> = BTreeMap::new();
    for &(x, y) in pairs {
        at.entry(x).and_modify(|v| *v = y.min(*v)).or_insert(y);
    }
    let mut p = Place { at: vec![], inverted: Default::default() };
    for (k, lo) in starts.iter().enumerate() {
        p.at.push(lo.and_then(|lo| at.range(lo..end_of(starts, lo, code)).next().map(|x| *x.1)));
        let Some(mut a) = lo.filter(|_| rows.get(k).is_some_and(|r| r.end == End::Jcc)) else { continue };
        // its jcc: the first jump from its start (counts can be off); paired with the original's inverse, `k~` may be needed
        let ours = loop {
            match code.insn(a) {
                Some((d, b)) if jcc(b).is_none() && d.mn != "jmp" && d.mn != "ret" => a += b.len() as i64,
                other => break other.and_then(|(_, b)| jcc(b)),
            }
        };
        let theirs = at.get(&a).and_then(|y| jcc(f.at(*y)));
        if ours.zip(theirs).is_some_and(|(x, y)| inverse(x, y)) {
            p.inverted.insert(k);
        }
    }
    p
}

/// n of the items, in order.
fn combinations(l: &[usize], n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    (0..l.len()).flat_map(|i| combinations(&l[i + 1..], n - 1).into_iter().map(move |c| [&l[i..=i], &c].concat())).collect()
}

/// n of the items, in every order.
fn permutations(l: &[usize], n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    (0..l.len()).flat_map(|i| {
        let rest = [&l[..i], &l[i + 1..]].concat();
        permutations(&rest, n - 1).into_iter().map(move |c| [&l[i..=i], &c].concat())
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices() {
        assert_eq!(combinations(&[1, 2, 3], 2), [[1, 2], [1, 3], [2, 3]]);
        assert_eq!(permutations(&[1, 2, 3], 2).len(), 6);
        assert_eq!(combinations(&[], 0), [Vec::<usize>::new()]);
    }

    #[test]
    fn a_line_as_a_marker_has_it() {
        let m = |t: &str| marker_text(&Line::read(t));
        assert_eq!(m("layout _f 0,2/1"), "layout 0,2/1");
        assert_eq!(m("conv ?g@@YIXH@Z dead=1"), "conv ?g@@YIXH@Z dead=1");
        assert_eq!(m("speed _f  on ncolor=off"), "speed on ncolor=off");
        let l = given_lines("/r", "_f", &["reg * ecx".into(), "conv _g sse".into(), "blocks".into()]).unwrap();
        assert_eq!(l.iter().map(|x| x.text.as_str()).collect::<Vec<_>>(), ["reg _f * ecx", "conv _g sse", "blocks _f"]);
    }
}
