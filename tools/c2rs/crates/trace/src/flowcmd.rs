//! The commands `c2trace.py il`, `merges` and `loopheads` run on a kept trace log (LOG `-`: from standard input).
//!
//!   c2scope trace il LOG --func F --passes P,P.. [--raw LOG2] [--grep RE | --count RE] [--diff [--addr]] [--folded]
//!           [--leafkind] [--symtab | --symraw] [--funcraw] [--c2 BUILD]
//!       P: the names of the trace's hooks in order; --raw: the second compile's log --leafkind / --symtab read.
//!   c2scope trace merges LOG --func F [--pairs] [--off HEX,..] [--all] [--c2 BUILD]
//!   c2scope trace loopheads LOG --info INFO.json --asm LISTING.asm [--func F] [--asm-func G] [--all] [--c2 BUILD]
//!           [--sides SIDES.json --orig NAME --next COMMAND] [--list | --loop [--label L]]
//!       INFO: {image: {base, loose_end, functions: [{va, size, symbol, chunk}]}, names: [hook names]}; SIDES: {function:
//!       the text of {x64, va0, ours, orig}, the two listings as tsweep._rs_side gives them}; --list: the names of the
//!       functions a report would show; --loop: the loop --search respells, as JSON.
//!   c2scope trace loopheads-hooks INFO.json          the hook texts of a loopheads trace
//!   c2scope trace loopheads-respell SRC --line N --body FROM,TO --out DIR
//!       each spelling of the loop at source line N as DIR/v<k>/SRC; prints their names as JSON. --body: the byte range
//!       of the function's body.
//!   c2scope trace loopheads-search REQUEST.json      the report on the compiled spellings (`SearchRequest`)

use crate::cmd::read_log;
use crate::ilcmd::{self, IlOptions};
use crate::loops::{self, Function, Sides, TraceInfo, Wanted};
use crate::{merges, respell};
use c2core::Build;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::io::Read;
use std::path::Path;

const DOC: &str = include_str!("flowcmd.rs");

/// What a command answers: its output and exit status, or why there is none.
type Answer = Result<(String, i32), String>;

pub fn run(argv: &[String]) -> i32 {
    let answer = match argv.split_first() {
        Some((c, rest)) => match c.as_str() {
            "il" => il(rest),
            "merges" => merges(rest),
            "loopheads" => loopheads(rest),
            "loopheads-hooks" => loopheads_hooks(rest),
            "loopheads-respell" => loopheads_respell(rest),
            "loopheads-search" => loopheads_search(rest),
            _ => Err(usage(&format!("unknown command {}", c))),
        },
        None => Err(usage("no command")),
    };
    match answer {
        Ok((out, rc)) => {
            use std::io::Write;
            // a reader that has closed the pipe (`| head`) is no error
            let _ = std::io::stdout().write_all(out.as_bytes());
            rc
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn usage(why: &str) -> String {
    let doc: Vec<&str> = DOC.lines().take_while(|l| l.starts_with("//!")).map(|l| l.trim_start_matches("//!")).collect();
    format!("c2scope trace: {}\n{}", why, doc.join("\n"))
}

/// A command line: `--name value`, `--flag`, and one plain argument.
struct Args {
    file: Option<String>,
    given: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse(argv: &[String], values: &[&str], flags: &[&str]) -> Result<Args, String> {
        let mut a = Args { file: None, given: vec![] };
        let mut it = argv.iter();
        while let Some(x) = it.next() {
            if values.contains(&x.as_str()) {
                let v = it.next().ok_or_else(|| usage(&format!("{} needs a value", x)))?;
                a.given.push((x.clone(), Some(v.clone())));
            } else if flags.contains(&x.as_str()) {
                a.given.push((x.clone(), None));
            } else if x.starts_with("--") || a.file.is_some() {
                return Err(usage(&format!("unknown argument {}", x)));
            } else {
                a.file = Some(x.clone());
            }
        }
        Ok(a)
    }
    fn file(&self) -> Result<&str, String> {
        self.file.as_deref().ok_or_else(|| usage("a file is needed"))
    }
    fn log(&self) -> Result<String, String> {
        read(self.file()?)
    }
    fn has(&self, name: &str) -> bool {
        self.given.iter().any(|g| g.0 == name)
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.given.iter().rev().find(|g| g.0 == name).and_then(|g| g.1.as_deref())
    }
    fn need(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or_else(|| usage(&format!("{} is needed", name)))
    }
    fn regex(&self, name: &str) -> Result<Option<Regex>, String> {
        self.get(name).map(|r| Regex::new(r).map_err(|e| format!("{}: {}", name, e))).transpose()
    }
    fn build(&self) -> Build {
        Build::select(self.get("--c2"))
    }
}

/// A text file (or `-`: standard input) with its line ends as `\n`.
fn read(path: &str) -> Result<String, String> {
    if path != "-" {
        return if Path::new(path).is_file() { read_log(path) } else { Err(format!("{}: no such file", path)) };
    }
    let mut b = vec![];
    std::io::stdin().read_to_end(&mut b).map_err(|e| format!("standard input: {}", e))?;
    Ok(String::from_utf8_lossy(&b).replace("\r\n", "\n"))
}

fn json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    serde_json::from_str(&read(path)?).map_err(|e| format!("{}: {}", path, e))
}

fn to_json<T: Serialize>(x: &T) -> Result<String, String> {
    serde_json::to_string(x).map(|s| s + "\n").map_err(|e| e.to_string())
}

fn il(argv: &[String]) -> Answer {
    let a = Args::parse(argv, &["--func", "--passes", "--raw", "--grep", "--count", "--c2"],
                        &["--diff", "--folded", "--addr", "--leafkind", "--symtab", "--symraw", "--funcraw"])?;
    let o = IlOptions {
        func: a.need("--func")?.to_string(),
        names: a.need("--passes")?.split(',').map(String::from).collect(),
        grep: a.regex("--grep")?,
        count: a.regex("--count")?,
        diff: a.has("--diff"),
        folded: a.has("--folded"),
        addr: a.has("--addr"),
        leaf_kinds: a.has("--leafkind"),
        symtab: a.has("--symtab") || a.has("--symraw"),
        sym_words: a.has("--symraw"),
        func_raw: a.has("--funcraw"),
    };
    let raw = a.get("--raw").map(read).transpose()?;
    ilcmd::report(&a.log()?, raw.as_deref(), &o, &a.build()).map(|s| (s, 0))
}

fn merges(argv: &[String]) -> Answer {
    let a = Args::parse(argv, &["--func", "--off", "--c2"], &["--pairs", "--all"])?;
    let offsets = a.get("--off").map(|t| t.split(',').map(|x| {
        let h = x.trim().trim_start_matches("0x");
        u32::from_str_radix(h, 16).map_err(|_| format!("--off {}: not a hex offset", x))
    }).collect()).transpose()?;
    let o = merges::ReportOptions { pairs: a.has("--pairs"), offsets };
    merges::run_report(&a.log()?, a.need("--func")?, a.has("--all"), &o, &a.build()).map(|s| (s, 0))
}

fn loopheads_hooks(argv: &[String]) -> Answer {
    let a = Args::parse(argv, &["--c2"], &[])?;
    let info: TraceInfo = json(a.file()?)?;
    let hooks = loops::hooks(&a.build(), &info.image)?;
    Ok((to_json(&hooks.iter().map(|h| h.1.as_str()).collect::<Vec<_>>())?, 0))
}

/// The loop --search respells.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Target {
    func: String,
    line: Option<u32>,
    label: Option<String>,
}

fn loopheads(argv: &[String]) -> Answer {
    let a = Args::parse(argv, &["--info", "--asm", "--func", "--asm-func", "--sides", "--orig", "--next", "--label", "--c2"],
                        &["--all", "--list", "--loop"])?;
    let (info, b): (TraceInfo, Build) = (json(a.need("--info")?)?, a.build());
    let sides: Sides = a.get("--sides").map(json).transpose()?.unwrap_or_default();
    let w = Wanted { func: a.get("--func"), asm_func: a.get("--asm-func") };
    let found = loops::functions(&a.log()?, &read(a.need("--asm")?)?, &info, w, &sides, &b)?;
    if a.has("--list") {
        return Ok((to_json(&found.iter().map(|f| f.name.as_str()).collect::<Vec<_>>())?, 0));
    }
    if found.is_empty() {
        return Err(format!("loopheads: no function {:?} traced", w.func.unwrap_or_default()));
    }
    if a.has("--loop") {
        let f = &found[0];
        let h = loops::loop_to_respell(f, a.get("--label")).ok_or("loopheads --search: no loop to respell (give --line N or --label NAME)")?;
        return Ok((to_json(&Target { func: f.name.clone(), line: h.line, label: Some(h.name.clone()) })?, 0));
    }
    let orig = a.get("--orig").map_or("", |p| Path::new(p).file_name().and_then(|n| n.to_str()).unwrap_or(p));
    Ok((found.iter().map(|f| loops::report(f, &b.name, a.has("--all"), orig, a.get("--next").unwrap_or(""))).collect(), 0))
}

fn loopheads_respell(argv: &[String]) -> Answer {
    let a = Args::parse(argv, &["--line", "--body", "--out", "--c2"], &[])?;
    let src = Path::new(a.file()?);
    let text = a.log()?;
    let line = a.need("--line")?.parse().map_err(|_| usage("--line: a number"))?;
    let (from, to) = a.need("--body")?.split_once(',').and_then(|(x, y)| Some((x.parse().ok()?, y.parse().ok()?)))
        .ok_or_else(|| usage("--body FROM,TO: two numbers"))?;
    let out = Path::new(a.need("--out")?);
    let file = src.file_name().ok_or_else(|| usage("a source file is needed"))?;
    let here = std::path::absolute(src).map_err(|e| format!("{}: {}", src.display(), e))?;
    let here = here.parent().unwrap_or(Path::new("/"));
    let variants = respell::variants(&text, from..to, line);
    for (k, v) in variants.iter().enumerate() {
        let d = out.join(format!("v{:02}", k));
        std::fs::create_dir_all(&d).and_then(|_| std::fs::write(d.join(file), respell::full_includes(&v.apply(&text), here)))
            .map_err(|e| format!("{}: {}", d.display(), e))?;
    }
    Ok((to_json(&variants.iter().map(|v| v.name.as_str()).collect::<Vec<_>>())?, 0))
}

/// One traced compile of a search: its files, or why there is none.
#[derive(Debug, Deserialize)]
struct Compiled {
    log: String,
    asm: String,
    #[serde(default)]
    sides: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// `loopheads --search`'s compiles: the source as it is, and its spellings.
#[derive(Debug, Deserialize)]
struct SearchRequest {
    info: String,
    src: String,
    target: Target,
    #[serde(default)]
    asm_func: Option<String>,
    /// An original was given.
    orig: bool,
    base: Compiled,
    /// As `loopheads-respell` names them.
    names: Vec<String>,
    variants: Vec<Compiled>,
    /// The directory the variants are in, as the report names it.
    kept: String,
}

fn loopheads_search(argv: &[String]) -> Answer {
    let a = Args::parse(argv, &["--c2"], &[])?;
    let q: SearchRequest = json(a.file()?)?;
    let (b, info): (Build, TraceInfo) = (a.build(), json(&q.info)?);
    let line = q.target.line.map_or("None".to_string(), |l| l.to_string());
    let one = |c: &Compiled| -> Result<Function, String> {
        if let Some(e) = &c.error {
            return Err(e.clone());
        }
        let sides: Sides = c.sides.as_deref().map(json).transpose()?.unwrap_or_default();
        let w = Wanted { func: Some(&q.target.func), asm_func: q.asm_func.as_deref() };
        loops::functions(&read(&c.log)?, &read(&c.asm)?, &info, w, &sides, &b)?.pop().ok_or_else(|| "the function is not in the listing".into())
    };
    let base = one(&q.base)?;
    let mut out = format!("{}: the loop at source line {} (our head {})\n", q.target.func, line, q.target.label.as_deref().unwrap_or("?"));
    if q.names.is_empty() {
        let _ = writeln!(out, "  no loop statement or inline helper with a loop on line {} of {} (a loop in a header: copy it into the TU first)", line, q.src);
        return Ok((out, 1));
    }
    let or_none = |s: &str| if s.is_empty() { "none".to_string() } else { s.to_string() };
    let listed = |v: &[String]| if v.is_empty() { String::new() } else { format!(" ({})", v.join("; ")) };
    let at = loops::AtLine::of(&base, q.target.line);
    let base_bdiff = base.against.as_ref().map(|c| c.bdiff);
    let _ = writeln!(out, "  base: pads at that line's loop heads {}{}", or_none(&at.pads), base_bdiff.map_or(String::new(), |n| format!(
        ", bdiff {}, pad differences against the original there: {}{}", n, at.diffs.len(), listed(&at.diffs))));
    let (mut found, mut worse): (Vec<(usize, usize)>, Vec<usize>) = (vec![], vec![]);
    for (k, (name, c)) in q.names.iter().zip(&q.variants).enumerate() {
        let f = match one(c) {
            Ok(f) => f,
            Err(e) => {
                let _ = writeln!(out, "  v{:02} {:<52} {}", k, name, e);
                continue;
            }
        };
        let v = loops::AtLine::of(&f, q.target.line);
        let mut extra = String::new();
        if let Some(c) = &f.against {
            extra = format!("  bdiff {}  pad differences there {}{}, elsewhere {}, other stretches {}", c.bdiff, v.diffs.len(), listed(&v.diffs),
                            c.diffs.len() - v.diffs.len(), c.other);
            if !at.diffs.is_empty() && v.diffs.is_empty() {
                if base_bdiff.is_none_or(|b| c.bdiff <= b) { found.push((c.bdiff, k)) } else { worse.push(k) }
            }
        }
        let flags = if v.flags.is_empty() { "-".to_string() } else { v.flags.join(", ") };
        let _ = writeln!(out, "  v{:02} {:<52} pads {:<12} heads {}{}", k, name, or_none(&v.pads), flags, extra);
    }
    if q.orig {
        let _ = match found.iter().min() {
            _ if at.diffs.is_empty() => writeln!(out, "NOTHING TO FIND: the base has no pad difference against the original at line {}", line),
            Some((bdiff, k)) => writeln!(out, "FOUND: v{:02} ({}) removes the pad difference at line {}, bdiff {}: {}/v{:02}", k, q.names[*k], line, bdiff, q.kept, k),
            None => writeln!(out, "NOT FOUND: no spelling of this loop removes the pad difference at line {} without changing more code{} (with an \
OFFSET verdict the code before the head differs: fix that, not the loop)", line, if worse.is_empty() { String::new() } else {
                format!("; {} remove it with a larger bdiff", worse.iter().map(|k| format!("v{:02}", k)).collect::<Vec<_>>().join(", "))
            }),
        };
    }
    let _ = writeln!(out, "variants: {}", q.kept);
    Ok((out, 0))
}
