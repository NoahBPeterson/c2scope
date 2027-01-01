//! The command line of `c2scope prove-layout`.
use super::host::{Host, Mark, State};
use super::{Record, Work, UNREADABLE};
use crate::cli::options;
use crate::compile::Compiler;
use crate::stop::{stop, Result, Stop};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use toolchain::error::io;
use toolchain::paths::{abspath, TempDir};
use toolchain::workspace::Workspace;
use toolchain::Notes;

const USAGE: &str = include_str!("usage.txt");
/// the compiler MSVC-2012-Decomp is matched with
pub const BUILD: &str = "17.00.61030-x86";

#[derive(Debug, PartialEq)]
struct Args {
    vas: Vec<u32>,
    repo: Option<String>,
    jobs: usize,
    tries: usize,
    force: Vec<String>,
    withs: Vec<String>,
    record: bool,
    names: bool,
    numbers: bool,
    json: Option<String>,
    keep: Option<String>,
}

/// An option's value that counts something.
pub fn number(o: &str, v: &str) -> Result<usize> {
    v.parse().map_err(|_| Stop::Usage(format!("argument {o}: invalid int value: '{v}'")))
}

impl Args {
    fn parse(argv: &[String]) -> Result<Args> {
        let mut a = Args { vas: vec![], repo: None, jobs: 3, tries: 200, force: vec![], withs: vec![], record: false, names: false, numbers: false, json: None, keep: None };
        let free = options(argv, &["--repo", "--jobs", "--tries", "--force", "--with", "--json", "--keep"], &["--record", "--names", "--numbers"], |o, v| {
            match o {
                "--repo" => a.repo = Some(v),
                "--jobs" => a.jobs = number(o, &v)?,
                "--tries" => a.tries = number(o, &v)?,
                "--force" => a.force.push(v),
                "--with" => a.withs.push(v),
                "--json" => a.json = Some(v).filter(|v| !v.is_empty()),
                "--keep" => a.keep = Some(v).filter(|v| !v.is_empty()),
                "--record" => a.record = true,
                "--names" => a.names = true,
                _ => a.numbers = true,
            }
            Ok(())
        })?;
        if a.jobs == 0 {
            return stop("prove_layout: --jobs: at least 1");
        }
        for x in free {
            let digits = x.trim_start_matches("0x").trim_start_matches("0X");
            a.vas.push(u32::from_str_radix(digits, 16).map_err(|_| Stop::Message(format!("prove_layout: '{x}' is not an address")))?);
        }
        Ok(a)
    }
}

/// A list as Python writes it.
fn list<T>(l: &[T], one: impl Fn(&T) -> String) -> String {
    format!("[{}]", l.iter().map(one).collect::<Vec<_>>().join(", "))
}

fn quoted(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') { format!("\"{s}\"") } else { format!("'{}'", s.replace('\'', "\\'")) }
}

fn short(s: &str) -> String {
    s.chars().take(60).collect()
}

fn report(r: &Record) -> String {
    let none = || "None".to_string();
    let what = r.line.clone().filter(|l| !l.is_empty()).unwrap_or_else(|| {
        let places = r.places.as_ref().map_or_else(none, |p| list(p, |at| list(at, |a| a.as_deref().map_or_else(none, quoted))));
        format!("{} blocks at {}; {}; {}", r.blocks.map_or_else(none, |n| n.to_string()), places, r.first_order.clone().unwrap_or_else(none),
                r.first.as_ref().map_or_else(none, |f| list(f, |x| quoted(x))))
    });
    format!("{:<10} {} {}\n           {what}\n", short(&r.result), r.va, short(&r.name))
}

fn say(s: &str) {
    print!("{s}");
    let _ = std::io::stdout().flush();
}

/// Each function's proof, in the order asked, `--jobs` at a time; every worker has a process of the project's own.
fn prove_all(ws: &Workspace, notes: &Notes, a: &Args, repo: &str, keep: &str, want: &[(u32, &Mark)], main: &mut Host) -> Result<Vec<Record>> {
    let c = Compiler::new(ws, notes);
    let next = AtomicUsize::new(0);
    let (to, from) = mpsc::channel::<(usize, Record)>();
    let run = |host: &mut Host, to: mpsc::Sender<(usize, Record)>| {
        while let Some((k, (va, m))) = Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|k| Some((k, want.get(k)?))) {
            let mut w = Work { host, compiler: &c, repo, va: *va, path: &m.path, keep: format!("{keep}/{va:x}") };
            let _ = to.send((k, w.prove(a.tries, m.given(), &a.withs)));
        }
    };
    let mut hosts = vec![];
    for _ in 1..a.jobs.min(want.len()) {
        hosts.push(Host::start(ws, repo)?);
    }
    let (mut out, mut done) = (vec![], BTreeMap::new());
    std::thread::scope(|s| {
        for mut h in hosts {
            let (run, to) = (&run, to.clone());
            s.spawn(move || run(&mut h, to));
        }
        let run = &run;
        s.spawn(move || run(main, to));
        // (ends when every worker has dropped its sender)
        for (k, r) in from {
            done.insert(k, r);
            while let Some(r) = done.remove(&out.len()) {
                notes.print();
                say(&report(&r));
                out.push(r);
            }
        }
    });
    Ok(out)
}

fn run(mut ws: Workspace, argv: &[String], notes: &Notes) -> Result<i32> {
    let a = Args::parse(argv)?;
    ws.env.set("C2_BUILD", BUILD);
    let repo = abspath(&a.repo.clone().unwrap_or_else(|| ws.path("../MSVC-2012-Decomp")));
    let mut host = Host::start(&ws, &repo)?;
    let marks = host.marks()?;
    // without --keep the directory goes when the command ends
    let temporary = match &a.keep {
        Some(_) => None,
        None => Some(io("temporary directory", TempDir::new("prove_layout_"))?),
    };
    let keep = a.keep.as_ref().map(|k| abspath(k)).or_else(|| temporary.as_ref().map(|t| t.path.clone())).unwrap_or_default();
    let known = a.vas.iter().all(|v| marks.contains_key(v));
    let lists = a.names || a.numbers;
    if lists && (a.vas.is_empty() || !a.force.is_empty() && a.vas.len() != 1 || !known) {
        return stop("prove_layout: --names / --numbers take addresses that have a marker in src/ (one with --force)");
    }
    if !lists && !a.force.is_empty() && (a.vas.len() != 1 || !known) {
        return stop("prove_layout: --force takes one address that has a marker in src/");
    }
    let mut want: Vec<(u32, &Mark)> = vec![];
    for va in &a.vas {
        want.push((*va, marks.get(va).ok_or_else(|| Stop::Message(format!("prove_layout: 0x{va:08x} has no marker in src/")))?));
    }
    if a.vas.is_empty() {
        want = marks.iter().filter(|m| matches!(m.1.state, State::Layout | State::Forced)).map(|m| (*m.0, m.1)).collect();
    }
    if lists || !a.force.is_empty() {
        let c = Compiler::new(&ws, notes);
        for (va, m) in want {
            let mut w = Work { host: &mut host, compiler: &c, repo: &repo, va, path: &m.path, keep: if lists { format!("{keep}/{va:x}") } else { keep.clone() } };
            if lists {
                say(&w.lists(m, &a.force, &a.withs, (a.names, a.numbers))?);
            } else {
                w.force(&a.force, a.record, &mut say)?;
            }
        }
        return Ok(0);
    }
    let out = prove_all(&ws, notes, &a, &repo, &keep, &want, &mut host)?;
    say(&format!("{} of {} proven\n", out.iter().filter(|r| r.proven()).count(), out.len()));
    if a.record {
        for (r, (va, m)) in out.iter().zip(&want).filter(|x| x.0.proven()) {
            let note = r.order.as_deref().unwrap_or("");
            if host.forced_parts(note)?.is_none() {
                say(&format!("not recorded: {} forced {note}: the project's markers.py cannot read it ({UNREADABLE})\n", r.va));
            } else {
                host.set_state(&m.path, *va, note)?;
            }
        }
    }
    if let Some(p) = &a.json {
        let mut b = vec![];
        let mut s = serde_json::Serializer::with_formatter(&mut b, serde_json::ser::PrettyFormatter::with_indent(b" "));
        serde::Serialize::serialize(&out, &mut s).map_err(|e| e.to_string())?;
        io(p, std::fs::write(p, b))?;
    }
    // a `forced` marker that is not true
    Ok(out.iter().zip(&want).any(|(r, (_, m))| !r.proven() && m.state == State::Forced) as i32)
}

/// `c2scope prove-layout ARG..`: its exit status.
pub fn main(argv: Vec<String>) -> i32 {
    let notes = Notes::default();
    let r = Workspace::here().map_err(Stop::from).and_then(|ws| run(ws, &argv, &notes));
    notes.print();
    r.unwrap_or_else(|e| {
        match &e {
            Stop::Help => print!("{USAGE}"),
            Stop::Usage(s) => eprintln!("{USAGE}\nprove_layout.py: error: {s}"),
            _ => eprintln!("{e}"),
        }
        e.status()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        let p = |s: &str| Args::parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        let a = p("0x1004cd00 1004cd70 --with frame:align=pad --jobs=2 --force reg:*=ecx --record --names").unwrap();
        assert_eq!((a.vas, a.jobs, a.withs.len(), a.force.len(), a.record, a.names), (vec![0x1004cd00, 0x1004cd70], 2, 1, 1, true, true));
        assert_eq!(p("--jobs x").unwrap_err().status(), 2);
        assert_eq!(p("zork").unwrap_err().status(), 1);
    }

    #[test]
    fn a_failed_search_as_printed() {
        let r = Record { va: "1".into(), name: "f".into(), result: "not proven in 1 orders".into(), blocks: Some(2), places: Some(vec![vec![Some("a".into()), None]]),
                         first_order: Some("0,1".into()), first: Some(vec!["it's".into()]), ..Default::default() };
        assert_eq!(report(&r), "not proven in 1 orders 1 f\n           2 blocks at [['a', None]]; 0,1; [\"it's\"]\n");
    }
}
