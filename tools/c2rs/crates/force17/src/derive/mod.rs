//! `c2scope derive17` (tools/derive17.py): the `reg` lines that give a function of MSVC-2012-Decomp the original's registers
//! (cl 17.00 x86; docs/c2/c2force.md "cl 17.00"). The project's own modules say what the original is and what is byte-exact
//! (prove/host.rs); `# why` lines are the NColor model's (tools/ncolsim.py), asked through the same process.
pub mod search;

use crate::cli::options;
use crate::compile::{each, Compiler};
use crate::line::Line;
use crate::prove::host::{Build, Host, Verdict};
use crate::prove::{number, BUILD};
use crate::stop::{rx, stop, Result, Stop};
use metrics::x64::{metrics, Metrics};
use ncol::hooks::numbered;
use ncol::parse::{functions, Reading};
use ncol::Target;
use search::{events, search, Cand, Code, Options, Region, Say, Score, Set, Trials, Tried};
use std::path::Path;
use toolchain::error::io;
use toolchain::paths::{abspath, join, TempDir};
use toolchain::workspace::Workspace;
use toolchain::Notes;

const USAGE: &str = include_str!("usage.txt");

/// 32-bit registers and their 64-bit names: the listings are compared in the spelling metrics::x64 reads.
const WIDE: [(&str, &str); 8] = [("eax", "rax"), ("ebx", "rbx"), ("ecx", "rcx"), ("edx", "rdx"), ("esi", "rsi"), ("edi", "rdi"), ("ebp", "rbp"), ("esp", "rsp")];

fn narrow(reg: &str) -> &str {
    WIDE.iter().find(|x| x.1 == reg).map_or(reg, |x| x.0)
}

/// An x86 listing's instructions (`mnemonic operands ; note`) as metrics::x64 compares them.
pub fn rows(lines: &[String]) -> Vec<String> {
    lines.iter().map(|t| {
        let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
        let t = t.split_once(';').map_or(t.as_str(), |x| x.0).trim_end();
        // the block order is the layout's, not the registers'
        let t = rx!(r"^(j\w+|loop\w*) (?:0x[0-9a-f]+|\d+)$").replace(t, "$1 L");
        let t = t.replace("fs:[tls_array]", "fs:[0x2c]");
        // (an object that is not linked keeps its underscores)
        let t = rx!(r"\[_+tls_index\]").replace_all(&t, "[tls_index]");
        rx!(r"\be(ax|bx|cx|dx|si|di|bp|sp)\b").replace_all(&t, "r$1").into_owned()
    }).collect()
}

struct Args {
    repo: String,
    va: u32,
    most: usize,
    write: Option<String>,
    keep: Option<String>,
    record: bool,
    why: bool,
}

impl Args {
    fn parse(argv: &[String]) -> Result<Args> {
        let (mut repo, mut a) = (None, Args { repo: String::new(), va: 0, most: 30, write: None, keep: None, record: false, why: true });
        let free = options(argv, &["--repo", "--max-compiles", "--write", "--keep"], &["--record", "--no-why"], |o, v| {
            match o {
                "--repo" => repo = Some(v),
                "--max-compiles" => a.most = number(o, &v)?,
                "--write" => a.write = Some(v).filter(|v| !v.is_empty()),
                "--keep" => a.keep = Some(v).filter(|v| !v.is_empty()),
                "--record" => a.record = true,
                _ => a.why = false,
            }
            Ok(())
        })?;
        let Some(repo) = repo else { return Err(Stop::Usage("the following arguments are required: --repo".into())) };
        let [va] = &free[..] else {
            return Err(Stop::Usage(free.get(1).map_or("the following arguments are required: va".into(), |x| format!("unrecognized arguments: {x}"))));
        };
        a.repo = abspath(&repo);
        a.va = u32::from_str_radix(va.trim_start_matches("0x").trim_start_matches("0X"), 16).map_err(|_| Stop::Message(format!("derive17: '{va}' is not an address")))?;
        Ok(a)
    }
}

/// The compiles of one function, each judged against the original.
struct Job<'a> {
    c: &'a Compiler<'a>,
    host: &'a mut Host,
    target: Target,
    va: u32,
    src: String,
    cl: Vec<String>,
    keep: String,
    func: String,
    orig: Vec<String>,
    jobs: usize,
    /// what each compile was, by its number (0: the unforced one)
    judged: Vec<Option<(Metrics, Verdict)>>,
}

impl Job<'_> {
    fn hooks(&self) -> Vec<String> {
        // (the state event only for its place in the list)
        let state = ["%(nblk)d", "%(ntup)d", "%(ninfo)d"].iter().fold(self.target.probes.state.clone(), |s, x| s.replace(x, "1")).replace("%%", "%");
        self.target.probes.ncol.iter().cloned().chain([state, self.target.probes.func.clone()]).collect()
    }

    /// The candidates of the function's NColor run.
    fn cands(&self, log: &str) -> Result<Option<Vec<Cand>>> {
        let (runs, notes) = functions(log, &self.target, &Reading { roles: numbered(None, None), fn_flags: false }).map_err(|e| e.to_string())?;
        notes.iter().for_each(|n| eprintln!("{n}"));
        let run = runs.into_iter().rfind(|f| !f.cands.is_empty() && f.func.as_deref() == Some(self.func.as_str()));
        Ok(run.map(|f| f.cands.into_iter().map(|c| Cand {
            name: c.name, regions: c.regions.into_iter().map(|r| Region { reg: r.reg, first: r.first, last: r.last }).collect(),
        }).collect()))
    }

    /// A compile's code against the original: compile `no` of the search.
    fn judge(&mut self, no: usize, log: &str, obj: &str) -> Result<Option<Code>> {
        let (Some(cands), Some(mine)) = (self.cands(log)?, self.host.listing(Build::Forced, obj, &self.func)?) else { return Ok(None) };
        let m = metrics(&self.orig, &rows(&mine));
        let (verdict, _) = self.host.judge(self.va, Build::Forced)?;
        let score = Score { edits: m.edits, mapcost: m.mapcost, errors: (verdict != Verdict::Exact) as usize, regpairs: m.regpairs.clone() };
        if self.judged.len() <= no {
            self.judged.resize(no + 1, None);
        }
        self.judged[no] = Some((m, verdict));
        Ok(Some(Code { score, cands }))
    }

    fn state(&self, no: usize) -> String {
        self.judged.get(no).and_then(Option::as_ref).map_or_else(String::new, |(m, v)| format!("edits {} shape {} mapcost {}, {}", m.edits, m.edits_noreg, m.mapcost, v.word()))
    }

    fn lines(&self, set: &Set) -> Vec<Line> {
        set.iter().map(|(v, r)| Line::read(&format!("reg {} {v} {}", self.func, narrow(r)))).collect()
    }
}

impl Trials for Job<'_> {
    type Error = Stop;

    fn compile(&mut self, sets: &[(usize, Set)]) -> Result<Vec<Tried>> {
        let hooks = self.hooks();
        let got = each(self.jobs, sets.iter().collect(), |(no, set)| self.c.traced(&self.src, &self.cl, &join(&self.keep, &format!("try{no}")), &hooks, &self.lines(set)))?;
        got.into_iter().zip(sets).map(|(r, (no, _))| Ok(Tried { code: self.judge(*no, &r.log, &r.obj)?, events: events(&r.log)? })).collect()
    }

    fn say(&mut self, what: Say) -> Result<()> {
        match what {
            Say::Line(s) => println!("{s}"),
            Say::State(no, _) => println!("#   {}", self.state(no).replace(", ", " ")),
        }
        Ok(())
    }
}

fn run(mut ws: Workspace, argv: &[String], notes: &Notes) -> Result<i32> {
    let a = Args::parse(argv)?;
    ws.env.set("C2_BUILD", BUILD);
    let mut host = Host::start(&ws, &a.repo)?;
    let va = a.va;
    host.function(va)?;
    let marks = host.marks()?;
    let Some(mark) = marks.get(&va) else { return stop(format!("derive17: no marker for 0x{va:08x} in {}/src", a.repo)) };
    let path = if mark.path.starts_with("src") { mark.path.clone() } else { join("src", &mark.path) };
    // without --keep the directory goes when the command ends
    let temporary = match &a.keep {
        Some(_) => None,
        None => Some(io("temporary directory", TempDir::new("derive17_"))?),
    };
    let keep = a.keep.as_ref().map(|k| abspath(k)).or_else(|| temporary.as_ref().map(|t| t.path.clone())).unwrap_or_default();
    let (cl, orig) = (host.source(&path)?.cl, rows(&host.original_lines(va)?));
    let c = Compiler::new(&ws, notes);
    let target = Target::load(Path::new(&ws.root), ws.build_id().as_str())?;
    let o = Options { most: a.most, no_frame: true, ..Default::default() };
    let mut j = Job { c: &c, host: &mut host, target, va, src: join(&a.repo, &path), cl, keep, func: String::new(), orig, jobs: o.jobs, judged: vec![] };
    let base = j.c.traced(&j.src, &j.cl, &join(&j.keep, "base"), &j.hooks(), &[])?;
    let Some(code) = j.host.pick(va, Build::Base, Some(&base.obj))? else { return stop(format!("derive17: {path} compiles no function that stands for 0x{va:08x}")) };
    j.func = code.name;
    let Some(start) = j.judge(0, &base.log, &base.obj)? else { return stop(format!("derive17: no NColor run for {}", j.func)) };
    notes.print();
    println!("# {} ({path}): {} NColor candidates; unforced: {}", j.func, start.cands.len(), j.state(0));
    let found = search(&mut j, start, &o)?;
    notes.print();
    let no = found.at.unwrap_or(0);
    println!("# derived in {} compile(s): {}", found.compiles, j.state(no));
    let lines = j.lines(&found.set);
    lines.iter().for_each(|l| println!("{l}"));
    if !lines.is_empty() && a.why {
        let asked: Vec<(String, &str)> = found.set.iter().map(|(v, r)| (v.to_string(), r.as_str())).collect();
        j.host.why(&path, &j.func, &j.keep, &asked)?.iter().for_each(|x| println!("{x}"));
    }
    if let Some(p) = &a.write {
        io(p, std::fs::write(p, lines.iter().map(|l| format!("{l}\n")).collect::<String>()))?;
    }
    let exact = j.judged.get(no).and_then(Option::as_ref).is_some_and(|x| x.1 == Verdict::Exact);
    if a.record {
        if !exact {
            return stop("--record: not byte-exact with the derived lines; the marker is unchanged");
        }
        let note = found.set.iter().map(|(v, r)| format!("reg {v} {}", narrow(r))).collect::<Vec<_>>().join("; ");
        j.host.set_state(&path, va, &note)?;
        println!("recorded: // @ 0x{va:08x} forced {note}");
    }
    Ok(if exact { 0 } else { 5 })
}

/// `c2scope derive17 ARG..`: its exit status.
pub fn main(argv: Vec<String>) -> i32 {
    let notes = Notes::default();
    let r = Workspace::here().map_err(Stop::from).and_then(|ws| run(ws, &argv, &notes));
    notes.print();
    r.unwrap_or_else(|e| {
        match &e {
            Stop::Help => print!("{USAGE}"),
            Stop::Usage(s) => eprintln!("{USAGE}\nderive17.py: error: {s}"),
            Stop::Compile { output, why } => {
                print!("{output}");
                println!("# ERROR {why}");
                eprintln!("{why}");
            }
            _ => eprintln!("{e}"),
        }
        e.status()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listings_in_the_spelling_compared() {
        let r = rows(&["mov  edx, dword ptr [__tls_index] ; x".into(), "mov eax, dword ptr fs:[tls_array]".into(), "jne    0x12".into(), "call f".into(), "mov al, bl".into()]);
        assert_eq!(r, ["mov rdx, dword ptr [tls_index]", "mov rax, dword ptr fs:[0x2c]", "jne L", "call f", "mov al, bl"]);
        assert_eq!((narrow("rsi"), narrow("xmm3")), ("esi", "xmm3"));
    }

    #[test]
    fn command_lines() {
        let p = |s: &str| Args::parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        let a = p("--repo /r 0x1004cd00 --max-compiles 5 --no-why").ok().unwrap();
        assert_eq!((a.va, a.most, a.why, a.record), (0x1004cd00, 5, false, false));
        assert_eq!((p("1004cd00").err().unwrap().status(), p("--repo /r").err().unwrap().status(), p("--repo /r zork").err().unwrap().status()), (2, 2, 1));
    }
}
