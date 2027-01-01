//! `c2scope force17`: a run of tools/c2force.py on cl 17.00: the x86 compiler, or a line of a kind its x64 driver lacks.
use crate::compile::Compiler;
use crate::events::{flow_note, rows, summary, Row, Said, Status};
use crate::line::{known, Line, What};
use crate::names::{expand_sswaps, names};
use crate::numbers::numbers;
use crate::object::{diff, functions, Rows};
use crate::run;
use crate::stop::{stop, Result, Stop};
use serde::Serialize;
use std::fmt::Write;
use std::sync::atomic::Ordering;
use toolchain::builds::Arch;
use toolchain::error::io;
use toolchain::names::split_cl;
use toolchain::paths::{abspath, basename, exists, join, read_text, TempDir};
use toolchain::run::keep_path;
use toolchain::{Notes, workspace::Workspace};

pub const USAGE: &str = include_str!("usage.txt");
const NOTE: &str = "NOTE: forced output is an oracle, not a match. The forced listing was made by a patched c2 and must never be submitted or \
    landed as a match; a match is stock cl compiling the source to the original's bytes.";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Args {
    pub src: String,
    pub func: String,
    pub force: Vec<String>,
    pub line: Vec<String>,
    pub directives: Option<String>,
    pub asm_vs: Option<String>,
    pub run: Option<String>,
    pub write_directives: Option<String>,
    pub keep: Option<String>,
    /// written by the caller (tools/c2force.py), with the verdict
    pub json: Option<String>,
    pub cl: Vec<String>,
}

/// An option list as argparse reads one: `--name VALUE`, `--name=VALUE`, a unique start of a name; anything else is given to
/// `free`. `flags` take no value.
pub fn options(argv: &[String], valued: &[&'static str], flags: &[&'static str], mut take: impl FnMut(&'static str, String) -> Result<()>) -> Result<Vec<String>> {
    let usage = |s: String| Err(Stop::Usage(s));
    let mut free = vec![];
    let mut it = argv.iter();
    while let Some(x) = it.next() {
        if matches!(x.as_str(), "-h" | "--help") {
            return Err(Stop::Help);
        }
        if !x.starts_with('-') || x.len() < 2 {
            free.push(x.clone());
            continue;
        }
        let (name, given) = x.split_once('=').map_or((x.as_str(), None), |(n, v)| (n, Some(v.to_string())));
        let all = || valued.iter().chain(flags).copied();
        let hits: Vec<&'static str> = all().filter(|o| name.len() > 2 && o.starts_with(name)).collect();
        let Some(o) = all().find(|o| *o == name).or(if let [o] = hits[..] { Some(o) } else { None }) else {
            return usage(if hits.is_empty() { format!("unrecognized arguments: {x}") } else { format!("ambiguous option: {x}") });
        };
        if flags.contains(&o) {
            if given.is_some() {
                return usage(format!("argument {o}: ignored explicit argument"));
            }
            take(o, String::new())?;
        } else {
            let v = match given {
                Some(v) => Some(v),
                // (a value that looks like an option is none)
                None => it.next().filter(|v| !v.starts_with('-') || v.len() < 2 || v[1..].parse::<f64>().is_ok() || v.contains(' ')).cloned(),
            };
            let Some(v) = v else { return usage(format!("argument {o}: expected one argument")) };
            take(o, v)?;
        }
    }
    Ok(free)
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Args> {
        let (own, cl) = split_cl(argv);
        let mut a = Args { cl: cl.to_vec(), ..Default::default() };
        let mut func = None;
        let free = options(own, &["--func", "--force", "--line", "--directives", "--asm-vs", "--run", "--write-directives", "--keep", "--json"], &[], |o, v| {
            let some = Some(v.clone()).filter(|v| !v.is_empty());
            match o {
                "--func" => func = Some(v),
                "--force" => a.force.push(v),
                "--line" => a.line.push(v),
                "--directives" => a.directives = some,
                "--asm-vs" => a.asm_vs = some,
                "--run" => a.run = some,
                "--write-directives" => a.write_directives = some,
                "--keep" => a.keep = some,
                _ => a.json = some,
            }
            Ok(())
        })?;
        let (Some(func), [src]) = (func, &free[..]) else {
            return Err(Stop::Usage(if free.len() > 1 { format!("unrecognized arguments: {}", free[1..].join(" ")) } else { "the following arguments are required: src, --func".into() }));
        };
        (a.src, a.func) = (src.clone(), func);
        Ok(a)
    }
}

/// Whether c2force's run is for this driver: the x86 compiler, or a kind of line its x64 driver does not have.
pub fn wanted(argv: &[String], arch: Option<Arch>) -> Result<bool> {
    const X64_DRIVER: [&str; 6] = ["reg", "slot", "corder", "cwidth", "inline", "inlinelog"];
    if arch != Some(Arch::X64) {
        return Ok(true);
    }
    let theirs = |kind: &str| X64_DRIVER.contains(&kind);
    let (own, _) = split_cl(argv);
    for (k, x) in own.iter().enumerate() {
        let next = own.get(k + 1).map_or("", String::as_str);
        let force = if x == "--force" { Some(next) } else { x.strip_prefix("--force=") };
        if x == "--line" || force.is_some_and(|f| !theirs(f.split(':').next().unwrap_or(""))) {
            return Ok(true);
        }
        if x == "--directives" && exists(next) && file_lines(next)?.iter().any(|l| !theirs(l.kind())) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The directive lines of a file, comments left out.
pub fn file_lines(path: &str) -> Result<Vec<Line>> {
    Ok(io(path, read_text(path))?.lines().filter_map(c2force::directive::text).map(|t| Line::read(&t)).collect())
}

/// The run's record for --json; tools/c2force.py adds the verdict and writes it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Record {
    pub func: String,
    pub c2: String,
    pub lines: Vec<Row>,
    /// rows of the function's code that the directives changed
    pub changed: usize,
    pub keep: String,
    /// --run: both programs did the same
    pub equal: Option<bool>,
}

/// A finished run: what it printed, its exit status, its record.
pub struct Done {
    pub status: i32,
    pub stdout: String,
    /// None: only a list was asked for
    pub record: Option<Record>,
}

fn pick<'a>(f: &'a [(String, Rows)], func: &str) -> Result<&'a str> {
    let hits = |same: &dyn Fn(&str) -> bool| f.iter().map(|x| x.0.as_str()).filter(|n| same(n)).collect::<Vec<_>>();
    let mut hit = hits(&|n| n == func || n.trim_start_matches('_') == func);
    if hit.is_empty() {
        hit = hits(&|n| n.contains(func));
    }
    match hit[..] {
        [one] => Ok(one),
        [] => stop(format!("c2force: --func '{func}': no such function in the object")),
        _ => stop(format!("c2force: --func '{func}': several functions: {}", hit[..hit.len().min(8)].join(" "))),
    }
}

/// An original's listing as rows.
fn original(path: &str) -> Result<Rows> {
    let text = io(path, read_text(path))?;
    let ask = serde_json::to_string(&serde_json::json!({ "text": text })).unwrap_or_default();
    let got = c2force::call("origrows64", &ask)?;
    let rows: Vec<(Option<String>, String)> = serde_json::from_str(&got).map_err(|e| format!("{path}: {e}"))?;
    Ok(rows.into_iter().map(|(_, t)| (0, t)).collect())
}

fn code<'a>(f: &'a [(String, Rows)], name: &str) -> &'a Rows {
    const NONE: &Rows = &Vec::new();
    f.iter().find(|x| x.0 == name).map_or(NONE, |x| &x.1)
}

pub fn run(ws: &Workspace, c: &Compiler, a: &Args, notes: &Notes) -> Result<Done> {
    let mut out = String::new();
    macro_rules! say {
        ($($t:tt)*) => { { let _ = writeln!(out, $($t)*); } };
    }
    let build = ws.build()?;
    let arch = build.arch().unwrap_or(Arch::X86);
    // without --keep the directory goes when the command ends
    let temporary = match &a.keep {
        Some(_) => None,
        None => Some(io("temporary directory", TempDir::new("c2force17_"))?),
    };
    let keep = a.keep.as_ref().map(|k| keep_path(ws, k, notes)).or_else(|| temporary.as_ref().map(|t| t.path.clone())).unwrap_or_default();
    let src = abspath(&a.src);
    let at = |d: &str| join(&keep, d);
    let base = c.compile(&src, &a.cl, &at("base"), &[])?;
    let f0 = functions(&base.obj)?;
    let func = pick(&f0, &a.func)?.to_string();
    let mut lines: Vec<Line> = a.force.iter().map(|x| Line::from_force(x, &func)).collect::<std::result::Result<_, _>>()?;
    for x in &a.line {
        // (`KIND . ARGS`: the function)
        let mut w = x.splitn(3, ' ');
        lines.push(match (w.next(), w.next(), w.next()) {
            (Some(k), Some("."), rest) => Line::read(&format!("{k} {func}{}", rest.map(|r| format!(" {r}")).unwrap_or_default())),
            _ => Line::read(x),
        });
    }
    if let Some(d) = &a.directives {
        lines.extend(file_lines(d)?);
    }
    lines.retain(|l| !l.text.is_empty());
    let expand = |lines: &[Line]| expand_sswaps(lines, &func, &mut |ls| Ok(c.compile(&src, &a.cl, &at("frame"), ls)?.log));
    let asks = |w: &What| lines.iter().any(|l| l.what == *w);
    let (want_names, want_numbers) = (asks(&What::Names), asks(&What::Numbers));
    if want_names || want_numbers {
        // the names / numbers of the build the other lines give
        lines = expand(&lines.into_iter().filter(|l| !l.is_ours()).collect::<Vec<_>>())?;
        let mut compile = |ls: &[Line], tag: &str| Ok(c.compile(&src, &a.cl, &at(tag), ls)?.log);
        if want_names {
            out += &names(&func, &lines, &mut compile)?.to_string();
        }
        if want_numbers {
            out += &numbers(&func, &lines, &mut compile)?.to_string();
        }
        if lines.is_empty() {
            return Ok(Done { status: 0, stdout: out, record: None });
        }
    }
    if lines.is_empty() {
        return stop("c2force: nothing to force on cl 17.00 (--force, --line or --directives; --force blocks: lists a function's blocks)");
    }
    let lines = expand(&lines)?;
    for l in &lines {
        if !known(l.kind()) {
            return stop(format!("c2force: '{l}': no such kind on cl 17.00 ({})", crate::line::KINDS));
        }
        if l.kind() == "shrinkwrap" && build.force().shrinkwrap.is_none() {
            return stop(format!("c2force: '{l}': shrinkwrap is not ported to c2 {} (only the x86 compiler, --c2 17.00-x86)", build.id));
        }
    }
    let forced = c.compile(&src, &a.cl, &at("forced"), &lines)?;
    let f1 = functions(&forced.obj)?;
    let said = Said::read(&forced.log);
    say!("{func}  c2 {} ({} code)  {} directive(s)", build.id, if arch == Arch::X64 { "x64" } else { "x86" }, lines.len());
    let rec = rows(&lines, &said);
    for (k, r) in rec.iter().enumerate() {
        say!("  {:<12} {}", r.status, r.line);
        for e in said.of(k).iter().filter(|e| e.word != crate::events::Word::Same || r.status == Status::Same) {
            say!("      {e}");
        }
    }
    if lines.iter().any(Line::is_list) {
        said.rows.iter().for_each(|r| say!("  {r}{}", flow_note(r)));
    }
    summary(&rec, &said, &lines).iter().for_each(|x| say!("{x}"));
    let changed = diff(code(&f0, &func), code(&f1, &func), false).len();
    let others = f0.iter().filter(|f| f.0 != func && !diff(&f.1, code(&f1, &f.0), false).is_empty()).count();
    say!("# {func}: {changed} rows changed by the directives; {others} other function(s) changed");
    if let Some(p) = &a.asm_vs {
        let orig = original(p)?;
        for (tag, f) in [("unforced", &f0), ("forced", &f1)] {
            let d = diff(code(f, &func), &orig, true);
            say!("# {tag} against the original: {} row(s) differ{}", d.len(), if d.is_empty() { ": MATCH" } else { "" });
            d.iter().take(if tag == "forced" { 20 } else { 0 }).for_each(|x| say!("#   {x}"));
        }
    }
    let mut ok = !rec.iter().any(|r| r.status.failed());
    let mut equal = None;
    if let Some(driver) = &a.run {
        let r = run::both(ws, driver, [&base.obj, &forced.obj], &keep, arch, notes)?;
        let same = r[0] == r[1];
        say!("# run: {} (exit {}, {} bytes of output)", if same { "the forced program does what the unforced one does" } else { "THE OUTPUTS DIFFER" },
             r[1].status, r[1].text.chars().count());
        ok &= same;
        equal = Some(same);
    }
    if let Some(p) = &a.write_directives {
        let l: String = rec.iter().filter(|r| r.status == Status::Applied).map(|r| format!("{}\n", r.line)).collect();
        io(p, std::fs::write(p, format!("# c2force directives (docs/c2/c2force.md, cl 17.00) for {}\n{l}", basename(&src))))?;
        say!("# directives written to {p}");
    }
    say!("{NOTE}");
    let record = Record { func, c2: build.id.to_string(), lines: rec, changed, keep, equal };
    Ok(Done { status: !ok as i32, stdout: out, record: Some(record) })
}

/// How a run ended, for tools/c2force17.py.
#[derive(Serialize)]
pub struct Ended {
    pub status: i32,
    pub stdout: String,
    /// why there is no result: the message a Python caller raises SystemExit with
    pub error: Option<String>,
    /// cl's error when a compile failed
    pub compile_failed: Option<String>,
    pub record: Option<Record>,
    pub compiles: usize,
    pub cached: usize,
}

pub fn command(ws: &Workspace, argv: &[String], notes: &Notes) -> Ended {
    let c = Compiler::new(ws, notes);
    let r = Args::parse(argv).and_then(|a| run(ws, &c, &a, notes));
    let (compiles, cached) = (c.compiles.load(Ordering::Relaxed), c.cached.load(Ordering::Relaxed));
    match r {
        Ok(d) => Ended { status: d.status, stdout: d.stdout, error: None, compile_failed: None, record: d.record, compiles, cached },
        Err(e) => {
            let (mut stdout, mut failed, mut error) = (String::new(), None, Some(e.to_string()));
            match &e {
                Stop::Help => (stdout, error) = (USAGE.into(), None),
                Stop::Usage(s) => error = Some(format!("{USAGE}\nc2force.py: error: {s}")),
                Stop::Compile { output, why } => {
                    stdout = format!("{output}# ERROR {why}\n");
                    failed = Some(why.clone());
                }
                Stop::Tool(toolchain::Error::NoLog { output, .. }) => stdout = output.clone(),
                _ => {}
            }
            Ended { status: e.status(), stdout, error, compile_failed: failed, record: None, compiles, cached }
        }
    }
}

/// `c2scope force17 ARG..`: its exit status.
pub fn main(mut argv: Vec<String>) -> i32 {
    let mut ws = match Workspace::here() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    toolchain::cli::common_args(&mut ws, &mut argv);
    let notes = Notes::default();
    let r = command(&ws, &argv, &notes);
    notes.print();
    print!("{}", r.stdout);
    if let Some(e) = r.error {
        eprintln!("{e}");
    }
    r.status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn command_lines() {
        let a = Args::parse(&argv("f.c --func f --force reg:a=esi --force=spill:b --keep K -- /O2 --func")).unwrap();
        assert_eq!((a.src.as_str(), a.force.len(), a.cl.len(), a.keep.as_deref()), ("f.c", 2, 2, Some("K")));
        assert!(matches!(Args::parse(&argv("f.c")), Err(Stop::Usage(_))));
        assert!(matches!(Args::parse(&argv("f.c --func f --nope")), Err(Stop::Usage(_))));
        assert_eq!(Args::parse(&argv("f.c --func f --run - --write out")).unwrap().run.as_deref(), Some("-"));
    }

    #[test]
    fn whose_run_it_is() {
        let w = |s: &str, a| wanted(&argv(s), Some(a)).unwrap();
        assert!(w("f.c", Arch::X86) && w("f.c --force layout:0,1", Arch::X64) && w("f.c --line x", Arch::X64));
        assert!(!w("f.c --force reg:a=rsi --force=slot:x=p1 -- --line", Arch::X64));
    }
}
