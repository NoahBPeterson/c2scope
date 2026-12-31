//! The command lines of c2sched.py, c2sched_x64.py, schedwant.py and schedil.py, and the requests the Python tools
//! that import from those modules make (`api`).

pub mod api;
pub mod c2sched;
pub mod c2sched64;
pub mod schedwant;

use crate::build::{Result, Sched};
use toolchain::config::FuncFilter;
use toolchain::run::{Runners, TraceRequest, Tracer};
use toolchain::workspace::Workspace;
use toolchain::Notes;

/// One option of a tool.
#[derive(Clone, Copy)]
pub struct Opt {
    pub name: &'static str,
    pub value: bool,
}

pub const fn flag(name: &'static str) -> Opt {
    Opt { name, value: false }
}

pub const fn val(name: &'static str) -> Opt {
    Opt { name, value: true }
}

/// A command line as the tools read it: options (`--x V`, `--x=V`, a unique prefix), positionals, cl's after `--`.
#[derive(Default)]
pub struct Args {
    opts: Vec<(&'static str, String)>,
    pub pos: Vec<String>,
    pub cl: Vec<String>,
}

impl Args {
    pub fn parse(argv: &[String], opts: &[Opt]) -> Result<Args> {
        let mut a = Args::default();
        let cut = argv.iter().position(|x| x == "--").unwrap_or(argv.len());
        a.cl = argv.get(cut + 1..).unwrap_or(&[]).to_vec();
        let mut it = argv[..cut].iter();
        while let Some(x) = it.next() {
            if x == "-v" {
                a.opts.push(("--verbose", String::new()));
                continue;
            }
            if !x.starts_with("--") {
                a.pos.push(x.clone());
                continue;
            }
            let (name, inline) = match x.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (x.as_str(), None),
            };
            let exact = opts.iter().find(|o| o.name == name);
            let found = match exact {
                Some(o) => *o,
                None => {
                    let m: Vec<&Opt> = opts.iter().filter(|o| o.name.starts_with(name)).collect();
                    match m[..] {
                        [o] => *o,
                        [] => return Err(format!("unrecognized arguments: {}", x)),
                        _ => return Err(format!("ambiguous option: {}", x)),
                    }
                }
            };
            let v = match (found.value, inline) {
                (true, Some(v)) => v,
                (true, None) => it.next().cloned().ok_or_else(|| format!("argument {}: expected one argument", found.name))?,
                (false, Some(_)) => return Err(format!("argument {}: ignored explicit argument", found.name)),
                (false, None) => String::new(),
            };
            a.opts.push((found.name, v));
        }
        Ok(a)
    }

    pub fn has(&self, name: &str) -> bool {
        self.opts.iter().any(|o| o.0 == name)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.opts.iter().rev().find(|o| o.0 == name).map(|o| o.1.as_str())
    }

    pub fn int(&self, name: &str, radix: u32) -> Result<Option<i64>> {
        let Some(v) = self.get(name) else { return Ok(None) };
        let t = v.trim();
        let got = match (radix, t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))) {
            (_, Some(h)) => i64::from_str_radix(h, 16),
            (16, None) => i64::from_str_radix(t, 16),
            _ => t.parse(),
        };
        got.map(Some).map_err(|_| format!("argument {}: invalid value {:?}", name, v))
    }
}

/// `--c2 BUILD` and `--allow-local` before any `--` go to the environment, as c2build.py takes them.
pub fn globals(argv: &[String]) -> Vec<String> {
    let cut = argv.iter().position(|x| x == "--").unwrap_or(argv.len());
    let mut out = vec![];
    let mut it = argv[..cut].iter();
    while let Some(x) = it.next() {
        if x == "--allow-local" {
            std::env::set_var("EFFECTMINE_ALLOW_LOCAL", "1");
        } else if x == "--c2" {
            if let Some(v) = it.next() {
                std::env::set_var("C2_BUILD", v);
            }
        } else if let Some(v) = x.strip_prefix("--c2=") {
            std::env::set_var("C2_BUILD", v);
        } else {
            out.push(x.clone());
        }
    }
    out.extend(argv[cut..].iter().cloned());
    out
}

pub struct Traced {
    pub status: i32,
    pub output: String,
    pub log: String,
}

pub struct Compile<'a> {
    pub src: &'a str,
    pub hooks: &'a [String],
    pub cl: &'a [String],
    pub keep: Option<&'a str>,
    /// the tool's own --func
    pub func: &'a str,
    /// log this function whatever C2TRACE_FUNC says
    pub only: bool,
    /// say where the files were kept
    pub say: bool,
    pub env: &'a [(&'a str, &'a str)],
}

/// One traced compile.
pub fn trace(b: &Sched, c: Compile) -> Result<Traced> {
    let mut ws: Workspace = b.ws.clone();
    ws.func = (!c.func.is_empty()).then(|| c.func.to_string());
    for (k, v) in c.env {
        if ws.env.get(k).is_none() {
            ws.env.set(k, *v);
        }
    }
    let notes = Notes::default();
    let mut req = TraceRequest::new(c.src, &[], &[]);
    req.hooks = c.hooks.to_vec();
    req.cl = c.cl.to_vec();
    req.keep = c.keep.map(String::from);
    if c.only && !c.func.is_empty() {
        req.func = FuncFilter::Named(c.func.to_string());
    }
    let got = Tracer::new(&ws, Runners::default(), &notes).and_then(|t| t.run(&req));
    notes.print();
    let got = got.map_err(|e| e.to_string())?;
    if let (Some(k), true) = (&got.kept, c.say) {
        println!("# kept {}", k);
    }
    Ok(Traced { status: got.status, output: got.output, log: got.log })
}

pub fn read_log(path: &str) -> Result<String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    Ok(String::from_utf8_lossy(&b).replace("\r\n", "\n"))
}

pub fn join(dir: &str, name: &str) -> String {
    std::path::Path::new(dir).join(name).to_string_lossy().into_owned()
}

/// `name` without directory and extension.
pub fn stem(src: &str) -> String {
    std::path::Path::new(src).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// A directory removed when dropped.
pub struct TempDir(pub String);

impl TempDir {
    pub fn new(prefix: &str) -> Result<TempDir> {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        let p = std::env::temp_dir().join(format!("{}{}_{}_{}", prefix, std::process::id(), n, t));
        std::fs::create_dir(&p).map_err(|e| format!("{}: {}", p.display(), e))?;
        Ok(TempDir(p.to_string_lossy().into_owned()))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Print a tool's result: its text, or its error on stderr with status 1.
pub fn finish(r: Result<i32>) -> i32 {
    use std::io::Write;
    let code = match r {
        Ok(c) => c,
        Err(e) => {
            let _ = std::io::stdout().flush();
            eprintln!("{}", e);
            1
        }
    };
    let _ = std::io::stdout().flush();
    code
}

/// Write to stdout; a reader that went away (`| head`) ends the program quietly with status 141.
pub fn emit(text: &str) {
    use std::io::Write;
    let so = std::io::stdout();
    let mut so = so.lock();
    if so.write_all(text.as_bytes()).and_then(|_| so.flush()).is_err() {
        std::process::exit(141);
    }
}

/// A missing or wrong argument: the usage and status 2, as argparse does.
pub fn usage_error(usage: &str, e: &str) -> i32 {
    eprintln!("usage: {}\nerror: {}", usage, e);
    2
}
