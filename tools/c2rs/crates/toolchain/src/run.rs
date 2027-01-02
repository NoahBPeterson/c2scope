//! A traced compile: cl with the build's c2.dll that has c2trace.dll in it, and the log it writes.
use crate::builds::{Build, BuildId};
use crate::ccache::{file_sha, Cache};
use crate::config::{self, ByFunc, FuncFilter, Options};
use crate::error::{io, refused, Error, Notes, Result};
use crate::fecache::{FrontEnd, FrontEndCache};
use crate::force::{self, ForceSource};
use crate::hook::{Hook, Payload};
use crate::image::Image;
use crate::msvc::Msvc;
use crate::paths::{abspath, basename, exists, is_abs, is_file, join, lossy, newlines, read_text, relpath, splitext, winpath, TempDir, SEP};
use crate::process::Ran;
use crate::workspace::Workspace;
use crate::{hash, remote};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The exit status with which c2trace.dll ends a compile at its log size cap (C2TRACE_MAXLOG_MB): `# log cap reached`.
pub const LOGCAP_STATUS: i32 = 0xc2;

/// What to compile and what to log. Paths are taken against the working directory.
#[derive(Clone, Default)]
pub struct TraceRequest<'a> {
    pub src: String,
    /// hook texts (docs/c2/tracer.md "Hooks")
    pub hooks: Vec<String>,
    /// cl's options
    pub cl: Vec<String>,
    /// stop logging after this many events
    pub max: Option<i64>,
    /// a directory the configuration, log, listing and object stay in
    pub keep: Option<String>,
    /// log the return of every hooked function
    pub exit_all: bool,
    pub func: FuncFilter,
    pub force: ForceSource,
    pub by_func: Option<ByFunc>,
    /// compile through an /LTCG link
    pub ltcg: Option<&'a dyn LtcgLink>,
}

impl<'a> TraceRequest<'a> {
    pub fn new(src: &str, hooks: &[&str], cl: &[&str]) -> TraceRequest<'a> {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        TraceRequest { src: src.into(), hooks: own(hooks), cl: own(cl), ..Default::default() }
    }
}

/// The code a /GL + /LTCG build generates: the traced compile is a link then.
pub trait LtcgLink {
    /// what the link is made of besides cl's arguments: the plan's directory, the link's arguments
    fn plan(&self, src: &str, cl: &[String]) -> Result<(String, Vec<String>)>;
    fn link(&self, src: &str, cl: &[String], dir: &str, cfg: &str, log: &str, force: Option<&str>) -> Result<Ran>;
}

pub struct TraceOutput {
    /// the hooks asked for, in order: an event names its hook by its place here
    pub hooks: Vec<Hook>,
    /// cl's exit status
    pub status: i32,
    /// what cl printed
    pub output: String,
    /// the trace log (its tail alone when it reached its size cap)
    pub log: String,
    /// the directory with the listing and the object, when it was to be kept
    pub kept: Option<String>,
    /// taken from the cache
    pub cached: bool,
    pub front_end: FrontEnd,
    pub seconds: f64,
}

/// A caller's own way of running the two kinds of compile (a tool that never compiles here, or only here).
#[derive(Default, Clone, Copy)]
pub struct Runners<'a> {
    /// arguments, more environment -> what cl did
    pub local: Option<&'a LocalRun<'a>>,
    /// arguments, configuration, log -> what a server's cl did; None: compile here
    pub remote: Option<&'a RemoteRun<'a>>,
}
pub type LocalRun<'a> = dyn Fn(&[String], &[(&str, String)]) -> Result<Ran> + 'a;
pub type RemoteRun<'a> = dyn Fn(&[String], &str, &str) -> Result<Option<Ran>> + 'a;

#[derive(Serialize, Deserialize)]
struct Meta {
    rc: i32,
    out: String,
    src: String,
}

pub struct Tracer<'a> {
    pub ws: &'a Workspace,
    pub build: Arc<Build>,
    pub img: Arc<Image>,
    /// the traced compiler, and its directory of programs
    pub dir: String,
    pub bin: String,
    pub runners: Runners<'a>,
    pub notes: &'a Notes,
}

/// Said once per process.
fn once(said: &'static AtomicBool) -> bool {
    !said.swap(true, Ordering::Relaxed)
}

/// c2.dll and its index, read once per process and build.
pub fn image(ws: &Workspace) -> Result<Arc<Image>> {
    static ALL: OnceLock<Mutex<HashMap<String, Arc<Image>>>> = OnceLock::new();
    let k = format!("{}|{}", ws.build_id(), ws.original_c2(&ws.build_id()));
    let mut all = ALL.get_or_init(Default::default).lock().unwrap();
    if let Some(i) = all.get(&k) {
        return Ok(i.clone());
    }
    let i = Arc::new(Image::open(ws, "c2")?);
    all.insert(k, i.clone());
    Ok(i)
}

/// The log ends with the DLL's `# end seq N` line, written at c2's process detach.
fn log_ended(log: &str) -> bool {
    tail(log).is_ok_and(|b| b.windows(10).any(|w| w == b"# end seq "))
}

fn tail(path: &str) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let n = f.metadata()?.len();
    f.seek(SeekFrom::Start(n.saturating_sub(4096)))?;
    let mut b = vec![];
    f.read_to_end(&mut b)?;
    Ok(b)
}

fn head(path: &str) -> String {
    use std::io::Read;
    let mut b = vec![];
    let _ = std::fs::File::open(path).and_then(|f| f.take(4096).read_to_end(&mut b));
    newlines(lossy(b))
}

fn first_chars(s: &str, n: usize) -> &str {
    s.char_indices().nth(n).map_or(s, |(k, _)| &s[..k])
}

fn asks(cfg: &str, line: &str) -> bool {
    cfg.lines().any(|l| l.starts_with(line))
}

/// Did the DLL that wrote the log know `begin`? (It then logged one function only.)
fn by_func_ran(cfg: &str, log_head: &str) -> bool {
    !asks(cfg, "begin ") || log_head.lines().any(|l| l.starts_with("# byfunc "))
}

/// A --keep directory in full. The repository's root is not a scratch place: from there a relative path outside work/
/// goes under work/keep/.
pub fn keep_path(ws: &Workspace, keep: &str, notes: &Notes) -> String {
    static SAID: AtomicBool = AtomicBool::new(false);
    if is_abs(keep) {
        return keep.into();
    }
    let (full, root) = (abspath(keep), abspath(&ws.root));
    let inside = |d: &str| full.starts_with(&format!("{}{}", d, SEP));
    if abspath(".") != root || !inside(&root) || inside(&join(&root, "work")) {
        return full;
    }
    let to = join(&ws.path("work/keep"), &relpath(&full, &root));
    if once(&SAID) {
        notes.err(format!("c2trace: --keep {} is relative to the repository root: kept in {} instead", keep, to));
    }
    to
}

/// A line for a front end that failed when no compiler was chosen: the default is cl 14.00.
pub fn default_build_hint(ws: &Workspace) -> String {
    if ws.env.some("C2_BUILD").is_some() {
        return String::new();
    }
    format!(
        "\nthe compile failed under the default compiler ({}); if the project uses another, pass --c2 15.00 (or set C2_BUILD): `--c2 13.10`, \
         `--c2 15.00`, `--c2 17.00`, see AGENTS.md",
        first_chars(ws.build_id().as_str(), 5)
    )
}

impl<'a> Tracer<'a> {
    pub fn new(ws: &'a Workspace, runners: Runners<'a>, notes: &'a Notes) -> Result<Tracer<'a>> {
        static CHECKED: Mutex<Option<HashSet<String>>> = Mutex::new(None);
        let build = ws.build()?;
        let dir = ws.traced(&build.id);
        let bin = crate::paths::tcpath(&dir, "VC/Bin");
        let mut done = CHECKED.lock().unwrap();
        if !done.get_or_insert_with(HashSet::new).contains(&bin) {
            // (two whole DLLs, compared once per process)
            let (mine, own) = (std::fs::read(join(&bin, "c2.dll")).ok(), std::fs::read(ws.original_c2(&build.id)).ok());
            if own.is_none() {
                let how = if build.id.is_default() {
                    "uv run python setup.py --vs2005 DIR".to_string()
                } else {
                    format!("uv run tools/c2build.py setup --c2 {} --from DIR", build.id.as_str())
                };
                return refused(format!("the original c2.dll is missing: {}\nset this compiler up first: {how}", ws.original_c2(&build.id)));
            }
            if mine.is_none() || mine == own || !is_file(&join(&bin, "c2trace.dll")) {
                return refused("traced toolchain not installed: uv run tools/c2trace.py install");
            }
            done.get_or_insert_with(HashSet::new).insert(bin.clone());
        }
        drop(done);
        Ok(Tracer { ws, img: image(ws)?, build, dir, bin, runners, notes })
    }

    /// Run the traced cl here (its output with `\n` line ends).
    pub fn run_local(&self, args: &[String], more: &[(&str, String)], limit: Option<Duration>) -> Result<Ran> {
        if let Some(f) = self.runners.local {
            return f(args, more);
        }
        run_tool(self.ws, args, true, more, limit, self.notes)
    }

    fn run_server(&self, args: &[String], cfg: &str, log: &str) -> Result<Option<Ran>> {
        match self.runners.remote {
            Some(f) => f(args, cfg, log),
            None => remote::run(self.ws, &self.build.id, args, cfg, log, self.notes),
        }
    }

    /// The hooks of a request, and all of the compile's: c2feed's and c2force's come last, and only log `# ..` lines.
    fn hooks(&self, req: &TraceRequest, directives: Option<&str>) -> Result<(Vec<Hook>, Vec<Hook>)> {
        let hooks: Vec<Hook> = req.hooks.iter().map(|h| Hook::parse(&self.img, h)).collect::<Result<_>>()?;
        let mut all = hooks.clone();
        let mut feed = None;
        if let Some(f) = self.ws.env.some("C2FEED") {
            // c2feed: one function's IL is replaced at Lower's entry, or at an earlier pass
            let at = self.ws.env.some("C2FEED_AT").unwrap_or("@Lower@4");
            feed = Some(Hook::parse(&self.img, at)?.with(Payload::Feed(hash::sha1(io(f, std::fs::read(f))?))));
        }
        let forced = match directives {
            Some(ff) => force::hooks(&self.img, &self.build, &mut all, io(ff, read_text(ff))?, self.notes)?,
            None => vec![],
        };
        all.extend(feed.into_iter().chain(forced));
        Ok((hooks, all))
    }

    pub fn run(&self, req: &TraceRequest) -> Result<TraceOutput> {
        let (ws, notes) = (self.ws, self.notes);
        let src = abspath(&req.src);
        if !is_file(&src) {
            return refused(format!("c2trace: {}: no such source file", src));
        }
        let keep = req.keep.as_ref().map(|k| keep_path(ws, k, notes));
        let ff = force::file(&ws.env, &req.force)?;
        let (hooks, all) = self.hooks(req, ff.as_deref())?;
        let temp = if keep.is_some() { None } else { Some(io("temporary directory", TempDir::new("c2trace_"))?) };
        let d = keep.clone().or(temp.as_ref().map(|t| t.path.clone())).unwrap_or_default();
        io(&d, std::fs::create_dir_all(&d))?;
        let (cfg, log) = (join(&d, "c2trace.cfg"), join(&d, "c2trace.log"));
        let o = Options { max: req.max, exit_all: req.exit_all, func: req.func.clone(), forced: ff.is_some(), by_func: req.by_func.clone() };
        let cfg_text = config::text(ws, &self.build, &self.img, &all, &o)?;
        io(&cfg, std::fs::write(&cfg, &cfg_text))?;
        let clean = || {
            let _ = std::fs::remove_file(&log);
        };
        clean();
        let stem = splitext(basename(&src)).0;
        let out_file = |ext: &str| join(&d, &format!("{}.{}", stem, ext));
        let (asm, obj) = (out_file("asm"), out_file("obj"));
        let yu = if ff.is_none() && req.ltcg.is_none() { self.atomic_pch(&req.cl, &src)? } else { vec![] };
        let mut args: Vec<String> = ["/nologo", "/c", "/O2"].map(String::from).to_vec();
        args.extend(req.cl.iter().cloned());
        if !req.cl.iter().any(|a| a.starts_with("/Fd") || a.starts_with("-Fd")) {
            // with /Zi every compile would otherwise share vcNN.pdb in the working directory: parallel ones fail (C1033)
            args.push(format!("/Fd{}", out_file("pdb")));
        }
        args.extend(["/FAsc".to_string(), format!("/Fa{}", asm), format!("/Fo{}", obj)]);
        args.extend(yu.iter().cloned());
        args.push(src.clone());
        if let Some(l) = req.ltcg {
            // (the link's arguments are in the key: a plan that changes is another compile)
            let (plan, link) = l.plan(&src, &req.cl)?;
            let conv = ws.env.some("C2TRACE_LTCG_CONV").map(|p| io(p, read_text(p))).transpose()?.unwrap_or_default();
            args = [vec!["LTCG".into(), plan, link.join(" ")], args, vec![conv]].concat();
        }

        let cache = Cache::new(ws);
        let sha = |n: &str| io(n, file_sha(&join(&self.bin, n)));
        let mut extra = vec![cfg_text.clone(), sha("c2.dll")?, sha("c2trace.dll")?, "trace".to_string()];
        if let Some(f) = &ff {
            extra.extend(["force".into(), io(f, read_text(f))?]);
        }
        let k = io(&src, cache.key(&src, &args, &extra.iter().map(|x| x.as_bytes()).collect::<Vec<_>>()))?;
        // a full log that an older c2trace.dll (a compile server's) wrote for a one-function trace is not reused
        let whole = |p: &str| req.by_func.is_some() && !by_func_ran(&cfg_text, &head(p));
        let hit = cache.get(&k).filter(|h| !whole(&join(h, "log"))).and_then(|h| cache.meta::<Meta>(&h).map(|m| (h, m)));
        cache.disk_guard(&[&d], "before a compile", notes)?; // a full disk cuts output short without an error
        let t0 = Instant::now();
        let hit = match hit {
            Some((h, m)) => {
                // (an entry another process replaces or prunes meanwhile is no hit)
                let whole = cache.replay(&h, &[("log", &log), ("asm", &asm), ("obj", &obj)]).map_err(|e| Error::Refused(format!("{h}: {e}")))? && exists(&log);
                if !whole {
                    clean();
                }
                whole.then_some(m)
            }
            None => None,
        };
        let cached = hit.is_some();
        let mut front_end = FrontEnd::Ran;
        let ran = match hit {
            Some(m) => Ran { status: m.rc, text: m.out },
            None => {
                let ran;
                (ran, front_end) = self.compile(req, &src, &args, &yu, &d, &cfg, &cfg_text, &log, ff.as_deref())?;
                let ended = exists(&log) && log_ended(&log);
                if ended && ran.status >= 0 && !whole(&log) {
                    // (a compile ended by a signal left part of a log, and so did one without the closing line)
                    let files = [("log", &log), ("asm", &asm), ("obj", &obj)].map(|(n, p)| (n.to_string(), p.clone()));
                    let m = Meta { rc: ran.status, out: ran.text.clone(), src: src.clone() };
                    cache.put(&k, &files, &m, &ran.text, notes)?;
                }
                cache.disk_guard(&[&d], "after a compile", notes)?;
                if exists(&log) && ran.status == 0 && !ended {
                    let msg = format!("the trace log {} has no closing `# end seq` line although cl succeeded: truncated (a full disk?); not read", log);
                    notes.err(format!("c2trace: {}", msg));
                    notes.out(format!("# ERROR {}", msg));
                    return Err(Error::Truncated(msg));
                }
                ran
            }
        };
        let seconds = t0.elapsed().as_secs_f64();
        if !exists(&log) {
            let why = if ran.status != 0 {
                format!("no log: the compile failed before c2 ran (cl rc {}){}", ran.status, default_build_hint(self.ws))
            } else {
                "no log written: c2trace.dll did not load or C2TRACE_* did not reach wine".into()
            };
            return Err(Error::NoLog { output: ran.text, why });
        }
        let text = if ran.status == LOGCAP_STATUS {
            newlines(io(&log, tail(&log))?.iter().map(|c| *c as char).collect()) // (GBs: only its end, which says so)
        } else {
            io(&log, read_text(&log))?
        };
        self.warn_old_dll(req, &cfg_text, first_chars(&text, 4096));
        Ok(TraceOutput { hooks, status: ran.status, output: ran.text, log: text, kept: keep, cached, front_end, seconds })
    }

    #[allow(clippy::too_many_arguments)]
    fn compile(
        &self, req: &TraceRequest, src: &str, args: &[String], yu: &[String], d: &str, cfg: &str, cfg_text: &str, log: &str, ff: Option<&str>,
    ) -> Result<(Ran, FrontEnd)> {
        let clean = || {
            let _ = std::fs::remove_file(log);
        };
        if let Some(l) = req.ltcg {
            return Ok((l.link(src, &req.cl, d, cfg, log, ff)?, FrontEnd::Ran));
        }
        // (a forced compile needs this checkout's c2trace.dll: a server's may be older)
        if let Some(r) = if ff.is_none() { self.run_server(args, cfg, log)? } else { None } {
            static SAID: AtomicBool = AtomicBool::new(false);
            let lacks = |view: &str| exists(log) && asks(cfg_text, &format!("set {} 1", view)) && !head(log).contains(&format!("# {} 1", view));
            let old = [("fpdump", "x87 view ('&' spec)"), ("gdump", "globreg view ('^' spec)")].into_iter().find(|v| lacks(v.0));
            let Some((_, what)) = old else { return Ok((r, FrontEnd::Ran)) };
            if once(&SAID) {
                self.notes.err(format!("c2trace: the compile server's c2trace.dll has no {}: compiled here; redeploy {} there", what, self.bin));
            }
            clean();
        }
        let mut env = vec![("C2TRACE_CFG", winpath(cfg)), ("C2TRACE_LOG", winpath(log))];
        env.extend(ff.map(|f| ("C2FORCE", winpath(f))));
        let run = |a: &[String]| self.run_local(a, &env, None);
        let build = |a: &[String]| build_x86(self.ws, &self.build, a, self.notes);
        let fe = FrontEndCache { ws: self.ws, bin: &self.bin, run: &run, build: &build, clean: &clean, notes: self.notes };
        let r = fe.compile(args, src)?;
        if r.0.status != 0 && !yu.is_empty() {
            // the precompiled header was refused (C2859, C1083 ..): the plain compile decides
            clean();
            let plain: Vec<String> = args.iter().filter(|a| !yu.contains(a)).cloned().collect();
            return Ok((run(&plain)?, FrontEnd::Ran));
        }
        Ok(r)
    }

    /// Say when the c2trace.dll that ran is older than what was asked of it.
    fn warn_old_dll(&self, req: &TraceRequest, cfg: &str, head: &str) {
        static SAID: AtomicBool = AtomicBool::new(false);
        let (dll, b) = (join(&self.bin, "c2trace.dll"), &self.build.id);
        if req.by_func.is_some() && !by_func_ran(cfg, head) && once(&SAID) {
            self.notes.err(format!(
                "c2trace: the c2trace.dll that ran this compile cannot start a function's log before c2 names it (directive `begin`): every \
                 function was logged, slower with the same result; reinstall it: C2_BUILD={} uv run tools/c2trace.py install ({}, or a compile \
                 server's copy)", b, dll
            ));
        }
        if asks(cfg, "set fename 1") && !head.contains("# fename 1") {
            self.notes.err(format!(
                "c2trace: the c2trace.dll that ran this compile predates `set fename` (a compile server's copy: redeploy {} there, or \
                 C2TRACE_REMOTE=0): call-target and label names in the plain IL dump are the old, wrong ones", self.bin
            ));
        }
        if self.build.dll("ssrn").is_some_and(|v| !v.is_empty()) && head.contains("# c2trace") && !head.contains("# ssrn ") {
            self.notes.err(format!(
                "c2trace: {} is older than this build's table (no `set ssrn`): the IL dump lacks callee names and constants, and c2force's \
                 checks read less; reinstall it: C2_BUILD={} uv run tools/c2trace.py install", dll, b
            ));
        }
    }

    /// [/Yuatomic, /Fp<pch>] for a source whose first line is `#include <atomic>` (generated drafts: parsing <atomic> is
    /// most of a small x64 compile; c2 sees the same IL), or nothing. The header is compiled once per flag set and
    /// toolchain in the temporary directory, under a temporary name and moved in, so parallel processes never read half
    /// of one.
    fn atomic_pch(&self, cl: &[String], src: &str) -> Result<Vec<String>> {
        static MADE: Mutex<Option<HashMap<String, bool>>> = Mutex::new(None);
        const HEAD: &str = "#include <atomic>\n";
        if !head(src).starts_with(HEAD) {
            return Ok(vec![]);
        }
        let other = |a: &String| {
            let a = a.replacen('-', "/", 1).to_uppercase();
            ["/ZI", "/Z7", "/GL"].iter().any(|o| a.starts_with(o)) || a.starts_with("/Y")
        };
        if cl.iter().any(other) || !remote::clients(&self.ws.env).is_empty() {
            return Ok(vec![]);
        }
        let d = join(&std::env::temp_dir().to_string_lossy(), &format!("c2trace_pch_{}", &hash::sha1(format!("{:?} {}", cl, self.dir))[..12]));
        let pch = join(&d, "atomic.pch");
        let known = MADE.lock().unwrap().as_ref().and_then(|m| m.get(&pch).copied());
        let there = match known {
            Some(b) => b,
            None => {
                if !exists(&pch) {
                    io(&d, std::fs::create_dir_all(&d))?;
                    let n = std::process::id();
                    let (tmp, cpp, obj) = (join(&d, &format!("atomic.{}.pch", n)), join(&d, &format!("pch_{}.cpp", n)), join(&d, &format!("pch_{}.obj", n)));
                    io(&cpp, std::fs::write(&cpp, HEAD))?;
                    let mut a: Vec<String> = ["/nologo", "/c", "/O2"].map(String::from).to_vec();
                    a.extend(cl.iter().cloned());
                    a.extend(["/Ycatomic".into(), format!("/Fp{}", tmp), format!("/Fo{}", obj), cpp.clone()]);
                    if self.run_local(&a, &[], None)?.status == 0 {
                        let _ = std::fs::rename(&tmp, &pch); // (another process may have moved its copy in first)
                    }
                    for x in [tmp, cpp, obj] {
                        let _ = std::fs::remove_file(x);
                    }
                }
                exists(&pch)
            }
        };
        MADE.lock().unwrap().get_or_insert_with(HashMap::new).insert(pch.clone(), there);
        Ok(if there { vec!["/Yuatomic".into(), format!("/Fp{}", pch)] } else { vec![] })
    }
}

/// Run a tool of the (traced) toolchain: cl's arguments, or `--tool NAME ..`, or NAME first. Its output has `\n` line ends.
/// A traced compile (C2TRACE_CFG in its environment) runs here; another cl may go to a compile server.
pub fn run_tool(ws: &Workspace, args: &[String], traced: bool, more: &[(&str, String)], limit: Option<Duration>, notes: &Notes) -> Result<Ran> {
    let mut mine = ws.clone();
    if traced {
        mine.env.set("VS8_ROOT", ws.traced(&ws.build_id()));
    }
    for (k, v) in more {
        mine.env.set(k, v);
    }
    let (tool, args) = tool_of(args);
    let m = Msvc::selected(&mine)?;
    let r = if more.iter().any(|(k, _)| *k == "C2TRACE_CFG") { m.run_here(&tool, args, &[], limit)? } else { m.run(&tool, args, limit, notes)? };
    match limit {
        Some(l) if r.timed_out => Err(Error::Timeout { what: tool, seconds: l.as_secs_f64() }),
        _ => Ok(Ran { status: r.ran.status, text: newlines(r.ran.text) }),
    }
}

/// (the tool a command line names, its arguments): `--tool NAME ..`, NAME first, else cl.
pub fn tool_of(args: &[String]) -> (String, &[String]) {
    match args {
        [o, tool, rest @ ..] if o == "--tool" => (tool.clone(), rest),
        [t, rest @ ..] if crate::msvc::TOOLS.contains(&&t.to_lowercase()[..]) => (t.to_lowercase(), rest),
        _ => ("cl".into(), args),
    }
}

/// (build, its toolchain) whose cl makes c2trace.dll: the first of the table's `dll_build` that is set up here, or the
/// selected build itself. None: no such build is set up.
pub fn dll_builder(ws: &Workspace, b: &Build) -> Option<(BuildId, String)> {
    let Some(list) = b.table.as_ref().and_then(|t| t.dll_build.as_ref()) else { return Some((b.id.clone(), ws.stock(&b.id))) };
    let set_up = |r: &str| is_file(&join(&crate::paths::tcpath(r, "VC/Bin"), "cl.exe"));
    list.all().iter().map(|n| BuildId::named(n)).map(|id| (ws.stock(&id), id)).find(|(r, _)| set_up(r)).map(|(r, id)| (id, r))
}

/// Run the cl that makes c2trace.dll (a build may be a cross compiler, whose own cl makes a DLL its c2.dll cannot load).
pub fn build_x86(ws: &Workspace, b: &Build, args: &[String], notes: &Notes) -> Result<Ran> {
    let Some((id, root)) = dll_builder(ws, b) else { return Ok(Ran { status: 1, text: String::new() }) };
    let mut w = ws.clone();
    w.env.set("C2_BUILD", id.as_str()).set("VS8_ROOT", root);
    run_tool(&w, args, false, &[], None, notes)
}
