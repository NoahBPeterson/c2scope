//! Traced compiles with directives: one file (`compile`), or many files with the same flags in few cl processes (`many`).
use crate::line::Line;
use crate::stop::{rx, stop, Result, Stop};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use toolchain::builds::Hex;
use toolchain::ccache::Cache;
use toolchain::config::{self, FuncFilter, Options};
use toolchain::error::io;
use toolchain::force::{self, ForceSource};
use toolchain::hook::{Hook, Payload};
use toolchain::paths::{abspath, basename, exists, join, read_text, resolve, splitext, winpath, TempDir};
use toolchain::run::{keep_path, run_tool, Runners, TraceRequest, Tracer};
use toolchain::{msvc, Error, Notes, workspace::Workspace};

/// Files per cl process: more gain little (docs/c2/c2force.md "Several files in one process").
pub const BATCH_MAX: usize = 64;

pub struct Compiled {
    pub log: String,
    pub obj: String,
}

/// The compiler, and how often it ran.
pub struct Compiler<'a> {
    pub ws: &'a Workspace,
    pub notes: &'a Notes,
    pub compiles: AtomicUsize,
    pub cached: AtomicUsize,
}

pub struct Link {
    pub env: BTreeMap<&'static str, String>,
    /// the link.exe whose c2.dll loads c2trace.dll
    pub link: String,
}

pub struct Job {
    pub src: String,
    pub lines: Vec<Line>,
    pub keep: String,
}

fn stem(src: &str) -> &str {
    splitext(basename(src)).0
}

/// The object is there and not empty.
fn made(obj: &str) -> bool {
    std::fs::metadata(obj).is_ok_and(|m| m.len() > 0)
}

fn text_of(lines: &[Line]) -> String {
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn write(path: &str, text: impl AsRef<[u8]>) -> Result<()> {
    Ok(io(path, std::fs::write(path, text))?)
}

/// Stop on a line c2trace.dll would not read whole, and on a `speed` line that is none or whose ncolor= this build lacks.
pub fn check(ws: &Workspace, lines: &[Line]) -> Result<()> {
    for l in lines {
        if l.kind() == "speed" && l.directive().is_none() {
            return stop(format!("c2force: '{l}': want `speed FUNC on|off`, `speed FUNC on|off ncolor=on|off` or `speed FUNC ncolor=on|off`"));
        }
        if l.asks_ncolor() && ws.build()?.force().speed_ncolor.is_none() {
            return stop(format!("c2force: '{l}': ncolor= is not ported to c2 {} (only cl 17.00.61030's x86 compiler, --c2 17.00-x86)", ws.build_id()));
        }
        if let Some(why) = l.too_long() {
            return stop(format!("c2force: a directive: {}: {}...", why, l.text.chars().take(120).collect::<String>()));
        }
    }
    Ok(())
}

/// Stop when the traced c2 did not take a line (`# c2force N unsupported LINE`, or one dropped): the installed c2trace.dll is
/// older than the tools, and a compile without that line would be judged as if it had applied.
pub fn check_supported(ws: &Workspace, log: &str, lines: &[Line]) -> Result<()> {
    let id = ws.build_id();
    let all = |r: &regex::Regex| -> Vec<String> { r.captures_iter(log).map(|c| c[1].trim().to_string()).collect() };
    let set = |v: Vec<String>| v.into_iter().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join("; ");
    let mut bad = all(rx!(r"(?m)^# c2force \d+ unsupported (.*)$"));
    if lines.iter().any(Line::asks_ncolor) && !rx!(r"(?m)^# c2force \d+ directive speed .* ncolor=").is_match(log) {
        // (an older DLL reads the on|off and drops the rest)
        bad.extend(lines.iter().filter(|l| l.asks_ncolor()).map(|l| l.text.clone()));
    }
    let over = all(rx!(r"(?m)^# c2force \d+ bad \((too many .*)\)$"));
    if !over.is_empty() {
        // (said once per dropped line: a compile without them proves nothing)
        return stop(format!("c2force: {} directive line(s) dropped, nothing forced by them: {}", over.len(), set(over)));
    }
    let long: Vec<(String, usize)> = rx!(r"(?m)^# c2force \d+ bad \((.* longer than (\d+) characters)\)$").captures_iter(log)
        .map(|c| (c[1].to_string(), c[2].parse().unwrap_or(0))).collect();
    if !long.is_empty() {
        // (a line past today's limits was refused by `check`)
        let most = c2force::directive::FUNC_MAX;
        let old = long.iter().any(|(w, n)| (w.starts_with("FUNC") || w.starts_with("a callee name")) && *n < most);
        let then = if old {
            format!(". Its c2trace.dll is older than these tools, which take a function name of {most} characters: run `C2_BUILD={id} uv run tools/c2trace.py install` and try again")
        } else {
            String::new()
        };
        return stop(format!("c2force: the traced c2 did not read {} directive line(s): {}{}", long.len(), set(long.iter().map(|x| x.0.clone()).collect()), then));
    }
    if lines.iter().any(Line::asks_params) && rx!(r"(?m)^# c2force \d+ bad \(conv: params\)$").is_match(log) {
        bad.extend(lines.iter().filter(|l| l.asks_params()).map(|l| l.text.clone()));
    }
    if bad.is_empty() {
        return Ok(());
    }
    stop(format!(
        "c2force: the traced c2 does not know {}; its c2trace.dll is older than these tools: run `uv run tools/c2build.py setup --c2 {id}` \
         (or `C2_BUILD={id} uv run tools/c2trace.py install`) and try again", set(bad)
    ))
}

/// A compile that failed: cl's output and the line that names its error and the directive file. A forced compile that dies
/// is a c2force bug (the DLL refuses a directive, it must never crash c2): report it with that file.
fn failed(output: String, rc: i32, file: Option<&str>) -> Stop {
    let errs: Vec<&str> = output.lines().map(str::trim).filter(|x| rx!(r"\b(?:fatal )?error [CD]\d{4}\b").is_match(x)).take(3).collect();
    let why = format!(
        "c2force: {}compile failed (cl rc {}){}{}{}", if file.is_some() { "the forced " } else { "the " }, rc, if errs.is_empty() { "" } else { ": " },
        errs.join(" | "),
        file.map(|f| format!("; directives: {f} (an internal compiler error in a forced compile is a c2force bug: report it)")).unwrap_or_default()
    );
    Stop::Compile { output, why }
}

/// A cl response file: one argument a line, quoted where it has a blank; UTF-16 when it is not ASCII.
fn response(args: &[String]) -> Vec<u8> {
    let quoted = |a: &String| if a.contains(char::is_whitespace) { format!("\"{}{}\"", a, if a.ends_with('\\') { "\\" } else { "" }) } else { a.clone() };
    let text = args.iter().map(quoted).collect::<Vec<_>>().join("\r\n") + "\r\n";
    if text.is_ascii() {
        return text.into_bytes();
    }
    [0xff, 0xfe].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect()
}

/// What a log of several files says about each.
#[derive(Debug, Default, PartialEq)]
pub struct BatchLog {
    /// the files that can be trusted (counted from 1): their part of the log
    pub done: BTreeMap<usize, String>,
    /// the files at fault
    pub bad: BTreeSet<usize>,
    pub seen: BTreeSet<usize>,
    /// the one c2 was in when the process ended
    pub at: Option<usize>,
}

impl BatchLog {
    /// A file is `# file S NAME` .. `# file S end rc 0` with its `# end seq` line. One after a file whose c2 failed or faulted in
    /// the same process is not trusted (it may have found leftovers) and not at fault.
    pub fn read(text: &str) -> BatchLog {
        let mut r = BatchLog::default();
        let mut body = String::new();
        for ln in text.split_inclusive('\n') {
            let head = rx!(r"^# file (\d+) (?:end rc ([0-9a-f]+)$)?").captures(ln.trim_end_matches(['\n', '\r']));
            match head.map(|m| (m[1].parse::<usize>().unwrap_or(0), m.get(2).map(|x| x.as_str().to_string()))) {
                Some((k, None)) => {
                    r.at = Some(k);
                    body.clear();
                    r.seen.insert(k);
                }
                Some((k, Some(rc))) if r.at == Some(k) => {
                    if rc != "0" || body.contains("\n# exception") || !body.contains("\n# end seq ") || r.done.contains_key(&k) {
                        if r.bad.is_empty() {
                            r.bad.insert(k);
                        }
                        r.done.remove(&k); // (a section seen twice: neither)
                    } else if k > 0 && r.bad.is_empty() {
                        r.done.insert(k, std::mem::take(&mut body));
                    }
                    r.at = None;
                }
                _ if r.at.is_some() => body.push_str(ln),
                _ => {}
            }
        }
        if let (Some(k), true) = (r.at, r.bad.is_empty()) {
            r.bad.insert(k);
        }
        r
    }
}

/// What one process gave: the objects of the jobs that came back, the jobs at fault, the one it was in when it was killed.
#[derive(Default)]
struct Batch {
    done: HashMap<usize, Compiled>,
    bad: BTreeSet<usize>,
    hung: Option<usize>,
}

type Answer = std::result::Result<Compiled, String>;

impl<'a> Compiler<'a> {
    pub fn new(ws: &'a Workspace, notes: &'a Notes) -> Compiler<'a> {
        Compiler { ws, notes, compiles: AtomicUsize::new(0), cached: AtomicUsize::new(0) }
    }

    fn count(&self, cached: bool) {
        if cached { &self.cached } else { &self.compiles }.fetch_add(1, Ordering::Relaxed);
    }

    /// One traced compile with the lines forced (none: stock code).
    pub fn compile(&self, src: &str, cl: &[String], keep: &str, lines: &[Line]) -> Result<Compiled> {
        self.traced(src, cl, keep, &[], lines)
    }

    /// ... with hooks whose events the log has.
    pub fn traced(&self, src: &str, cl: &[String], keep: &str, hooks: &[String], lines: &[Line]) -> Result<Compiled> {
        check(self.ws, lines)?;
        let keep = keep_path(self.ws, keep, self.notes);
        io(&keep, std::fs::create_dir_all(&keep))?;
        let path = join(&keep, "c2force.txt");
        let force = if lines.is_empty() {
            ForceSource::None
        } else {
            write(&path, format!("# c2force directives (docs/c2/c2force.md \"cl 17.00\")\n{}", text_of(lines)))?;
            ForceSource::File(path)
        };
        let file = match &force {
            ForceSource::File(f) => Some(f.as_str()),
            _ => None,
        };
        let req = TraceRequest { src: src.into(), hooks: hooks.to_vec(), cl: cl.to_vec(), keep: Some(keep.clone()), func: FuncFilter::All, force: force.clone(), ..Default::default() };
        let r = Tracer::new(self.ws, Runners::default(), self.notes)?.run(&req);
        self.count(r.as_ref().is_ok_and(|t| t.cached));
        let t = r?;
        let obj = join(&keep, &format!("{}.obj", stem(src)));
        if t.status != 0 || !made(&obj) {
            return Err(failed(t.output, if t.status != 0 { t.status } else { 1 }, file));
        }
        check_supported(self.ws, &t.log, lines)?;
        Ok(Compiled { log: t.log, obj })
    }

    /// What a link that runs under the tracing DLL needs: the directive file, the configuration, the environment. The log is
    /// `c2trace.log` in the directory.
    pub fn prepare_link(&self, lines: &[Line], keep: &str) -> Result<Link> {
        check(self.ws, lines)?;
        io(keep, std::fs::create_dir_all(keep))?;
        let t = Tracer::new(self.ws, Runners::default(), self.notes)?;
        let (cfg, log, ff) = (join(keep, "c2trace.cfg"), join(keep, "c2trace.log"), join(keep, "c2force.txt"));
        let mut env = BTreeMap::from([("C2TRACE_CFG", winpath(&cfg)), ("C2TRACE_LOG", winpath(&log))]);
        let mut hooks = vec![];
        if !lines.is_empty() {
            let text = format!("# c2force directives (docs/c2/c2force.md \"cl 17.00\")\n{}", text_of(lines));
            write(&ff, &text)?;
            hooks = force::hooks(&t.img, &t.build, &mut [], text, self.notes)?;
            env.insert("C2FORCE", winpath(&ff));
        }
        write(&cfg, config::text(self.ws, &t.build, &t.img, &hooks, &Options { forced: !lines.is_empty(), ..Default::default() })?)?;
        if exists(&log) {
            io(&log, std::fs::remove_file(&log))?;
        }
        Ok(Link { env, link: join(&t.bin, "link.exe") })
    }

    /// _InvokeCompilerPassW when this build is proven for several files in one process.
    fn batch_point(&self) -> Result<Option<Hex>> {
        Ok(self.ws.build()?.force().invoke)
    }

    /// One cl process over some of the jobs.
    fn batch(&self, jobs: &[(usize, &Job)], cl: &[String], limit: Option<Duration>, errs: &Mutex<HashMap<usize, Vec<String>>>) -> Result<Batch> {
        let (ws, notes) = (self.ws, self.notes);
        let tmp = io("temporary directory", TempDir::new("c2batch_"))?;
        let (ff, cfg, log, rsp) = (tmp.file("c2force.txt"), tmp.file("c2trace.cfg"), tmp.file("c2trace.log"), tmp.file("cl.rsp"));
        let mut text = String::new();
        let mut objs = HashMap::new();
        for (k, j) in jobs {
            io(&j.keep, std::fs::create_dir_all(&j.keep))?;
            let obj = join(&j.keep, &format!("{}.obj", stem(&j.src)));
            for x in [&obj, &join(&j.keep, "c2trace.log")] {
                if exists(x) {
                    io(x, std::fs::remove_file(x))?;
                }
            }
            text += &format!("file \"{}\" \"{}\"\n{}", winpath(&j.src), winpath(&obj), text_of(&j.lines));
            objs.insert(*k, obj);
        }
        write(&ff, &text)?;
        let t = Tracer::new(ws, Runners::default(), notes)?;
        let at = self.batch_point()?.ok_or(Stop::Message("this build is not proven for several files in one process".into()))?;
        let mut hooks = force::hooks(&t.img, &t.build, &mut [], text, notes)?;
        hooks.push(Hook::at(&t.img, at.0, vec![], vec![])?.with(Payload::Batch));
        write(&cfg, config::text(ws, &t.build, &t.img, &hooks, &Options { func: FuncFilter::All, forced: true, ..Default::default() })?)?;
        let args: Vec<String> = ["/nologo", "/c", "/O2"].map(String::from).into_iter().chain(cl.iter().cloned()).collect();
        let mut args = msvc::convert(&args);
        // the listing as a single compile asks for it: without one, c2's tuples carry other line numbers (`L<a>` sites move)
        args.extend(["/FAsc".to_string(), format!("/Fa{}\\", winpath(&tmp.path)), format!("/Fo{}\\", winpath(&tmp.path))]);
        args.extend(jobs.iter().map(|(_, j)| winpath(&j.src)));
        write(&rsp, response(&args))?;
        let cache = Cache::new(ws);
        cache.disk_guard(&[&tmp.path], "before a compile", notes)?;
        let env = [("C2TRACE_CFG", winpath(&cfg)), ("C2TRACE_LOG", winpath(&log)), ("C2FORCE", winpath(&ff))];
        let (said, killed) = match run_tool(ws, &[format!("@{}", winpath(&rsp))], true, &env, limit, notes) {
            Ok(r) => (r.text, false),
            Err(Error::Timeout { .. }) => (String::new(), true),
            Err(e) => return Err(e.into()),
        };
        cache.disk_guard(&[&tmp.path], "after a compile", notes)?;
        self.count(false);
        let text = if exists(&log) { io(&log, read_text(&log))? } else { String::new() };
        if !text.is_empty() && !rx!(r"(?m)^# batch hook \d+ reset \d+$").is_match(&text) {
            return stop(format!("c2force: the installed c2trace.dll cannot compile several files in one process: run `uv run tools/c2build.py setup --c2 {}` and try again", ws.build_id()));
        }
        let read = BatchLog::read(&text);
        let mut out = Batch::default();
        for (s, (k, j)) in (1..).zip(jobs) {
            let Some(part) = read.done.get(&s).filter(|_| made(&objs[k])) else { continue };
            check_supported(ws, part, &j.lines)?;
            write(&join(&j.keep, "c2trace.log"), part)?;
            write(&join(&j.keep, "c2force.txt"), text_of(&j.lines))?;
            out.done.insert(*k, Compiled { log: part.clone(), obj: objs[k].clone() });
        }
        let job = |s: &usize| s.checked_sub(1).and_then(|i| jobs.get(i)).map(|x| x.0);
        out.bad = if read.bad.is_empty() {
            (1..=jobs.len()).filter(|s| !read.seen.contains(s)).filter_map(|s| job(&s)).collect() // c2 never saw it: a front-end error
        } else {
            read.bad.iter().filter_map(job).collect()
        };
        for (k, j) in jobs.iter().filter(|(k, _)| !out.done.contains_key(k)) {
            // what cl said about that source, for the message of its own compile
            let name = basename(&j.src).to_lowercase();
            let mine = said.lines().filter(|x| rx!(r"\berror [CD]\d{4}\b").is_match(x) && x.to_lowercase().contains(&name));
            errs.lock().unwrap().insert(*k, mine.map(|x| x.trim().to_string()).collect());
        }
        out.hung = read.at.filter(|_| killed).as_ref().and_then(job);
        Ok(out)
    }

    /// `compile` for many files with the same flags: each job's answer is what `compile` gives (the same object, relocations and
    /// events), with up to `batch` files in one cl process and `procs` processes at a time. The same source may come many
    /// times; a keep directory per job. A file that did not come back is compiled again: the one at fault (it does not compile,
    /// c2 died in it) alone, those it took with it in a new process. When it fails alone too, its answer is the message and the
    /// others are unaffected. limit: for one process; the file c2 was in then has failed. Flags a batch does not take and builds
    /// without a proof are compiled one by one. Batch results are neither read from nor written to the compile cache.
    pub fn many(&self, jobs: Vec<Job>, cl: &[String], procs: usize, batch: usize, limit: Option<Duration>) -> Result<Vec<Answer>> {
        // one file for all, child processes, or c2 working elsewhere
        let alone_flag = rx!(r"^[-/](GL|LTCG|MP\d*|Z[iI]|Gm|Y[cuX].*|Fp.*|FR.*|Fr.*|analyze.*|clr.*|Fe.*|Fm.*|LD.*|link)$");
        let jobs: Vec<Job> = jobs.into_iter().map(|j| Job { src: abspath(&j.src), keep: keep_path(self.ws, &j.keep, self.notes), lines: j.lines }).collect();
        if jobs.iter().map(|j| resolve(&j.keep)).collect::<BTreeSet<_>>().len() != jobs.len() {
            return Err(Stop::Usage("compile_many: one keep directory per job (their objects would overwrite each other)".into()));
        }
        for j in &jobs {
            check(self.ws, &j.lines)?;
            if j.lines.iter().any(|l| l.text.contains('\n') || l.kind() == "file") {
                return Err(Stop::Usage("compile_many: a line is one directive, and `file` lines are written here".into()));
            }
        }
        let env = &self.ws.env;
        let can = self.batch_point()?.is_some() && !cl.iter().any(|a| alone_flag.is_match(a))
            && ["C2FORCE_MORE", "C2FEED", "C2TRACE_LTCG"].iter().all(|k| env.some(k).is_none()); // (what a traced compile adds)
        let all: Vec<(usize, &Job)> = jobs.iter().enumerate().collect();
        let procs = procs.max(1);
        let size = batch.min(all.len().div_ceil(procs)).max(1);
        let (errs, done): (Mutex<HashMap<usize, Vec<String>>>, Mutex<HashMap<usize, Answer>>) = Default::default();
        let group = |mut left: Vec<(usize, &'_ Job)>| -> Result<Vec<usize>> {
            // one process after another until every file of the group is done or left to be compiled alone
            let mut alone = vec![];
            while left.len() > 1 {
                let got = self.batch(&left, cl, limit, &errs)?;
                let before = left.len();
                let mut done = done.lock().unwrap();
                done.extend(got.done.into_iter().map(|(k, c)| (k, Ok(c))));
                if let Some(k) = got.hung {
                    done.insert(k, Err(format!("c2 ran over {} s with this file and these lines", limit.map_or(0.0, |l| l.as_secs_f64()))));
                }
                left.retain(|j| !done.contains_key(&j.0));
                drop(done);
                let nobody = left.len() == before && !left.iter().any(|j| got.bad.contains(&j.0)); // no second try as a batch
                alone.extend(left.iter().map(|j| j.0).filter(|k| got.bad.contains(k)));
                left.retain(|j| !got.bad.contains(&j.0));
                if nobody {
                    break;
                }
            }
            alone.extend(left.iter().map(|j| j.0));
            Ok(alone)
        };
        let mut alone: Vec<usize> = if can {
            let groups: Vec<Vec<(usize, &Job)>> = all.chunks(size).map(<[_]>::to_vec).collect();
            each(procs, groups, group)?.concat()
        } else {
            (0..jobs.len()).collect()
        };
        alone.sort_unstable();
        each(procs, alone, |k| {
            let j = &jobs[k];
            let r = self.compile(&j.src, cl, &j.keep, &j.lines).map_err(|e| {
                let said = errs.lock().unwrap().get(&k).map(|v| v.join("\n")).unwrap_or_default();
                format!("compile failed ({})\n{}", if matches!(e, Stop::Compile { .. }) { "2".into() } else { e.to_string() }, said)
            });
            done.lock().unwrap().insert(k, r);
            Ok(())
        })?;
        let mut done = done.into_inner().unwrap();
        Ok((0..jobs.len()).map(|k| done.remove(&k).unwrap_or_else(|| Err("no result".into()))).collect())
    }
}

/// f over the items, `n` at a time; the results in the items' order, or the first error.
pub fn each<T: Send, R: Send>(n: usize, items: Vec<T>, f: impl Fn(T) -> Result<R> + Sync) -> Result<Vec<R>> {
    let count = items.len();
    let todo: Mutex<VecDeque<(usize, T)>> = Mutex::new(items.into_iter().enumerate().collect());
    let done: Mutex<Vec<(usize, Result<R>)>> = Mutex::new(vec![]);
    let next = || todo.lock().unwrap().pop_front();
    std::thread::scope(|s| {
        for _ in 0..n.min(count) {
            s.spawn(|| {
                while let Some((k, x)) = next() {
                    let r = f(x);
                    done.lock().unwrap().push((k, r));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|x| x.0);
    done.into_iter().map(|x| x.1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_of_several_files() {
        let f = |n: usize, rc: &str, more: &str| format!("# file {n} a.cpp\nx{n}\n{more}# end seq 0\n# file {n} end rc {rc}\n");
        let r = BatchLog::read(&(f(2, "0", "") + &f(1, "1", "") + &f(3, "0", "")));
        assert_eq!((r.done.keys().copied().collect::<Vec<_>>(), r.bad.into_iter().collect::<Vec<_>>(), r.seen.len(), r.at), (vec![2], vec![1], 3, None));
        let r = BatchLog::read(&(f(2, "0", "") + "# file 1 a.cpp\nx\n# end seq 0\n"));
        assert_eq!((r.done.len(), r.bad.contains(&1), r.at), (1, true, Some(1)));
        assert!(BatchLog::read(&f(1, "0", "# exception c0000005 at 1\n")).done.is_empty());
        assert!(BatchLog::read(&(f(2, "0", "") + &f(2, "0", ""))).done.is_empty());
    }

    #[test]
    fn response_files() {
        assert_eq!(response(&["/c".into(), "Z:\\a b\\".into()]), b"/c\r\n\"Z:\\a b\\\\\"\r\n");
        assert_eq!(&response(&["\u{e9}".into()])[..4], [0xff, 0xfe, 0xe9, 0]);
        assert_eq!(each(3, (0..9).collect(), |x| Ok(x * 2)).unwrap(), (0..9).map(|x| x * 2).collect::<Vec<_>>());
    }
}
