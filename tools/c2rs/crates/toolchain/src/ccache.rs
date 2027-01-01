//! Content-addressed cache for compiles and traces (work/cache; tools/ccache.py says how it is used).
//!
//! A key covers the source text, the text of every file it pulls in with `#include "..."` (recursively, resolved against
//! the including file's directory and the /I directories), the compiler arguments without output paths, and any extra
//! strings the caller adds (a trace configuration, the traced c2.dll's hash). System headers (`#include <...>`) are not
//! hashed: they belong to the toolchain, which is fixed. Changing how a key is made loses every entry there is.
//!
//! A compile that died with an internal compiler error (C1001) is never stored, and an entry holding one is a miss: a
//! traced c2 can crash for reasons the key does not cover.
use crate::error::{io, Error, Notes, Result};
use crate::hash::{sha256, Sha256};
use crate::paths::{abspath, dirname, exists, host_path, is_dir, is_file, join, list, read_text, splitext, touch};
use crate::workspace::Workspace;
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

/// CCACHE.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    /// 0: neither read nor written
    Off,
    /// refresh: computed again and overwritten
    Refresh,
    On,
    /// another value: on, but the front end's output is not kept
    Other,
}

pub struct Cache<'a> {
    ws: &'a Workspace,
    pub dir: &'a str,
}

/// What a compile printed, in an entry of any kind.
#[derive(Deserialize)]
struct Output {
    out: Option<Printed>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Printed {
    Text(String),
    /// an entry whose `out` is something else
    Other(serde::de::IgnoredAny),
}

/// (path, time, size) -> hash: a process reads each file once.
pub fn file_sha(path: &str) -> std::io::Result<String> {
    type Seen = HashMap<(String, Option<SystemTime>, u64), String>;
    static SEEN: OnceLock<Mutex<Seen>> = OnceLock::new();
    let m = std::fs::metadata(path)?;
    let k = (path.to_string(), m.modified().ok(), m.len());
    let seen = SEEN.get_or_init(Default::default);
    if let Some(h) = seen.lock().unwrap().get(&k) {
        return Ok(h.clone());
    }
    let h = sha256(std::fs::read(path)?);
    seen.lock().unwrap().insert(k, h.clone());
    Ok(h)
}

/// src and every file it includes by a quoted name that is found, in order of their paths.
pub fn include_closure(src: &str, dirs: &[String]) -> Vec<String> {
    static INC: OnceLock<Regex> = OnceLock::new();
    let rx = INC.get_or_init(|| Regex::new(r#"(?m)^[\s\x1c-\x1f]*#[\s\x1c-\x1f]*include[\s\x1c-\x1f]*"([^"]+)""#).unwrap());
    let (mut seen, mut todo) = (HashSet::new(), vec![abspath(src)]);
    while let Some(p) = todo.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        let Ok(text) = read_text(&p) else { continue };
        for c in rx.captures_iter(&text) {
            let near = std::iter::once(dirname(&p)).chain(dirs.iter().map(String::as_str));
            if let Some(q) = near.map(|d| abspath(&join(d, &c[1]))).find(|q| is_file(q)) {
                todo.push(q);
            }
        }
    }
    let mut out: Vec<String> = seen.into_iter().collect();
    out.sort();
    out
}

/// Holds an internal compiler error.
fn ice(out: &str) -> bool {
    out.contains("C1001") || out.contains("INTERNAL COMPILER ERROR")
}

/// The text a cache entry is stored with.
pub struct Info<'a> {
    pub json: &'a str,
    /// what the compile printed
    pub out: Option<&'a str>,
}

impl<'a> Cache<'a> {
    pub fn new(ws: &'a Workspace) -> Cache<'a> {
        Cache { ws, dir: &ws.cache_dir }
    }

    pub fn mode(&self) -> Mode {
        match self.ws.env.get("CCACHE") {
            None | Some("1") => Mode::On,
            Some("0") => Mode::Off,
            Some("refresh") => Mode::Refresh,
            Some(_) => Mode::Other,
        }
    }

    pub fn key(&self, src: &str, args: &[String], extra: &[&[u8]]) -> std::io::Result<String> {
        const OUTPUT_OPTS: [&str; 7] = ["/Fo", "/Fa", "/Fe", "/Fd", "/Fp", "/FR", "/Fr"]; // (/fp:strict is codegen)
        let mut dirs = vec![];
        for (k, a) in args.iter().enumerate() {
            if let Some(d) = a.strip_prefix(['/', '-']).and_then(|r| r.strip_prefix(['i', 'I'])) {
                let d = if d.is_empty() { args.get(k + 1).map_or("", |x| x) } else { d };
                if !d.is_empty() {
                    dirs.push(host_path(d));
                }
            }
        }
        dirs.push(self.ws.path("src/include"));
        let mut h = Sha256::default();
        h.update("v2\0");
        let full = abspath(src);
        let ext = splitext(src).1.to_lowercase();
        if ext != ".cpp" {
            // the extension picks C or C++, and the path below is keyed as "<src>"
            h.update(format!("ext\0{}\0", ext));
        }
        for p in include_closure(src, &dirs) {
            h.update(format!("{}\0{}\0", if p == full { "<src>" } else { &p }, file_sha(&p)?));
        }
        for a in args {
            let slash = a.replacen('-', "/", 1);
            if OUTPUT_OPTS.iter().any(|o| slash.starts_with(o)) || abspath(a) == full {
                h.update(a.chars().take(3).collect::<String>().to_lowercase());
            } else {
                h.update(a);
            }
            h.update("\0");
        }
        for x in extra {
            h.update("\x01").update(x);
        }
        Ok(h.hex()[..40].to_string())
    }

    /// The entry's directory, if k is cached and CCACHE allows reading.
    pub fn get(&self, k: &str) -> Option<String> {
        if matches!(self.mode(), Mode::Off | Mode::Refresh) {
            return None;
        }
        let d = join(self.dir, k);
        let text = std::fs::read(join(&d, "meta.json")).ok()?;
        let o: Output = serde_json::from_slice(&text).ok()?;
        if matches!(&o.out, Some(Printed::Text(t)) if ice(t)) {
            return None;
        }
        let _ = touch(&d); // least recently used order for prune()
        Some(d)
    }

    pub fn meta<T: DeserializeOwned>(&self, entry: &str) -> Option<T> {
        serde_json::from_slice(&std::fs::read(join(entry, "meta.json")).ok()?).ok()
    }

    /// Copies an entry's files (name, to; those it has). false: another process replaced or removed the entry meanwhile.
    pub fn replay(&self, entry: &str, files: &[(&str, &str)]) -> std::io::Result<bool> {
        let mut without = vec![];
        for (name, to) in files {
            let from = join(entry, name);
            if !exists(&from) {
                without.push(from);
            } else if let Err(e) = std::fs::copy(&from, to) {
                return if exists(&from) { Err(e) } else { Ok(false) };
            }
        }
        Ok(exists(&join(entry, "meta.json")) && !without.iter().any(|f| exists(f)))
    }

    /// Takes an entry away in one step: a reader finds all of its files or none. false: it is still there (Windows: a file of
    /// it is open).
    fn take_away(&self, entry: &str) -> bool {
        let gone = format!("{}.old{}", entry, crate::paths::basename(&crate::paths::temp_name("")));
        if std::fs::rename(entry, &gone).is_err() {
            return !exists(entry);
        }
        let _ = std::fs::remove_dir_all(&gone);
        true
    }

    pub fn put(&self, k: &str, files: &[(String, String)], info: &impl Serialize, out: &str, notes: &Notes) -> Result<Option<String>> {
        let json = serde_json::to_string(info).map_err(|e| Error::Refused(e.to_string()))?;
        self.put_text(k, files, Info { json: &json, out: Some(out) }, notes)
    }

    /// Store files (name, path; those that exist) and info under k. None: nothing was stored (CCACHE=0, or the compile
    /// died with an internal compiler error).
    pub fn put_text(&self, k: &str, files: &[(String, String)], info: Info, notes: &Notes) -> Result<Option<String>> {
        if self.mode() == Mode::Off || info.out.is_some_and(ice) {
            return Ok(None);
        }
        let d = join(self.dir, k);
        let tmp = format!("{}.tmp{}", d, crate::paths::basename(&crate::paths::temp_name("")));
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(&tmp)?;
            for (name, path) in files.iter().filter(|(_, p)| exists(p)) {
                std::fs::copy(path, join(&tmp, name))?;
            }
            std::fs::write(join(&tmp, "meta.json"), info.json)
        };
        if write().is_err() {
            // a full disk: no entry (a partial one would be replayed as a result)
            let _ = std::fs::remove_dir_all(&tmp);
            self.disk_guard(&[&d], "storing a cache entry", notes)?;
            return Ok(None);
        }
        self.take_away(&d);
        if std::fs::rename(&tmp, &d).is_err() {
            let _ = std::fs::remove_dir_all(&tmp); // another process stored the same key first
        }
        self.maybe_prune();
        Ok(Some(d))
    }

    fn gigabytes(&self, k: &str, usual: f64) -> f64 {
        self.ws.env.get(k).and_then(|v| v.trim().parse().ok()).unwrap_or(usual) * 1e9
    }

    /// The cache's size cap: CCACHE_MAX_GB.
    pub fn cap(&self) -> f64 {
        self.gigabytes("CCACHE_MAX_GB", 20.0)
    }

    /// Stop when the disk of any of `paths` (or of the cache) has less free space than C2_MIN_FREE_GB: cl and the tracer
    /// write truncated files on a full disk, and nothing downstream notices. The cache is pruned once first when its
    /// own disk is the short one.
    pub fn disk_guard(&self, paths: &[&str], when: &str, notes: &Notes) -> Result<()> {
        let floor = self.gigabytes("C2_MIN_FREE_GB", 2.0);
        if floor <= 0.0 {
            return Ok(());
        }
        let mut seen = vec![];
        for p in paths.iter().copied().chain([self.dir]) {
            let mut q = p;
            while !q.is_empty() && !exists(q) {
                q = if dirname(q) == q { "" } else { dirname(q) };
            }
            let Some(disk) = disk_of(q).filter(|d| !seen.contains(d)) else { continue };
            seen.push(disk.clone());
            let Some(mut free) = free_bytes(q) else { continue };
            if free < floor && is_dir(self.dir) && disk_of(self.dir) == Some(disk) {
                // prune only what reaches the floor (with as much again to spare), and only when that can reach it
                let (total, short) = (self.entries().iter().map(|e| e.size).sum::<u64>() as f64, floor - free);
                if total >= short {
                    self.prune(Some(((total - 2.0 * short) / 0.8).max(0.0)));
                    free = free_bytes(q).unwrap_or(free);
                }
            }
            if free < floor {
                let msg = format!(
                    "disk full: {:.2} GB free on the disk of {} ({}), under the C2_MIN_FREE_GB floor of {:.1} GB; stopping rather than \
                     reading truncated compile output. Free space (work/cache: `uv run tools/ccache.py prune`; kept --keep \
                     directories: c2force --slim) and rerun",
                    free / 1e9, q, when, floor / 1e9
                );
                notes.err(format!("c2trace: {}", msg));
                notes.out(format!("# ERROR {}", msg));
                return Err(Error::DiskFull(msg));
            }
        }
        Ok(())
    }

    pub fn entries(&self) -> Vec<Entry> {
        let size = |d: &str| list(d).iter().filter_map(|n| std::fs::metadata(join(d, n)).ok()).filter(|m| m.is_file()).map(|m| m.len()).sum();
        let one = |n: String| {
            let path = join(self.dir, &n);
            let used = std::fs::metadata(&path).ok().filter(|m| m.is_dir())?.modified().ok()?;
            Some(Entry { used, size: size(&path), path })
        };
        list(self.dir).into_iter().filter_map(one).collect()
    }

    /// Remove least recently used entries until the cache is at most 80% of `limit` (none: the cap); (bytes before, after).
    pub fn prune(&self, limit: Option<f64>) -> (u64, u64) {
        let limit = limit.unwrap_or_else(|| self.cap());
        let mut all = self.entries();
        all.sort_by(|a, b| (a.used, a.size, &a.path).cmp(&(b.used, b.size, &b.path)));
        let before: u64 = all.iter().map(|e| e.size).sum();
        let mut total = before;
        if total as f64 > limit {
            for e in all {
                if total as f64 <= 0.8 * limit {
                    break;
                }
                if self.take_away(&e.path) {
                    total -= e.size;
                }
            }
        }
        (before, total)
    }

    /// prune() at most once every 30 minutes across processes (the time of work/cache/.prune): it walks every entry.
    fn maybe_prune(&self) {
        let mark = join(self.dir, ".prune");
        let age = std::fs::metadata(&mark).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_some_and(|a| a < Duration::from_secs(1800)) {
            return;
        }
        if std::fs::OpenOptions::new().append(true).create(true).open(&mark).is_ok() && touch(&mark).is_ok() {
            self.prune(None);
        }
    }

    pub fn clear(&self) -> Result<()> {
        if is_dir(self.dir) { io(self.dir, std::fs::remove_dir_all(self.dir)) } else { Ok(()) }
    }
}

pub struct Entry {
    pub used: SystemTime,
    pub size: u64,
    pub path: String,
}

#[cfg(unix)]
fn disk_of(p: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| m.dev().to_string())
}

#[cfg(windows)]
fn disk_of(p: &str) -> Option<String> {
    let full = abspath(p);
    exists(p).then(|| full.split('\\').next().unwrap_or("").to_uppercase())
}

#[cfg(unix)]
fn free_bytes(p: &str) -> Option<f64> {
    let c = std::ffi::CString::new(p).ok()?;
    // SAFETY: c is NUL-terminated and `st` is a statvfs the call fills
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(c.as_ptr(), &mut st) == 0).then_some(st.f_bavail as f64 * st.f_frsize as f64)
    }
}

#[cfg(windows)]
fn free_bytes(p: &str) -> Option<f64> {
    crate::win::free_bytes(p).map(|b| b as f64)
}
