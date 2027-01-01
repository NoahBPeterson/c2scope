//! One traced compile with the slots hooks (crates/toolchain), or a kept log and listing in its place (--replay).

use crate::build::BuildInfo;
use crate::listing::{self, attach, listing_slots};
use crate::parse::{self, snapshot, FuncTrace};
use crate::types::*;
use toolchain::error::Notes;
use toolchain::run::{Runners, TraceRequest, Tracer};
use toolchain::paths::{basename, splitext};
use toolchain::unit::Map as UnitMap;
use toolchain::workspace::Workspace;

/// What a compile left.
pub struct Traced {
    pub status: i32,
    pub output: String,
    pub log: String,
    /// the /FAsc listing
    pub asm: String,
    /// the directory the compile made for itself (removed by the caller)
    pub temp: Option<String>,
}

/// Why there is no trace: a message, or the toolchain's error (its text and exit status).
pub enum Failed {
    Message(Error),
    Tool(toolchain::error::Error),
}

impl From<Error> for Failed {
    fn from(e: Error) -> Failed {
        Failed::Message(e)
    }
}

pub fn temp_dir(prefix: &str) -> R<String> {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("{prefix}{}_{nanos}_{n}", std::process::id()));
    std::fs::create_dir_all(&d).map_err(|e| Error(format!("{}: {e}", d.display())))?;
    Ok(d.to_string_lossy().into_owned())
}

pub fn trace(ws: &Workspace, info: &BuildInfo, src: &str, cl: &[String], keep: Option<&str>, notes: &Notes) -> Result<Traced, Failed> {
    let temp = match keep {
        Some(_) => None,
        None => Some(temp_dir("c2slots_")?),
    };
    let dir = keep.map(str::to_string).or_else(|| temp.clone()).unwrap_or_default();
    let mut req = TraceRequest::default();
    req.src = src.to_string();
    req.hooks = info.expanded_hooks();
    req.cl = cl.to_vec();
    req.keep = Some(dir.clone());
    let got = Tracer::new(ws, Runners::default(), notes).and_then(|t| t.run(&req)).map_err(Failed::Tool)?;
    let kept = got.kept.unwrap_or(dir);
    let stem = splitext(basename(src)).0;
    Ok(Traced {
        status: got.status,
        output: got.output,
        log: got.log,
        asm: std::path::Path::new(&kept).join(format!("{stem}.asm")).to_string_lossy().into_owned(),
        temp,
    })
}

/// The functions of a log that `func` selects, the one named exactly `func` first.
pub fn functions(log: &str, info: &BuildInfo, func: &str) -> R<Vec<FuncTrace>> {
    let mut funcs: Vec<FuncTrace> = parse::parse(log, info)?.into_iter()
        .filter(|f| func.is_empty() || c2core::func_match(func, &f.name)).collect();
    funcs.sort_by_key(|f| f.name.trim_matches('"') != func);
    Ok(funcs)
}

/// A function's snapshot with the names of its listing (none when the listing lacks it or is not there).
pub fn named_snapshot(f: &FuncTrace, info: &BuildInfo, asm: &str, unit: Option<&UnitMap>) -> R<Snapshot> {
    let mut s = snapshot(f, info);
    s.unit = unit.cloned();
    if std::path::Path::new(asm).exists() {
        let text = listing::read_text(asm)?;
        if let Some(syms) = listing_slots(&text, &f.name) {
            s.listing = attach(f, &s, &syms);
        }
    }
    Ok(s)
}
