//! c2core: what the c2scope crates share.
//!
//! - the repository root (`C2_ROOT`, else the first ancestor of the executable or of the working directory that has
//!   `tools/c2builds`),
//! - the c2 build tables `tools/c2builds/<build>.json`, selected as tools/c2build.py does (`--c2 BUILD` or
//!   `C2_BUILD`, the same aliases; 14.00 is the default build and has no table),
//! - `--func` matching (c2trace.func_pat / anon_ns / func_match),
//! - reading a JSON input (c2trace snapshots, `symkeys.py export` files).
//!
//! rasim reads its snapshots itself (its model needs no build parameter: the snapshot carries the build).

use regex::Regex;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// tools/c2build.py DEFAULT.
pub const DEFAULT_BUILD: &str = "14.00";

/// tools/c2build.py ALIASES.
pub const ALIASES: &[(&str, &str)] = &[
    ("14.00", DEFAULT_BUILD), ("14.00.50727.762", DEFAULT_BUILD), ("vs2005", DEFAULT_BUILD),
    ("13.10", "13.10.3077"), ("vc71", "13.10.3077"), ("3077", "13.10.3077"), ("3052", "13.10.3052"),
    ("15.00", "15.00.30729.1"), ("15.00.30729.01", "15.00.30729.1"), ("vc9sp1", "15.00.30729.1"),
    ("vs2008sp1", "15.00.30729.1"), ("30729", "15.00.30729.1"),
    ("17.00-rtm", "17.00.50727-x64"), ("vs2012rtm", "17.00.50727-x64"), ("50727-x64", "17.00.50727-x64"),
    ("17.00-x86", "17.00.61030-x86"), ("vs2012-x86", "17.00.61030-x86"), ("vc11-x86", "17.00.61030-x86"),
    ("6251", "14.00.6251-xbox360"), ("xbox360-6251", "14.00.6251-xbox360"), ("xenon-6251", "14.00.6251-xbox360"),
    ("xdk6274", "14.00.6251-xbox360"),
    ("17.00", "17.00.61030-x64"), ("17.00-x64", "17.00.61030-x64"), ("vs2012", "17.00.61030-x64"),
    ("vc11", "17.00.61030-x64"), ("61030", "17.00.61030-x64"),
    ("9044", "13.00.9044"), ("13.00", "13.00.9044"), ("vc6pp", "13.00.9044"),
    ("8966", "12.00.8966"), ("12.00", "12.00.8966"), ("vc6stock", "12.00.8966"),
    ("9466", "13.00.9466"), ("vc70", "13.00.9466"), ("vs2002", "13.00.9466"),
    ("8153", "15.00.8153-xbox360"), ("xbox360", "15.00.8153-xbox360"), ("xenon", "15.00.8153-xbox360"),
    ("19.16", "19.16.27054-x64"), ("19.16-x64", "19.16.27054-x64"), ("vs2017", "19.16.27054-x64"),
    ("vc15", "19.16.27054-x64"), ("vc141", "19.16.27054-x64"), ("27054", "19.16.27054-x64"),
    ("19.16-x86", "19.16.27054-x86"), ("vs2017-x86", "19.16.27054-x86"), ("vc141-x86", "19.16.27054-x86"),
    ("19.29", "19.29.30159-x64"), ("19.29-x64", "19.29.30159-x64"), ("vs2019", "19.29.30159-x64"),
    ("vc16", "19.29.30159-x64"), ("vc142", "19.29.30159-x64"), ("30159", "19.29.30159-x64"),
    ("19.38", "19.38.33145-x64"), ("19.38-x64", "19.38.33145-x64"), ("33145", "19.38.33145-x64"),
];

pub fn die(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1)
}

fn has_tables(p: &Path) -> bool {
    p.join("tools").join("c2builds").is_dir()
}

/// The repository root: `C2_ROOT`, else an ancestor of the executable (tools/c2rs/target/release/c2scope) or of the
/// working directory with tools/c2builds.
pub fn repo_root() -> Option<PathBuf> {
    if let Some(r) = std::env::var_os("C2_ROOT") {
        return Some(PathBuf::from(r));
    }
    let mut starts = vec![];
    if let Ok(e) = std::env::current_exe() {
        starts.push(e);
    }
    if let Ok(c) = std::env::current_dir() {
        starts.push(c);
    }
    for s in starts {
        let mut p = s.as_path();
        loop {
            if has_tables(p) {
                return Some(p.to_path_buf());
            }
            match p.parent() {
                Some(q) => p = q,
                None => break,
            }
        }
    }
    None
}

/// The canonical name of a build (aliases resolved), as c2build.name().
pub fn build_name(b: &str) -> String {
    let b = b.trim();
    let b = if b.is_empty() { DEFAULT_BUILD } else { b };
    ALIASES.iter().find(|(a, _)| *a == b).map(|(_, n)| n.to_string()).unwrap_or_else(|| b.to_string())
}

/// A c2 build table (None: the default build, 14.00, which has none).
pub struct Build {
    pub name: String,
    pub table: Option<Value>,
}

impl Build {
    /// The build named by `sel` (a `--c2` value), else `C2_BUILD`, else 14.00.
    pub fn select(sel: Option<&str>) -> Build {
        let env = std::env::var("C2_BUILD").unwrap_or_default();
        let name = build_name(sel.unwrap_or(&env));
        if name == DEFAULT_BUILD {
            return Build { name, table: None };
        }
        let root = repo_root().unwrap_or_else(|| die("c2scope: cannot find the repository (tools/c2builds); set C2_ROOT"));
        Build::load(&name, &root).unwrap_or_else(|e| die(&e))
    }

    /// The build `name` of the checkout at `root` (the extension module: its process knows no root of its own).
    pub fn load(name: &str, root: &Path) -> Result<Build, String> {
        let name = build_name(name);
        if name == DEFAULT_BUILD {
            return Ok(Build { name, table: None });
        }
        let p = root.join("tools").join("c2builds").join(format!("{}.json", name));
        let text = std::fs::read(&p).map_err(|_| format!("C2_BUILD={}: no build table tools/c2builds/{}.json", name, name))?;
        let table = serde_json::from_slice(&text).map_err(|e| format!("{}: {}", p.display(), e))?;
        Ok(Build { name, table: Some(table) })
    }

    /// A key of the table (c2build.get).
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.table.as_ref().and_then(|t| t.get(key)).filter(|v| !v.is_null())
    }
}

pub fn read_json(path: &str) -> Value {
    let text = std::fs::read(path).unwrap_or_else(|e| die(&format!("{}: {}", path, e)));
    serde_json::from_slice(&text).unwrap_or_else(|e| die(&format!("{}: {}", path, e)))
}

/// c2trace.func_pat: `Class::method` -> `?method@Class@`, `C::C` -> `??0C@`, `::f` -> `?f@@`; others unchanged.
pub fn func_pat(pat: &str) -> String {
    if pat.is_empty() || !pat.contains("::") {
        return pat.to_string();
    }
    let parts: Vec<&str> = pat.split("::").filter(|x| !x.is_empty()).collect();
    if parts.is_empty() {
        return pat.to_string();
    }
    let name = parts[parts.len() - 1];
    let scope = &parts[..parts.len() - 1];
    let end = if scope.is_empty() { "@@" } else { "@" };
    let rev: Vec<&str> = scope.iter().rev().cloned().collect();
    if let Some(last) = scope.last() {
        if name == *last || name == format!("~{}", last) {
            return format!("??{}{}{}", if name.starts_with('~') { "1" } else { "0" }, rev.join("@"), end);
        }
    }
    let mut v = vec![name];
    v.extend(rev);
    format!("?{}{}", v.join("@"), end)
}

/// c2trace.anon_ns: anonymous-namespace hashes removed.
pub fn anon_ns(s: &str) -> String {
    static RX: OnceLock<Regex> = OnceLock::new();
    if !s.contains("?A0x") {
        return s.to_string();
    }
    RX.get_or_init(|| Regex::new(r"\?A0x[0-9a-fA-F]+@").unwrap()).replace_all(s, "?A0x@").into_owned()
}

/// c2trace.func_match: is decorated `name` selected by the --func value `pat` ('' selects everything)? An EH funclet
/// (`?dtor$14@?0??Parent@@..`) holds its parent's name: only a pattern that names a funclet selects one.
pub fn func_match(pat: &str, name: &str) -> bool {
    if pat.is_empty() {
        return true;
    }
    let p = anon_ns(&func_pat(pat));
    let name = anon_ns(name.trim_matches('"'));
    // an EH funclet (?dtor$14@?0??Parent@@..) contains its parent's decorated name: only a pattern that names a funclet selects it
    let funclets = ["dtor$", "catch$", "fin$", "filt$", "catchall$", "unwind$"];
    if name.strip_prefix('?').is_some_and(|n| funclets.iter().any(|f| n.starts_with(f))) && !funclets.iter().any(|f| p.contains(f)) {
        return false;
    }
    let (ln, lp) = (name.chars().count(), p.chars().count());
    name.contains(&p) || (ln >= 79 && lp > ln && p.starts_with(&name))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pats() {
        let got: Vec<String> = ["C::m", "N::C::m", "C::C", "C::~C", "::f", "m@C"].iter().map(|p| func_pat(p)).collect();
        assert_eq!(got, ["?m@C@", "?m@C@N@", "??0C@", "??1C@", "?f@@", "m@C"]);
        let got: Vec<bool> = ["?m@C@@QAEXXZ", "?m@C@N@@QAEXXZ", "?m@C@O@N@@QAEXXZ", "?m@CC@@QAEXXZ", "?m@D@C@@QAEXXZ"]
            .iter().map(|n| func_match("C::m", n)).collect();
        assert_eq!(got, [true, true, true, false, false]);
        let funclet = "?dtor$14@?0??f@C@@QAEXXZ@4HA";
        assert_eq!([func_match("C::f", funclet), func_match("dtor$14", funclet), func_match("", funclet)], [false, true, true]);
    }

    #[test]
    fn aliases_and_tables_1916_1929() {
        for a in ["19.16", "19.16-x64", "vs2017", "vc15", "vc141", "27054"] {
            assert_eq!(build_name(a), "19.16.27054-x64");
        }
        for a in ["19.29", "19.29-x64", "vs2019", "vc16", "vc142", "30159"] {
            assert_eq!(build_name(a), "19.29.30159-x64");
        }
        let b16 = Build::select(Some("vs2017"));
        assert_eq!(b16.name, "19.16.27054-x64");
        assert_eq!(b16.get("partial").and_then(Value::as_bool), Some(true));
        assert_eq!(b16.get("arch").and_then(Value::as_str), Some("x64"));
        assert_eq!(b16.get("regnames").and_then(Value::as_object).map(|m| m.len()), Some(634));

        let b29 = Build::select(Some("vs2019"));
        assert_eq!(b29.name, "19.29.30159-x64");
        assert_eq!(b29.get("partial").and_then(Value::as_bool), Some(true));
        assert_eq!(b29.get("arch").and_then(Value::as_str), Some("x64"));
        assert_eq!(b29.get("regnames").and_then(Value::as_object).map(|m| m.len()), Some(642));
    }
}
