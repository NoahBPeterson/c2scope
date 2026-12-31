//! trace: reading c2trace.dll's logs (docs/c2/tracer.md) as tools/c2trace.py and its models do.
//!
//! - `split` = c2trace._split (the value list after `|` of an event line: blank-separated, with `[..]` and `".."`
//!   kept whole), the tokenizer every model's parser runs on every event line (c2regs, c2ncol, c2sched, c2slots, ..);
//! - `Val` / `sval` = c2regs.sval (a hex word, or the string forms `"..."`, `?`, `IL`, `FP`, `GV`);
//! - `events`: a log's lines as typed records and the IL dumps in it, what every reader starts from;
//! - `regs*`: the register report and rasim's snapshot (`c2trace.py regs`; `c2scope trace regs LOG`).
//!
//! - `il`: c2's IL as the tracer dumps it, typed;
//! - `ilcmd` (with `symtab`), `merges`, `loops` (with `listing`, `respell`): the reports of `c2trace.py il`, `merges` and
//!   `loopheads`; their commands: `flowcmd`.
//!
//! The Python side calls `split` and `api::call` in-process through the extension module (crates/pyext);
//! tests/trace_saved.py and tests/regs_saved.py hold saved answers.

pub mod api;
pub mod cmd;
pub mod flowcmd;
pub mod il;
pub mod ilcmd;
pub mod listing;
pub mod loops;
pub mod merges;
pub mod pyjson;
pub mod regs;
pub mod respell;
pub mod symtab;
pub mod events;
pub mod final_il;
pub mod regs_fp;
pub mod regs_hooks;
pub mod regs_missing;
pub mod regs_report;
pub mod regs_snapshot;
pub mod regmap;
pub mod regmap_report;
pub mod scratch;
pub mod scratch_origin;
pub mod scratch_phase;
pub mod scratch_report;
pub mod x86reg;

pub use cmd::run;

/// Python's str.isspace for one char (Rust's is_whitespace plus the ASCII separators 0x1c..0x1f).
pub fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// c2trace._split: blank-separated tokens of an event line's value part; a token keeps `[..]` (nested) and `".."`
/// whole. The level may go negative (an unbalanced `]`): then blanks no longer separate, as in the Python loop.
pub fn split(s: &str) -> Vec<String> {
    let s = s.trim_matches(py_space);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lvl: i64 = 0;
    let mut q = false;
    for ch in s.chars().chain(std::iter::once(' ')) {
        if ch == '"' {
            q = !q;
        } else if ch == '[' && !q {
            lvl += 1;
        } else if ch == ']' && !q {
            lvl -= 1;
        }
        if ch == ' ' && lvl == 0 && !q {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

/// One logged value as c2regs.sval reads it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Val {
    Int(i64),
    Str(String),
}

impl Val {
    pub fn int(&self) -> Option<i64> {
        match self {
            Val::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn is_int(&self) -> bool {
        matches!(self, Val::Int(_))
    }
}

/// Python int(v, 16) for the forms a log holds (optional sign, optional 0x, hex digits, `_` between digits,
/// surrounding blanks); None where Python raises.
pub fn py_hex(v: &str) -> Option<i64> {
    let t = v.trim_matches(py_space);
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let t = if t.len() > 2 && (t.starts_with("0x") || t.starts_with("0X")) {
        let r = &t[2..];
        r.strip_prefix('_').unwrap_or(r)
    } else {
        t
    };
    if t.is_empty() || t.starts_with('_') || t.ends_with('_') || t.contains("__") {
        return None;
    }
    let mut n: i64 = 0;
    for c in t.chars() {
        if c == '_' {
            continue;
        }
        let d = c.to_digit(16)? as i64;
        n = n.checked_mul(16)?.checked_add(d)?;
    }
    Some(if neg { -n } else { n })
}

/// c2regs.sval: a string form stays a string, anything else is a hex number (None: Python's int() would raise).
pub fn sval(v: &str) -> Option<Val> {
    if v.starts_with('"') || matches!(v, "?" | "IL" | "FP" | "GV") {
        return Some(Val::Str(v.to_string()));
    }
    py_hex(v).map(Val::Int)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn splits() {
        assert_eq!(split(r#" 84 "eax x" [a [b c]] d "#), vec!["84", "\"eax x\"", "[a [b c]]", "d"]);
        assert_eq!(split("a ] b c"), vec!["a"]);     // an unbalanced `]`: the rest is dropped, as c2trace._split does
        assert_eq!(split(""), Vec::<String>::new());
        assert_eq!(py_hex("0x_1f"), Some(31));
        assert_eq!(py_hex("1__2"), None);
    }
}
