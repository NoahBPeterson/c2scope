//! What equal bytes can hide: a value our source does not return, or an argument it does not pass.

use crate::job::{Job, R};
use crate::record::{CallArgs, CallReview, ReturnReview};
use c2force::directive::Directive;
use c2force::review::{self, Arch_, Rows};
use neartriage::listing::Listing;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

/// A call's callee as the listing names it: the symbol, `mem:SYM` through a named pointer, `indirect` through a register
/// or an address.
pub(crate) fn callee(ops: &str) -> String {
    let o = ops.split_whitespace().collect::<Vec<_>>().join(" ");
    let o = rx!(r"(?i)^(?:SHORT|NEAR|FAR) ").replace(&o, "").into_owned();
    let reg = |s: &str| rx!(r"(?i)^(?:[re]?[a-d]x|[a-d][lh]|[re]?[sd]il?|[re]?[sb]pl?|r\d+[dwb]?|[xy]mm\d+)$").is_match(s);
    if let Some(m) = rx!(r"(?i)^[A-Z]*WORD PTR (?:\w+:)?\[?([^\s\[\]+*]+)\]?$").captures(&o).filter(|m| !reg(&m[1])) {
        return format!("mem:{}", &m[1]);
    }
    if !o.is_empty() && !o.contains(|c: char| c.is_whitespace() || "[]+*,".contains(c)) && !reg(&o) && o != "<target>" {
        return o;
    }
    "indirect".into()
}

/// The code as the reviews read it; None without addresses. Our EH funclets are not its paths.
pub fn rows(l: &Listing) -> Option<Rows> {
    let mut t = l.cs_text();
    let addrs = l.addrs.as_ref().filter(|a| a.len() >= t.len())?;
    let (mut text, mut calls) = (HashMap::new(), HashMap::new());
    if l.listing {
        t.truncate(crate::score::own_code(l, t.len()));
        for (k, x) in t.iter_mut().enumerate().take(l.rows.len()) {
            let (mn, ops) = &l.rows[k];
            // a jump to a symbol (a tail call) is relocated: its bytes decode as a jump to the next instruction
            let jump = x.0 == "jmp" && !rx!(r"(?i:\$L|\[)|^\s*(?:SHORT\s+)?e?[a-d]x\s*$|^\s*e?[sd]i\s*$").is_match(ops);
            if jump {
                x.1 = "<target>".into();
            }
            // frame operands by name: one parameter when a push or pop moved
            let shown = rx!(r"(\$\w*|\btv\d+)\[e[sb]p[^\]]*\]").replace_all(ops, "$1").to_lowercase();
            text.insert(addrs[k], format!("{mn} {}", shown.split_whitespace().collect::<Vec<_>>().join(" ")));
            if mn.eq_ignore_ascii_case("call") || jump {
                calls.insert(addrs[k], callee(ops));
            }
        }
    }
    let r = t.into_iter().enumerate().filter(|(_, x)| x.0 != "npad" && x.0 != "db").map(|(k, x)| (addrs[k], x.0, x.1)).collect();
    Some(Rows { r, text, callee: calls })
}

/// The code of a run the reviews compare: forced, the original's, unforced.
pub struct Codes {
    pub forced: Option<Rows>,
    pub orig: Option<Rows>,
    pub unforced: Option<Rows>,
}

const X86: Arch_ = Arch_ { x64: false };

/// The IL lines of fname at a pass, with the run's inline, dest and flow lines forced.
fn il_at(job: &Job, name: &str, fname: &str, pass: &str, all: &[Directive]) -> Result<Vec<String>, String> {
    let dir = job.dir(name);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    let force = if all.is_empty() { None } else {
        let f = toolchain::paths::join(&dir, "c2force.txt");
        std::fs::write(&f, all.iter().map(|d| format!("{d}\n")).collect::<String>()).map_err(|e| e.to_string())?;
        Some(f)
    };
    let hook = format!("@{pass}@4{}", trace::ilcmd::IlHooks::of(&job.table)?.spec);
    let o = job.trace(&dir, &[hook], force.as_deref(), Some(fname)).map_err(|e| e.text())?;
    let base = |n: &str| n.trim_matches('"').trim_start_matches(['?', '_', '@']).split('@').next().unwrap_or("").to_string();
    let got = trace::eventlog::dumps(&o.log, fname).map_err(|e| e.to_string())?;
    let d = got.iter().find(|d| d.func.trim_matches('"') == fname || base(d.func) == base(fname)).or(got.first());
    d.map(|d| d.lines.iter().map(|l| l.to_string()).collect()).ok_or(format!("function not seen at @{pass}@4 (rc {})", o.status))
}

/// Which severity goes where, each printed.
fn sort(job: &Job, got: Vec<(String, String, String)>, review: &mut Vec<String>, note: &mut Vec<String>) {
    for (sev, _reg, text) in got {
        job.out.say(format!("# {sev}: {text}"));
        if sev == "REVIEW" { review.push(text) } else { note.push(text) }
    }
}

/// Our return type is read (one IL trace) only when the forced code leaves an output register written at a ret.
pub fn returns(job: &Job, fname: &str, c: &Codes, lines: &[String], all: &[Directive]) -> R<ReturnReview> {
    let mut r = ReturnReview::default();
    let Some(f) = &c.forced else { return Ok(r) };
    if !review::pre(false, f).ret {
        r.how = Some("no ret leaves eax / edx / rax / xmm0 written by the function: nothing to review".into());
        return Ok(r);
    }
    let (kind, how) = match il_at(job, "ret-il", fname, "Lower", all) {
        Ok(il) => review::il_return(&il),
        Err(e) => (None, format!("the IL could not be read ({e})")),
    };
    if kind.is_none() {
        job.out.say(format!("# return value: our return type is unknown ({how}); the void / eax review did not run"));
    }
    let got = review::return_review(&X86, kind.as_deref(), &how, Some(f), c.orig.as_ref(), c.unforced.as_ref(), lines);
    (r.kind, r.how) = (kind, Some(how));
    sort(job, got, &mut r.review, &mut r.note);
    Ok(r)
}

/// Our calls are read (one IL trace) only when the forced code leaves an argument register written at a call.
pub fn calls(job: &Job, fname: &str, c: &Codes, lines: &[String], all: &[Directive]) -> R<CallReview> {
    let mut r = CallReview::default();
    let Some(f) = &c.forced else { return Ok(r) };
    let pre = review::pre(false, f);
    if !pre.call {
        r.how = Some(format!("{}: nothing to review", if pre.sites == 0 { "no call" } else { "no call has an argument register written by the function before it" }));
        return Ok(r);
    }
    const PASS: &str = "dop2_PostLowerPreRegAllocGlobalOpts";       // the first pass after lowering: arguments are register moves
    let calls = match il_at(job, "call-il", fname, PASS, all) {
        Ok(il) => review::il_calls(&il, &X86),
        Err(e) => {
            let how = format!("the IL after lowering could not be read ({e})");
            job.out.say(format!("# register arguments: our calls' conventions are unknown ({how}); the call review did not run"));
            r.how = Some(how);
            return Ok(r);
        }
    };
    let how = format!("our calls' register arguments from c2's IL at {PASS} ({} call(s))", calls.len());
    r.calls = Some(calls.iter().map(|x| CallArgs { callee: x.0.clone(), regs: x.2.clone() }).collect());
    let (helpers, lost) = review::call_pairs(f, &calls);
    r.helpers = helpers;
    if !r.helpers.is_empty() && !lost.is_empty() {
        let first = |v: &[String]| v.iter().collect::<std::collections::BTreeSet<_>>().into_iter().take(4).cloned().collect::<Vec<_>>().join(", ");
        job.out.say(format!("# register arguments: {} of our call(s) in c2's IL ({}) pair with no call of the listing; the call review did not cover: {}. Check ecx / edx at them by hand",
            lost.len(), first(&lost), first(&r.helpers)));
        r.unpaired = Some(lost);
    }
    let got = review::call_review(&X86, &calls, &how, Some(f), c.orig.as_ref(), c.unforced.as_ref(), lines);
    r.how = Some(how);
    sort(job, got, &mut r.review, &mut r.note);
    Ok(r)
}

pub fn what(r: &ReturnReview, c: &CallReview) -> String {
    [("our source drops a value retail returns", &r.review), ("retail's call may pass an argument our callee does not take", &c.review)]
        .iter().filter(|x| !x.1.is_empty()).map(|x| x.0).collect::<Vec<_>>().join(" and ")
}
