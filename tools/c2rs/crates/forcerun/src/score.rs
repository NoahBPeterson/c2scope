//! The forced code against the original's.

use crate::record::{Eligibility, Residual, Score};
use c2force::score;
use neartriage::listing::Listing;

type Text = Vec<(String, String)>;

fn with<T>(l: &Listing, f: impl FnOnce(&score::Listing, &Text) -> T) -> T {
    let dec = l.dec();
    f(&score::Listing { dec: &dec, addrs: l.addrs.as_deref(), relocs: l.relocs, symat: l.symat.as_deref() }, &l.cs_text())
}

/// Our listing's key per instruction, and the keys that differ from the original's (c2force::score::differing).
pub fn differing(ours: &Listing, orig: &Listing) -> (Vec<Option<usize>>, Vec<i64>) {
    with(ours, |a, _| with(orig, |b, _| score::differing(false, a, b, orig.va0)))
}

pub fn bdiff(ours: &Listing, orig: &Listing) -> i64 {
    with(ours, |a, _| with(orig, |b, _| score::bdiff_of(false, a, b, orig.va0).0))
}

pub fn score(ours: &Listing, orig: &Listing) -> Score {
    with(ours, |a, _| with(orig, |b, _| Score { bdiff: score::bdiff_of(false, a, b, orig.va0).0, rdiff: score::rdiff_of(false, a, b, orig.va0) }))
}

/// What is left, and the lines that say which tool to use for it.
pub fn residual(ours: &Listing, orig: &Listing, frame_point: bool) -> (Residual, Vec<String>) {
    let r = with(ours, |a, ta| with(orig, |b, tb| score::residual_of(false, (a, ta), (b, tb), orig.va0, frame_point)));
    (Residual { class: r.class, classes: r.classes, detail: r.detail }, r.lines)
}

pub fn pads(ours: &Listing, orig: &Listing) -> (Vec<score::Pad>, i64) {
    with(ours, |a, _| with(orig, |b, _| score::pads_of(false, a, b)))
}

/// The same instructions at the same bytes' shapes.
pub fn same_code(a: &Listing, b: &Listing) -> bool {
    a.rows == b.rows && bdiff(a, b) == 0
}

/// Our listing's EH funclets lie after the function's own code (their offsets start again).
pub fn own_code(l: &Listing, n: usize) -> usize {
    match &l.addrs {
        Some(a) if l.listing && a.len() >= n => (1..n).find(|&k| a[k] < a[k - 1]).unwrap_or(n),
        _ => n,
    }
}

/// `npad`, `lea r, [r]`, `mov edi, edi`, a nop: what aligns a label.
fn is_pad(mn: &str, ops: &str) -> bool {
    let ops = ops.to_lowercase().split_whitespace().collect::<String>().replace("dwordptr", "");
    match mn {
        "npad" | "db" | "int3" | "nop" => true,
        "mov" => ops == "edi,edi",
        "lea" => ops.split_once(',').is_some_and(|(a, b)| {
            let inner = b.strip_prefix('[').and_then(|x| x.strip_suffix(']')).and_then(|x| x.strip_prefix(a));
            inner.is_some_and(|z| z.is_empty() || z.strip_prefix('+').is_some_and(|z| z.trim_start_matches("0x").chars().all(|c| c == '0')))
        }),
        _ => false,
    }
}

/// (instructions, calls, conditional branches, returns), pads and funclets not counted.
pub fn shape(l: &Listing) -> [usize; 4] {
    let t = l.cs_text();
    let mut n = [0; 4];
    for (mn, ops) in &t[..own_code(l, t.len())] {
        let mn = mn.to_lowercase();
        if is_pad(&mn, ops) {
            continue;
        }
        n[0] += 1;
        n[1] += (mn == "call") as usize;
        n[2] += (mn.starts_with('j') && mn != "jmp") as usize;
        n[3] += mn.starts_with("ret") as usize;
    }
    n
}

impl Eligibility {
    pub fn of(ours: &Listing, orig: &Listing) -> Eligibility {
        let (a, b) = (shape(ours), shape(orig));
        let same = a[1..3] == b[1..3];
        Eligibility { n_ours: a[0], n_orig: b[0], calls: [a[1], b[1]], jcc: [a[2], b[2]], rets: [a[3], b[3]], shape_same: same, count_same: a[0] == b[0], eligible: same }
    }
    pub fn line(&self, orig: &str) -> String {
        format!("# eligibility against {} (the original's / ours): {} / {} instructions, calls {} / {}, conditional branches {} / {}, returns {} / {}: {}{}", orig,
            self.n_orig, self.n_ours, self.calls[1], self.calls[0], self.jcc[1], self.jcc[0], self.rets[1], self.rets[0],
            if self.shape_same { "same shape" } else { "the SHAPE DIFFERS" },
            match (self.shape_same, self.count_same) {
                (true, false) => format!(", the instruction counts differ by {}", self.n_orig.abs_diff(self.n_ours)),
                (false, true) => ", the same instruction count".into(),
                _ => String::new(),
            })
    }
}

/// The aligned lines that differ, at most `cap`.
pub fn diff_lines(ours: &Listing, orig: &Listing, cap: usize) -> Vec<String> {
    let text = |l: &Listing| -> Vec<String> { l.cs_text().iter().map(|x| format!("{} {}", x.0, x.1)).collect() };
    let (a, b) = (text(ours), text(orig));
    let (x, y) = metrics::intern(&a, &b);
    let mut out = vec![];
    for (tag, i1, i2, j1, j2) in metrics::opcodes(&x, &y) {
        if tag == metrics::Tag::Equal {
            continue;
        }
        for k in 0..(i2 - i1).max(j2 - j1) {
            if out.len() >= cap {
                out.push("    ... (more)".into());
                return out;
            }
            let l = if i1 + k < i2 { a[i1 + k].as_str() } else { "" };
            out.push(format!("    {:>4}  {:<44} | {}", if l.is_empty() { String::new() } else { (i1 + k).to_string() }, l.chars().take(44).collect::<String>(),
                if j1 + k < j2 { b[j1 + k].as_str() } else { "" }));
        }
    }
    out
}

/// True when the prologue makes ebp the frame pointer.
pub fn ebp_frame(l: &Listing) -> bool {
    l.cs_text().iter().take(8).any(|(mn, ops)| mn == "mov" && ops.split(',').map(str::trim).eq(["ebp", "esp"]))
}
