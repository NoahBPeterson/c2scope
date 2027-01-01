//! listing: two functions' code as the tools compare it, the one version every crate uses.
//!
//! - `asm`: the original's `VA mnemonic operands` text and our /FAsc listing, as `Listing`;
//! - `coff`, `decode` (capstone's spelling), `jumptables`: what the readers need, and crates/neartriage's object and
//!   image readers with them;
//! - `score`: bdiff, rdiff, regdiff and the keys they compare (c2force's readings of two listings too);
//! - `api`: the same for the Python tools (tools/tsweep.py, through crates/pyext).

/// A regex made once.
macro_rules! rx {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).expect("a constant pattern"))
    }};
}

pub mod api;
pub mod asm;
pub mod coff;
pub mod decode;
pub mod jumptables;
pub mod score;

pub use asm::Listing;

/// The register family: `al`, `eax` and `rax` are `a`.
pub fn fam(r: &str) -> &str {
    if r.starts_with("st(") || r.starts_with("xmm") || r.starts_with("ymm") {
        return r;
    }
    match r {
        "eax" | "ax" | "al" | "ah" | "rax" => "a",
        "ecx" | "cx" | "cl" | "ch" | "rcx" => "c",
        "edx" | "dx" | "dl" | "dh" | "rdx" => "d",
        "ebx" | "bx" | "bl" | "bh" | "rbx" => "b",
        "esi" | "si" | "sil" | "rsi" => "si",
        "edi" | "di" | "dil" | "rdi" => "di",
        "ebp" | "bp" | "bpl" | "rbp" => "bp",
        "esp" | "sp" | "spl" | "rsp" => "sp",
        "r8" | "r8d" | "r8w" | "r8b" => "r8",
        "r9" | "r9d" | "r9w" | "r9b" => "r9",
        "r10" | "r10d" | "r10w" | "r10b" => "r10",
        "r11" | "r11d" | "r11w" | "r11b" => "r11",
        "r12" | "r12d" | "r12w" | "r12b" => "r12",
        "r13" | "r13d" | "r13w" | "r13b" => "r13",
        "r14" | "r14d" | "r14w" | "r14b" => "r14",
        "r15" | "r15d" | "r15w" | "r15b" => "r15",
        _ => r,
    }
}

/// Python's int(t, 0) of a number as listings write it ('' is 0).
pub fn pyint(t: &str) -> Option<i64> {
    let t = t.trim();
    if t.is_empty() {
        return Some(0);
    }
    let (neg, b) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let v = if let Some(h) = b.strip_prefix("0x").or_else(|| b.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()? as i64
    } else {
        if b.len() > 1 && b.starts_with('0') && b.bytes().any(|c| c != b'0') {
            return None;
        }
        b.parse::<i64>().ok()?
    };
    Some(if neg { v.wrapping_neg() } else { v })
}
