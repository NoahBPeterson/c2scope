//! What the other sweeps (rwsweep, helpersweep, realize; in Python, through crates/pyext) share with tsweep: the name of
//! a run's variant directory and the compiler's error lines of a failed compile.

use regex::Regex;
use std::sync::OnceLock;

/// `<stem>-<hash6>`, the hash of the source's directory, so that two agents' v3.cpp in different directories do not
/// share (and remove) one directory. A stem with capitals also enters the hash: on a case-insensitive file system
/// `r2_D.cpp` and `r2_d.cpp` of one directory would otherwise be one directory. A build other than 14.00 enters it too,
/// and so does `func` (rwsweep, helpersweep, realize: one function per run).
pub fn out_name(path: &str, build: Option<&str>, func: Option<&str>) -> String {
    let base = toolchain::paths::basename(path);
    let stem = toolchain::paths::splitext(base).0.to_string();
    let abs = toolchain::paths::abspath(path);
    let mut key = std::path::Path::new(&abs).parent().map_or(String::new(), |p| p.to_string_lossy().into_owned());
    if stem != stem.to_lowercase() {
        key = format!("{key}\0{stem}");
    }
    if let Some(b) = build {
        key = format!("{key}\0{b}");
    }
    if let Some(f) = func.filter(|f| !f.is_empty()) {
        key = format!("{key}\0f{f}");
    }
    let hash: String = md5(key.as_bytes()).iter().take(3).map(|b| format!("{b:02x}")).collect();
    format!("{stem}-{hash}")
}

/// The compiler's error lines of a failed compile's output, warnings dropped (a C4288 flood buries the C2143); the
/// plain tail when no line says error. At most `n` characters.
pub fn cl_errors(text: &str, n: usize) -> String {
    static ERR: OnceLock<Regex> = OnceLock::new();
    static WARN: OnceLock<Regex> = OnceLock::new();
    let err = ERR.get_or_init(|| Regex::new(r"\b(fatal )?error\b").expect("a constant pattern"));
    let warn = WARN.get_or_init(|| Regex::new(r"\bwarning C\d+").expect("a constant pattern"));
    let errs: Vec<&str> = text.split(['\n', '\r']).filter(|l| err.is_match(l) && !warn.is_match(l)).map(str::trim).collect();
    if errs.is_empty() {
        let skip = text.chars().count().saturating_sub(n);
        text.chars().skip(skip).collect()
    } else {
        errs.join("; ").chars().take(n).collect()
    }
}

/// MD5 (RFC 1321): only to keep the directory names the Python gave.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    let mut h: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend((data.len() as u64).wrapping_mul(8).to_le_bytes());
    for block in msg.chunks_exact(64) {
        let m: Vec<u32> = block.chunks_exact(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])).collect();
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64usize {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let k = (((i as f64 + 1.0).sin().abs()) * 4_294_967_296.0) as u32;
            let x = a.wrapping_add(f).wrapping_add(k).wrapping_add(m[g]);
            (a, d, c) = (d, c, b);
            b = b.wrapping_add(x.rotate_left(S[(i / 16) * 4 + i % 4]));
        }
        for (s, v) in h.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0; 16];
    for (i, w) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn digest() {
        let hex = |d: &[u8]| md5(d).iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&[b'a'; 100]), "36a92cc94a9e0fa21f625f8bfb007adf");
    }
}
