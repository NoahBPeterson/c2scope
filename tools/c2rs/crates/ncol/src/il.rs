//! A modern build's IL dump lines (19.16, 19.29, 19.38) in 17.00's layout, which ncolsim reads. (The text of the lines is
//! what the export carries.)
use crate::build::zmm;

/// The opcode of a REG leaf; SYMBOL, CONST, .. SCALED follow it.
const OPREG_1700: u32 = 0x4fb;
const OPREG_1700_X86: u32 = 0x528;

fn opreg(build: &str) -> Option<u32> {
    match build {
        "19.16.27054-x64" => Some(0x6aa),
        "19.16.27054-x86" => Some(0x703),
        "19.29.30159-x64" => Some(0x70a),
        "19.38.33145-x64" => Some(0x7aa),
        _ => None,
    }
}

fn hex(w: &[u32]) -> String {
    w.iter().map(|x| format!("{x:x}")).collect::<Vec<_>>().join(" ")
}

/// The raw words of the tuples and leaves (`R`) and symbols (`S`):
/// a symbol is [sym, type, key, name, flags, 0, root, sub, .., size, off] there, 17.00's [sym, type, name, flags, root, sub, 0, 0, 0,
/// key, size, off]; a leaf's opcode is further up, its type word has flags above 0xffff, and a REG leaf's
/// address-component flag moved from 0x80 to 0x20.
pub fn raw_words(lines: &[String], build: &str) -> Result<Vec<String>, String> {
    if build.starts_with("17.00") {
        return Ok(lines.to_vec());
    }
    let from = opreg(build);
    let to = if build.ends_with("-x86") { OPREG_1700_X86 } else { OPREG_1700 };
    let mut in_leaf = false;
    lines.iter().map(|ln| {
        let words = |s: &str| s.split_whitespace().map(|x| u32::from_str_radix(x, 16).map_err(|_| format!("IL dump: {ln:?}: {x:?} is no word"))).collect::<Result<Vec<u32>, _>>();
        Ok(match ln.as_bytes().first() {
            Some(b'B' | b'L' | b'K' | b'I') => {
                in_leaf = false;
                ln.clone()
            }
            Some(b'R') => {
                let (addr, rest) = ln[1..].trim_start().split_once(' ').unwrap_or((ln[1..].trim(), ""));
                let mut w = words(rest)?;
                if build.starts_with("19.38") {
                    w.insert(0, 0); // tuples and leaves have no leading vtable word there
                }
                if std::mem::replace(&mut in_leaf, true) && w.len() > 4 {
                    if let Some(op) = from.filter(|op| (*op..=op + 8).contains(&w[2])) {
                        w[2] -= op - to;
                    }
                    w[4] &= 0xffff;
                    if w[3] & 0xff == 1 && w.len() > 7 && w[7] & 0x20 != 0 {
                        w[7] = w[7] & !0x20 | 0x80;
                    }
                }
                format!("R {addr} {}", hex(&w))
            }
            Some(b'S') => {
                let w = words(&ln[1..])?;
                if w.len() < 12 {
                    ln.clone()
                } else {
                    format!("S {}", hex(&[w[0], w[1] & 0xffff, w[3], w[4], w[6], w[7], 0, 0, 0, w[2], w[10], w[11]]))
                }
            }
            _ => ln.clone(),
        })
    }).collect()
}

/// The operands of one side: separated by blanks that are not inside a `[..]`.
fn operands(t: &str) -> Vec<String> {
    let (mut out, mut cur, mut level) = (vec![], String::new(), 0);
    for ch in t.trim().chars().chain([' ']) {
        if ch == '[' && (level > 0 || cur.is_empty() || cur.ends_with('+')) {
            level += 1;
        } else if ch == ']' && level > 0 {
            level -= 1;
        }
        if ch == ' ' && level == 0 {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

/// AVX-512's names of the first 16 registers in a tuple's operands, `zmmN[h]`, as 17.00's `ymmN[h]`; the bank names (fxmmNl ..)
/// stay, and so do the upper halves (ymm6h..ymm15h) a call clobbers.
pub fn register_names(lines: &[String]) -> Vec<String> {
    let name = |s: &str| zmm(s).filter(|(n, _)| n.parse::<u32>().is_ok_and(|n| n < 16)).map(|(n, h)| format!("ymm{n}{}", if h { "h" } else { "" }));
    let one = |tok: String| -> String {
        if tok.starts_with('[') {
            return tok;
        }
        let Some((body, ty)) = tok.rsplit_once(':') else { return tok };
        let (reg, var) = body.split_once('=').map_or((body, None), |(a, b)| (a, Some(b)));
        match (name(reg), var) {
            (Some(r), Some(v)) => format!("{r}={v}:{ty}"),
            (Some(r), None) => format!("{r}:{ty}"),
            (None, _) => tok,
        }
    };
    let side = |s: &str| operands(s).into_iter().map(one).collect::<Vec<_>>().join(" ");
    lines.iter().map(|ln| {
        let Some((head, ops)) = ln.split_once(" | ").filter(|_| ln.starts_with("I ")) else { return ln.clone() };
        let (d, s) = ops.split_once("<-").unwrap_or((ops, ""));
        let (s, tail) = s.strip_suffix(" ->").map_or((s, ""), |s| (s, " ->"));
        let (d, s) = (side(d), side(s));
        if d.is_empty() { format!("{head} | <- {s}{tail}") } else { format!("{head} | {d} <- {s}{tail}") }
    }).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn names() {
        let l = ["I 0 mov 3 | zmm3h:9020 zmm17:9020 <- [ax:8+zmm1:4] zmm2=x$1:5008 fxmm3s:5004 ->".to_string(), "B 0 1".into()];
        assert_eq!(super::register_names(&l)[0], "I 0 mov 3 | ymm3h:9020 zmm17:9020 <- [ax:8+zmm1:4] ymm2=x$1:5008 fxmm3s:5004 ->");
        assert_eq!(super::register_names(&l)[1], "B 0 1");
    }
}
