//! Text helpers of tools/c2force.py: a directive file's lines as the DLLs read them, what a file breaks of a
//! --target's limits, long comment lines wrapped, the call census of two listings (the inline derive's
//! call_stretches), a schedwant lever in words.
//!
//! IN = {"op": ..}:
//!   directive_text {lines: [line]} -> [text]
//!   target_problems {text, target, kinds: [kind], lines, line_bytes, func} -> [problem]
//!   wrap_comments {text, width} -> text
//!   call_stretches {a: [insn], b: [insn], srcl: [line | null], targets: [target], x64}
//!       -> [near: [[line, n]], mine: [[index, target]], more: [[line, n]], less: [[line, n]]]
//!   lever_meaning {label} -> text

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

/// str.splitlines(): the line boundaries Python splits at.
pub fn splitlines(t: &str) -> Vec<&str> {
    let mut out = vec![];
    let mut start = 0;
    let mut it = t.char_indices().peekable();
    while let Some((k, c)) = it.next() {
        let brk = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if !brk {
            continue;
        }
        out.push(&t[start..k]);
        let mut end = k + c.len_utf8();
        if c == '\r' {
            if let Some(&(k2, '\n')) = it.peek() {
                it.next();
                end = k2 + 1;
            }
        }
        start = end;
    }
    if start < t.len() {
        out.push(&t[start..]);
    }
    out
}

/// str.split(): Python's whitespace (the separators above count too).
fn pysplit(t: &str) -> Vec<&str> {
    t.split(|c: char| c.is_whitespace() || matches!(c, '\x1c' | '\x1d' | '\x1e' | '\x1f')).filter(|x| !x.is_empty()).collect()
}

pub fn directive_text(line: &str) -> String {
    let s = line.trim_end_matches(['\r', '\n']);
    let w = pysplit(s);
    if w.is_empty() || w[0].starts_with('#') {
        return String::new();
    }
    let cut = rx!(r"[ \t]#").find(s).map_or(s, |m| &s[..m.start()]);
    pysplit(cut).join(" ")
}

fn target_problems(inp: &Value) -> Value {
    let target = inp["target"].as_str().unwrap_or("");
    let kinds: Vec<&str> = inp["kinds"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let (lines, line_bytes, func) = (inp["lines"].as_u64().unwrap_or(0) as usize, inp["line_bytes"].as_u64().unwrap_or(0) as usize, inp["func"].as_u64().unwrap_or(0) as usize);
    let mut out = vec![];
    let mut n = 0;
    for (k, line) in splitlines(inp["text"].as_str().unwrap_or("")).into_iter().enumerate() {
        let k = k + 1;
        if line.len() > line_bytes {
            out.push(format!("line {}: {} bytes ({}'s DLL reads {} of a line and the rest as another line)", k, line.len(), target, line_bytes));
        }
        let x = directive_text(line);
        if x.is_empty() {
            continue;
        }
        n += 1;
        let p: Vec<&str> = x.split(' ').collect();
        if !kinds.contains(&p[0]) {
            out.push(format!("line {}: kind {} ({} replays {}): {}", k, p[0], target, kinds.join(", "), x.chars().take(80).collect::<String>()));
        }
        if p.len() > 1 && p[1].chars().count() > func {
            out.push(format!("line {}: FUNC of {} characters ({}'s DLL compares {}, so the line never applies)", k, p[1].chars().count(), target, func));
        }
    }
    if n > lines {
        out.push(format!("{} directive lines ({}'s DLL reads {})", n, target, lines));
    }
    json!(out)
}

fn wrap_comments(text: &str, width: usize) -> String {
    let mut out: Vec<String> = vec![];
    for line in splitlines(text) {
        if line.len() <= width || !directive_text(line).is_empty() {
            out.push(line.to_string());
            continue;
        }
        let mut cur = String::new();
        for w in line.split(' ') {
            let nxt = if cur.is_empty() { w.to_string() } else { format!("{} {}", cur, w) };
            if !cur.is_empty() && nxt.len() > width {
                out.push(std::mem::replace(&mut cur, format!("#   {}", w)));
            } else {
                cur = nxt;
            }
        }
        while cur.len() > width {
            let cut: usize = cur.char_indices().nth(width.saturating_sub(8)).map_or(cur.len(), |(k, _)| k);
            out.push(cur[..cut].to_string());
            cur = format!("#   {}", &cur[cut..]);
        }
        out.push(cur);
    }
    out.join("\n") + if text.ends_with('\n') { "\n" } else { "" }
}

/// Where our code and the original's differ around calls. A source line stands with each stretch of ours.
#[derive(Clone, Debug, Default)]
pub struct Calls {
    /// a call only the original makes, and how many more instructions ours has there
    pub near: Vec<(Option<i64>, i64)>,
    /// the instructions of ours that call what the original does not
    pub mine: Vec<usize>,
    /// stretches where ours has two or more instructions more, fewer
    pub more: Vec<(Option<i64>, i64)>,
    pub less: Vec<(Option<i64>, i64)>,
}

/// a, b: `mnemonic operands`; srcl: the source line of each instruction of ours. Calls match whatever they call.
pub fn calls(a: &[String], b: &[String], srcl: &[Option<i64>], x64: bool) -> Calls {
    let reg = if x64 {
        rx!(r"\b(?:[re]?[abcd]x|[abcd][lh]|[re]?[sd]i|[sd]il|[re]?[sb]p|[sb]pl|r(?:[89]|1[0-5])[dwb]?|x?mm\d+)\b")
    } else {
        rx!(r"\b(?:e?[abcd]x|[abcd][lh]|e?[sd]i|[sd]il|e?[sb]p)\b")
    };
    let sh = |t: &String| -> String {
        if t.starts_with("call") {
            return "call".into();
        }
        rx!(r"\b(?:0x[0-9a-f]+|\d+)\b").replace_all(&reg.replace_all(t, "R"), "N").into_owned()
    };
    let (sa, sb): (Vec<String>, Vec<String>) = (a.iter().map(sh).collect(), b.iter().map(sh).collect());
    let (x, y) = metrics::intern(&sa, &sb);
    let mut out = Calls::default();
    for (tag, i1, i2, j1, j2) in metrics::opcodes(&x, &y) {
        if tag.name() == "equal" {
            continue;
        }
        let line = if srcl.is_empty() { None } else { srcl[i1.min(srcl.len() - 1)] };
        let nb = b[j1..j2].iter().filter(|t| t.starts_with("call")).count() as i64;
        let na: Vec<usize> = (i1..i2).filter(|&i| a[i].starts_with("call")).collect();
        let d = (i2 - i1) as i64 - (j2 - j1) as i64;
        for _ in 0..(nb - na.len() as i64).max(0) {
            out.near.push((line, (d + nb).max(1)));
        }
        if na.len() as i64 > nb {
            out.mine.extend(&na[nb as usize..]);
        }
        if d >= 2 {
            out.more.push((line, d));
        } else if d <= -2 {
            out.less.push((line, -d));
        }
    }
    out
}

fn call_stretches(inp: &Value) -> Value {
    let strs = |k: &str| -> Vec<String> { inp[k].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default() };
    let srcl: Vec<Option<i64>> = inp["srcl"].as_array().into_iter().flatten().map(Value::as_i64).collect();
    let r = calls(&strs("a"), &strs("b"), &srcl, inp["x64"].as_bool().unwrap_or(false));
    json!([r.near, r.mine.iter().map(|&i| json!([i, inp["targets"][i]])).collect::<Vec<_>>(), r.more, r.less])
}

fn lever_meaning(label: &str) -> String {
    let mut out = vec![];
    for p in label.split(" + ") {
        if let Some(m) = rx!(r"^ns:(\d+)([+-])1$").captures(p) {
            let plus = &m[2] == "+";
            out.push(format!("one {} use of lex {}'s result inside the region{}", if plus { "more" } else { "fewer" }, &m[1], if plus { " (or it feeds a push)" } else { "" }));
        } else if let Some(m) = rx!(r"^(un)?alias:(\d+)$").captures(p) {
            out.push(if m.get(1).is_some() {
                format!("lex {} stops aliasing the region's other memory accesses (read a local or parameter whose address is not taken, or a typed access instead of a cast one)", &m[2])
            } else {
                format!("lex {} becomes a store the scheduler cannot separate from the object's other stores", &m[2])
            });
        } else if let Some(m) = rx!(r"^cut:(\d+)>(\d+)\(([\w+-]+)\)$").captures(p) {
            let (a, b, t) = (&m[1], &m[2], &m[3]);
            let k = if t.starts_with("mem") { "mem" } else { t.split('+').next().unwrap_or("") };
            out.push(match k {
                "true" => format!("lex {} stops computing from lex {}'s value (another operand)", b, a),
                "anti" => format!("a register reuse between lex {} and {} goes away (another allocation, not a source edit as such)", a, b),
                "output" => format!("a register reuse between lex {} and {} goes away (another allocation)", a, b),
                "control" => format!("lex {} stops being ordered after lex {} by control (a branch or call boundary moves)", b, a),
                "volatile" => format!("the volatile order between lex {} and {} goes away (a non-volatile access)", a, b),
                "mem" => format!("lex {} and {} stop aliasing (one of them a local / parameter whose address is not taken, or both through one base register at disjoint offsets)", a, b),
                _ => format!("the {} edge lex {} > {} goes away", t, a, b),
            });
        } else if let Some(m) = rx!(r"^lat0:(\d+)>(\d+)$").captures(p) {
            out.push(format!("the reload lex {} of lex {}'s store gets latency 0 (the stored variable also referenced through its address)", &m[2], &m[1]));
        } else {
            out.push(p.to_string());
        }
    }
    out.join("; and ")
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    Ok(match inp["op"].as_str().unwrap_or("") {
        "directive_text" => json!(inp["lines"].as_array().map(|a| a.iter().map(|x| directive_text(x.as_str().unwrap_or(""))).collect::<Vec<_>>()).unwrap_or_default()),
        "target_problems" => target_problems(inp),
        "wrap_comments" => json!(wrap_comments(inp["text"].as_str().unwrap_or(""), inp["width"].as_u64().unwrap_or(0) as usize)),
        "call_stretches" => call_stretches(inp),
        "lever_meaning" => json!(lever_meaning(inp["label"].as_str().unwrap_or(""))),
        "derive_kinds" => match crate::kinds::parse(inp["text"].as_str(), inp["dest"] == true) {
            Ok(k) => json!({"kinds": k.iter().map(|k| k.name()).collect::<Vec<_>>()}),
            Err(e) => json!({"error": e}),
        },
        op => return Err(format!("text: unknown op {}", op)),
    })
}
