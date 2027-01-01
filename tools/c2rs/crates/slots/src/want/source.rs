//! The candidate's source text: its blocks, statements and declarations, read well enough to write the levers on them
//! without moving a line. Positions are byte positions.

use crate::types::{err, Error, R};
use regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::LazyLock;
use toolchain::unit::{bytes_of, text_of};

pub const BUILTIN: [&str; 22] = [
    "char", "signed", "unsigned", "short", "int", "long", "float", "double", "bool", "__int64", "__int8", "__int16",
    "__int32", "wchar_t", "uint8", "uint16", "uint32", "int8", "int16", "int32", "DWORD", "WORD",
];
const BUILTIN_MORE: [&str; 3] = ["BYTE", "BOOL", "size_t"];
pub const KEYWORDS: [&str; 19] = [
    "return", "if", "else", "while", "for", "do", "switch", "case", "default", "break", "continue", "goto", "delete",
    "new", "throw", "try", "catch", "sizeof", "typedef",
];
const KEYWORDS_MORE: [&str; 2] = ["using", "namespace"];

pub fn is_keyword(w: &str) -> bool {
    KEYWORDS.contains(&w) || KEYWORDS_MORE.contains(&w)
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// t with comments, string and char literals blanked (same length in bytes, newlines kept).
pub fn mask_text(t: &str) -> String {
    let b = t.as_bytes();
    let mut out = b.to_vec();
    let n = b.len();
    let find = |from: usize, pat: &str| t.as_bytes()[from..].windows(pat.len()).position(|w| w == pat.as_bytes()).map(|k| from + k);
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let mut i = 0;
    while i < n {
        let c = b[i];
        if b[i..].starts_with(b"//") {
            let j = find(i, "\n").unwrap_or(n);
            blank(&mut out, i, j);
            i = j;
        } else if b[i..].starts_with(b"/*") {
            let j = find(i + 2, "*/").map_or(n, |j| j + 2);
            blank(&mut out, i, j);
            i = j;
        } else if c == b'"' || c == b'\'' {
            let mut j = i + 1;
            while j < n && b[j] != c {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            blank(&mut out, i + 1, j.min(n));
            i = j + 1;
        } else if c == b'#' && (i == 0 || b[i - 1] == b'\n') {
            // preprocessor line
            let j = find(i, "\n").unwrap_or(n);
            blank(&mut out, i, j);
            i = j;
        } else {
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// (open brace, close brace) or (start, end) positions.
pub type Span = (usize, usize);

pub struct Source {
    pub text: String,
    /// the text with comments and literals blanked
    pub m: String,
    lstart: Vec<usize>,
    /// by block: the text never changes, and find_decl asks for every block's statements once per element
    statements: RefCell<HashMap<Span, Vec<Span>>>,
}

static DO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^do\b").unwrap());
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\w+").unwrap());

impl Source {
    pub fn new(text: String) -> Source {
        let m = mask_text(&text);
        let lstart = std::iter::once(0).chain(text.bytes().enumerate().filter(|(_, c)| *c == b'\n').map(|(k, _)| k + 1)).collect();
        Source { text, m, lstart, statements: RefCell::new(HashMap::new()) }
    }

    /// Bytes that are not UTF-8 are kept (and written back as they are).
    pub fn open(path: &str) -> R<Source> {
        let b = std::fs::read(path).map_err(|e| Error(format!("{path}: {e}")))?;
        Ok(Source::new(text_of(&b)))
    }

    pub fn file_bytes(text: &str) -> Vec<u8> {
        bytes_of(text)
    }

    /// 1-based
    pub fn line_of(&self, pos: usize) -> i64 {
        self.lstart.partition_point(|&s| s <= pos) as i64
    }

    pub fn pos_of_line(&self, ln: i64) -> R<usize> {
        usize::try_from(ln - 1).ok().and_then(|k| self.lstart.get(k).copied()).ok_or_else(|| Error(format!("the source has no line {ln}")))
    }

    /// (open, close) positions of the function body whose header starts on first_line.
    pub fn body(&self, first_line: i64) -> R<Span> {
        let p = self.pos_of_line(first_line)?;
        let Some(o) = self.m[p..].find('{').map(|k| p + k) else { return err(format!("no function body at line {first_line}")) };
        Ok((o, self.closing(o)))
    }

    fn closing(&self, o: usize) -> usize {
        let mut d = 0;
        for (k, c) in self.m.bytes().enumerate().skip(o) {
            if c == b'{' {
                d += 1;
            } else if c == b'}' {
                d -= 1;
                if d == 0 {
                    return k;
                }
            }
        }
        self.m.len().saturating_sub(1)
    }

    /// Every brace pair inside (o, c), o's pair first, then in the order they close.
    pub fn blocks(&self, (o, c): Span) -> Vec<Span> {
        let (mut out, mut st) = (vec![(o, c)], vec![]);
        for (k, ch) in self.m.bytes().enumerate().take(c).skip(o + 1) {
            if ch == b'{' {
                st.push(k);
            } else if ch == b'}' {
                if let Some(s) = st.pop() {
                    out.push((s, k));
                }
            }
        }
        out
    }

    /// The statements directly in the block (o, c): end is the position after the `;` or `}`.
    pub fn statements(&self, block: Span) -> Vec<Span> {
        if let Some(v) = self.statements.borrow().get(&block) {
            return v.clone();
        }
        let (o, c) = block;
        let m = self.m.as_bytes();
        let skip_ws = |mut k: usize| {
            while k < c && m[k].is_ascii_whitespace() {
                k += 1;
            }
            k
        };
        let mut out = vec![];
        let mut k = o + 1;
        loop {
            k = skip_ws(k);
            if k >= c {
                break;
            }
            let st = k;
            let (mut par, mut br, mut prev) = (0i32, 0i32, 0u8);
            let mut init = vec![];
            let starts_do = DO.is_match(&self.m[k..]);
            while k < c {
                let ch = m[k];
                if ch == b'(' {
                    par += 1;
                } else if ch == b')' {
                    par -= 1;
                } else if ch == b'{' {
                    init.push(matches!(prev, b'=' | b',' | b'(') || par > 0);
                    br += 1;
                } else if ch == b'}' {
                    br -= 1;
                    let was_init = init.pop().unwrap_or(false);
                    if br == 0 && par == 0 && !was_init {
                        let nx = skip_ws(k + 1);
                        let rest = self.m.get(nx..).unwrap_or("");
                        let word = WORD.find(rest).map_or_else(|| rest.chars().take(1).collect::<String>(), |w| w.as_str().to_string());
                        if word != "else" && word != "catch" && !(starts_do && word == "while") && word != ";" {
                            k += 1;
                            break;
                        }
                    }
                } else if ch == b';' && par == 0 && br == 0 {
                    k += 1;
                    break;
                }
                if !ch.is_ascii_whitespace() {
                    prev = ch;
                }
                k += 1;
            }
            out.push((st, k));
        }
        self.statements.borrow_mut().insert(block, out.clone());
        out
    }

    /// Where `name` stands on its own in [a, b): not part of another name, not a member or a qualified name.
    pub fn ident_at(&self, name: &str, a: usize, b: usize) -> Vec<usize> {
        let seg = &self.m[a..b];
        seg.match_indices(name).filter(|&(k, _)| {
            let before = seg[..k].chars().next_back();
            let after = seg[k + name.len()..].chars().next();
            !before.is_some_and(|c| is_word(c) || matches!(c, '.' | '>' | ':')) && !after.is_some_and(is_word)
        }).map(|(k, _)| k).collect()
    }
}

#[derive(Clone, Debug)]
pub struct Decl {
    pub st: usize,
    pub en: usize,
    pub block: Span,
    pub ty: String,
    pub dims: String,
    pub init: bool,
    pub multi: bool,
    pub name: String,
}

fn decl_re(name: &str) -> Option<Regex> {
    Regex::new(&format!(
        r"^\s*((?:(?:const|static|volatile|unsigned|signed|struct|class|register)\s+)*[A-Za-z_][\w:]*(?:\s*<[^;{{}}()]*>)?(?:\s*[*&]+\s*|\s+)){}\s*((?:\[[^\]]*\])*)\s*(=|;|\(|\{{)",
        regex::escape(name)
    ))
    .ok()
}

/// The declaration of `name` in scope at source `line` inside the function body (the latest one before it whose block
/// holds the line).
pub fn find_decl(src: &Source, body: Span, name: &str, line: i64) -> Option<Decl> {
    let rx = decl_re(name)?;
    let at = src.pos_of_line(line).ok()?;
    let mut best: Option<Decl> = None;
    for (bo, bc) in src.blocks(body) {
        for (st, en) in src.statements((bo, bc)) {
            let seg = &src.m[st..en];
            let Some(mm) = rx.captures(seg) else { continue };
            if seg.split_whitespace().next().is_some_and(is_keyword) || src.line_of(st) > line || !(bo <= at && at <= bc) {
                continue;
            }
            if best.as_ref().is_none_or(|b| st > b.st) {
                let semi = &mm[3] == ";";
                let end3 = mm.get(3).map_or(0, |g| g.end());
                best = Some(Decl {
                    st,
                    en,
                    block: (bo, bc),
                    ty: mm[1].trim().to_string(),
                    dims: mm[2].to_string(),
                    init: !semi,
                    multi: semi && src.m[st + end3 - 1..en].contains(','),
                    name: name.to_string(),
                });
            }
        }
    }
    best
}

/// The statements of d's block after d that mention d.name.
pub fn uses_in(src: &Source, d: &Decl) -> Vec<Span> {
    src.statements(d.block).into_iter().filter(|&(st, en)| st >= d.en && !src.ident_at(&d.name, st, en).is_empty()).collect()
}

pub fn base_type_builtin(t: &str) -> bool {
    static NAMES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_]\w*").unwrap());
    let w: Vec<&str> = NAMES.find_iter(t).map(|m| m.as_str())
        .filter(|x| !matches!(*x, "const" | "static" | "volatile" | "unsigned" | "signed" | "register")).collect();
    w.iter().all(|x| BUILTIN.contains(x) || BUILTIN_MORE.contains(x)) || t.trim_end().ends_with('*')
}
