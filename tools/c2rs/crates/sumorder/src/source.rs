//! The text side of sumorder: one C++ unit read as text, its function and the helpers defined in the unit, and the edits
//! each construct class makes. No edit adds a line, so every line of a trace stays comparable with the base's.

use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Replace the bytes at..end by text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edit {
    pub at: usize,
    pub end: usize,
    pub text: String,
}

/// A construct class. Every one is listed in the report, tried or not.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Class {
    Subscript,
    HelperParams,
    HelperBody,
    HelperLayer,
    ArgLocal,
    ResultLocal,
    TargetRef,
    RefTwice,
    ConstName,
    ValueName,
    LoopVar,
    OpSwap,
    OpLayer,
    Names,
}

pub const CLASSES: [Class; 14] = [Class::Subscript, Class::HelperParams, Class::HelperBody, Class::HelperLayer, Class::ArgLocal,
    Class::ResultLocal, Class::TargetRef, Class::RefTwice, Class::ConstName, Class::ValueName, Class::LoopVar, Class::OpSwap,
    Class::OpLayer, Class::Names];

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Subscript => "subscript",
            Class::HelperParams => "helper-params",
            Class::HelperBody => "helper-body",
            Class::HelperLayer => "helper-layer",
            Class::ArgLocal => "arg-local",
            Class::ResultLocal => "result-local",
            Class::TargetRef => "target-ref",
            Class::RefTwice => "ref-twice",
            Class::ConstName => "const-name",
            Class::ValueName => "value-name",
            Class::LoopVar => "loop-var",
            Class::OpSwap => "op-swap",
            Class::OpLayer => "op-layer",
            Class::Names => "names",
        }
    }
    pub fn what(self) -> &'static str {
        match self {
            Class::Subscript => "v[i] through begin(), a pointer to the first element",
            Class::HelperParams => "one call's helper with its parameters in the other order, or one by value",
            Class::HelperBody => "one call's helper with a named reference or a named result inside",
            Class::HelperLayer => "one call through one more inline function",
            Class::ArgLocal => "an argument named by a reference before the statement",
            Class::ResultLocal => "a helper's result kept in a named local",
            Class::TargetRef => "the assigned object named by a reference",
            Class::RefTwice => "a reference declared twice, one use through the second",
            Class::ConstName => "a float constant named by a local",
            Class::ValueName => "an array element passed to a call named by a local",
            Class::LoopVar => "a loop variable declared before its loop",
            Class::OpSwap => "the operands of a + or * exchanged",
            Class::OpLayer => "a + - * through an inline function: its parameters in order, reversed, or by value",
            Class::Names => "N more initialised locals at the start of a block",
        }
    }
    /// How far from ordinary source an edit is: sets are ranked by the sum.
    pub fn cost(self) -> usize {
        match self {
            Class::ArgLocal | Class::ResultLocal | Class::ConstName | Class::ValueName | Class::LoopVar | Class::OpSwap => 1,
            Class::Subscript | Class::TargetRef | Class::RefTwice | Class::Names => 2,
            Class::HelperParams | Class::HelperBody | Class::HelperLayer | Class::OpLayer => 3,
        }
    }
    pub fn parse(s: &str) -> Option<Class> {
        CLASSES.iter().copied().find(|c| c.name() == s)
    }
}

/// One change of the source: its class, the line it is on, what it does, the edits.
#[derive(Clone, Debug)]
pub struct Instance {
    pub class: Class,
    pub line: usize,
    pub what: String,
    pub edits: Vec<Edit>,
}

/// An inline function with a body in the unit. Offsets are into the text.
#[derive(Clone, Debug)]
pub struct Helper {
    pub name: String,
    /// `static inline rgl::vector4`: everything before the name
    pub head: String,
    /// the return type without static / inline
    pub ret: String,
    pub params: Vec<Param>,
    /// the offset of its first word
    pub start: usize,
    pub body: (usize, usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub ty: String,
    pub name: String,
}

pub struct Unit {
    pub text: String,
    /// the text with comments, strings and preprocessor lines blanked, byte for byte
    pub code: Vec<u8>,
}

fn rx(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

pub fn mask(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let blank = |out: &mut Vec<u8>, a: usize, z: usize| out[a..z].iter_mut().filter(|c| **c != b'\n').for_each(|c| *c = b' ');
    let (mut i, mut fresh) = (0, true);
    while i < b.len() {
        let start = i;
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                blank(&mut out, start, i);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i = (i + 2).min(b.len());
                blank(&mut out, start, i);
            }
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(b.len());
                blank(&mut out, start + 1, i.saturating_sub(1).max(start + 1));
                fresh = false;
            }
            b'#' if fresh => {
                while i < b.len() && (b[i] != b'\n' || b[i - 1] == b'\\') {
                    i += 1;
                }
                blank(&mut out, start, i);
            }
            c => {
                fresh = c == b'\n' || (fresh && c.is_ascii_whitespace());
                i += 1;
            }
        }
    }
    out
}

impl Unit {
    pub fn new(text: String) -> Unit {
        let code = mask(&text);
        Unit { text, code }
    }

    pub fn line(&self, at: usize) -> usize {
        self.text.as_bytes()[..at.min(self.text.len())].iter().filter(|c| **c == b'\n').count() + 1
    }

    fn code_str(&self, a: usize, z: usize) -> String {
        String::from_utf8_lossy(&self.code[a..z]).into_owned()
    }

    /// The offset just after the bracket that closes the one at `at`.
    pub fn close(&self, at: usize) -> Option<usize> {
        let open = self.code[at];
        let shut = match open {
            b'(' => b')',
            b'[' => b']',
            _ => b'}',
        };
        let mut depth = 0;
        for (i, &c) in self.code.iter().enumerate().skip(at) {
            if c == open {
                depth += 1;
            } else if c == shut {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
        }
        None
    }

    fn skip_ws(&self, mut i: usize) -> usize {
        while i < self.code.len() && self.code[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    }

    /// Definitions `name(..) [const] {` outside function bodies, `name` as written (`mesh::set_part`).
    pub fn definitions(&self) -> Vec<Helper> {
        let mut out = vec![];
        let (mut i, mut start) = (0, 0);
        while i < self.code.len() {
            match self.code[i] {
                b';' | b'}' => start = i + 1,
                b'{' => {
                    let head = self.code_str(start, i);
                    static SCOPE: OnceLock<Regex> = OnceLock::new();
                    if rx(&SCOPE, r"^\s*(?:template\s*<[^{}]*>\s*)?(?:typedef\s+)?(?:namespace|class|struct|union|extern)\b[^()]*$").is_match(&head) {
                        start = i + 1;
                    } else {
                        let end = self.close(i).unwrap_or(self.code.len());
                        out.extend(self.definition(start, i, end));
                        start = end;
                        i = end;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        out
    }

    fn definition(&self, start: usize, open: usize, end: usize) -> Option<Helper> {
        let mut p = start;
        while p < open && self.code[p] != b'(' {
            p += 1;
        }
        if p == open {
            return None;
        }
        let z = self.close(p)?;
        let mut a = p;
        while a > start && self.code[a - 1].is_ascii_whitespace() {
            a -= 1;
        }
        let e = a;
        while a > start && (is_word(self.code[a - 1]) || matches!(self.code[a - 1], b':' | b'~')) {
            a -= 1;
        }
        let name = self.code_str(a, e);
        if name.is_empty() {
            return None;
        }
        let head = self.code_str(start, a).split_whitespace().collect::<Vec<_>>().join(" ");
        let ret = head.split(' ').filter(|w| !matches!(*w, "static" | "inline" | "__forceinline" | "__inline")).collect::<Vec<_>>().join(" ");
        let params = split_args(&self.code_str(p + 1, z - 1)).iter().filter_map(|t| param(t)).collect();
        Some(Helper { name, head, ret, params, start: self.skip_ws(start), body: (open, end) })
    }

    /// The definition `func` names: a decorated name or `Class::method`.
    pub fn function(&self, func: &str) -> Option<Helper> {
        let path = name_path(func);
        let last = path.last()?.clone();
        let mut hits: Vec<(usize, Helper)> = self.definitions().into_iter().filter_map(|d| {
            let have: Vec<&str> = d.name.split("::").filter(|x| !x.is_empty()).collect();
            if *have.last()? != last {
                return None;
            }
            let same = have.iter().rev().zip(path.iter().rev()).take_while(|(a, b)| **a == b.as_str()).count();
            (same == have.len().min(path.len())).then_some((same, d))
        }).collect();
        hits.sort_by_key(|h| std::cmp::Reverse(h.0));
        hits.into_iter().next().map(|h| h.1)
    }
}

/// `?set_part@mesh@rgl@@QAE..` -> [rgl, mesh, set_part]; `mesh::set_part` -> [mesh, set_part]
pub fn name_path(func: &str) -> Vec<String> {
    let Some(rest) = func.strip_prefix('?') else {
        return func.split("::").filter(|x| !x.is_empty()).map(str::to_string).collect();
    };
    let q = rest.split("@@").next().unwrap_or("");
    let mut v: Vec<String> = q.split('@').map(str::to_string).collect();
    if let Some(c) = v[0].strip_prefix("?0").map(str::to_string) {
        v[0] = c.clone();
        v.insert(1, c);
    }
    v.reverse();
    v
}

fn split_args(t: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (vec![], 0i32, String::new());
    for c in t.chars() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth <= 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn param(t: &str) -> Option<Param> {
    static P: OnceLock<Regex> = OnceLock::new();
    let m = rx(&P, r"^(.*[\s&*])([A-Za-z_]\w*)$").captures(t)?;
    Some(Param { ty: m[1].trim().to_string(), name: m[2].to_string() })
}

/// `const T&` -> T
fn referred(ty: &str) -> Option<&str> {
    Some(ty.strip_prefix("const ")?.strip_suffix('&')?.trim())
}

fn signature(ps: &[Param]) -> String {
    ps.iter().map(|p| format!("{} {}", p.ty, p.name)).collect::<Vec<_>>().join(", ")
}

/// A statement of the function: offsets of its first byte and just past its `;`.
#[derive(Clone, Copy, Debug)]
struct Stmt {
    at: usize,
    end: usize,
}

pub struct Gen<'a> {
    pub u: &'a Unit,
    pub f: Helper,
    pub helpers: BTreeMap<String, Helper>,
    out: Vec<Instance>,
}

impl<'a> Gen<'a> {
    pub fn new(u: &'a Unit, f: Helper) -> Gen<'a> {
        let helpers = u.definitions().into_iter().filter(|h| h.body.0 < f.body.0 && !h.name.contains(':') && !h.ret.is_empty()
            && (h.head.contains("inline"))).map(|h| (h.name.clone(), h)).collect();
        Gen { u, f, helpers, out: vec![] }
    }

    pub fn all(mut self, classes: &[Class]) -> Vec<Instance> {
        let stmts = self.statements();
        let blocks = self.blocks();
        self.subscripts();
        self.calls(&stmts);
        self.refs(&blocks);
        self.constants(&blocks);
        self.values(&stmts);
        self.loops();
        self.operators(&stmts);
        self.names(&blocks);
        let mut v = std::mem::take(&mut self.out);
        v.retain(|i| classes.contains(&i.class));
        v
    }

    fn add(&mut self, class: Class, at: usize, what: String, edits: Vec<Edit>) {
        self.out.push(Instance { class, line: self.u.line(at), what, edits });
    }

    fn src(&self, a: usize, z: usize) -> &'a str {
        &self.u.text[a..z]
    }

    /// Expression statements: from after `;`, `{`, `}` (or a for / if head) to the `;`.
    fn statements(&self) -> Vec<Stmt> {
        let c = &self.u.code;
        let (mut out, mut i) = (vec![], self.f.body.0 + 1);
        let mut at = i;
        while i < self.f.body.1 {
            match c[i] {
                b'(' | b'[' => {
                    let z = self.u.close(i).unwrap_or(self.f.body.1);
                    let w = self.word_before(i);
                    i = z;
                    if matches!(w.as_str(), "for" | "if" | "while" | "switch") {
                        at = i;
                    }
                    continue;
                }
                b'{' | b'}' => at = i + 1,
                b';' => {
                    let a = self.u.skip_ws(at);
                    if a < i {
                        out.push(Stmt { at: a, end: i + 1 });
                    }
                    at = i + 1;
                }
                _ => {}
            }
            i += 1;
        }
        out
    }

    fn word_before(&self, mut i: usize) -> String {
        while i > 0 && self.u.code[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
        let e = i;
        while i > 0 && is_word(self.u.code[i - 1]) {
            i -= 1;
        }
        self.u.code_str(i, e)
    }

    /// Blocks of the function, (just past `{`, the `}`), the body first. Initialisers `= {` are none.
    fn blocks(&self) -> Vec<(usize, usize)> {
        (self.f.body.0..self.f.body.1).filter(|&i| self.u.code[i] == b'{').filter(|&i| {
            let p = self.u.code[..i].iter().rposition(|x| !x.is_ascii_whitespace());
            p.map_or(true, |p| self.u.code[p] != b'=')
        }).filter_map(|i| self.u.close(i).map(|z| (i + 1, z - 1))).collect()
    }

    fn block_of(blocks: &[(usize, usize)], at: usize) -> (usize, usize) {
        blocks.iter().copied().filter(|b| b.0 <= at && at < b.1).max_by_key(|b| b.0).unwrap_or(blocks[0])
    }

    /// The start of the postfix expression that ends before `z`: `kf.frames[i].verts` of `kf.frames[i].verts[j]`.
    fn postfix_start(&self, z: usize) -> usize {
        let c = &self.u.code;
        let mut i = z;
        loop {
            if i > 0 && matches!(c[i - 1], b')' | b']') {
                let (shut, open) = if c[i - 1] == b')' { (b')', b'(') } else { (b']', b'[') };
                let mut depth = 0;
                while i > 0 {
                    i -= 1;
                    depth += if c[i] == shut { 1 } else if c[i] == open { -1 } else { 0 };
                    if depth == 0 {
                        break;
                    }
                }
                if i > 0 && (is_word(c[i - 1]) || matches!(c[i - 1], b')' | b']')) {
                    continue;
                }
                if c[i] == b'(' {
                    return i;
                }
            }
            while i > 0 && is_word(c[i - 1]) {
                i -= 1;
            }
            if i > 0 && c[i - 1] == b'.' {
                i -= 1;
            } else if i > 1 && c[i - 2] == b'-' && c[i - 1] == b'>' || i > 1 && c[i - 2] == b':' && c[i - 1] == b':' {
                i -= 2;
            } else {
                return i;
            }
        }
    }

    fn subscripts(&mut self) {
        for i in self.f.body.0..self.f.body.1 {
            if self.u.code[i] != b'[' || i == 0 || !(is_word(self.u.code[i - 1]) || matches!(self.u.code[i - 1], b')' | b']')) {
                continue;
            }
            let (a, Some(z)) = (self.postfix_start(i), self.u.close(i)) else { continue };
            // a declaration's extent (`float v[6]`) has a type before the name
            let before = self.u.code[..a].iter().rposition(|x| !x.is_ascii_whitespace()).map_or(b';', |p| self.u.code[p]);
            if a == i || (is_word(before) && self.word_before(a) != "return") || self.u.code_str(i + 1, z - 1).trim().parse::<i64>().is_ok() {
                continue;
            }
            let (x, ix) = (self.src(a, i), self.src(i + 1, z - 1));
            for t in [format!("(*({x}.begin() + ({ix})))"), format!("{x}.begin()[{ix}]"), format!("(&{x}[0])[{ix}]")] {
                self.add(Class::Subscript, a, format!("`{}` as `{}`", self.src(a, z), t), vec![Edit { at: a, end: z, text: t }]);
            }
        }
    }

    /// Calls in the function of the unit's own inline helpers: (offset of the name, of the `(`, end).
    fn own_calls(&self) -> Vec<(usize, usize, usize, Helper)> {
        let mut out = vec![];
        let c = &self.u.code;
        for p in self.f.body.0..self.f.body.1 {
            if c[p] != b'(' {
                continue;
            }
            let w = self.word_before(p);
            let Some(h) = self.helpers.get(&w) else { continue };
            let a = self.u.code_str(0, p).rfind(&w).unwrap_or(p);
            if a > 0 && matches!(c[a - 1], b'.' | b'>' | b':') {
                continue;
            }
            if let Some(z) = self.u.close(p) {
                out.push((a, p, z, h.clone()));
            }
        }
        out
    }

    fn calls(&mut self, stmts: &[Stmt]) {
        for (n, (a, p, z, h)) in self.own_calls().into_iter().enumerate() {
            let args = split_args(self.src(p + 1, z - 1));
            if args.len() != h.params.len() || args.is_empty() {
                continue;
            }
            let after = h.body.1;
            let body = self.src(h.body.0, h.body.1).replace('\n', " ");
            let plain_body = !body.contains("//");
            let names = h.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ");
            let twin = |g: &mut Self, class: Class, tag: String, what: String, ps: &[Param], body: String, args: Option<Vec<String>>| {
                let t = format!("{}__so{}_{}", h.name, n, tag);
                let def = format!(" {} {}({}) {}", h.head, t, signature(ps), body);
                // only the name when the arguments stay: an edit inside them can then go with this one
                let call = args.map_or(Edit { at: a, end: a + h.name.len(), text: t.clone() }, |v| Edit { at: a, end: z, text: format!("{}({})", t, v.join(", ")) });
                g.add(class, a, what, vec![Edit { at: after, end: after, text: def }, call]);
            };
            if plain_body {
                if h.params.len() > 1 {
                    let ps: Vec<Param> = h.params.iter().rev().cloned().collect();
                    twin(self, Class::HelperParams, "r".into(), format!("`{}` with its parameters reversed", h.name), &ps, body.clone(),
                         Some(args.iter().rev().cloned().collect()));
                }
                for (k, q) in h.params.iter().enumerate() {
                    let Some(ty) = referred(&q.ty) else { continue };
                    let mut ps = h.params.clone();
                    ps[k].ty = ty.to_string();
                    twin(self, Class::HelperParams, format!("v{k}"), format!("`{}` taking `{}` by value", h.name, q.name), &ps, body.clone(), None);
                    let mut ps = h.params.clone();
                    ps[k].name = format!("{}_in", q.name);
                    let b = format!("{{ {} {} = {}_in; {}", q.ty, q.name, q.name, &body[1..]);
                    twin(self, Class::HelperBody, format!("n{k}"), format!("`{}` with a second reference for `{}`", h.name, q.name), &ps, b, None);
                }
                static RET: OnceLock<Regex> = OnceLock::new();
                if let Some(m) = rx(&RET, r"^\{\s*return\s+([^;{}]*);\s*\}$").captures(&body) {
                    if h.ret != "void" && !h.ret.contains('&') {
                        twin(self, Class::HelperBody, "l".into(), format!("`{}` with its result in a named local", h.name), &h.params,
                             format!("{{ {} so_r = {}; return so_r; }}", h.ret, &m[1]), None);
                    }
                }
            }
            if h.ret != "void" {
                twin(self, Class::HelperLayer, "w".into(), format!("`{}` through an inline function that calls it", h.name), &h.params,
                     format!("{{ return {}({}); }}", h.name, names), None);
            }
            let Some(s) = stmts.iter().find(|s| s.at <= a && z <= s.end) else { continue };
            let stmt = self.src(s.at, s.end);
            let assign = self.assignment(*s);
            if assign.is_none() && !(s.at == a && z + 1 >= s.end) {
                continue;                   // (a declaration cannot move into a block)
            }
            for (k, q) in h.params.iter().enumerate() {
                static SIMPLE: OnceLock<Regex> = OnceLock::new();
                if referred(&q.ty).is_none() || rx(&SIMPLE, r"^\w+$").is_match(&args[k]) {
                    continue;
                }
                let mut b = args.clone();
                b[k] = "so_a".into();
                let call = format!("{}({})", h.name, b.join(", "));
                let t = format!("{{ {} so_a = {}; {}{}{} }}", q.ty, args[k], self.src(s.at, a), call, self.src(z, s.end));
                self.add(Class::ArgLocal, a, format!("`{}` named before `{}`", args[k], stmt), vec![Edit { at: s.at, end: s.end, text: t }]);
            }
            if let Some(eq) = assign {
                let whole = self.u.skip_ws(eq + 1) == a && self.u.skip_ws(z) + 1 == s.end;
                if whole && h.ret != "void" && !h.ret.contains('&') {
                    let t = format!("{{ {} so_t = {}; {} so_t; }}", h.ret, self.src(a, z), self.src(s.at, eq + 1));
                    self.add(Class::ResultLocal, a, format!("the result of `{}` named", self.src(a, z)), vec![Edit { at: s.at, end: s.end, text: t }]);
                    let lhs = self.src(s.at, eq).trim();
                    let t = format!("{{ {}& so_d = {}; so_d ={} }}", h.ret, lhs, self.src(eq + 1, s.end));
                    self.add(Class::TargetRef, s.at, format!("`{}` named by a reference", lhs), vec![Edit { at: s.at, end: s.end, text: t }]);
                }
            }
        }
    }

    /// The offset of a plain assignment's `=` in statement s, when the left side is an object that exists.
    fn assignment(&self, s: Stmt) -> Option<usize> {
        let c = &self.u.code;
        let mut i = s.at;
        while i < s.end {
            match c[i] {
                b'(' | b'[' => {
                    i = self.u.close(i)?;
                    continue;
                }
                b'=' if c[i + 1] != b'=' && !matches!(c[i - 1], b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'|' | b'&' | b'^' | b'%') => {
                    let e = s.at + self.u.code_str(s.at, i).trim_end().len();
                    return (self.postfix_start(e) == s.at).then_some(i);
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    fn uses(&self, name: &str, a: usize, z: usize) -> Vec<usize> {
        let c = &self.u.code;
        let n = name.as_bytes();
        (a..z.saturating_sub(n.len() - 1)).filter(|&i| &c[i..i + n.len()] == n && !is_word(c[i - 1]) && !c.get(i + n.len()).is_some_and(|x| is_word(*x))
            && c[i - 1] != b'.' && !(c[i - 1] == b'>' && c[i - 2] == b'-')).collect()
    }

    fn refs(&mut self, blocks: &[(usize, usize)]) {
        static R: OnceLock<Regex> = OnceLock::new();
        let r = rx(&R, r"(?:^|[;{}\s])((?:const\s+)?[A-Za-z_][\w:]*(?:<[^;<>]*>)?\s*&\s*)([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);");
        let (b0, body) = (self.f.body.0, self.u.code_str(self.f.body.0, self.f.body.1));
        let mut from = 0;
        while let Some(m) = r.captures_at(&body, from) {
            from = m.get(3).unwrap().end();
            let (ty, name) = (m[1].trim().to_string(), m[2].to_string());
            let end = b0 + m.get(0).unwrap().end();
            let at = b0 + m.get(1).unwrap().start();
            let init = self.src(b0 + m.get(3).unwrap().start(), b0 + m.get(3).unwrap().end());
            let twin = (2..).map(|n| format!("{name}_{n}")).find(|t| self.uses(t, self.f.body.0 + 1, self.f.body.1).is_empty()).unwrap();
            let decl = Edit { at: end, end, text: format!(" {} {} = {};", ty, twin, init) };
            let z = Self::block_of(blocks, at).1;
            for (k, u) in self.uses(&name, end, z).into_iter().take(8).enumerate() {
                let e = Edit { at: u, end: u + name.len(), text: twin.clone() };
                self.add(Class::RefTwice, at, format!("`{name}` declared twice, use {} (line {}) through the second", k + 1, self.u.line(u)), vec![decl.clone(), e]);
            }
        }
    }

    fn constants(&mut self, blocks: &[(usize, usize)]) {
        static F: OnceLock<Regex> = OnceLock::new();
        let body = self.u.code_str(self.f.body.0, self.f.body.1);
        let mut by: BTreeMap<(usize, String), Vec<(usize, usize)>> = BTreeMap::new();
        for m in rx(&F, r"-?\b\d+\.\d*(?:[eE][-+]?\d+)?f\b").find_iter(&body) {
            let at = self.f.body.0 + m.start();
            // `a -0.5f` is a subtraction, not a constant
            let p = self.u.code[..at].iter().rposition(|x| !x.is_ascii_whitespace()).map_or(b';', |p| self.u.code[p]);
            let minus = m.as_str().starts_with('-') && (is_word(p) || matches!(p, b')' | b']'));
            let (at, t) = if minus { (at + 1, &m.as_str()[1..]) } else { (at, m.as_str()) };
            by.entry((Self::block_of(blocks, at).0, t.to_string())).or_default().push((at, self.f.body.0 + m.end()));
        }
        for (n, ((b, lit), at)) in by.into_iter().enumerate() {
            let mut edits = vec![Edit { at: b, end: b, text: format!(" float so_c{n} = {lit};") }];
            edits.extend(at.iter().map(|&(a, z)| Edit { at: a, end: z, text: format!("so_c{n}") }));
            self.add(Class::ConstName, at[0].0, format!("`{lit}` named ({} use{})", at.len(), if at.len() == 1 { "" } else { "s" }), edits);
        }
    }

    fn values(&mut self, stmts: &[Stmt]) {
        static A: OnceLock<Regex> = OnceLock::new();
        static D: OnceLock<Regex> = OnceLock::new();
        let body = self.u.code_str(self.f.body.0, self.f.body.1);
        let arrays: Vec<(String, String)> = rx(&D, r"\b(int|unsigned|float|short|char)\s+(\w+)\s*\[\s*\d+\s*\]\s*;").captures_iter(&body)
            .map(|m| (m[1].to_string(), m[2].to_string())).collect();
        for (ty, name) in arrays {
            let pat = Regex::new(&format!(r"\b{}\s*\[\s*(\d+)\s*\]", regex::escape(&name))).unwrap();
            let mut seen: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
            for m in rx(&A, r"\([^()]*\)").find_iter(&body) {
                for e in pat.captures_iter(m.as_str()) {
                    let w = e.get(0).unwrap();
                    let a = self.f.body.0 + m.start() + w.start();
                    seen.entry(e[1].to_string()).or_default().push((a, a + w.len()));
                }
            }
            let Some(first) = seen.values().flatten().map(|x| x.0).min() else { continue };
            let Some(s) = stmts.iter().rfind(|s| s.at <= first) else { continue };
            for (k, at) in seen {
                let mut edits = vec![Edit { at: s.at, end: s.at, text: format!("{ty} so_{name}{k} = {name}[{k}]; ") }];
                edits.extend(at.iter().map(|&(a, z)| Edit { at: a, end: z, text: format!("so_{name}{k}") }));
                self.add(Class::ValueName, at[0].0, format!("`{name}[{k}]` named before its {} use{}", at.len(), if at.len() == 1 { "" } else { "s" }), edits);
            }
        }
    }

    fn loops(&mut self) {
        static L: OnceLock<Regex> = OnceLock::new();
        let body = self.u.code_str(self.f.body.0, self.f.body.1);
        for m in rx(&L, r"\bfor\s*\(\s*((?:unsigned\s+)?[A-Za-z_][\w:]*\s+)(\w+)\s*=").captures_iter(&body) {
            let at = self.f.body.0 + m.get(0).unwrap().start();
            let ty = m.get(1).unwrap();
            self.add(Class::LoopVar, at, format!("`{} {}` declared before its loop", ty.as_str().trim(), &m[2]), vec![
                Edit { at, end: at, text: format!("{} {}; ", ty.as_str().trim(), &m[2]) },
                Edit { at: self.f.body.0 + ty.start(), end: self.f.body.0 + ty.end(), text: String::new() }]);
        }
    }

    /// The end of the postfix expression (or number) that starts at i; None where none does.
    fn postfix_end(&self, mut i: usize) -> Option<usize> {
        let c = &self.u.code;
        let first = i;
        if c[i] == b'(' {
            i = self.u.close(i)?;
        }
        loop {
            match c[i] {
                x if is_word(x) => i += 1,
                b'.' => i += 1,
                b'-' if c[i + 1] == b'>' => i += 2,
                b':' if c[i + 1] == b':' => i += 2,
                b'(' | b'[' if i > first => i = self.u.close(i)?,
                _ => return (i > first).then_some(i),
            }
        }
    }

    /// Binary + - * between two postfix expressions, where the operator binds exactly those two.
    fn operators(&mut self, stmts: &[Stmt]) {
        static NUM: OnceLock<Regex> = OnceLock::new();
        let num = rx(&NUM, r"^[\d.]");
        let c = &self.u.code;
        let back = |i: usize| c[..i].iter().rposition(|x| !x.is_ascii_whitespace()).unwrap_or(0);
        let mut n = 0;
        for s in stmts {
            for i in s.at + 1..s.end {
                let op = c[i];
                if !matches!(op, b'+' | b'-' | b'*') || matches!(c[i + 1], b'=' | b'>') || c[i + 1] == op || c[i - 1] == op {
                    continue;
                }
                let l1 = back(i) + 1;
                let l0 = self.postfix_start(l1);
                let r0 = self.u.skip_ws(i + 1);
                let Some(r1) = self.postfix_end(r0) else { continue };
                if l0 >= l1 || l0 < s.at {
                    continue;
                }
                let (before, after) = (c[back(l0)], c[self.u.skip_ws(r1)]);
                let word = self.word_before(l0);
                let tight = |x: u8| matches!(x, b'*' | b'/' | b'%');
                // `T* p`, `-a * b`, `a - b + c`, `a * b + c` at the `+`
                if (l0 > s.at && is_word(before) && word != "return") || tight(before) || before == b'-' || (op != b'*' && tight(after)) || (op == b'*' && l0 == s.at) {
                    continue;
                }
                let (a, b) = (self.src(l0, l1), self.src(r0, r1));
                if num.is_match(a) && num.is_match(b) {
                    continue;
                }
                n += 1;
                let (o, whole) = (op as char, self.src(l0, r1));
                if op != b'-' {
                    self.add(Class::OpSwap, l0, format!("`{whole}` as `{b} {o} {a}`"), vec![Edit { at: l0, end: r1, text: format!("{b} {o} {a}") }]);
                }
                for (k, sig, flip, what) in [("s", "const A& a, const B& b", false, "parameters in order"), ("r", "const B& b, const A& a", true, "parameters reversed"),
                                             ("v", "A a, const B& b", false, "the left one by value"), ("w", "const A& a, B b", false, "the right one by value")] {
                    let (pre, ty) = if flip { ("class B, class A", "A") } else { ("class A, class B", "A") };
                    let def = format!("template<{pre}> static inline {ty} so_op{n}{k}({sig}) {{ return a {o} b; }} ");
                    let call = if flip { format!("so_op{n}{k}({b}, {a})") } else { format!("so_op{n}{k}({a}, {b})") };
                    let at = self.f.start;
                    self.add(Class::OpLayer, l0, format!("`{whole}` through an inline function, {what}"),
                             vec![Edit { at, end: at, text: def }, Edit { at: l0, end: r1, text: call }]);
                }
            }
        }
    }

    /// `names` with N = 1; the search scales it.
    fn names(&mut self, blocks: &[(usize, usize)]) {
        for (n, b) in blocks.iter().enumerate() {
            self.add(Class::Names, b.0, "1 more initialised local at the start of this block".into(), vec![Edit { at: b.0, end: b.0, text: name_decls(n, 1) }]);
        }
    }
}

pub fn name_decls(block: usize, n: usize) -> String {
    (0..n).map(|k| format!(" int so_n{block}_{k} = 0;")).collect()
}

/// Do the two sets of edits touch the same text? Two insertions at one place do not.
pub fn clash(a: &[Edit], b: &[Edit]) -> bool {
    a.iter().any(|x| b.iter().any(|y| x.at < y.end && y.at < x.end))
}

pub fn apply(text: &str, sets: &[&[Edit]]) -> String {
    let mut all: Vec<&Edit> = sets.iter().flat_map(|s| s.iter()).collect();
    all.sort_by_key(|e| (e.at, e.end));
    let (mut out, mut at) = (String::with_capacity(text.len() + 256), 0);
    for e in all {
        out.push_str(&text[at..e.at]);
        out.push_str(&e.text);
        at = e.end;
    }
    out.push_str(&text[at..]);
    out
}

/// The changed lines as a patch (no line is added or removed by an edit, so line k answers line k).
pub fn patch(name: &str, a: &str, b: &str) -> String {
    let mut out = format!("--- {name}\n+++ {name}\n");
    for (i, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            out += &format!("@@ -{0} +{0} @@\n-{1}\n+{2}\n", i + 1, x, y);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "struct V { float x, y; V(float a, float b) : x(a), y(b) {} };\n\
static inline V rot(const V& m, const V& p) /* { */\n{\n    return V(m.x * p.x, m.y * p.y);\n}\n\
void A::f(const V& m)\n{\n    for (int i = 0; i < n; i++)\n        q[i].v = rot(m, q[i].v);   // rot(\n    V& r = q[0].v;\n    g(r.x * 0.5f - 0.5f);\n}\n";

    #[test]
    fn reads_and_edits() {
        let u = Unit::new(SRC.into());
        let f = u.function("?f@A@@QAEXABUV@@@Z").unwrap();
        assert_eq!(f.name, "A::f");
        let g = Gen::new(&u, f);
        assert_eq!(g.helpers["rot"].params[1], Param { ty: "const V&".into(), name: "p".into() });
        let v = g.all(&CLASSES);
        let made = |c: Class| -> Vec<String> { v.iter().filter(|i| i.class == c).map(|i| apply(SRC, &[&i.edits])).collect() };
        assert_eq!(made(Class::Subscript).len(), 6);
        assert!(made(Class::Subscript)[1].contains("q.begin()[i].v = rot(m, q[i].v);"));
        assert!(made(Class::HelperParams)[0].contains("rot__so0_r(q[i].v, m);"));
        assert!(made(Class::HelperParams)[0].contains("static inline V rot__so0_r(const V& p, const V& m) {"));
        assert!(made(Class::ResultLocal)[0].contains("{ V so_t = rot(m, q[i].v); q[i].v = so_t; }"));
        assert!(made(Class::TargetRef)[0].contains("{ V& so_d = q[i].v; so_d = rot(m, q[i].v); }"));
        assert!(made(Class::ArgLocal)[0].contains("{ const V& so_a = q[i].v; q[i].v = rot(m, so_a); }"));
        assert!(made(Class::RefTwice)[0].contains("V& r_2 = q[0].v;\n    g(r_2.x"));
        assert!(made(Class::ConstName)[0].contains("g(r.x * so_c0 - so_c0);"));
        assert!(made(Class::LoopVar)[0].contains("int i; for (i = 0;"));
        assert!(made(Class::OpSwap).iter().any(|t| t.contains("g(0.5f * r.x - 0.5f);")));
        assert!(made(Class::OpLayer).iter().any(|t| t.contains("return a * b; } void A::f(") && t.contains("g(so_op1r(0.5f, r.x) - 0.5f);")));
        for i in &v {
            assert_eq!(apply(SRC, &[&i.edits]).lines().count(), SRC.lines().count(), "{}", i.what);
        }
    }
}
