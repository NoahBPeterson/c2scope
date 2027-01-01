//! The source edits that make a model edit (docs/c2/slotwant.md "LEVERS"), written so that no source line moves.

use super::source::{base_type_builtin, find_decl, is_keyword, uses_in, Decl, Source, Span};
use super::{Kind, Want};
use crate::types::*;
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

/// (position, the text there, the new text) on the original source.
pub type Rep = (usize, String, String);

#[derive(Clone, Debug)]
pub struct Edit {
    pub name: String,
    pub what: String,
    pub reps: Vec<Rep>,
    pub note: String,
    /// element name stems a `share:` renames
    pub alias: HashMap<String, String>,
}

impl Edit {
    fn new(name: String, what: String, reps: Vec<Rep>) -> Edit {
        Edit { name, what, reps, note: String::new(), alias: HashMap::new() }
    }

    pub fn apply(&self, text: &str) -> R<String> {
        let mut out = text.to_string();
        let mut reps: Vec<&Rep> = self.reps.iter().collect();
        reps.sort_by_key(|r| std::cmp::Reverse(r.0));
        for (pos, old, new) in reps {
            if out.get(*pos..pos + old.len()) != Some(old.as_str()) {
                return err(format!("{}: its replacements overlap", self.name));
            }
            out.replace_range(*pos..pos + old.len(), new);
        }
        Ok(out)
    }

    /// The changed lines.
    pub fn diff(&self, src: &Source) -> R<String> {
        let new = self.apply(&src.text)?;
        let cut = |l: &str| l.trim().chars().take(110).collect::<String>();
        Ok(src.text.split('\n').zip(new.split('\n')).enumerate().filter(|(_, (a, b))| a != b)
            .map(|(k, (a, b))| format!("    L{}: {}\n      -> {}", k + 1, cut(a), cut(b))).collect::<Vec<_>>().join("\n"))
    }
}

/// The text with every character but newlines blanked, byte for byte.
fn blank(text: &str) -> String {
    text.bytes().map(|c| if c == b'\n' { '\n' } else { ' ' }).collect()
}

/// The statement's text as one line.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

static DECLARED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:const\s+|static\s+|unsigned\s+|struct\s+)*[A-Za-z_][\w:]*(?:\s*<[^;{}()]*>)?[\s*&]+([A-Za-z_]\w*)\s*(?:\[[^\]]*\])*\s*(?:=|;|\(|,)").unwrap()
});

pub fn lever_narrow(src: &Source, d: &Decl, late: bool) -> Option<Edit> {
    let us = uses_in(src, d);
    let (first_use, last_use) = (*us.first()?, *us.last()?);
    let sts = src.statements(d.block);
    let ist: Vec<usize> = sts.iter().map(|x| x.0).collect();
    let mut start = d.st;
    let mut reps: Vec<Rep> = vec![];
    let text = src.text[d.st..d.en].to_string();
    if late {
        let next = ist.iter().position(|&s| s == d.st).and_then(|k| sts.get(k + 1))?;
        if d.init || d.multi || first_use.0 == next.0 {
            return None; // nothing to move (or not movable)
        }
        start = first_use.0;
        reps.push((d.st, text.clone(), blank(&text)));
    }
    // the range [start, last_use end) must not hold a declaration used after it
    let k0 = ist.iter().position(|&s| s == start)?;
    let k1 = ist.iter().position(|&s| s == last_use.0)?;
    if k1 == sts.len() - 1 {
        return None; // the scope already ends after the last use: a new block ends it at the same place
    }
    for &(st, en) in sts.get(k0..=k1)? {
        let seg = &src.m[st..en];
        if let Some(mm) = DECLARED.captures(seg) {
            if !seg.split_whitespace().next().is_some_and(is_keyword) && mm[1] != d.name
                && sts[k1 + 1..].iter().any(|&(a, b)| !src.ident_at(&mm[1], a, b).is_empty())
            {
                return None;
            }
        }
    }
    reps.push((last_use.1, String::new(), " }".into()));
    if late {
        reps.push((start, String::new(), format!("{{ {} ", one_line(&text))));
    } else {
        reps.push((start, String::new(), "{ ".into()));
    }
    let what = format!("{{ {} .. L{} }}", if late {
        format!("move `{}` down to L{},", d.name, src.line_of(start))
    } else {
        format!("`{}` from L{}", d.name, src.line_of(d.st))
    }, src.line_of(last_use.1 - 1));
    Some(Edit::new(format!("{}{}@L{}", if late { "narrow-late:" } else { "narrow:" }, d.name, src.line_of(d.st)), what, reps))
}

static ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_]\w*)\s*=([^=]|$)").unwrap());

/// The statement on source line `line` is `NAME = EXPR;` and NAME was declared `T NAME;` earlier in the same block,
/// with no mention in between: the declaration deleted and the statement written `T NAME = EXPR;`. The result of EXPR
/// is then built in NAME instead of in a temporary that is copied to it: one frame element fewer, and the temporaries
/// of the expression get other partners in the packer.
pub fn lever_init(src: &Source, body: Span, line: i64) -> Option<Edit> {
    for block in src.blocks(body) {
        let sts = src.statements(block);
        for &(st, en) in &sts {
            let seg = &src.m[st..en];
            let lead = seg.len() - seg.trim_start().len();
            if src.line_of(st + lead) != line {
                continue;
            }
            let Some(mm) = ASSIGN.captures(seg).filter(|m| !is_keyword(&m[1])) else { continue };
            let name = mm[1].to_string();
            let Some(d) = find_decl(src, body, &name, line) else { continue };
            if d.init || d.multi || !d.dims.is_empty() || d.block != block || d.st >= st {
                continue;
            }
            if sts.iter().any(|&(a, b)| d.en <= a && a < st && !src.ident_at(&name, a, b).is_empty()) {
                continue;
            }
            let pos = st + mm.get(1)?.start();
            let text = &src.text[d.st..d.en];
            let decl_line = src.line_of(d.st + text.len() - text.trim_start().len());
            return Some(Edit::new(
                format!("init:{name}@L{line}"),
                format!("`{} {name} = ..;` at L{line}: the declaration of L{decl_line} and the assignment as one statement", d.ty),
                vec![(d.st, text.to_string(), blank(text)), (pos, String::new(), format!("{} ", d.ty))],
            ));
        }
    }
    None
}

pub fn lever_widen(src: &Source, body: Span, d: &Decl) -> Option<Edit> {
    if d.init || d.multi || !(!d.dims.is_empty() || base_type_builtin(&d.ty)) || d.block == body {
        return None;
    }
    let txt = &src.text[d.st..d.en];
    let one = one_line(txt);
    let reps = vec![(d.st, txt.to_string(), blank(txt)), (body.0 + 1, String::new(), format!(" {one}"))];
    Some(Edit::new(format!("widen:{}@L{}", d.name, src.line_of(d.st)),
                   format!("`{one}` moved up to the function body (L{})", src.line_of(body.0)), reps))
}

/// Y's uses renamed to X, Y's declaration deleted; X declared in the block that holds both.
pub fn lever_share(src: &Source, body: Span, dx: &Decl, dy: &Decl) -> Option<Edit> {
    if dx.ty != dy.ty || dx.dims != dy.dims || dx.init || dy.init || dx.multi || dy.multi {
        return None;
    }
    // the innermost block holding both declarations
    let b = src.blocks(body).into_iter().filter(|b| b.0 <= dx.st.min(dy.st) && dx.en.max(dy.en) <= b.1).max_by_key(|b| b.0)?;
    let (tx, ty) = (src.text[dx.st..dx.en].to_string(), src.text[dy.st..dy.en].to_string());
    let mut reps: Vec<Rep> = vec![(dy.st, ty.clone(), blank(&ty))];
    for (st, en) in uses_in(src, dy) {
        reps.extend(src.ident_at(&dy.name, st, en).into_iter().map(|p| (st + p, dy.name.clone(), dx.name.clone())));
    }
    // another declaration of X's name at B's own level (C2086 if X's is written beside it): a plain one of the same
    // type before both is reused; any other makes the edit one we cannot write here
    let one = one_line(&tx);
    let again = Regex::new(&format!(r"^\s*[^;=(){{}}]*[\s*&]{}\s*(?:\[[^\]]*\])*\s*[;=(]", regex::escape(&dx.name))).ok()?;
    let other: Vec<Span> = src.statements(b).into_iter().filter(|&(st, en)| {
        st != dx.st && st != dy.st && again.is_match(&src.m[st..en]) && !src.m[st..en].split_whitespace().next().is_some_and(is_keyword)
    }).collect();
    let reuse: Vec<Span> =
        other.iter().copied().filter(|o| one_line(&src.text[o.0..o.1]) == one && o.0 < dx.st.min(dy.st)).collect();
    if !other.is_empty() && (other.len() > 1 || reuse.is_empty()) {
        return None;
    }
    if let Some(r) = reuse.first() {
        if dx.block != b || dx.st != r.0 {
            reps.push((dx.st, tx.clone(), blank(&tx)));
        }
    } else if dx.block != b {
        reps.push((dx.st, tx.clone(), blank(&tx)));
        reps.push((b.0 + 1, String::new(), format!(" {one}")));
    }
    if reps.iter().any(|(_, old, new)| new.len() != old.len() && old.contains('\n')) {
        return None;
    }
    let mut ed = Edit::new(format!("share:{},{}", dx.name, dy.name),
                           format!("one `{}` for both (L{} and L{})", dx.name, src.line_of(dx.st), src.line_of(dy.st)), reps);
    ed.alias = [(format!("_{}", dy.name), format!("_{}", dx.name)), (dy.name.clone(), dx.name.clone())].into();
    Some(ed)
}

/// An array's dimension from the element's byte size.
pub fn lever_size(src: &Source, d: &Decl, n: i64, esize: i64) -> Option<Edit> {
    static DIM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([^\]]*)\]").unwrap());
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\d+\s*$").unwrap());
    let dims: Vec<String> = DIM.captures_iter(&d.dims).map(|m| m[1].to_string()).collect();
    let [dim] = &dims[..] else { return None };
    if !NUMBER.is_match(dim) {
        return None;
    }
    let old: i64 = dim.trim().parse().ok()?;
    if old == 0 || esize % old != 0 {
        return None;
    }
    let per = esize / old;
    if per == 0 || n % per != 0 {
        return None;
    }
    let new = n / per;
    let bracket = format!("[{dim}]");
    let k = src.text[d.st..d.en].find(&bracket)?;
    let mut ed = Edit::new(format!("size:{}@L{}={new}", d.name, src.line_of(d.st)),
                           format!("`{0}[{old}]` -> `{0}[{new}]`", d.name), vec![(d.st + k, bracket, format!("[{new}]"))]);
    ed.note = "changes the array's size".into();
    Some(ed)
}

/// One Edit doing all of them (their replacements must not overlap).
pub fn combine(mut eds: Vec<Edit>) -> Option<Edit> {
    if eds.len() <= 1 {
        return eds.pop();
    }
    let reps: Vec<Rep> = eds.iter().flat_map(|e| e.reps.iter().cloned()).collect();
    let mut spans: Vec<Span> = reps.iter().map(|r| (r.0, r.0 + r.1.len())).collect();
    spans.sort_unstable();
    if spans.windows(2).any(|w| w[0].1 > w[1].0) {
        return None;
    }
    let join = |f: fn(&Edit) -> &str, sep: &str| eds.iter().map(f).collect::<Vec<_>>().join(sep);
    let mut ed = Edit::new(join(|e| &e.name, " + "), join(|e| &e.what, "; "), reps);
    let notes: BTreeSet<&str> = eds.iter().map(|e| e.note.as_str()).filter(|n| !n.is_empty()).collect();
    ed.note = notes.into_iter().collect::<Vec<_>>().join("; ");
    ed.alias = eds.iter().flat_map(|e| e.alias.clone()).collect();
    Some(ed)
}

struct Levers<'a> {
    src: &'a Source,
    body: Span,
    s: &'a Snapshot,
    decls: HashMap<ElemId, Option<Decl>>,
    addr: &'a BTreeSet<String>,
    out: Vec<(Edit, String)>,
    seen: HashSet<Vec<Rep>>,
}

impl Levers<'_> {
    fn decl(&mut self, i: ElemId) -> Option<Decl> {
        let (src, body, s) = (self.src, self.body, self.s);
        self.decls.entry(i).or_insert_with(|| {
            let l = s.listing.get(&i)?;
            let nm = &l.lname;
            if nm.starts_with('$') || nm.starts_with("tv") {
                return None;
            }
            let line = l.line.filter(|x| *x != 0)?;
            let first = nm.split('$').next().unwrap_or("");
            let name = if nm.starts_with('_') { first.trim_start_matches('_') } else { first };
            [name.to_string(), format!("_{name}")].iter().find_map(|c| find_decl(src, body, c, line))
        }).clone()
    }

    /// Address-taken: only such an element's lifetime depends on its scope.
    fn scoped(&self, i: ElemId) -> bool {
        self.s.listing.get(&i).is_some_and(|l| self.addr.contains(&l.lname))
    }

    fn add(&mut self, ed: Option<Edit>, why: String) {
        if let Some(ed) = ed {
            let mut key = ed.reps.clone();
            key.sort();
            if self.seen.insert(key) {
                self.out.push((ed, why));
            }
        }
    }

    /// The source levers for one model edit. A `size:` edit of a declared element is one choice even when no source
    /// change makes it (None): the other edit of its pair is then tried alone.
    fn one(&mut self, e: &str) -> Vec<Option<Edit>> {
        let (kind, arg) = e.split_once(':').unwrap_or((e, ""));
        let id = |x: &str| x.strip_prefix('#').and_then(|n| n.parse::<ElemId>().ok());
        let (src, body) = (self.src, self.body);
        let mut out = vec![];
        match kind {
            "size" => {
                let Some((i, v)) = arg.split_once('=').and_then(|(nm, v)| Some((id(nm)?, v.trim_end_matches('^').parse().ok()?)))
                else {
                    return out;
                };
                let size = self.s.elems.get(&i).map_or(0, |x| x.size);
                if let Some(d) = self.decl(i) {
                    out.push(lever_size(src, &d, v, size));
                }
            }
            "conf-" | "conf+" => {
                for i in arg.split(',').filter_map(id) {
                    if !self.scoped(i) {
                        continue;
                    }
                    let Some(d) = self.decl(i) else { continue };
                    if kind == "conf-" {
                        out.extend([lever_narrow(src, &d, false), lever_narrow(src, &d, true)].into_iter().flatten().map(Some));
                    } else {
                        out.extend(lever_widen(src, body, &d).map(Some));
                    }
                }
            }
            _ => {}
        }
        out
    }
}

/// [(Edit, why)] from the model's winning edits (a pair of model edits becomes one source edit doing both) and, after
/// them, the catalogue applied to the elements of the wants.
pub fn levers_for(src: &Source, body: Span, s: &Snapshot, model_rows: &[Vec<String>], wants: &[Want], focus: &BTreeSet<ElemId>,
                  addr: &BTreeSet<String>) -> Vec<(Edit, String)> {
    let mut l = Levers { src, body, s, decls: HashMap::new(), addr, out: vec![], seen: HashSet::new() };
    for eds in model_rows {
        let opts: Vec<Vec<Option<Edit>>> = eds.iter().map(|e| l.one(e)).collect();
        if opts.iter().any(Vec::is_empty) {
            continue;
        }
        // the first 4 of their combinations, the last choice varying fastest
        let mut combos: Vec<Vec<Option<Edit>>> = vec![vec![]];
        for o in &opts {
            combos = combos.iter().flat_map(|c| o.iter().take(4).map(move |e| {
                let mut c = c.clone();
                c.push(e.clone());
                c
            })).take(4).collect();
        }
        let why = eds.join(" ");
        for combo in combos {
            l.add(combine(combo.into_iter().flatten().collect()), why.clone());
        }
    }
    for w in wants {
        let Kind::With(a, b) = w.kind else { continue };
        let (da, db) = (l.decl(a), l.decl(b));
        if let (Some(da), Some(db)) = (da, db) {
            if da.st != db.st {
                let label = w.label(s);
                let ed = if da.st < db.st { lever_share(src, body, &da, &db) } else { lever_share(src, body, &db, &da) };
                l.add(ed, label.clone());
                for (d, e) in [(&da, a), (&db, b)] {
                    // and each one's scope ended at its last use (their lifetimes apart)
                    if l.scoped(e) {
                        l.add(lever_narrow(src, d, false), label.clone());
                        l.add(lever_narrow(src, d, true), label.clone());
                    }
                }
            }
        }
    }
    for w in wants {
        // a compiler temporary of the want: the statement it belongs to
        if matches!(w.kind, Kind::With(..) | Kind::Apart(..)) {
            for i in w.elems() {
                let Some(x) = s.listing.get(&i) else { continue };
                if let Some(line) = x.line.filter(|v| *v != 0 && (x.lname.starts_with("$T") || x.lname.starts_with("tv"))) {
                    l.add(lever_init(src, body, line), w.label(s));
                }
            }
        }
    }
    let mut ids: Vec<ElemId> = focus.iter().copied().collect();
    ids.sort_by_key(|i| std::cmp::Reverse(s.elems.get(i).map_or(0, |e| e.size)));
    for i in ids {
        if !l.scoped(i) {
            continue;
        }
        if let Some(d) = l.decl(i) {
            l.add(lever_narrow(src, &d, false), "focus".into());
            l.add(lever_narrow(src, &d, true), "focus".into());
            l.add(lever_widen(src, body, &d), "focus".into());
        }
    }
    l.out
}

#[cfg(test)]
#[path = "lever_tests.rs"]
mod tests;
