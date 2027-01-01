//! The function's frame, read from a slots trace (tools/c2slots.py --export): what the names of frame lines mean.

use crate::job::{stop, Job, R};
use c2force::directive::{Directive, Elem, PadLine, Place, SlotLine};
use c2force::frame::fsmatch;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize)]
struct Element {
    size: Option<i64>,
    kind: Option<i64>,
    key: Option<i64>,
    name: Option<String>,
    tnum: Option<i64>,
}
/// Where the listing has an element.
#[derive(Clone, Debug, Deserialize)]
struct Place_ {
    lname: String,
    loff: Option<i64>,
}
#[derive(Clone, Debug, Deserialize)]
struct Colour {
    c: i64,
    base: Option<i64>,
    /// (element, its offset)
    members: Vec<(i64, Option<i64>)>,
}
#[derive(Clone, Debug, Deserialize)]
struct Observed {
    cols: Vec<Colour>,
}
#[derive(Clone, Debug, Deserialize)]
struct Fn {
    nparams: Option<i64>,
    ebp: Option<Value>,
}
#[derive(Clone, Debug, Deserialize)]
pub struct Frame {
    elems: BTreeMap<i64, Element>,
    listing: BTreeMap<i64, Place_>,
    obs: Observed,
    #[serde(rename = "fn")]
    f: Fn,
}

/// The element names of each stem, in the order of their scope numbers.
pub type Groups = BTreeMap<String, Vec<String>>;

fn has(v: &Option<Value>) -> bool {
    !matches!(v, None | Some(Value::Null) | Some(Value::Bool(false))) && v.as_ref().and_then(Value::as_i64) != Some(0)
}

impl Frame {
    /// The frame of the compile with these lines forced; None: the packer never ran for the function.
    pub fn trace(job: &Job, name: &str, fname: &str, lines: &[Directive]) -> R<Option<Frame>> {
        let dir = job.dir(name);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
        let mut env = job.ws.env.clone();
        env.unset("C2FORCE").unset("C2FORCE_MORE");
        if !lines.is_empty() {
            let f = toolchain::paths::join(&dir, "c2force.txt");
            let mut t = String::new();
            for d in lines {
                t += &job.names.dll(d)?;
                t.push('\n');
            }
            std::fs::write(&f, t).map_err(|e| format!("{f}: {e}"))?;
            env.set("C2FORCE", f);
        }
        let out = toolchain::paths::join(&dir, "slots.json");
        let _ = std::fs::remove_file(&out);
        let mut cmd: Vec<String> = vec![job.ws.python.clone(), job.ws.path("tools/c2slots.py"), job.src.clone(), "--func".into(), fname.into(), "--quiet".into(),
            "--keep".into(), dir, "--export".into(), out.clone(), "--".into()];
        cmd.extend(job.cl.iter().cloned());
        let (st, said, err) = toolchain::process::capture(&cmd, &env)?;
        let Ok(t) = std::fs::read_to_string(&out) else {
            let said = said + &err;
            if st != 0 && !said.contains("no function") && !said.contains("no stack packing seen") {
                return stop(format!("c2force: the slots trace failed (exit {st}): {}", said.trim_end()));
            }
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(&t).map_err(|e| format!("{out}: {e}"))?))
    }

    fn name(&self, i: i64) -> String {
        if let Some(l) = self.listing.get(&i) {
            return l.lname.clone();
        }
        let e = &self.elems[&i];
        e.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| e.key.map_or("tv?".into(), |k| format!("tv{k}")))
    }

    /// The names the DLL matches a directive against: the listing's; else the symbol and its scope number.
    pub fn groups(&self) -> Groups {
        let mut g: BTreeMap<String, Vec<(i64, i64, String)>> = BTreeMap::new();
        for (&i, e) in &self.elems {
            let nm = match (self.listing.get(&i), e.kind, &e.name, e.tnum) {
                (None, Some(4), Some(n), Some(t)) if !n.is_empty() => format!("{n}${t}"),
                _ => self.name(i),
            };
            if let Some(st) = Elem(nm.clone()).stem() {
                let n = nm.rsplit_once('$').and_then(|x| x.1.parse().ok()).unwrap_or(0);
                g.entry(st.into()).or_default().push((n, i, nm.clone()));
            }
        }
        g.into_iter().map(|(st, mut v)| {
            v.sort();
            (st, v.into_iter().map(|x| x.2).collect())
        }).collect()
    }

    /// `sswap FUNC A B`: A at B's offset, B at A's.
    pub fn trade(&self, func: &str, a: &Elem, b: &Elem) -> R<[Directive; 2]> {
        let find = |v: &Elem| -> R<(String, i64)> {
            let hits: Vec<i64> = self.elems.keys().copied().filter(|i| v.0 == format!("@{i}") || fsmatch(&v.0, &self.name(*i))
                || (!v.0.trim_end_matches('$').contains('$') && v.stem().is_some() && v.stem() == Elem(self.name(*i)).stem())).collect();
            match hits[..] {
                [i] => match self.listing.get(&i).and_then(|l| l.loff) {
                    Some(o) => Ok((self.name(i), o)),
                    None => stop(format!("c2force: sswap {v}: no listing offset")),
                },
                [] => stop(format!("c2force: sswap {v}: no frame element of that name")),
                _ => stop(format!("c2force: sswap {v}: ambiguous: {} (give the listing name or @IDX)", hits.iter().map(|i| self.name(*i)).collect::<Vec<_>>().join(" "))),
            }
        };
        let ((na, oa), (nb, ob)) = (find(a)?, find(b)?);
        let line = |n: String, o: i64| Directive::from(SlotLine { func: func.into(), var: Elem(n), at: Place::Off(o) });
        Ok([line(na, ob), line(nb, oa)])
    }

    /// The element whose colour grows by a pad line's bytes, so that the hole lies right below its offset; or why there is
    /// none. An ESP frame's members lie at a colour's base (the hole is at its top), an EBP frame's at its top.
    pub fn pad(&self, p: &PadLine) -> Result<(i32, String), String> {
        let c2force::directive::PadAt::Off(off) = p.at else { return Err("no offset".into()) };
        let ebp = has(&self.f.ebp);
        let size = |i: i64| self.elems.get(&i).and_then(|e| e.size).unwrap_or(0);
        let cols = self.obs.cols.iter().filter(|c| c.c >= self.f.nparams.unwrap_or(0) && !c.members.is_empty()).filter_map(|c| {
            let at: Vec<(i64, i64)> = c.members.iter().map(|m| (m.0, m.1.or(c.base).unwrap_or(0))).collect();
            c.base?;
            Some((c.c, at.iter().map(|x| x.1).min()?, at.iter().map(|x| x.1 + size(x.0)).max()?, at.iter().map(|x| x.0).min()?))
        });
        let hit = if ebp { cols.filter(|c| c.1 >= off).min_by_key(|c| c.1) } else { cols.filter(|c| c.2 <= off).reduce(|a, b| if b.2 > a.2 { b } else { a }) };
        match hit {
            Some((c, b, t, i)) => Ok((i as i32, format!("colour {c} at {b}..{t} ({}), {} bytes", self.name(i), p.size))),
            None => Err(format!("noboundary (no local colour {} {off})", if ebp { "at or above" } else { "wholly below" })),
        }
    }
}

/// The names of one function's frame lines as the function has them now (`STEM#k`, renumbered `stem$N`).
pub fn rename(job: &Job, groups: &Groups, fname: &str, lines: &mut [&mut Directive]) -> R<BTreeMap<String, String>> {
    let names: Vec<String> = lines.iter_mut().filter(|d| own(d.func(), fname)).flat_map(|d| d.elems().into_iter().map(|e| e.0.clone()).collect::<Vec<_>>()).collect();
    let r: Value = serde_json::from_str(&c2force::call("namemap", &json!({"groups": groups, "names": names}).to_string())?).map_err(|e| e.to_string())?;
    for x in r["say"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        job.out.say(x);
    }
    if let Some(e) = r["exit"].as_str() {
        return stop(e);
    }
    let map: BTreeMap<String, String> = r["map"].as_array().into_iter().flatten().filter_map(|x| Some((x[0].as_str()?.into(), x[1].as_str()?.into()))).collect();
    apply(&map, fname, lines);
    Ok(map)
}

pub fn own(func: &str, fname: &str) -> bool {
    func == fname || func.strip_prefix('_') == Some(fname) || func == fname.trim_start_matches('_')
}

fn apply(map: &BTreeMap<String, String>, fname: &str, lines: &mut [&mut Directive]) {
    for d in lines.iter_mut().filter(|d| own(d.func(), fname)) {
        for e in d.elems() {
            if let Some(n) = map.get(&e.0) {
                e.0 = n.clone();
            }
        }
    }
}

/// A directive file's text with the names of fname's frame lines in the spelling that survives an edit before the
/// function: `STEM#k` where several elements share the stem. Comments and other kinds stay. -> (text, names changed)
pub fn stable(text: &str, groups: &Groups, fname: &str, map: &BTreeMap<String, String>) -> (String, usize) {
    let mut n = 0;
    let out = text.split_inclusive('\n').map(|ln| {
        let body = ln.trim_end_matches(['\r', '\n']);
        let Some(mut d) = c2force::directive::text(body).and_then(|t| t.parse::<Directive>().ok()) else { return ln.to_string() };
        if !own(d.func(), fname) || matches!(d, Directive::Pad(_)) {
            return ln.to_string();
        }
        let was = n;
        for e in d.elems() {
            let nm = map.get(&e.0).unwrap_or(&e.0);
            let st = Elem(nm.clone()).stem().map(String::from).unwrap_or_default();
            let new = match groups.get(&st) {
                Some(g) if g.len() > 1 => g.iter().position(|x| x == nm).map_or(nm.clone(), |k| format!("_{st}#{}", k + 1)),
                _ => nm.clone(),
            };
            n += (new != e.0) as usize;
            e.0 = new;
        }
        if n == was {
            return ln.to_string();
        }
        let tail = body.find(" #").or(body.find("\t#")).map_or("", |k| &body[body[..k].trim_end().len()..]);
        format!("{d}{tail}{}", &ln[body.len()..])
    }).collect();
    (out, n)
}
