//! What became of each directive, one row per line (the texts: c2force's report and regs modules).

use crate::job::{Job, Names, Regs, R};
use crate::set::Pad;
use c2force::directive::{Directive, OrderLine, DEST_LIST};
use c2force::log::{Answers, Echo, Table};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// How a directive ended: applied, same (c2's own choice), refused, not reached, bad, partly, test-only pad.
pub type Counts = IndexMap<String, usize>;

/// An order chain, an fpreg or a spill that held in part.
#[derive(Clone, Debug, Default)]
pub struct Partly {
    /// an order chain's pairs that do not hold
    pub bad: Vec<(i64, i64)>,
    /// the nodes as c2 issued them
    pub issued: Vec<i64>,
    /// picks the chain forced
    pub forced: i64,
}

#[derive(Clone, Debug, Default)]
pub struct Row {
    pub lines: Vec<String>,
    pub count: Option<String>,
    /// it did nothing: left out of the written file
    pub dead: bool,
    pub partly: Option<Partly>,
    /// an order chain's refused pairs and the edges that block them: why a trimmed line was trimmed
    pub blocked: Vec<String>,
}

impl Row {
    fn of(v: &Value) -> Row {
        let strs = |v: &Value| v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>();
        let n = |v: &Value| v.as_i64().unwrap_or(0);
        let chain = v["bad"].is_array();
        let partly = (!v["dead"].as_bool().unwrap_or(false) && (chain || v["partly"] == true)).then(|| Partly {
            bad: v["bad"].as_array().into_iter().flatten().map(|p| (n(&p[0]), n(&p[1]))).collect(),
            issued: v["got"].as_array().into_iter().flatten().map(n).collect(),
            forced: n(&v["n"]),
        });
        Row { lines: strs(&v["lines"]), count: v["count"].as_str().map(String::from), dead: v["dead"].as_bool().unwrap_or(false), partly, blocked: strs(&v["why"]) }
    }
    /// The row's head and the lines that say why, for the file: at most 8.
    pub fn why(&self) -> Vec<String> {
        let words = |x: &String| x.split_whitespace().collect::<Vec<_>>().join(" ");
        let says = |t: &String| ["refused ", "BLOCKS ", "(", "cutting ", "no edge "].iter().any(|p| t.starts_with(p)) || t.contains("not reached");
        self.lines.first().map(words).into_iter().chain(self.lines.iter().skip(1).map(words).filter(says)).take(8).collect()
    }
    /// The word a dead line's comment starts with.
    pub fn status(why: &[String]) -> &'static str {
        let t = why.first().map_or("", String::as_str);
        let first = [(" REFUSED ", "REFUSED"), (" not reached ", "NOT REACHED"), (" BAD ", "BAD"), (" same ", "SAME")];
        first.iter().filter_map(|(w, s)| t.find(w).map(|k| (k, *s))).min().map_or("REFUSED", |x| x.1)
    }
}

/// The original's order of a region against our DAG (schedwant --dagdiff), made by the derive.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DagDiff {
    /// the region has a place in the original
    pub placed: bool,
    pub lines: Vec<String>,
    /// `BLOCKS cut:X>Y KIND`
    pub blocks: Vec<String>,
}

pub struct Report<'a, 'j> {
    pub job: &'a Job<'j>,
    pub fname: &'a str,
    pub ans: &'a Answers,
    pub base: &'a Regs,
    pub forced: Option<&'a Regs>,
    pub counts: Counts,
}

fn bad(e: Option<&Echo>) -> Option<&'static str> {
    e.filter(|e| **e != Echo::Directive).map(|_| "bad")
}

impl Report<'_, '_> {
    fn say(&mut self, r: Row) -> Row {
        r.lines.iter().for_each(|l| self.job.out.say(l));
        if let Some(c) = &r.count {
            *self.counts.entry(c.clone()).or_insert(0) += 1;
        }
        r
    }
    fn echo(&self, k: usize) -> Option<&'static str> {
        bad(self.ans.echo.get(&(k as i64)))
    }
    fn rows<E: Serialize>(&mut self, op: &str, dirs: Vec<Value>, first: usize, ev: &Table<E>, mut q: Value) -> R<Vec<Row>> {
        q["op"] = json!(op);
        q["fname"] = json!(self.fname);
        q["echo"] = json!((0..dirs.len()).map(|k| self.echo(first + k)).collect::<Vec<_>>());
        q["evs"] = json!((0..dirs.len()).map(|k| ev.of(first + k)).collect::<Vec<_>>());
        q["dirs"] = json!(dirs);
        let v = c2force::report::answer(&q)?;
        Ok(v.as_array().into_iter().flatten().map(Row::of).map(|r| self.say(r)).collect())
    }

    /// The lines with their numbers in the forced compile, all but the upstream and flow ones.
    pub fn chosen(&mut self, lines: &[Directive], pads: &[Pad], packed: bool, unspilled: &[String], ebp: &str, dags: &BTreeMap<u32, DagDiff>) -> R<Vec<Row>> {
        let ans = self.ans;
        let missing: Vec<(String, String, String)> = trace::regs_missing::missing(&self.base.f, &self.job.layout).unwrap_or_default().into_iter().map(|m| (m.name, m.kind, m.reason)).collect();
        let mut out = vec![];
        for (k, d) in lines.iter().enumerate() {
            let rows = match d {
                Directive::Reg(x) => {
                    let es = ans.force.of(k);
                    let note = (x.reg.to_string() == "ebp" && self.echo(k).is_none() && !ebp.is_empty()
                        && (es.is_empty() || es.iter().any(|e| e.what == c2force::log::What::Refused && e.why.as_deref().unwrap_or("").starts_with("reserved")))).then_some(ebp);
                    let q = json!({"op": "report_regs", "fn": self.base.json(), "fn1": self.forced.map(Regs::json), "dirs": [[x.func, x.var.to_string(), x.reg.to_string()]],
                        "echo": [self.echo(k)], "evs": [es], "fname": self.fname, "ebpw": [note], "unspill": unspilled, "missing": missing});
                    let v = c2force::regs::answer(&q)?;
                    vec![self.say(Row::of(&v[0]))]
                }
                Directive::Slot(x) => self.rows("slots", vec![json!([x.func, x.var.to_string(), x.at.to_string().parse::<i64>().unwrap_or(0)])], k, &ans.slot, json!({"s0": if packed { "snap" } else { "none" }}))?,
                Directive::Scratch(x) => self.rows("scratch", vec![json!([x.func, x.temp.to_string(), format!("{}{}", x.reg, if x.keep { " keep" } else { "" })])], k, &ans.scratch, json!({}))?,
                Directive::Order(x) => vec![self.order(x, k, dags)?],
                Directive::Corder(_) | Directive::Cwidth(_) | Directive::Csplit(_) | Directive::Cjoin(_) => {
                    let t = d.to_string();
                    let rest = t.splitn(3, ' ').nth(2).unwrap_or("");
                    self.rows("colours", vec![json!([d.func(), d.kind(), rest])], k, &ans.colour, json!({}))?
                }
                Directive::Pad(_) => {
                    let first = lines.iter().position(|d| matches!(d, Directive::Pad(_))).unwrap_or(k);
                    let p = &pads[k - first];
                    let off = match p.line.at { c2force::directive::PadAt::Off(o) => o, c2force::directive::PadAt::Elem(e) => e as i64 };
                    let at = match &p.at { Ok((e, note)) => json!([format!("@{e}"), note]), Err(why) => json!([null, why]) };
                    self.rows("pads", vec![json!([p.line.func, off, p.line.size, at])], k, &ans.colour, json!({}))?
                }
                _ => vec![self.value(d, k, &missing)?],
            };
            out.extend(rows);
        }
        Ok(out)
    }

    fn order(&mut self, x: &OrderLine, k: usize, dags: &BTreeMap<u32, DagDiff>) -> R<Row> {
        let q = json!({"op": "orders", "fname": self.fname, "dirs": [[x.func, x.region, x.chain]], "echo": [self.echo(k)], "evs": [self.ans.order.of(k)],
            "hold": [x.hold], "picks": self.ans.picks});
        let v = c2force::report::answer(&q)?;
        let mut r = Row::of(&v[0]);
        if !r.blocked.is_empty() && x.func == self.fname && v[0]["notready"] == true {
            match dags.get(&x.region).filter(|d| d.placed) {
                None => r.lines.push(format!("      (dagdiff: region {0} not placed in the original; `schedwant.py ... --dagdiff --region {0}`)", x.region)),
                Some(d) => {
                    r.lines.push(format!("      dagdiff of region {} (schedwant --dagdiff: our DAG against the original's order):", x.region));
                    r.lines.extend(d.lines.iter().map(|l| format!("     {l}")));
                    r.blocked.extend(d.blocks.iter().cloned());
                }
            }
        }
        Ok(self.say(r))
    }

    /// swap, fpreg, spill, unspill, prio, riscify
    fn value(&mut self, d: &Directive, k: usize, missing: &[(String, String, String)]) -> R<Row> {
        let names: &Names = &self.job.names;
        let mut q = json!({"echo": self.echo(k), "fn": self.base.json(), "fn1": self.forced.map(Regs::json)});
        let web = crate::job::web(d).map(ToString::to_string).unwrap_or_default();
        if matches!(d, Directive::Spill(_) | Directive::Unspill(_) | Directive::Prio(_)) {
            q["seen"] = json!(crate::job::web(d).and_then(|w| names.seen.get(&w.name)).copied().unwrap_or(0));
            q["nrtext"] = if d.func() == self.base.f.name { self.base.ask("not_reached", json!({"var": web, "missing": missing}))? } else {
                json!("the function was not register-allocated (not compiled, inlined away, or another name)")
            };
        }
        let ops = |t: &BTreeMap<u32, String>| t.iter().map(|(o, n)| (o.to_string(), json!(n))).collect::<serde_json::Map<_, _>>();
        let op = match d {
            Directive::Spill(x) => {
                q["d"] = json!([x.func, web, "spill"]);
                q["es"] = json!(self.ans.spill.of(k));
                "report_spill"
            }
            Directive::Unspill(x) => {
                q["d"] = json!([x.func, web, "unspill"]);
                q["es"] = json!(self.ans.spill.of(k));
                "report_spill"
            }
            Directive::Fpreg(x) => {
                q["d"] = json!([x.func, web, if x.stack { "st" } else { "mem" }]);
                q["es"] = json!(self.ans.fpreg.of(k));
                q["ins"] = x.var.nth.and_then(|n| names.fpreg_of(&x.var.name, n)).map_or(json!("?"), |n| json!(n));
                q["fpcolor"] = json!(self.base.f.fp.is_some());
                q["missing"] = json!(missing);
                "report_fpreg"
            }
            Directive::Prio(x) => {
                q["d"] = json!([x.func, web, "prio", x.mode.to_string()]);
                q["es"] = json!(self.ans.prio.of(k));
                "report_prio"
            }
            Directive::Riscify(x) => {
                q["d"] = json!([x.func, x.k, "riscify", x.reg.map_or("none".into(), |r| r.to_string())]);
                q["es"] = json!(self.ans.riscify.of(k));
                q["rnames"] = json!(self.job.reg_names());
                "report_riscify"
            }
            Directive::Swap(x) => {
                q["d"] = json!([x.func, x.k]);
                q["es"] = json!(self.ans.swap.of(k));
                q["ops"] = ops(&self.job.opnames()).into();
                "report_swap"
            }
            _ => return crate::job::stop(format!("{d}: no report for this kind")),
        };
        q["op"] = json!(op);
        let r = Row::of(&c2force::regs::answer(&q)?);
        Ok(self.say(r))
    }

    /// The dest lines: the DLL echoes their text.
    pub fn dests(&mut self, lines: &[Directive]) -> R<Vec<Row>> {
        let ops = json!({"45": "add", "46": "and", "48": "or", "52": "xor", "193": "imul"});     // 13.10's machine opcodes
        lines.iter().map(|d| {
            let Directive::Dest(x) = d else { return crate::job::stop(format!("{d}: not a dest line")) };
            let n = self.ans.directives.iter().find(|e| e.1 == d.to_string()).map(|e| e.0);
            let cands = self.ans.destcand.get(&x.func).or_else(|| self.ans.destcand.get(&format!("_{}", x.func)));
            let es = n.map_or(&[][..], |n| self.ans.dest.of(n as usize));
            let q = json!({"op": "report_dest", "d": [x.func, x.k, "dest", x.source.to_string()], "echo": n.map_or(Some("bad"), |n| self.echo(n as usize)),
                "es": es, "listing": x.k == DEST_LIST, "cands": cands.map_or(&[][..], Vec::as_slice), "ops": ops});
            let r = Row::of(&c2force::regs::answer(&q)?);
            Ok(self.say(r))
        }).collect()
    }

    fn located(&mut self, q: &Value, n: usize) -> R<Vec<Row>> {
        let v = c2force::report::answer(q)?;
        let row = Row::of(&v);
        row.lines.iter().for_each(|l| self.job.out.say(l));
        for c in v["counts"].as_array().into_iter().flatten() {
            *self.counts.entry(c[0].as_str().unwrap_or("").into()).or_insert(0) += c[1].as_u64().unwrap_or(0) as usize;
        }
        let dead: Vec<usize> = v["dead"].as_array().into_iter().flatten().filter_map(|x| x.as_u64().map(|x| x as usize)).collect();
        // one head line per reported directive, in order; the lines under it are its own
        let mut rows: Vec<Row> = (0..n).map(|k| Row { dead: dead.contains(&k), ..Default::default() }).collect();
        let real: Vec<usize> = q["dirs"].as_array().into_iter().flatten().enumerate().filter(|(_, d)| !d.as_str().unwrap_or("").split(' ').next().unwrap_or("").ends_with("log")).map(|x| x.0).collect();
        let mut at = real.into_iter();
        let mut cur = None;
        for l in row.lines {
            if l.starts_with("  ") && !l.starts_with("   ") {
                cur = at.next();
            }
            if let Some(k) = cur {
                rows[k].lines.push(l);
            }
        }
        Ok(rows)
    }

    /// The flow and frame lines (index into `lines`, flowlog lines included).
    pub fn flows(&mut self, lines: &[Directive]) -> R<Vec<Row>> {
        let a = self.ans;
        self.located(&json!({"op": "flow", "dirs": lines, "flowdirs": a.flowdirs, "flowev": a.flowev, "frameev": a.frameev, "nbad": a.nbad}), lines.len())
    }

    /// The inline lines; calls: what our listing calls.
    pub fn inlines(&mut self, lines: &[Directive], calls: &[String]) -> R<Vec<Row>> {
        let a = self.ans;
        let calls: serde_json::Map<String, Value> = lines.iter().map(|d| (d.func().to_string(), if d.func() == self.fname { json!(calls) } else { json!([]) })).collect();
        self.located(&json!({"op": "inline", "dirs": lines, "inlinedirs": a.inlinedirs, "inlineev": a.inlineev, "sites": a.inlinesites, "calls": calls}), lines.len())
    }
}
