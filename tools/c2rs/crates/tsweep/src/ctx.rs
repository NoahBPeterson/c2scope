//! One variant compiled and read: what the names of `--metric` / `--show` stand for.

use crate::expr::{raise, Names, Raised, Value};
use crate::names::cl_errors;
use crate::{Compiler, Session};
use listing::{asm, score, Listing};
use std::collections::{BTreeMap, HashMap};
use toolchain::config::FuncFilter;
use toolchain::error::{Error, Note, Notes};
use toolchain::run::{TraceOutput, TraceRequest};
use trace::events::Addr;
use trace::{final_il, regs, regs_hooks, scratch};

/// Which traces the expressions need, and the original to score against.
pub struct Need<'a> {
    pub regs: bool,
    pub scratch: bool,
    pub inplace: bool,
    pub original: Option<&'a Original>,
}

/// The original: its instructions, and its path for neartriage's reading of it.
pub struct Original {
    pub listing: Listing,
    pub path: String,
}

struct Scratch {
    cur: Option<String>,
    reg: Option<String>,
    rot: bool,
    off: Option<i64>,
}

#[derive(Default)]
pub struct Ctx {
    regs: Option<regs::Func>,
    picks: Vec<Scratch>,
    /// {offset: text} of our listing
    lines: HashMap<i64, String>,
    values: BTreeMap<&'static str, i64>,
    x64: bool,
}

/// The trace of one compile; what c2trace said to the user is written.
fn traced(s: &Session, compiler: &dyn Compiler, src: &str, hooks: &[String], keep: String) -> Result<TraceOutput, Raised> {
    let req = TraceRequest { src: src.into(), hooks: hooks.to_vec(), cl: s.cl.clone(), keep: Some(keep), func: FuncFilter::Default, ..Default::default() };
    let notes = Notes::default();
    let got = compiler.compile(&s.ws, req, &notes);
    for n in notes.take() {
        match n {
            Note::Out(t) => say!("{t}"),
            Note::Err(t) => eprintln!("{t}"),
        }
    }
    got.map_err(|e| {
        let why = match e {
            Error::Refused(t) => t,
            Error::NoLog { output, why } => {
                let _ = std::io::Write::write_all(&mut std::io::stdout(), output.as_bytes());
                why
            }
            other => other.to_string(),
        };
        Raised { class: "trace failed", text: cl_errors(&why, 200) }
    })
}

fn missing_file(path: &str) -> Raised {
    Raised { class: "FileNotFoundError", text: format!("[Errno 2] No such file or directory: '{path}'") }
}

impl Ctx {
    pub fn new(s: &Session, compiler: &dyn Compiler, src: &str, need: &Need, dir: &str) -> Result<Ctx, Raised> {
        let x64 = s.x64;
        let mut me = Ctx { x64, ..Ctx::default() };
        let bad = |text: String| Raised { class: "RuntimeError", text };
        if need.regs {
            let (hooks, layout) = regs_hooks::of(&s.build).map_err(bad)?;
            let hooks = hooks.regs.ok_or_else(|| bad(format!("the regs hooks are not ported to c2 {}", s.build.name)))?;
            let got = traced(s, compiler, src, &hooks, toolchain::paths::join(dir, "r"))?;
            let funcs = regs::parse(&got.log, &s.func, &layout, false).map_err(|e| bad(e.to_string()))?;
            me.regs = Some(funcs.into_iter().next().ok_or_else(|| bad(format!("function not register-allocated (compile error?): {}", cl_errors(&got.output, 300))))?);
        }
        if need.scratch || need.original.is_some() {
            let (hooks, _) = regs_hooks::of(&s.build).map_err(bad)?;
            let hooks = hooks.scratch.ok_or_else(|| bad(format!("the scratch hooks are not ported to c2 {}", s.build.name)))?;
            let keep = toolchain::paths::join(dir, "s");
            let got = traced(s, compiler, src, &hooks, keep.clone())?;
            let target = scratch::Target::of(&s.build).map_err(bad)?;
            let t = scratch::parse(&got.log, &s.func, &scratch::Extra::default(), target).map_err(|e| bad(e.to_string()))?;
            let pos = final_il::places(&t.final_il);
            // the function body's run: the one with the most picks (the first of them)
            let body = t.runs.iter().rev().max_by_key(|r| r.picks.len());
            me.picks = body.map_or(vec![], |r| {
                r.picks.iter().map(|p| Scratch {
                    cur: p.cur.map(|r| r.to_string()),
                    reg: p.reg.map(|r| r.to_string()),
                    rot: p.rot,
                    off: p.instr.and_then(|i: Addr| pos.get(&i)).map(|x| x.off),
                }).collect()
            });
            let stem = toolchain::paths::splitext(toolchain::paths::basename(src)).0;
            let listing = toolchain::paths::join(&keep, &format!("{stem}.asm"));
            if let Some(orig) = need.original.filter(|o| !o.listing.rows.is_empty()) {
                me.score(s, &listing, orig, need.inplace)?;
            }
            let text = std::fs::read(&listing).map_err(|_| missing_file(&listing))?;
            let text = String::from_utf8_lossy(&text).replace("\r\n", "\n");
            let (i, j) = asm::listing_proc(&text, &s.asm_func).map_err(|e| Raised { class: "KeyError", text: crate::expr::repr_str(&e) })?;
            me.lines = asm::listing_offsets(&text[i..j]).into_iter().collect();
        }
        Ok(me)
    }

    /// The scores of our listing against the original.
    fn score(&mut self, s: &Session, listing: &str, orig: &Original, inplace: bool) -> Result<(), Raised> {
        let x64 = s.x64;
        let value = |e: String| Raised { class: "ValueError", text: e };
        if !std::path::Path::new(listing).exists() {
            return Err(missing_file(listing));
        }
        let ours = asm::listing_instrs(listing, &s.asm_func, x64).map_err(value)?;
        let o = &orig.listing;
        let va0 = o.va0;
        let (od, dd) = (o.dec(), ours.dec());
        let our_text = ours.cs_text();
        let regdiff = score::regdiff_of(x64, &our_text, &o.rows) as i64;
        let (a, b) = (
            score::Listing { dec: &dd, addrs: ours.addrs.as_deref(), relocs: ours.relocs, symat: ours.symat.as_deref() },
            score::Listing { dec: &od, addrs: o.addrs.as_deref(), relocs: o.relocs, symat: o.symat.as_deref() },
        );
        // (a listing without code bytes has only its text: the score of that)
        let (bdiff, rdiff) = if ours.decoded.is_none() {
            (regdiff, regdiff)
        } else {
            let range = score::range_of(x64, &a, va0);
            let keys = |l| score::keys_of(x64, l, range.0, range.1, &range.2).0;
            (score::bparts_of(x64, &a, &b, va0).n as i64, score::rparts_of(x64, &keys(&a), &keys(&b), 8).n as i64)
        };
        let posdiff = our_text.iter().zip(&o.rows).filter(|(x, y)| score::key_of(x64, &x.0, &x.1) != score::key_of(x64, &y.0, &y.1)).count() as i64;
        self.values.extend([("regdiff", regdiff), ("bdiff", bdiff), ("rdiff", rdiff), ("posdiff", posdiff)]);
        if inplace {
            // the original's instructions paired in place: neartriage --regions
            let original = neartriage::read::read_orig(x64, &orig.path, None).map_err(value)?;
            let (a, b) = neartriage::sides(x64, &original, &ours);
            let n = neartriage::regions::regions(&a, &b, 3, neartriage::regions::Cut::All, 1).in_place as i64;
            self.values.extend([("inplace", n), ("notinplace", o.rows.len() as i64 - n)]);
        }
        // the variant's instruction count and frame size, the original's count
        let frame = ours.rows.iter().take(24).find_map(|(mn, ops)| {
            let flat = ops.replace(' ', "");
            if mn != "sub" || !(flat.starts_with("esp,") || flat.starts_with("rsp,")) {
                return None;
            }
            let size = ops.split(',').nth(1)?.trim();
            match size.strip_prefix("0x") {
                Some(h) if !h.is_empty() && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) => i64::from_str_radix(h, 16).ok(),
                None if !size.is_empty() && size.bytes().all(|c| c.is_ascii_digit()) => size.parse().ok(),
                _ => None,
            }
        }).unwrap_or(0);
        self.values.extend([("ninstr", ours.rows.len() as i64), ("ninstr_orig", o.rows.len() as i64), ("frame", frame)]);
        Ok(())
    }

    fn func(&self) -> Result<&regs::Func, Raised> {
        match &self.regs {
            Some(f) => Ok(f),
            None => raise("TypeError", "'NoneType' object is not subscriptable"),
        }
    }

    /// The pops of a variable (a leading underscore as the listing writes it).
    fn rows(&self, var: &str) -> Result<Vec<&regs::Row>, Raised> {
        let name = var.strip_prefix('_').unwrap_or(var);
        Ok(self.func()?.rows.iter().filter(|r| r.name == name).collect())
    }

    /// The priority of `var` in Spillcosts pass k (its largest piece; a pass that did not cost it: the earlier one).
    fn pass_priority(&self, var: &str, k: i64) -> Result<Value, Raised> {
        let name = var.strip_prefix('_').unwrap_or(var);
        let passes = &self.func()?.passes;
        for (_, pass) in passes.range(1..=usize::try_from(k).unwrap_or(0).max(1)).rev().filter(|_| k >= 1) {
            let mut total: HashMap<Addr, i64> = HashMap::new();
            for t in pass.terms.iter().filter(|t| t.name == name && t.name != "?") {
                *total.entry(t.gr).or_insert(0) += t.delta;
            }
            if let Some(v) = total.values().max() {
                return Ok(Value::Int(*v));
            }
        }
        Ok(Value::None)
    }

    /// Python's `seq[n - 1]`.
    fn nth<'a, T>(v: &'a [T], n: i64) -> Result<&'a T, Raised> {
        let k = if n >= 1 { n - 1 } else { v.len() as i64 + n - 1 };
        match usize::try_from(k).ok().and_then(|k| v.get(k)) {
            Some(x) => Ok(x),
            None => raise("IndexError", "list index out of range"),
        }
    }

    fn function(&self, name: &str, args: &[Value]) -> Result<Value, Raised> {
        let arity = |lo: usize, hi: usize| -> Result<(), Raised> {
            if (lo..=hi).contains(&args.len()) {
                Ok(())
            } else {
                raise("TypeError", format!("{name}() takes {} argument(s), {} given", if lo == hi { lo.to_string() } else { format!("{lo} or {hi}") }, args.len()))
            }
        };
        let text = |k: usize| match &args[k] {
            Value::Str(s) => Ok(s.as_str()),
            v => raise("TypeError", format!("{name}(): the variable is named by a string, not {}", v.type_name())),
        };
        let int = |k: usize| match &args[k] {
            Value::Int(i) => Ok(*i),
            Value::Bool(b) => Ok(i64::from(*b)),
            v => raise("TypeError", format!("{name}(): a number, not {}", v.type_name())),
        };
        let opt_text = |x: &Option<String>| x.clone().map_or(Value::None, Value::Str);
        let opt_int = |x: Option<i64>| x.map_or(Value::None, Value::Int);
        // an offset as a key: any number equal to one
        let offset = |v: &Value| match v {
            Value::Int(i) => Some(*i),
            Value::Bool(b) => Some(i64::from(*b)),
            Value::Float(f) if f.fract() == 0.0 => Some(*f as i64),
            _ => None,
        };
        let number = |n: regs_num::Num| n.get().map_or_else(|| Value::Str("?".into()), Value::Int);
        Ok(match name {
            "prio" => {
                arity(1, 2)?;
                let var = text(0)?;
                match args.get(1) {
                    None | Some(Value::None) => match self.rows(var)?.first() {
                        Some(r) => number(r.prio),
                        None => return raise("KeyError", crate::expr::repr_str(&format!("no globreg {}", crate::expr::repr_str(var)))),
                    },
                    Some(_) => self.pass_priority(var, int(1)?)?,
                }
            }
            "reg" => {
                arity(1, 2)?;
                let rows = self.rows(text(0)?)?;
                let n = if args.len() > 1 { int(1)? } else { 1 };
                if (rows.len() as i64) < n {
                    Value::None
                } else {
                    Ctx::nth(&rows, n)?.out.as_ref().map_or(Value::None, |o| Value::Str(o.to_string()))
                }
            }
            "pops" => {
                arity(1, 1)?;
                Value::Int(self.rows(text(0)?)?.len() as i64)
            }
            "cur" | "sreg" | "rot" | "off" => {
                arity(1, 1)?;
                let p = Ctx::nth(&self.picks, int(0)?)?;
                match name {
                    "cur" => opt_text(&p.cur),
                    "sreg" => opt_text(&p.reg),
                    "rot" => Value::Int(i64::from(p.rot)),
                    _ => opt_int(p.off),
                }
            }
            "gone" => {
                arity(0, 0)?;
                Value::Int(self.picks.iter().filter(|p| p.off.is_none()).count() as i64)
            }
            "sat" => {
                arity(1, 1)?;
                let at = offset(&args[0]);
                // (a pick whose instruction is gone has no offset: sat(None) finds it)
                self.picks.iter().find(|p| p.off == at && (at.is_some() || args[0] == Value::None)).map_or(Value::None, |p| opt_text(&p.reg))
            }
            "ins" => {
                arity(1, 1)?;
                offset(&args[0]).and_then(|o| self.lines.get(&o)).map_or(Value::None, |t| Value::Str(t.clone()))
            }
            "dst" => {
                arity(1, 1)?;
                let line = offset(&args[0]).and_then(|o| self.lines.get(&o));
                match line.filter(|t| t.contains(' ')).and_then(|t| t.split_once(char::is_whitespace)) {
                    Some((_, ops)) => {
                        let ops = ops.trim_start().to_lowercase();
                        let shape = score::shape_of(self.x64, &[String::new(), ops]);
                        shape.1.first().and_then(|r| r.first()).map_or(Value::None, |r| Value::Str(r.clone()))
                    }
                    None => Value::None,
                }
            }
            _ => return raise("NameError", format!("name '{name}' is not defined")),
        })
    }
}

use trace::events as regs_num;

impl Names for Ctx {
    fn value(&self, name: &str) -> Option<Value> {
        self.values.get(name).map(|v| Value::Int(*v))
    }
    fn call(&self, name: &str, args: &[Value]) -> Option<Result<Value, Raised>> {
        Some(self.function(name, args))
    }
}
