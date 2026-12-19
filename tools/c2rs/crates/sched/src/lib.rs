//! sched: the list-scheduler replays of tools/c2sched17.py and tools/schedwant.py in Rust (docs/c2/sched.md,
//! sched17.md; tools/c2rs/README.md).
//!
//!   c2scope sched17 check EXPORT.json     = c2sched17.py EXPORT.json (the replay model against the traced order);
//!                                           exit 3 when the export lacks the decoder / Atom classes (they come
//!                                           from the 17.00 c2.dll: c2sched17.py then runs its own code)
//!   c2scope sched want REQ.json|-         schedwant.analyse on one region (x86 Region or x64 Region17), the
//!                                           request written by schedwant.analyse_rust
//!   c2scope sched log LOG --params P.json [--func F] [--verify [-v]] [--all]
//!                                         c2sched.py on a traced compile's log: the report or --verify (P.json:
//!                                           the build's OpSchedInfo rows, _SchmdHWT, sched_* keys; c2sched.py writes it)
//!
//! c2sched17.py and schedwant.py run these when tools/c2rs/target/release/c2scope exists (C2SCOPE_PY=1 keeps their
//! Python code); tests/sched_rs_diff.py diffs the two.

pub mod c2sched;
pub mod sim17;
pub mod want;
pub mod x86;

use serde_json::Value;
use sim17::Sel;
use std::io::Write;

fn pylist(v: &[i64]) -> String {
    format!("[{}]", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "))
}

/// c2sched17.check(load_export(path)) -> its text, or None when a region needs the c2.dll tables
pub fn check17(fns: &Value, show: usize) -> Option<String> {
    let (mut n, mut ok) = (0, 0);
    let mut bad = vec![];
    for f in fns.as_array().cloned().unwrap_or_default() {
        let model = f.get("model").and_then(|v| v.as_str()).unwrap_or("k8").to_string();
        for (k, r) in f["regions"].as_array().cloned().unwrap_or_default().iter().enumerate() {
            let mut sel: Vec<Sel> = r["sel"].as_array().map(|a| a.iter().map(Sel::from_value).collect()).unwrap_or_default();
            // c2sched17._sel_cc: a branch's condition code from the IL probe's node, when the sel entry lacks it
            let ccs: std::collections::HashMap<i64, i64> = r["nodes"].as_array().map(|a| a.iter()
                .filter_map(|n| Some((n.get("lex")?.as_i64()?, n.get("cc")?.as_i64()?))).collect()).unwrap_or_default();
            for s in sel.iter_mut() {
                if s.cc.is_none() {
                    s.cc = ccs.get(&s.lex).cloned();
                }
            }
            if sel.len() < 2 {
                continue;
            }
            if sel.iter().all(|s| s.node.is_some()) && !sim17::have_tables(&sel, model == "atom") {
                return None;
            }
            let sim = match sim17::simulate(&sel, 3, false, false, &model) {
                Some(s) => s,
                None => continue,
            };
            let tr: Vec<i64> = sel.iter().map(|s| s.lex).collect();
            n += 1;
            if sim == tr {
                ok += 1;
            } else {
                bad.push((f["func"].as_str().unwrap_or("").to_string(), k, tr, sim));
            }
        }
    }
    let mut out = format!("sched: {} of {} regions issued in the model's order\n", ok, n);
    for (f, k, tr, sim) in bad.iter().take(show) {
        out += &format!("  {} region {}\n    traced {}\n    model  {}\n", f, k, pylist(tr), pylist(sim));
    }
    Some(out)
}

fn read_req(p: &str) -> Value {
    if p == "-" {
        let mut t = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut t).ok();
        serde_json::from_str(&t).unwrap_or_else(|e| c2core::die(&format!("c2scope sched: {}", e)))
    } else {
        c2core::read_json(p)
    }
}

fn usage() -> i32 {
    eprintln!("usage: c2scope sched17 check EXPORT.json\n       c2scope sched want REQ.json|-\n       c2scope sched log LOG --params P.json [--func F] [--verify [-v]] [--all]");
    2
}

/// `c2scope sched17 ...`
pub fn run17(args: Vec<String>) -> i32 {
    if args.len() < 2 || args[0] != "check" {
        return usage();
    }
    let v = c2core::read_json(&args[1]);
    match check17(&v["functions"], 10) {
        Some(t) => {
            print!("{}", t);
            0
        }
        None => 3, // silent: c2sched17.py runs its own code

    }
}

fn run_log(args: &[String]) -> i32 {
    let (mut func, mut params, mut verify, mut verbose, mut all) = (String::new(), None, false, false, false);
    let mut k = 1;
    while k < args.len() {
        match args[k].as_str() {
            "--func" => {
                func = args.get(k + 1).cloned().unwrap_or_default();
                k += 1;
            }
            "--params" => {
                params = args.get(k + 1).cloned();
                k += 1;
            }
            "--verify" => verify = true,
            "-v" => verbose = true,
            "--all" => all = true,
            a => {
                eprintln!("c2scope sched log: unknown argument {:?}", a);
                return 2;
            }
        }
        k += 1;
    }
    let p = c2sched::Params::from_value(&c2core::read_json(&params.unwrap_or_else(|| c2core::die("c2scope sched log: --params P.json"))));
    let raw = std::fs::read(&args[0]).unwrap_or_else(|e| c2core::die(&format!("{}: {}", args[0], e)));
    let log = String::from_utf8_lossy(&raw);
    let funcs = match c2sched::parse(&log, &func, &p) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("c2scope sched log: error (the Python code raises here): {}", e.0);
            return 1;
        }
    };
    if funcs.is_empty() {
        eprintln!("function {} never reached Schedule (not optimised, SEH, or C++ EH without -EHs?)", py_repr(&func));
        return 1;
    }
    let mut out = String::new();
    let r = if verify { c2sched::verify(&funcs, verbose, &p, &mut out) } else {
        c2sched::report(&funcs, all, &mut out);
        Ok(())
    };
    let so = std::io::stdout();
    let mut so = so.lock();
    let _ = so.write_all(out.as_bytes());
    let _ = so.flush();
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("c2scope sched log: error (the Python code raises here): {}", e.0);
            1
        }
    }
}

/// Python's repr() of a str
fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::from(q);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if c == q => {
                o.push('\\');
                o.push(c)
            }
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

/// `c2scope sched ...`
pub fn run(args: Vec<String>) -> i32 {
    if args.len() >= 2 && args[0] == "log" {
        return run_log(&args[1..]);
    }
    if args.len() < 2 || args[0] != "want" {
        return usage();
    }
    let req = read_req(&args[1]);
    let mut out = String::new();
    let r = want::analyse(&req, &mut out);
    let so = std::io::stdout();
    let mut so = so.lock();
    let _ = so.write_all(out.as_bytes());
    let _ = so.flush();
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("c2scope sched want: error (the Python code raises here): {}", e.0);
            1
        }
    }
}
