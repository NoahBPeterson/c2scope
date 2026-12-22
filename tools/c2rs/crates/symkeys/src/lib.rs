//! symkeys: the symbol-key model of tools/symkeys.py in Rust (docs/c2/symkeys.md sections 3-6, 10, 12).
//!
//! `c2scope symkeys CMD --from EXPORT.json [args as symkeys.py]`, CMD one of keys, whatif (with --batch FILE|-), levers
//! (--var / --match / --site), compare. The output is symkeys.py's, byte for byte (tests/symkeys_rs_diff.py diffs
//! them); symkeys.py runs this binary for those commands when it is built (C2SCOPE_PY=1 keeps the Python code).
//! Build parameters (symkeys_init_used, symkeys_nofree) come from the build table, `--c2 BUILD` or `C2_BUILD`.

pub mod cmd;
pub mod engine;
pub mod model;
pub mod text;

use cmd::Args;

fn usage(msg: &str) -> ! {
    eprintln!("c2scope symkeys: {}\nusage: c2scope symkeys keys|whatif|levers|compare --from EXPORT.json [--func F] [EDIT..] [options as tools/symkeys.py]", msg);
    std::process::exit(2)
}

pub fn parse_args(argv: Vec<String>) -> Args {
    let mut a = Args { max: 4, top: 15, depth: 2, pool: 40, ..Default::default() };
    let mut pos = vec![];
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i].clone();
        i += 1;
        if !arg.starts_with("--") || arg == "--" {
            if arg != "--" {
                pos.push(arg);
            }
            continue;
        }
        let (name, inline) = match arg.find('=') {
            Some(k) => (arg[..k].to_string(), Some(arg[k + 1..].to_string())),
            None => (arg.clone(), None),
        };
        let flag = |v: &mut bool| *v = true;
        match name.as_str() {
            "--all" => flag(&mut a.all),
            "--brief" => flag(&mut a.brief),
            "--no-inline" => flag(&mut a.no_inline),
            "--per-expansion" => flag(&mut a.per_expansion),
            "--compact" => flag(&mut a.compact),
            "--keep-rest" => flag(&mut a.keep_rest),
            "--leaves" | "--imm" => usage(&format!("{} is not ported", name)),
            _ => {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        if i >= argv.len() {
                            usage(&format!("{} needs a value", name));
                        }
                        i += 1;
                        argv[i - 1].clone()
                    }
                };
                let int = |v: &str| -> i64 { v.trim().parse().unwrap_or_else(|_| usage(&format!("{}: not a number: {}", name, v))) };
                let int0 = |v: &str| -> i64 {
                    let t = v.trim().to_ascii_lowercase();
                    let (neg, t) = match t.strip_prefix('-') { Some(r) => (true, r.to_string()), None => (false, t) };
                    let r = if let Some(h) = t.strip_prefix("0x") { i64::from_str_radix(h, 16) }
                            else if let Some(o) = t.strip_prefix("0o") { i64::from_str_radix(o, 8) }
                            else if let Some(b) = t.strip_prefix("0b") { i64::from_str_radix(b, 2) }
                            else { t.parse() };
                    let r = r.unwrap_or_else(|_| usage(&format!("{}: not a number: {}", name, v)));
                    if neg { -r } else { r }
                };
                match name.as_str() {
                    "--from" => a.from = Some(v),
                    "--func" => a.func = v,
                    "--phase" => a.phase = Some(v),
                    "--grep" => a.grep = Some(v),
                    "--show" => a.show = Some(v),
                    "--var" => a.var = Some(v),
                    "--to" => a.to = Some(v),
                    "--above" => a.above = Some(int(&v)),
                    "--below" => a.below = Some(int(&v)),
                    "--mod8" => a.mod8 = Some(int(&v)),
                    "--hash-above" => a.hash_above = Some(int0(&v)),
                    "--hash-below" => a.hash_below = Some(int0(&v)),
                    "--keep" => a.keep = Some(v),
                    "--max" => a.max = int(&v),
                    "--top" => a.top = int(&v).max(0) as usize,
                    "--line" => a.line = Some(v),
                    "--pass" => a.pass = Some(int(&v)),
                    "--n" => a.n = Some(v),
                    "--vs" => a.vs = Some(v),
                    "--match" => a.match_ = Some(v),
                    "--site" => a.site.push(v),
                    "--sites-file" => a.sites_file = Some(v),
                    "--classes" => a.classes = Some(v),
                    "--depth" => a.depth = int(&v),
                    "--pool" => a.pool = int(&v).max(0) as usize,
                    "--jobs" => a.jobs = Some(int(&v).max(0) as usize),
                    "--batch" => a.batch = Some(v),
                    "--keep-sorts" => a.keep_sorts = Some(v),
                    "--free-sorts" => a.free_sorts = Some(v),
                    "--note" => a.note = Some(v),
                    "--c2" => a.c2 = Some(v),
                    _ => usage(&format!("unknown option {}", name)),
                }
            }
        }
    }
    if pos.is_empty() {
        usage("give a command");
    }
    a.cmd = pos.remove(0);
    a.edits = pos;
    a
}

/// Install the quiet exit on a closed stdout (`| head`), as rasim does.
fn quiet_pipe() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.payload().downcast_ref::<String>().map(|s| s.as_str())
            .or_else(|| info.payload().downcast_ref::<&str>().copied()).unwrap_or("");
        if msg.starts_with("failed printing to stdout") {
            std::process::exit(141);
        }
        prev(info);
    }));
}

pub fn run(argv: Vec<String>) -> i32 {
    quiet_pipe();
    let a = parse_args(argv);
    if !matches!(a.cmd.as_str(), "keys" | "whatif" | "levers" | "compare") {
        eprintln!("c2scope symkeys: {} is not ported (run tools/symkeys.py)", a.cmd);
        return 3;
    }
    cmd::main(a)
}
