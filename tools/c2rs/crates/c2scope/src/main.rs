//! c2scope: one binary for the c2 models.
//!
//!   c2scope rasim ARGS..      the register-allocation simulator (also built as `rasim`; tools/c2rs/crates/rasim)
//!   c2scope symkeys ARGS..    symbol keys from a `symkeys.py export` file: keys, whatif [--batch], levers, compare
//!                             (the same arguments and output as tools/symkeys.py with --from; docs/c2/symkeys.md 12)
//!   c2scope slots ..           tools/c2slots.py (`c2trace.py slots`): the stack-slot packer, what-if, the original's
//!                             slots; c2scope slotwant ..: tools/slotwant.py (crates/slots)
//!   c2scope trace regs|scratch|regmap LOG ..   the register reports of c2trace.py from a kept trace log (crates/trace)
//!   c2scope trace il|merges|loopheads LOG ..   the reports of c2trace.py's commands of these names on a kept trace log
//!   c2scope ncolsim prio|replay|sim|ilin EXPORT.json..   the NColor model of tools/ncolsim.py (crates/ncolsim)
//!   c2scope c2sched|c2sched64|schedwant|schedil ARGS   tools/c2sched.py, c2sched_x64.py, schedwant.py, schedil.py
//!                             (tools/c2rs/crates/sched)
//!   c2scope ncol SRC --func F ..   which register NColor gave each candidate, traced: tools/c2ncol.py (crates/ncol)
//!   c2scope force17 SRC --func F --force KIND:ARGS ..   directives forced on cl 17.00: tools/c2force17.py (crates/force17)
//!   c2scope prove-layout [VA ..]   a function of MSVC-2012-Decomp differs by its block order only: tools/prove_layout.py
//!   c2scope derive17 --repo REPO VA   the registers of a function of MSVC-2012-Decomp read off the original: tools/derive17.py
//!   c2scope inlinefind ..       which known functions are inlined where: the engine of tools/inlinefind.py
//!   c2scope inlinefind-dump ..  what tools/inlinefind.py's engine computes, for its tests (crates/inlinefind)
//!   c2scope opsites IN.json|-  operand orders read off the original's code: tools/opsites.py's analysis, report and
//!                             --site specs, as JSON (crates/opsites; docs/c2/symkeys.md section 13)
//!   c2scope tsweep T.cpp --func F ..   the variants of a template compiled and ranked: tools/tsweep.py (crates/tsweep)
//!   c2scope sumorder ..       the source edit that turns a WRONG sort round: tools/sumorder.py (crates/sumorder)
//!   c2scope casereport ..     a big switch: which cases differ in themselves, which inherit a shift: tools/c2trace.py
//!                             scratch --cases (crates/casereport)
//!   c2scope neartriage ..     the class of a near miss between two listings: tools/neartriage.py (crates/neartriage)
//!   c2scope c2trace [-H HOOK].. SRC [-- CL_ARG..]   a traced compile and its log (tools/c2trace.py without a
//!                             subcommand); also msvc, ccache, unitcompose: tools/NAME.py (crates/toolchain)
//!   c2scope c2force run ..    a compile with c2's choices forced: tools/c2force.py (crates/forcerun); without `run`, one
//!                             question to its analyses (crates/c2force)
//!   c2scope metrics lev A B   Levenshtein distance of two files' lines (x64metrics.lev; mostly used from Python)

fn usage() -> ! {
    eprintln!("{}", include_str!("main.rs").lines().take_while(|l| l.starts_with("//!"))
        .map(|l| l.trim_start_matches("//!").trim_start_matches(' ')).collect::<Vec<_>>().join("\n"));
    std::process::exit(2)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let cmd = args.remove(0);
    match cmd.as_str() {
        "rasim" => rasim::run(args),
        "symkeys" => std::process::exit(symkeys::run(args)),
        "metrics" => std::process::exit(metrics::run(args)),
        "trace" => std::process::exit(trace::run(args)),
        "ncolsim" => std::process::exit(ncolsim::run(args)),
        "slots" => std::process::exit(slots::cli::slots(args)),
        "slotwant" => std::process::exit(slots::cli::slotwant(args)),
        "c2sched" => std::process::exit(sched::cli::c2sched::run(args)),
        "c2sched64" => std::process::exit(sched::cli::c2sched64::run(args)),
        "schedwant" => std::process::exit(sched::cli::schedwant::run(args)),
        "schedil" => std::process::exit(sched::cli::schedwant::run_schedil(args)),
        "ncol" => std::process::exit(ncol::cli::run(args)),
        "prove-layout" => std::process::exit(force17::prove::main(args)),
        "derive17" => std::process::exit(force17::derive::main(args)),
        "force17" => std::process::exit(force17::cli::main(args)),
        "inlinefind" => std::process::exit(inlinefind::cli::run(args, neartriage::apart)),
        "inlinefind-dump" => std::process::exit(inlinefind::dump::run(args)),
        "opsites" => std::process::exit(opsites::run(args)),
        "c2force" if args.first().is_some_and(|a| a == "run") => std::process::exit(forcerun::main(args.split_off(1))),
        "casereport" => std::process::exit(casereport::run(args)),
        "sumorder" => std::process::exit(sumorder::run(args)),
        "c2force" => std::process::exit(c2force::run(args)),
        "neartriage" => std::process::exit(neartriage::run(args)),
        "tsweep" => std::process::exit(match toolchain::workspace::Workspace::here() {
            Ok(ws) => tsweep::run(&args, ws, &tsweep::Traced),
            Err(e) => {
                eprintln!("{}", e);
                1
            }
        }),
        "c2trace" | "msvc" | "ccache" | "unitcompose" => std::process::exit(toolchain::cli::main(&cmd, args)),
        "-h" | "--help" | "help" => usage(),
        _ => {
            eprintln!("c2scope: unknown command {:?}", cmd);
            usage()
        }
    }
}
