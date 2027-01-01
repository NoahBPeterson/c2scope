//! `c2sched.py`: what c2's list scheduler did to one function (docs/c2/sched.md).

use super::{emit, finish, flag, globals, read_log, trace, usage_error, val, Args, Compile};
use crate::build::{Result, Sched};
use crate::models::{report, verify};
use crate::x86log::parse;

pub const USAGE: &str = "\
c2sched.py <src> --func SUBSTR [--keep DIR] [--all] [--verify [-v]] [-- <cl args>]
       c2sched.py --log LOG --func SUBSTR [--all] [--verify [-v]]      (a kept c2trace.log: no compile)

For every scheduling region (a run of at most 81 tuples ending at a branch/label/switch; regions with fewer than 2
instructions are skipped) it prints the instructions in their pre-schedule order, each with its DAG data, then the
order the scheduler issued them in:

  lex    position in the region (DAGNODE +0x3a; the entry pseudo-node is 0)
  ht     height: longest latency path to the region's exit (+0x38)
  ns     number of DAG successors (+0x26)
  fl     node flags (+0x40): L = reads memory (a SYM/INDIR source, bit 2), S = writes memory (bit 3),
         C = on the critical path (bit 0), B = bit 1
  prio   static priority (+0x2c) = (ht + ns) << 10 | L << 15 | B << 23 (+1 for an x87 store); sched.md rule 3
  rdy    cycle at which the node became ready (entered the ready list), est = earliest issue cycle (+0x34)
  cyc    issue cycle; '*' marks an instruction issued out of its original order

Only functions that Schedule runs on appear (not /Od, not SEH, not C++-EH functions unless -EHs: il_pipeline).
--all prints regions the scheduler left in order too. --verify instead checks sched.md rules 5-7 (height, static
priority, selection with the unit/busy model) on every region of the compile; -v lists the misses.";

/// The probes of a 14.00 trace; another build's table gives its own (`hooks.sched`).
pub fn default_hooks() -> Vec<String> {
    let name = "g10d123ac>0>0>4$";
    let il = "g10d123ac>0>8>0>0x1c%";
    let issue = 0x10d0fb60u32; // _issueArray: DAGNODE* [3]
    let ccc = "g10d0fb4c>0"; // _SCHED_ccc: current cycle
    vec![
        format!("@Schedule@8={},{}", name, il), // 0 pre-schedule IL
        format!("@SchSchedGraph@4={}", ccc),    // 1 region start
        format!("@SchAddToReadyList@4=ecx>0x1c,ecx>0x2c,ecx>0x38,ecx>0x24,ecx>0x40,ecx>0x34,{},ecx>0x3c,ecx>0x1c>4", ccc), // 2 ready
        format!("@SchSelectInstrs@4={}/xeax,{},g{:x}>0>0x1c,g{:x}>0>0x1c,g{:x}>0>0x1c", ccc, ccc, issue, issue + 4, issue + 8), // 3
        format!("@MdmSuperHack@4={},{}", name, il), // 4 post-schedule IL
        "@SchComputeStaticPriority@4+0x40=esi>0x1c,eax>0xc>0x1c,eax>0x14,eax>0x10,esi>0x3c".to_string(), // 5 one DAG edge
        "@SchComputeStaticPriority@4+0x9b=edi>8>0x1c,edi>0xc>0x1c,edi>0x14".to_string(), // 6 its break kind (after 5)
    ]
}

pub fn hooks(b: &Sched) -> Result<Vec<String>> {
    b.hooks("sched", default_hooks())
}

fn go(a: &Args) -> Result<i32> {
    let b = Sched::here()?;
    let func = a.get("--func").unwrap_or("").to_string();
    let (rc, log) = match a.get("--log") {
        Some(p) => (0, read_log(p)?),
        None => {
            let src = a.pos.first().ok_or("need <src> (or --log LOG)")?;
            let h = hooks(&b)?;
            let t = trace(&b, Compile { src, hooks: &h, cl: &a.cl, keep: a.get("--keep"), func: &func, only: false, say: true, env: &[] })?;
            if t.status != 0 {
                emit(&t.output);
            }
            (t.status, t.log)
        }
    };
    let funcs = parse(&log, &func, &b)?;
    if funcs.is_empty() {
        return Err(format!("function '{}' never reached Schedule (not optimised, SEH, or C++ EH without -EHs?)", func));
    }
    let mut out = String::new();
    if a.has("--verify") {
        verify(&b, &funcs, a.has("--verbose"), &mut out)?;
    } else {
        report(&b, &funcs, a.has("--all"), &mut out);
    }
    emit(&out);
    Ok(rc)
}

pub fn run(argv: Vec<String>) -> i32 {
    let argv = globals(&argv);
    if argv.iter().take_while(|x| *x != "--").any(|x| x == "-h" || x == "--help") {
        println!("usage: {}", USAGE);
        return 0;
    }
    let a = match Args::parse(&argv, &[val("--func"), val("--keep"), flag("--all"), flag("--verify"), val("--log"), flag("--verbose")]) {
        Ok(a) => a,
        Err(e) => return usage_error(USAGE, &e),
    };
    if !a.has("--func") {
        return usage_error(USAGE, "the following arguments are required: --func");
    }
    if a.get("--log").is_none() && a.pos.is_empty() {
        return usage_error(USAGE, "need <src> (or --log LOG)");
    }
    finish(go(&a))
}
