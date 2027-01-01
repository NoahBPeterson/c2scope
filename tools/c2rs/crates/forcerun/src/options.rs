//! The command line of an x86 run, and
//! what a derive (tools/c2force.py) hands over when its set of directives is complete (`--finish STATE`).

use crate::report::DagDiff;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Where the written file is replayed: what that replay reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// spore-decomp's tools/c2force
    Upstream4,
}

impl Target {
    pub const KINDS: [&'static str; 4] = ["reg", "scratch", "slot", "order"];
    /// its directive tables have 64 entries; fgets(line[512]); fn[256]
    pub const LINES: u32 = 64;
    pub const LINE_BYTES: u32 = 511;
    pub const FUNC: u32 = 255;
    pub fn name(self) -> &'static str {
        "upstream4"
    }
}

/// A slotwant want read off a skipped slot move (tools/c2ffollow.py runs it).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotWant {
    pub wants: Vec<String>,
    pub a: String,
    pub b: String,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// A derive's state at its end.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Finish {
    /// lines left out on purpose, with why: the file's `# dropped:` blocks
    pub notes: Vec<(String, Vec<String>)>,
    /// what the --budget deadline left out
    pub skipped: Vec<String>,
    /// seconds left of --budget
    pub left: Option<f64>,
    /// the directive files of trials that crashed c2
    pub crashes: Vec<String>,
    /// there were lines, derived or given: an empty set is one whose every line the check dropped, not one nothing was derived for
    pub judged: bool,
    /// kinds were derived (the reports on what is left are for a derive)
    pub deriving: bool,
    /// schedwant's dagdiff per region
    pub dags: BTreeMap<u32, DagDiff>,
    pub wants: Vec<SlotWant>,
    /// the report's line when no directive came out: which kinds ran, what each saw
    pub nothing: Option<String>,
    /// the searches scored regions
    pub by_regions: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub src: String,
    pub func: String,
    pub cl: Vec<String>,
    pub force: Vec<String>,
    pub directives: Option<String>,
    pub asm_vs: Option<String>,
    pub asm_func: Option<String>,
    pub run: Option<String>,
    pub keep: Option<String>,
    pub slim: bool,
    pub write: Option<String>,
    pub stable_names: Option<String>,
    pub minimize: bool,
    pub budget: Option<f64>,
    pub jobs: usize,
    pub ltcg: bool,
    pub ltcg_conv: Option<String>,
    pub cheap: String,
    /// --score: auto, whole or regions
    pub score: String,
    /// --follow: auto, on or off
    pub follow: bool,
    pub follow_cap: usize,
    pub follow_suggest: usize,
    pub follow_time: u64,
    pub json: Option<String>,
    pub target: Option<Target>,
    pub revise: bool,
    pub pairs: usize,
    /// --flow-cap, --flow-time: the most compiles, the seconds of the flow search
    pub flow_cap: usize,
    pub flow_time: Option<u64>,
    pub force_eligible: bool,
    pub finish: Option<Finish>,
    /// --derive and --rounds as given
    pub derive: Option<String>,
    pub rounds: Option<usize>,
    /// the tool's own arguments, each under its option's full name ("": the source)
    pub args: Vec<(String, Vec<String>)>,
}

const USAGE: &str = "c2force.py SRC --func F [--force KIND:ARGS ..] [--directives FILE] [--asm-vs ORIG.s] [--write-directives FILE [--minimize]] \
[--stable-names OUT] [--target upstream4] [--run DRIVER.c] [--json FILE] [--budget SEC] [--jobs N] [--keep DIR] [--slim] [--ltcg] -- CL_ARG..";
const FLAGS: [&str; 5] = ["--slim", "--minimize", "--ltcg", "--force-eligible", "--revise"];
const VALUES: [&str; 26] = ["--func", "--force", "--directives", "--asm-vs", "--asm-func", "--run", "--keep", "--write-directives", "--stable-names", "--derive",
    "--flow-cap", "--flow-time", "--budget", "--jobs", "--ltcg-conv", "--cheap", "--score", "--follow", "--follow-cap", "--follow-suggest", "--follow-time", "--json",
    "--target", "--rounds", "--pairs", "--finish"];

/// Err: a usage error (exit status 2).
pub fn parse(argv: &[String]) -> Result<Options, String> {
    let (own, cl) = toolchain::names::split_cl(argv);
    let mut o = Options { cl: cl.to_vec(), jobs: 2, cheap: "auto".into(), score: "auto".into(), follow: true, follow_cap: 3, follow_time: 600, pairs: 6, flow_cap: 24, ..Default::default() };
    let mut it = own.iter();
    let mut free = vec![];
    while let Some(a) = it.next() {
        if !a.starts_with("--") {
            free.push(a.clone());
            o.args.push((String::new(), vec![a.clone()]));
            continue;
        }
        let (name, given) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v.to_string())));
        let all = || FLAGS.iter().chain(&VALUES);
        let near: Vec<&&str> = all().filter(|x| **x == name).chain(all().filter(|x| **x != name && x.starts_with(name))).collect();
        let name = match near[..] {
            [x, ..] if *x == name => *x,
            [x] => *x,
            [] => return Err(format!("no option {name}\nusage: {USAGE}")),
            _ => return Err(format!("{name}: which of {}?", near.iter().map(|x| **x).collect::<Vec<_>>().join(", "))),
        };
        o.args.push((name.to_string(), vec![a.clone()]));
        if FLAGS.contains(&name) {
            match name {
                "--slim" => o.slim = true,
                "--minimize" => o.minimize = true,
                "--ltcg" => o.ltcg = true,
                "--revise" => o.revise = true,
                _ => o.force_eligible = true,
            }
            continue;
        }
        let v = match given {
            Some(v) => v,
            None => {
                let v = it.next().cloned().ok_or_else(|| format!("{name} needs a value\nusage: {USAGE}"))?;
                o.args.last_mut().unwrap().1.push(v.clone());
                v
            }
        };
        fn num<T: std::str::FromStr>(name: &str, v: &str) -> Result<T, String> {
            v.parse().map_err(|_| format!("{name} {v}: not a number"))
        }
        match name {
            "--func" => o.func = v,
            "--force" => o.force.push(v),
            "--directives" => o.directives = Some(v),
            "--asm-vs" => o.asm_vs = Some(v),
            "--asm-func" => o.asm_func = Some(v),
            "--run" => o.run = Some(v),
            "--keep" => o.keep = Some(v),
            "--write-directives" => o.write = Some(v),
            "--stable-names" => o.stable_names = Some(v),
            "--budget" => o.budget = Some(num(name, &v)?),
            "--jobs" => o.jobs = num::<i64>(name, &v)?.max(1) as usize,
            "--ltcg-conv" => (o.ltcg, o.ltcg_conv) = (true, Some(toolchain::paths::abspath(&v))),
            "--cheap" => o.cheap = v,
            "--score" if ["auto", "whole", "regions"].contains(&v.as_str()) => o.score = v,
            "--follow" if ["auto", "on", "off"].contains(&v.as_str()) => o.follow = v != "off",
            "--score" | "--follow" => return Err(format!("{name} {v}: no such mode")),
            "--follow-cap" => o.follow_cap = num(name, &v)?,
            "--follow-suggest" => o.follow_suggest = num(name, &v)?,
            "--follow-time" => o.follow_time = num(name, &v)?,
            "--flow-cap" => o.flow_cap = num(name, &v)?,
            "--flow-time" => o.flow_time = Some(num(name, &v)?),
            "--pairs" => o.pairs = num(name, &v)?,
            "--derive" => o.derive = Some(v),
            "--rounds" => o.rounds = Some(num(name, &v)?),
            "--json" => o.json = Some(v),
            "--target" if v == "upstream4" => o.target = Some(Target::Upstream4),
            "--target" => return Err(format!("--target {v}: want upstream4")),
            "--finish" => {
                let t = std::fs::read_to_string(&v).map_err(|e| format!("{v}: {e}"))?;
                o.finish = Some(serde_json::from_str(&t).map_err(|e| format!("{v}: {e}"))?);
            }
            _ => return Err(format!("no option {name}"))
        }
    }
    if o.func.is_empty() {
        return Err(format!("--func is needed\nusage: {USAGE}"));
    }
    match free.len() {
        1 => o.src = free.remove(0),
        n => return Err(format!("one source file is needed, {n} given\nusage: {USAGE}")),
    }
    if o.ltcg {
        o.cheap = "full".into();
    }
    Ok(o)
}
