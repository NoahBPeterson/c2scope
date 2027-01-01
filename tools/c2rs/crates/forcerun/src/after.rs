//! What a derive that ends short of the original runs next (tools/c2ffollow.py): the score per region, schedwant's
//! source levers, slotwant and icount.

use crate::job::{stop, Job, R};
use crate::options::{Finish, Options, SlotWant};
use crate::record::{Lever, Levers, Record};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use toolchain::paths::join;

/// The regions of the original's code, as tools/c2fregions.py counts them.
#[derive(Clone, Debug, Deserialize)]
pub struct Regions {
    exact: i64,
    scored: i64,
    structural: i64,
    instrs_scored: i64,
    instrs: i64,
    /// the whole summary, for the record
    #[serde(skip)]
    pub json: Value,
}

impl Regions {
    pub fn text(&self) -> String {
        format!("; forced-equal except structure: {} of {} regions exact ({} shape-equal, {} structural: {} of {} instructions in the scored regions)", self.exact, self.scored, self.scored,
            self.structural, self.instrs_scored, self.instrs)
    }
}

/// One request to c2ffollow.py.
#[derive(Serialize)]
struct Ask<'a> {
    op: &'a str,
    src: &'a str,
    cl: &'a [String],
    func: &'a str,
    asm_vs: Option<&'a str>,
    asm_func: Option<&'a str>,
    keep: &'a str,
    jobs: usize,
    score: &'a str,
    by_regions: bool,
    base: &'a str,
    forced: &'a str,
    classes: &'a [String],
    wants: &'a [SlotWant],
    follow_cap: usize,
    follow_suggest: usize,
    follow_time: u64,
    left: Option<f64>,
    summary: Option<&'a Value>,
}

pub struct After<'a, 'j> {
    pub run: &'a Job<'j>,
    pub a: &'a Options,
    pub fin: &'a Finish,
    pub fname: &'a str,
}

impl After<'_, '_> {
    fn ask(&self, op: &str, base: &str, forced: &str, classes: &[String], summary: Option<&Value>) -> R<Value> {
        let (job, a) = (self.run, self.a);
        let left = job.deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()).as_secs_f64());
        let q = Ask { op, src: &job.src, cl: &job.cl, func: self.fname, asm_vs: a.asm_vs.as_deref(), asm_func: a.asm_func.as_deref(), keep: &job.keep, jobs: job.jobs, score: &a.score,
            by_regions: self.fin.by_regions, base, forced, classes, wants: &self.fin.wants, follow_cap: a.follow_cap, follow_suggest: a.follow_suggest, follow_time: a.follow_time, left, summary };
        let file = join(&job.keep, "after.json");
        let answer = join(&job.keep, "after-answer.json");
        let text = serde_json::to_string(&q).map_err(|e| e.to_string())?;
        std::fs::write(&file, text).map_err(|e| format!("{file}: {e}"))?;
        let _ = std::fs::remove_file(&answer);
        let mut env = job.ws.env.clone();
        env.unset("C2FORCE").unset("C2FORCE_MORE");
        // its report goes straight to our stdout
        let mut cmd = toolchain::process::command(&[job.ws.python.clone(), job.ws.path("tools/c2ffollow.py"), file, answer.clone()], &env);
        let st = cmd.status().map_err(|e| e.to_string())?;
        match std::fs::read_to_string(&answer) {
            Ok(t) if st.success() => Ok(serde_json::from_str(&t).map_err(|e| e.to_string())?),
            _ => stop(format!("c2force: tools/c2ffollow.py {op} failed ({st})")),
        }
    }

    pub fn regions(&self, base: &str, forced: &str) -> R<Option<Regions>> {
        let v = self.ask("regions", base, forced, &[], None)?;
        if v.is_null() {
            return Ok(None);
        }
        let mut r: Regions = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        r.json = v;
        Ok(Some(r))
    }

    pub fn stuck(&self, classes: &[String], regions: Option<&Regions>, rec: &mut Record) -> R<()> {
        let job = self.run;
        if classes.iter().any(|c| c == "order") {
            // the order left over: schedwant's changes of the stock compile are source edits that give the original's order
            if job.out_of_time() {
                job.skip("schedwant's source levers for the order left over");
                job.out.say("# source levers for the issue order: not read (the --budget deadline)");
                rec.source_levers = Some(None);
            } else {
                job.progress("source levers (schedwant on the stock compile)");
                let v = self.ask("levers", "", "", classes, None)?;
                rec.source_levers = Some(Some(match v {
                    Value::String(s) => Levers::Not(s),
                    v => Levers::Read(serde_json::from_value::<Vec<Lever>>(v).map_err(|e| e.to_string())?),
                }));
            }
        }
        if self.a.follow && !self.a.revise && job.ws.env.some("C2FORCE_NO_FOLLOW").is_none() && (!self.fin.wants.is_empty() || classes.iter().any(|c| c == "icount")) {
            job.progress("follow-ups (slotwant on skipped slot moves, icount on the structure left)");
            rec.follow = Some(self.ask("follow", "", "", classes, regions.map(|r| &r.json))?);
        }
        Ok(())
    }
}
