//! `scratch` lines that name a pick by its IL name: the DLL matches the final code's temp.

use crate::job::{Job, R};
use crate::set::Set;
use c2force::directive::{Directive, Temp};
use std::collections::BTreeMap;
use trace::scratch::{self, Extra, Target};

/// Every scratch line of the set in the final code's temps, when its IL name belongs to one pick (one trace).
pub fn scratch(job: &Job, fname: &str, set: &mut Set) -> R<()> {
    let Some(hooks) = job.hooks.scratch.clone().filter(|_| !set.scratch.is_empty()) else { return Ok(()) };
    let dir = job.dir("scratch-names");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    let file = toolchain::paths::join(&dir, "c2force.txt");
    let mut text = String::new();
    for d in set.with_all(&[&set.reg[..], &set.slot, &set.order, &set.colour, &set.value].concat()) {
        text += &job.names.dll(&d)?;
        text.push('\n');
    }
    std::fs::write(&file, text).map_err(|e| format!("{file}: {e}"))?;
    let n = hooks.len();
    let o = job.trace(&dir, &[hooks, job.hooks.color.clone()].concat(), Some(&file), None)?;
    let t = scratch::parse(&o.log, fname, &Extra { color_at: Some(n), ..Default::default() }, Target::of(&job.table)?).map_err(|e| e.to_string())?;
    let Some(run) = t.runs.iter().max_by_key(|r| r.picks.len()) else { return Ok(()) };
    let picks: Vec<(Option<String>, Option<&str>)> = run.picks.iter().map(|p| (p.temp_name(), p.il_temp())).collect();
    for l in resolve(&picks, &mut set.scratch)? {
        job.out.say(l);
    }
    Ok(())
}

/// The picks' (final temp, IL name) pairs; -> a report line per renamed directive.
fn resolve(picks: &[(Option<String>, Option<&str>)], lines: &mut [Directive]) -> R<Vec<String>> {
    let mut many: BTreeMap<&String, u32> = BTreeMap::new();
    picks.iter().filter_map(|p| p.0.as_ref()).for_each(|t| *many.entry(t).or_default() += 1);
    let (mut seen, mut il): (BTreeMap<&String, u32>, BTreeMap<String, Vec<Temp>>) = Default::default();
    for (t, name) in picks {
        let Some(t) = t else { continue };
        let k = seen.entry(t).or_default();
        *k += 1;
        if let Some(i) = name.filter(|i| i != t) {
            let mut to: Temp = t.parse()?;
            to.nth = (many[t] > 1).then_some(*k);
            il.entry(i.into()).or_default().push(to);
        }
    }
    let mut said = vec![];
    for d in lines {
        let Directive::Scratch(s) = d else { continue };
        let name = s.temp.to_string();
        if let (false, Some([to])) = (many.contains_key(&name), il.get(&name).map(Vec::as_slice)) {
            said.push(format!("# scratch {name} {}: {name} is the IL name at pick time; the final code's temp (what the DLL matches) is {to}: `scratch {} {to} {}` used", s.reg, s.func, s.reg));
            s.temp = *to;
        }
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn il_names() {
        let p = |t: &str, i: &'static str| (Some(t.to_string()), Some(i));
        let read = |x: &[&str]| -> Vec<Directive> { x.iter().map(|l| l.parse().unwrap()).collect() };
        let text = |x: &[Directive]| -> Vec<String> { x.iter().map(Directive::to_string).collect() };
        // t235 is the pick's IL name, t89 the final code's temp; the others as given
        let mut l = read(&["scratch F t235 ecx", "scratch F t89 edx", "scratch F t500 eax"]);
        let said = resolve(&[p("t89", "t235"), p("t7", "t7")], &mut l).ok().unwrap();
        assert_eq!(text(&l), ["scratch F t89 ecx", "scratch F t89 edx", "scratch F t500 eax"]);
        assert_eq!((said.len(), said[0].contains("t89")), (1, true));
        // `#k` when the final temp has several picks; an IL name of two picks is left
        let mut l = read(&["scratch F t4 ecx", "scratch F t6 ecx"]);
        resolve(&[p("t9", "t3"), p("t7", "t6"), p("t9", "t4"), (None, None), p("t8", "t6")], &mut l).ok().unwrap();
        assert_eq!(text(&l), ["scratch F t9#2 ecx", "scratch F t6 ecx"]);
    }
}
