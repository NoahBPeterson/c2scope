//! A trace log to the records of its NColor runs.
use crate::build::{Target, BLOCK, DEPTH, NAVAIL};
use crate::hooks::Role;
use crate::record::*;
use std::collections::HashMap;
use trace::events::{lines, Line, LogError, Phase, Values, Word};

/// What a log is read with besides its text.
#[derive(Clone, Debug)]
pub struct Reading {
    pub roles: Vec<Role>,
    /// the FUNC event's last word is FUNC+0xe4
    pub fn_flags: bool,
}

/// Which IL the dump lines after an event belong to.
#[derive(Clone, Copy)]
enum Dump {
    None,
    /// a run's, by its place in the result
    After(usize),
    Before(usize),
    Early,
}

/// c2 17.00 compiles functions on worker threads: each has its own current function and candidate.
struct Thread {
    run: Option<usize>,
    /// a candidate was seen in the run
    cand: bool,
    dump: Dump,
    /// phase 3 of the function whose FUNC event follows
    early: Option<Early>,
    /// record address -> the candidate at NColPrioritizeCandidates
    prio: HashMap<u32, PrioInput>,
}

fn unquoted(w: Option<&Word>) -> String {
    match w {
        Some(Word::Text(s)) => s.clone(),
        Some(Word::Int(n)) => format!("{n:x}"),
        Some(Word::Raw(s)) => s.clone(),
        _ => "-".into(),
    }
}

/// A candidate as the IL dump prints it: the variable's name, else tN (temporaries) / sN.
fn symbol(v: &Values) -> String {
    match (v.opt(0), v.word(1), v.word(2)) {
        (Some(Word::Text(s)), ..) if !s.is_empty() && s != "?" => s.clone(),
        (_, Some(n), Some(k)) => format!("{}{n}", if k & 0xff == 3 { "t" } else { "s" }),
        _ => "?".into(),
    }
}

fn need(v: &Values, i: usize) -> Result<u32, LogError> {
    v.int(i).and_then(|n| u32::try_from(n).or_else(|_| v.err(format!("value {} is no 32-bit word", i + 1))))
}

/// The words of a `[..]` list; one that could not be read is 0 (the state probe reads the arrays past their end).
fn list(v: &Values, i: usize) -> Result<Vec<u32>, LogError> {
    Ok(v.list(i)?.into_iter().map(|x| x.unwrap_or(0) as u32).collect())
}

fn is_list(v: &Values, i: usize) -> bool {
    matches!(v.opt(i), Some(Word::Raw(s)) if s.starts_with('['))
}

fn pairs(w: &[u32]) -> Vec<Range> {
    w.chunks_exact(2).map(|x| (x[0], x[1])).collect()
}

fn pair_list(v: &Values, i: usize) -> Result<Vec<Range>, LogError> {
    Ok(pairs(&list(v, i)?))
}

struct Reader<'a> {
    t: &'a Target,
    how: &'a Reading,
    /// where c2.dll is loaded
    base: u32,
    out: Vec<Function>,
    /// what is said to the user
    notes: Vec<String>,
}

/// One record per NColor run of the log, and notes about lists that were cut short.
pub fn functions(log: &str, t: &Target, how: &Reading) -> Result<(Vec<Function>, Vec<String>), LogError> {
    let mut r = Reader { t, how, base: 0x1000_0000, out: vec![], notes: vec![] };
    let mut threads: HashMap<u32, Thread> = HashMap::new();
    let mut at = 0;
    for l in lines(log) {
        let th = || Thread { run: None, cand: false, dump: Dump::None, early: None, prio: HashMap::new() };
        match l?.1 {
            Line::Base(b) => r.base = b,
            Line::Thread(n) => at = n,
            Line::Note(_) => {}
            Line::Dump(d) => {
                let c = threads.entry(at).or_insert_with(th);
                match c.dump {
                    Dump::None => {}
                    Dump::After(k) => r.out[k].il.push(d.into()),
                    Dump::Before(k) => r.out[k].il_pre.push(d.into()),
                    Dump::Early => if let Some(e) = &mut c.early {
                        e.il_pg.push(d.into())
                    },
                }
            }
            Line::Event(e) if e.phase == Phase::Enter => {
                let c = threads.entry(at).or_insert_with(th);
                c.dump = Dump::None;
                r.event(c, how.roles.get(e.hook).copied().unwrap_or(Role::Other), &e.values())?;
            }
            Line::Event(_) => {}
        }
    }
    Ok((r.out, r.notes))
}

impl Reader<'_> {
    /// The thread's current run (a log that starts inside one has no FUNC event for it).
    fn run(&mut self, c: &mut Thread) -> usize {
        *c.run.get_or_insert_with(|| {
            self.out.push(Function::default());
            self.out.len() - 1
        })
    }

    fn reg(&self, n: Option<u32>) -> Option<RegNum> {
        n.and_then(|n| self.t.reg(n))
    }

    fn event(&mut self, c: &mut Thread, role: Role, v: &Values) -> Result<(), LogError> {
        let e4 = |x: Option<u32>| x.map(|x| self.t.func_e4(x));
        match role {
            Role::Other => return Ok(()),
            Role::Leaf | Role::Enregisterable | Role::MadeCandidate | Role::EarlyIl => return early(c, role, v),
            Role::Func => {
                let last = v.len().checked_sub(1).filter(|k| self.how.fn_flags && *k > 0).and_then(|k| v.word(k));
                let func = Some(match v.opt(0) { None => "?".into(), Some(Word::Unread) => "?".into(), w => unquoted(w) });
                self.out.push(Function { func, fflags: e4(last), early: c.early.take().unwrap_or_default(), ..Default::default() });
                (c.run, c.cand) = (Some(self.out.len() - 1), false);
                c.prio.clear();
                return Ok(());
            }
            _ => {}
        }
        let k = self.run(c);
        match role {
            Role::Priority => {
                if let (Some(l), true) = (v.word(0), v.len() >= 5) {
                    c.prio.insert(l, PrioInput { first: v.word(1), last: v.word(2), apps: list(v, 3)?, ranges: pair_list(v, 4)? });
                }
            }
            Role::Before => c.dump = Dump::Before(k),
            Role::PerFunc if v.len() >= 4 => {
                let e8 = v.word(1).map(|x| self.t.func_e8(x));
                self.out[k].perfunc = Some(PerFunc { e4: e4(v.word(0)), e8, rbpscore: v.word(2), m1073c: v.word(3) });
            }
            Role::RegSet if v.len() >= 4 && is_list(v, 2) && is_list(v, 3) => {
                let mut regs = vec![];
                for ((base, lo), (_, hi)) in pair_list(v, 2)?.into_iter().zip(pair_list(v, 3)?) {
                    let m = lo as u64 | (hi as u64) << 32;
                    regs.extend((0..64).filter(|i| m >> i & 1 != 0).filter_map(|i| self.t.reg(base.wrapping_add(i))));
                }
                self.out[k].regsets.get_or_insert_with(Vec::new).push(RegSet { tup: unquoted(v.opt(0)), n: need(v, 1)?, regs });
            }
            Role::Candidate => {
                let x = self.candidate(c, v)?;
                self.out[k].cands.push(x);
                c.cand = true;
            }
            Role::State => {
                let st = self.state(v)?;
                self.out[k].state = Some(st);
                c.dump = Dump::After(k);
            }
            Role::GiveBack => self.out[k].given.push(unquoted(v.opt(0))),
            Role::Rewrite => {
                let name = symbol(v);
                if let Some(x) = self.out[k].cands.iter_mut().rev().find(|x| x.name == name) {
                    x.final_regs = Some((3..v.len()).map(|i| unquoted(v.opt(i))).collect());
                }
            }
            _ if c.cand => {
                let t = self.t;
                if let Some(x) = self.out[k].cands.last_mut() {
                    region(t, x, role, v)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn candidate(&self, c: &Thread, v: &Values) -> Result<Candidate, LogError> {
        let mut x = Candidate { name: symbol(v), prio: v.word(3), first: need(v, 4)?, last: need(v, 5)?, ..Default::default() };
        if is_list(v, 6) && v.len() >= 8 {
            x.life = Some(Lifetime { apps: list(v, 6)?, ranges: pair_list(v, 7)? });
            if v.len() >= 11 {
                let stride = self.t.modern().map_or(0x5c, |m| m.l_stride);
                let index = v.word(12).zip(v.word(13).filter(|a| *a != 0)).map(|(l, a)| (l as i64 - a as i64).div_euclid(stride));
                x.links = Some(Links {
                    prefwin: v.word(8).map(|a| (a, v.word(9))), tied: self.reg(v.word(10)), anti: v.word(11), index, sym: v.word(14),
                });
            }
        }
        x.prio_input = v.word(12).and_then(|l| c.prio.get(&l)).cloned();
        Ok(x)
    }

    fn state(&mut self, v: &Values) -> Result<State, LogError> {
        let mut info = list(v, 4)?;
        if let Some(m) = self.t.modern() {
            // a bigger block record, its depth the last word but one: only that is taken over
            let depth: Vec<u32> = info.chunks_exact(m.block_dwords).map(|b| b[m.block_dwords - 2]).collect();
            info = vec![0; BLOCK * depth.len()];
            for (b, d) in depth.into_iter().enumerate() {
                info[b * BLOCK + DEPTH] = d;
            }
        }
        let mut st = State { maxlive: need(v, 0)?, ntup: need(v, 1)?, live: list(v, 2)?, blk: list(v, 3)?, info, speed: Speed(need(v, 5)?), ..Default::default() };
        let (ar, pr) = (self.t.avail_regs(), self.t.prefwin_regs());
        if v.len() >= 6 + ar.len() {
            let mut avail = indexmap::IndexMap::new();
            for (i, r) in ar.iter().enumerate() {
                let Some(r) = self.t.reg(r.0) else { continue };
                let x = pair_list(v, 6 + i)?;
                if x.len() >= NAVAIL {
                    self.notes.push(format!("c2ncol: register {}'s availability list has {NAVAIL} or more nodes, only {NAVAIL} are \
                        exported (NAVAIL): ncolsim replays this function wrongly", r.0));
                }
                avail.insert(r, x);
            }
            let (mut win, at) = (indexmap::IndexMap::new(), 6 + ar.len());
            for (i, r) in pr.iter().enumerate().take(v.len() - at) {
                let Some(r) = self.t.reg(r.0) else { continue };
                let x = pair_list(v, at + i)?;
                if !x.is_empty() || !win.contains_key(&r) {
                    win.insert(r, x);
                }
            }
            let (at, n) = (at + pr.len(), self.t.anti_words().len());
            st.anti = if !self.t.anti_rva.is_empty() {
                Some(self.t.anti_rva.iter().map(|a| Some(self.base.wrapping_add(*a))).collect())
            } else {
                (v.len() >= at + n).then(|| (at..at + n).map(|i| v.word(i)).collect())
            };
            (st.avail, st.prefwin) = (Some(avail), Some(win));
        } else if v.len() == 7 && is_list(v, 6) {
            st.rbp_avail = Some(pair_list(v, 6)?);
        }
        Ok(st)
    }
}

/// An event of the candidate being processed.
fn region(t: &Target, x: &mut Candidate, role: Role, v: &Values) -> Result<(), LogError> {
    let reg = |i: usize| v.word(i).and_then(|n| t.reg(n));
    let dpa = |s: DpaStep| if v.len() > 1 { Dpa::Gap(s, reg(0), v.word(1)) } else { Dpa::Word(s, reg(0)) };
    match role {
        Role::FirstChoice => x.choices.push(unquoted(v.opt(0))),
        Role::Region => x.regions.push(Region { reg: unquoted(v.opt(0)), first: need(v, 1)?, last: need(v, 2)?, benefit: Some(match v.at(3)? {
            Word::Unread => "?".into(),
            w => unquoted(Some(w)),
        }) }),
        Role::Preferences => {
            let w = if v.is_empty() { vec![] } else { pair_list(v, 0)? };
            x.prefs.push(w.into_iter().filter_map(|(r, n)| Some((t.reg(r)?, n))).collect());
            x.anti_r.extend(v.word(1));
            if is_list(v, 2) {
                let mut w = list(v, 2)?;
                if is_list(v, 3) {
                    w.extend(list(v, 3)?); // the set's second node, where the hook reads it
                }
                x.useable.push(t.bits(w));
            }
        }
        Role::Coverage if v.len() >= 6 => {
            let clusters = pair_list(v, 3)?.into_iter().zip(pair_list(v, 4)?).zip(pair_list(v, 5)?)
                .map(|(((begin, end), (benefit, cost)), blocks)| Cluster { begin, end, benefit, cost, blocks }).collect();
            x.cov.push(Coverage { reg: reg(1), score: v.word(0), best: v.word(2), clusters });
        }
        Role::NewBest if v.len() >= 6 => x.covbest.push(NewBest {
            score: v.word(0), reg: reg(1), begin: v.word(2), end: v.word(3), benefit: v.word(4), cost: v.word(5),
        }),
        Role::Separate if v.len() >= 4 => {
            let n = v.word(0).unwrap_or(0);
            let ranges = list(v, 3)?.chunks_exact(6).take(n as usize).map(|w| [w[0], w[1], w[2], w[3], w[4], w[5]]).collect();
            x.separate.push(Separation { n, first: v.word(1), last: v.word(2), ranges, kept: None, rest: None });
        }
        Role::Kept | Role::Rest => if let Some(s) = x.separate.last_mut() {
            let w = Some(if v.is_empty() { vec![] } else { pair_list(v, 0)? });
            if role == Role::Kept { s.kept = w } else { s.rest = w }
        },
        Role::DpaTry => x.dpa.push(dpa(DpaStep::Try)),
        Role::DpaCover => x.dpa.push(dpa(DpaStep::Cover)),
        Role::DpaC => x.dpa.push(dpa(DpaStep::C)),
        Role::DpaB => x.dpa.push(dpa(DpaStep::B)),
        Role::DpaA => x.dpa.push(dpa(DpaStep::A)),
        _ => {}
    }
    Ok(())
}

/// An event before NColor (--absent).
fn early(c: &mut Thread, role: Role, v: &Values) -> Result<(), LogError> {
    let e = c.early.get_or_insert_with(Early::default);
    let symbol = |to: &mut Vec<u32>| -> Result<(), LogError> {
        if v.len() >= 2 {
            let s = need(v, 1)?;
            if !to.contains(&s) {
                to.push(s);
            }
        }
        Ok(())
    };
    match role {
        Role::Leaf if v.len() >= 6 => {
            let name = unquoted(v.opt(4));
            e.cand.push(Leaf { leaf: need(v, 0)?, flags: need(v, 1)?, sym: need(v, 2)?, kw: need(v, 3)?, name, ty: Some(need(v, 5)?) });
        }
        Role::Enregisterable => symbol(&mut e.ctype)?,
        Role::MadeCandidate => symbol(&mut e.cstore)?,
        Role::EarlyIl => {
            if !v.is_empty() {
                e.func_pg = Some(unquoted(v.opt(0)));
            }
            c.dump = Dump::Early;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::tests::target;
    use crate::hooks::numbered;

    fn read(build: &str, log: &str) -> Vec<Function> {
        functions(log, &target(build), &Reading { roles: numbered(None, None), fn_flags: false }).unwrap().0
    }

    #[test]
    fn threads_do_not_mix() {
        let f = read("17.00", "# thread 1\nE 0 0 6 0 | \"?a@@YAXXZ\"\nE 1 0 0 0 | \"x$1\" 3 4 a 1 4\n# thread 2\nE 2 0 6 0 | \"?b@@YAXXZ\"\n\
            # thread 1\nE 3 0 2 0 | \"eax\" 1 4 7\nE 4 0 1 0 | ?\n# thread 2\nE 5 0 0 0 | \"\" 12 3 ? 1 4\nE 6 0 4 0 | \"\" 12 3 \"ecx\" ?");
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].cands[0].regions[0].reg.as_str(), &f[0].cands[0].choices[..]), ("eax", &["-".to_string()][..]));
        assert_eq!((f[1].cands[0].name.as_str(), f[1].cands[0].prio), ("t18", None));
        assert_eq!(f[1].cands[0].final_regs, Some(vec!["ecx".into(), "-".into()]));
    }

    #[test]
    fn a_bad_event_names_its_line() {
        let r = functions("E 0 0 6 0 | \"f\"\nE 1 0 0 0 | \"x$1\" 3 4 a", &target("17.00"), &Reading { roles: numbered(None, None), fn_flags: false });
        assert_eq!(r.unwrap_err().line, 2);
    }
}
