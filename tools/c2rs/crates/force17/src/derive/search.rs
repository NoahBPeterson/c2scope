//! NColor's registers read off an original, by trial: a forced choice moves other candidates, and a register pair of the
//! listings' map is shared by every candidate that had the register, of which often only one differs. Each step takes the moves
//! the current compile's map asks for, tries them all at once and then each alone on top of those kept, and keeps the closest
//! trial; then pairs of moves that no step kept are tried, and the steps again.
//!
//! Who compiles is `Trials`: derive17 here, tools/c2force.py's x64 driver and derive_prio.py through `call`.
use c2force::search::pair_stage;
use metrics::x64::full;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

/// A candidate's region as a `reg` line names it: VAR, and which of its regions (from 1; 0: it has one).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Var(pub String, pub usize);

impl std::fmt::Display for Var {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)?;
        if self.1 > 0 { write!(f, "#{}", self.1) } else { Ok(()) }
    }
}

/// The registers forced, by their 64-bit names. The DLL numbers the lines in this order.
pub type Set = BTreeMap<Var, String>;

pub fn text(s: &Set) -> String {
    s.iter().map(|(v, r)| format!("{v}={r}")).collect::<Vec<_>>().join(" ")
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Move {
    var: Var,
    reg: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Region {
    pub reg: String,
    pub first: u32,
    pub last: u32,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Cand {
    pub name: String,
    pub regions: Vec<Region>,
}

/// How far a compile's code is from the original.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct Score {
    pub edits: usize,
    pub mapcost: usize,
    /// what a byte comparison found
    pub errors: usize,
    /// our register -> the original's
    pub regpairs: BTreeMap<String, String>,
}

impl Score {
    fn key(&self) -> (usize, usize, usize) {
        (self.edits, self.mapcost, self.errors)
    }
    fn same(&self) -> bool {
        self.edits == 0 && self.errors == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Did {
    Applied,
    /// c2's own choice already
    Same,
    Refused,
}

/// What c2 did with one line at one region.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Event {
    pub what: Did,
    pub had: String,
    pub want: String,
    pub first: u32,
    pub last: u32,
    pub why: Option<String>,
}

/// A trace log's events of `reg` lines, by the line's place in the file.
pub fn events(log: &str) -> Result<Events, String> {
    #[derive(Deserialize)]
    struct Log {
        force64: Vec<(i64, Vec<Event>)>,
    }
    let l: Log = serde_json::from_str(&c2force::call("log", log)?).map_err(|e| format!("a log's force lines: {e}"))?;
    Ok(l.force64.into_iter().filter_map(|(k, v)| Some((usize::try_from(k).ok()?, v))).collect())
}

pub type Events = BTreeMap<usize, Vec<Event>>;

/// The function in one compile.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Code {
    pub score: Score,
    pub cands: Vec<Cand>,
}

/// One compile. No code: the function or its NColor run was not found in it.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Tried {
    pub code: Option<Code>,
    #[serde(default)]
    pub events: Events,
}

/// What the pair trials did.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct PairStats {
    pub tried: usize,
    pub kept: Vec<String>,
    /// the --budget deadline ended them
    pub budget: bool,
}

pub enum Say<'a> {
    Line(String),
    /// the state after the step a line told: which trial it is
    State(usize, &'a Code),
}

pub trait Trials {
    type Error: From<String>;
    /// Compile each set of registers; the numbers count the search's compiles from 1.
    fn compile(&mut self, sets: &[(usize, Set)]) -> Result<Vec<Tried>, Self::Error>;
    fn say(&mut self, what: Say) -> Result<(), Self::Error>;
    fn progress(&mut self, _what: &str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn out_of_time(&mut self) -> Result<bool, Self::Error> {
        Ok(false)
    }
    fn paired(&mut self, _what: &PairStats) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Options {
    /// compiles in all
    pub most: usize,
    /// moves the pair trials take (0: none), their compiles, and how many at once
    pub pairs: usize,
    pub pair_cap: usize,
    pub jobs: usize,
    /// never force rsp or rbp (x86's stack and frame registers)
    pub no_frame: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options { most: 30, pairs: 6, pair_cap: 16, jobs: 2, no_frame: false }
    }
}

/// What a search found: the registers, the compile that has them (None: the one it started from), how many compiles.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub set: Set,
    pub at: Option<usize>,
    pub code: Code,
    pub compiles: usize,
}

struct Numbered {
    no: usize,
    code: Option<Code>,
    events: Events,
}

struct Search<'a, T: Trials> {
    t: &'a mut T,
    o: &'a Options,
    done: HashMap<Set, Rc<Numbered>>,
    compiles: usize,
}

fn master(reg: &str) -> Option<String> {
    let x = reg.trim_start_matches(['f', 'd', 'i']);
    if reg.len() - x.len() <= 1 {
        if let Some(n) = x.strip_prefix("xmm").or_else(|| x.strip_prefix("ymm")) {
            let n = n.strip_suffix(['l', 's', 'h']).unwrap_or(n);
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
                return Some(format!("xmm{n}"));
            }
        }
    }
    full(reg).map(String::from)
}

impl Code {
    /// Every candidate region whose register the map gives another of its class.
    fn moves(&self, no_frame: bool) -> Vec<Move> {
        let mut out: BTreeMap<Var, String> = BTreeMap::new();
        for c in &self.cands {
            for (k, g) in c.regions.iter().enumerate() {
                let Some(m) = master(&g.reg) else { continue };
                let Some(w) = self.score.regpairs.get(&m).filter(|w| !w.is_empty() && **w != m && w.starts_with("xmm") == m.starts_with("xmm")) else { continue };
                if !(no_frame && matches!(w.as_str(), "rsp" | "rbp")) {
                    out.insert(Var(c.name.clone(), if c.regions.len() > 1 { k + 1 } else { 0 }), w.clone());
                }
            }
        }
        out.into_iter().map(|(var, reg)| Move { var, reg }).collect()
    }

    /// The region that holds the register an `interferes` refusal wanted: of a candidate allocated before `var`.
    fn holder(&self, var: &str, e: &Event) -> Option<Var> {
        let want = master(&e.want);
        let me = self.cands.iter().position(|c| c.name == var).unwrap_or(self.cands.len());
        self.cands[..me].iter().find_map(|c| {
            let k = c.regions.iter().position(|r| master(&r.reg) == want && r.first <= e.last && e.first <= r.last)?;
            Some(Var(c.name.clone(), if c.regions.len() > 1 { k + 1 } else { 0 }))
        })
    }
}

fn with(set: &Set, moves: &[&Move]) -> Set {
    let mut s = set.clone();
    s.extend(moves.iter().map(|m| (m.var.clone(), m.reg.clone())));
    s
}

impl<T: Trials> Search<'_, T> {
    /// The compiles of these sets; None from the one on that is past the limit.
    fn trials(&mut self, sets: &[Set]) -> Result<Vec<Option<Rc<Numbered>>>, T::Error> {
        let mut todo: Vec<(usize, Set)> = vec![];
        for s in sets {
            if !self.done.contains_key(s) && !todo.iter().any(|t| t.1 == *s) && self.compiles < self.o.most {
                self.compiles += 1;
                todo.push((self.compiles, s.clone()));
            }
        }
        if !todo.is_empty() {
            let got = self.t.compile(&todo)?;
            if got.len() != todo.len() {
                return Err(format!("{} compiles asked for, {} came back", todo.len(), got.len()).into());
            }
            self.done.extend(todo.into_iter().zip(got).map(|((no, s), t)| (s, Rc::new(Numbered { no, code: t.code, events: t.events }))));
        }
        Ok(sets.iter().map(|s| self.done.get(s).cloned()).collect())
    }

    fn trial(&mut self, s: &Set) -> Result<Option<Rc<Numbered>>, T::Error> {
        Ok(self.trials(std::slice::from_ref(s))?.pop().flatten())
    }

    fn say(&mut self, what: &str, f: &Found) -> Result<(), T::Error> {
        self.t.say(Say::Line(format!("# search{what}: {}", text(&f.set))))?;
        self.t.say(Say::State(f.at.unwrap_or(0), &f.code))
    }

    /// Steps until the code is the original's, no trial is closer, or no compile is left.
    fn steps(&mut self, f: &mut Found, seen: &mut Vec<Move>) -> Result<(), T::Error> {
        while !f.code.score.same() {
            let moves: Vec<Move> = f.code.moves(self.o.no_frame).into_iter().filter(|m| f.set.get(&m.var) != Some(&m.reg)).collect();
            if moves.is_empty() {
                break;
            }
            for m in &moves {
                if !seen.contains(m) {
                    seen.push(m.clone());
                }
            }
            let all: Vec<&Move> = moves.iter().collect();
            let mut best: Option<(Set, usize, Code)> = None;
            for d in std::iter::once(with(&f.set, &all)).chain(all.iter().map(|m| with(&f.set, &[m]))) {
                let Some(r) = self.trial(&d)? else { break };
                let Some(c) = &r.code else { continue };
                if best.as_ref().is_none_or(|b| c.score.key() < b.2.score.key()) {
                    best = Some((d, r.no, c.clone()));
                }
                if c.score.same() {
                    break;
                }
            }
            let Some((set, no, code)) = best.filter(|b| b.2.score.key() < f.code.score.key()) else { break };
            (f.set, f.at, f.code) = (set, Some(no), code);
            self.say("", f)?;
        }
        Ok(())
    }

    /// The moves the steps proposed and did not keep, in pairs (the last step's first, each ranked by its trial alone), and a
    /// move refused `interferes` with the move of the candidate that holds its register to the register the refused one kept:
    /// two moves that only help together. True when it kept some.
    fn pairs(&mut self, f: &mut Found, seen: &[Move]) -> Result<bool, T::Error> {
        let last = f.code.moves(self.o.no_frame);
        let alone = |s: &Self, m: &Move| s.done.get(&with(&f.set, &[m])).cloned();
        let mut rank: Vec<(&Move, Option<Rc<Numbered>>)> = seen.iter().filter(|m| f.set.get(&m.var) != Some(&m.reg)).map(|m| (m, alone(self, m))).collect();
        rank.sort_by_key(|(m, a)| {
            let key = a.as_ref().and_then(|a| a.code.as_ref()).map(|c| c.score.key());
            (!last.contains(m), key.is_none(), key)
        });
        let mut partners: Vec<(Move, Move)> = vec![];
        for (m, a) in &rank {
            let Some((a, code)) = a.as_ref().and_then(|a| Some((a, a.code.as_ref()?))) else { continue };
            let Some(line) = with(&f.set, &[m]).keys().position(|v| *v == m.var) else { continue };
            for e in a.events.get(&line).into_iter().flatten() {
                if e.what != Did::Refused || !e.why.as_deref().unwrap_or("").starts_with("interferes") {
                    continue;
                }
                let Some((var, reg)) = code.holder(&m.var.0, e).zip(master(&e.had)) else { continue };
                let pair = ((*m).clone(), Move { var, reg });
                if !f.set.contains_key(&pair.1.var) && pair.1.var != m.var && !partners.contains(&pair) {
                    partners.push(pair);
                }
            }
        }
        let pool: Vec<Move> = rank.iter().take(self.o.pairs).map(|x| x.0.clone()).collect();
        let n = pool.len();
        let units: Vec<Move> = pool.into_iter().chain(partners.iter().flat_map(|p| [p.0.clone(), p.1.clone()])).collect();
        let ask = json!({
            "what": "x64 register search", "pool": (0..n).collect::<Vec<_>>(), "partners": (0..partners.len()).map(|k| [n + 2 * k, n + 2 * k + 1]).collect::<Vec<_>>(),
            "eq": units.iter().map(|u| units.iter().position(|v| v == u)).collect::<Vec<_>>(),
            "text": units.iter().map(|u| format!("{}={}", u.var, u.reg)).collect::<Vec<_>>(),
            "best": {"key": f.code.score.key(), "fmt": said(&f.code.score)}, "cap": self.o.pair_cap, "jobs": self.o.jobs, "compat": true,
        });
        let moved = |v: &Value| -> Vec<&Move> { numbers(v).into_iter().filter_map(|k| units.get(k)).collect() };
        // the trials by their number, each with its set
        let mut seen: HashMap<usize, (Set, Rc<Numbered>)> = HashMap::new();
        let got = pair_stage(&ask, &mut |what, arg| -> Result<Value, T::Error> {
            let mut run = |s: &mut Self, sets: Vec<Set>| -> Result<Vec<Value>, T::Error> {
                let rs = s.trials(&sets)?;
                Ok(rs.into_iter().zip(sets).map(|(r, set)| r.map_or(Value::Null, |r| {
                    let sc = r.code.as_ref().map(|c| &c.score);
                    let v = json!({"id": r.no, "key": sc.map(Score::key), "fmt": sc.map(said).unwrap_or_default()});
                    seen.insert(r.no, (set, r));
                    v
                })).collect())
            };
            Ok(match what {
                "trial" => run(self, vec![with(&f.set, &moved(&arg))])?.pop().unwrap_or_default(),
                "trial_many" => json!(run(self, arg.as_array().into_iter().flatten().map(|l| with(&f.set, &moved(l))).collect())?),
                "ok" => {
                    let unit = index(&arg["unit"]).and_then(|k| units.get(k));
                    json!(index(&arg["id"]).and_then(|k| seen.get(&k)).zip(unit).is_some_and(|((set, r), u)| {
                        let line = set.keys().position(|v| *v == u.var);
                        line.and_then(|k| r.events.get(&k)).into_iter().flatten().any(|e| matches!(e.what, Did::Applied | Did::Same))
                    }))
                }
                "compat" => json!(moved(&arg).windows(2).all(|p| p[0].var != p[1].var)),
                "out_of_time" => json!(self.t.out_of_time()?),
                "say" => {
                    self.t.say(Say::Line(arg.as_str().unwrap_or("").into()))?;
                    Value::Null
                }
                _ => {
                    self.t.progress(arg.as_str().unwrap_or(""))?;
                    Value::Null
                }
            })
        })?;
        let count = |k: &str| index(&got[k]).unwrap_or(0);
        if count("pairs") == 0 {
            return Ok(false);
        }
        let kept = moved(&got["added"]);
        let texts: Vec<String> = kept.iter().map(|m| format!("{}={}", m.var, m.reg)).collect();
        self.t.paired(&PairStats { tried: count("tried"), kept: texts.clone(), budget: got["stop"] == "budget" })?;
        self.t.say(Say::Line(format!(
            "# pair trials (x64 register search): {} move(s) not kept alone, {} pair(s) ({} of them a refused move with its register's holder), {} trial compile(s){}; {}",
            rank.len(), count("pairs"), partners.len(), count("tried"),
            if got["stop"] == "cap" { format!(" (the cap, {}, reached)", self.o.pair_cap) } else { String::new() },
            if kept.is_empty() { "none kept".into() } else { format!("kept: {}", texts.join("; ")) }
        )))?;
        let Some((no, code)) = index(&got["best"]).filter(|_| !kept.is_empty()).and_then(|n| Some((n, seen.get(&n)?.1.code.clone()?))) else { return Ok(false) };
        f.set = with(&f.set, &kept);
        (f.at, f.code) = (Some(no), code);
        Ok(true)
    }
}

fn index(v: &Value) -> Option<usize> {
    v.as_u64().and_then(|n| n.try_into().ok())
}

fn numbers(v: &Value) -> Vec<usize> {
    v.as_array().into_iter().flatten().filter_map(index).collect()
}

fn said(s: &Score) -> String {
    format!("edits {} mapcost {}", s.edits, s.mapcost)
}

/// The registers that bring the code closest to the original; `start`: the unforced compile.
pub fn search<T: Trials>(t: &mut T, start: Code, o: &Options) -> Result<Found, T::Error> {
    let mut s = Search { t, o, done: HashMap::new(), compiles: 0 };
    let mut f = Found { set: Set::new(), at: None, code: start, compiles: 0 };
    let mut seen = vec![];
    for _ in 0..3 {
        s.steps(&mut f, &mut seen)?;
        if f.code.score.same() || o.pairs == 0 || s.compiles >= o.most || !s.pairs(&mut f, &seen)? {
            break;
        }
        s.say(" (with the pair)", &f)?;
    }
    f.compiles = s.compiles;
    Ok(f)
}

/// The search for a caller in Python: `ask(what, JSON)` answers `compile` ([[number, {VAR: REG}]] -> [Tried]), `say`,
/// `state` (a trial's number, 0: the start), `progress`, `out_of_time`, `paired`.
pub fn call<E: From<String>>(request: &str, ask: &mut dyn FnMut(&str, String) -> Result<String, E>) -> Result<String, E> {
    #[derive(Deserialize)]
    struct Request {
        start: Code,
        options: Options,
    }
    struct Asked<'a, E>(&'a mut dyn FnMut(&str, String) -> Result<String, E>);
    impl<E: From<String>> Trials for Asked<'_, E> {
        type Error = E;
        fn compile(&mut self, sets: &[(usize, Set)]) -> Result<Vec<Tried>, E> {
            let sets: Vec<(usize, Vec<(String, &String)>)> = sets.iter().map(|(n, s)| (*n, s.iter().map(|(v, r)| (v.to_string(), r)).collect())).collect();
            let a = (self.0)("compile", json!(sets).to_string())?;
            serde_json::from_str(&a).map_err(|e| format!("a trial's answer: {e}").into())
        }
        fn say(&mut self, what: Say) -> Result<(), E> {
            match what {
                Say::Line(s) => (self.0)("say", json!(s).to_string()),
                Say::State(no, _) => (self.0)("state", json!(no).to_string()),
            }.map(|_| ())
        }
        fn progress(&mut self, what: &str) -> Result<(), E> {
            (self.0)("progress", json!(what).to_string()).map(|_| ())
        }
        fn out_of_time(&mut self) -> Result<bool, E> {
            Ok((self.0)("out_of_time", "null".into())? == "true")
        }
        fn paired(&mut self, what: &PairStats) -> Result<(), E> {
            (self.0)("paired", json!(what).to_string()).map(|_| ())
        }
    }
    let r: Request = serde_json::from_str(request).map_err(|e| format!("a search's request: {e}"))?;
    let f = search(&mut Asked(ask), r.start, &r.options)?;
    let set: Vec<(&String, usize, &String)> = f.set.iter().map(|(v, r)| (&v.0, v.1, r)).collect();
    Ok(json!({"set": set, "at": f.at, "compiles": f.compiles}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two candidates that must trade registers: each move alone is refused, both together give the original.
    struct Trade {
        lines: Vec<String>,
        asked: Vec<usize>,
    }

    fn code(edits: usize, a: &str, b: &str) -> Code {
        let r = |reg: &str| vec![Region { reg: reg.into(), first: 1, last: 9 }];
        let regpairs = if edits > 0 { [("rsi".to_string(), "rdi".to_string())].into() } else { BTreeMap::new() };
        Code { score: Score { edits, regpairs, ..Default::default() }, cands: vec![Cand { name: "a".into(), regions: r(a) }, Cand { name: "b".into(), regions: r(b) }] }
    }

    impl Trials for Trade {
        type Error = String;
        fn compile(&mut self, sets: &[(usize, Set)]) -> Result<Vec<Tried>, String> {
            Ok(sets.iter().map(|(n, s)| {
                self.asked.push(*n);
                let e = |what, had: &str, want: &str| Event { what, had: had.into(), want: want.into(), first: 1, last: 9, why: (what == Did::Refused).then(|| "interferes".into()) };
                if s.len() == 2 {
                    Tried { code: Some(code(0, "edi", "esi")), events: [(0, vec![e(Did::Applied, "edi", "esi")]), (1, vec![e(Did::Applied, "esi", "edi")])].into() }
                } else {
                    Tried { code: Some(code(4, "edi", "esi")), events: [(0, vec![e(Did::Refused, "esi", "edi")])].into() }
                }
            }).collect())
        }
        fn say(&mut self, what: Say) -> Result<(), String> {
            if let Say::Line(s) = what {
                self.lines.push(s);
            }
            Ok(())
        }
    }

    #[test]
    fn a_trade() {
        let mut t = Trade { lines: vec![], asked: vec![] };
        let f = search(&mut t, code(4, "edi", "esi"), &Options { jobs: 1, ..Default::default() }).unwrap();
        assert_eq!((text(&f.set).as_str(), f.at, f.code.score.edits), ("a=rsi b=rdi", Some(2), 0));
        assert_eq!(f.compiles, t.asked.len());
        assert!(t.lines[0].starts_with("# pair kept") && t.lines[1].contains("kept: b=rdi; a=rsi"), "{:?}", t.lines);
        let mut t = Trade { lines: vec![], asked: vec![] };
        let f = search(&mut t, code(4, "edi", "esi"), &Options { pairs: 0, ..Default::default() }).unwrap();
        assert_eq!((f.set.len(), f.at, f.compiles), (0, None, 1));
    }

    #[test]
    fn moves_and_names() {
        assert_eq!((master("fxmm3l"), master("r12d"), master("ymm10"), master("?")), (Some("xmm3".into()), Some("r12".into()), Some("xmm10".into()), None));
        let mut c = code(1, "esi", "ebx");
        assert_eq!(c.moves(false).len(), 1);
        c.score.regpairs.insert("rsi".into(), "rbp".into());
        assert_eq!((c.moves(false).len(), c.moves(true).len()), (1, 0));
        assert_eq!((Var("i$1".into(), 2).to_string(), Var("t3".into(), 0).to_string()), ("i$1#2".into(), "t3".into()));
    }
}
