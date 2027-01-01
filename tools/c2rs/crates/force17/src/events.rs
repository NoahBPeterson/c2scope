//! What c2 said to each directive line of a forced compile, and the status a report gives it.
use crate::line::{same_func, Line, What};
use crate::stop::rx;
use c2force::directive::{Directive, OrderLine};
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

/// The DLL's word for one thing it did with a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Word {
    Applied,
    Same,
    Refused,
    Bad,
    Unsupported,
    /// frame, shrinkwrap: the point was reached, nothing is decided yet
    Entered,
    Issued,
    /// a changed priority or benefit
    Prio,
    Spill,
    Unspill,
    Other(String),
}

impl Word {
    fn of(s: &str) -> Word {
        match s {
            "applied" => Word::Applied,
            "same" => Word::Same,
            "refused" => Word::Refused,
            "bad" => Word::Bad,
            "unsupported" => Word::Unsupported,
            "entered" => Word::Entered,
            "issued" => Word::Issued,
            "prio" => Word::Prio,
            "spill" => Word::Spill,
            "unspill" => Word::Unspill,
            _ => Word::Other(s.into()),
        }
    }
}

impl fmt::Display for Word {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Word::Applied => "applied",
            Word::Same => "same",
            Word::Refused => "refused",
            Word::Bad => "bad",
            Word::Unsupported => "unsupported",
            Word::Entered => "entered",
            Word::Issued => "issued",
            Word::Prio => "prio",
            Word::Spill => "spill",
            Word::Unspill => "unspill",
            Word::Other(s) => s,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub word: Word,
    pub text: String,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {}", self.word, self.text)
    }
}

/// `# c2force` lines of a log.
#[derive(Debug, Default)]
pub struct Said {
    /// by the line's place in the directive file
    pub events: BTreeMap<usize, Vec<Event>>,
    /// the lists' rows, `block F 0 line ..`
    pub rows: Vec<String>,
    /// the counts did not fit the function's flow graph: c2 compiled it without them
    pub dropped: bool,
}

pub const DROPPED: &str = "PROFILE DROPPED: the counts do not fit the function's flow graph, so c2 compiled it without them";

impl Said {
    pub fn read(log: &str) -> Said {
        let mut s = Said { dropped: log.contains("c2 dropped the profile"), ..Default::default() };
        for ln in log.lines() {
            let Some(t) = ln.strip_prefix("# c2force ") else { continue };
            let (first, rest) = t.split_once(' ').unwrap_or((t, ""));
            if let (true, Ok(k)) = (first.bytes().all(|c| c.is_ascii_digit()), first.parse()) {
                let (word, text) = rest.split_once(' ').unwrap_or((rest, ""));
                if !word.is_empty() && word != "directive" {
                    s.events.entry(k).or_default().push(Event { word: Word::of(word), text: text.into() });
                }
            } else if matches!(first, "block" | "flow" | "counter" | "counts" | "ncol") || first.strip_prefix("inline-").is_some_and(|x| !x.is_empty()) {
                s.rows.push(t.into());
            }
        }
        s
    }
    pub fn of(&self, k: usize) -> &[Event] {
        self.events.get(&k).map_or(&[], Vec::as_slice)
    }
}

/// What a `cse` site's `call 0` means: GoptCantCse said "nothing forbids it", so the expression was combined.
pub fn flow_note(row: &str) -> &'static str {
    match rx!(r" cse \S+ call ([0-9a-f]+)$").captures(row) {
        Some(m) if m[1].bytes().all(|c| c == b'0') => "   (combined: `off` computes it again here)",
        Some(_) => "   (not combined: c2 may not)",
        None => "",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Applied,
    /// c2's own choice already
    Same,
    Refused,
    NotReached,
    /// the DLL could not read the line
    Bad,
    /// nothing forced: a list
    List,
    /// only events of another kind
    Other(Word),
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Status::Applied => f.pad("applied"),
            Status::Same => f.pad("same"),
            Status::Refused => f.pad("refused"),
            Status::NotReached => f.pad("not reached"),
            Status::Bad => f.pad("BAD"),
            Status::List => f.pad("list"),
            Status::Other(w) => f.pad(&w.to_string()),
        }
    }
}

impl Serialize for Status {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl Status {
    pub fn failed(&self) -> bool {
        matches!(self, Status::Refused | Status::NotReached | Status::Bad)
    }

    /// From the DLL's events for a line. It names the kind instead of `applied` for prio, spill and unspill lines: a changed word
    /// is an application.
    pub fn of(line: &Line, es: &[Event]) -> Status {
        if line.is_list() {
            return Status::List;
        }
        let kind = line.kind();
        let Some(last) = es.last() else { return Status::NotReached };
        let mut got: Vec<&Word> = es.iter().map(|e| &e.word).collect();
        let has = |got: &[&Word], w: Word| got.contains(&&w);
        if has(&got, Word::Bad) || has(&got, Word::Unsupported) {
            return Status::Bad;
        }
        if kind == "counts" {
            if es.iter().any(|e| e.word == Word::Applied && e.text.contains(" inlined into ")) {
                // (a helper's line: its inlined copies were given theirs, its own body none)
                got = es.iter().filter(|e| !(e.word == Word::Refused && e.text.split_once(": ").map_or(e.text.as_str(), |x| x.1).starts_with("no entry count")))
                    .map(|e| &e.word).collect();
            }
            if has(&got, Word::Refused) {
                return Status::Refused; // point 4: c2 dropped the profile it was given
            }
        }
        if kind == "speed" && es.iter().any(|e| e.text.contains("(ncolor= waits")) && !es.iter().any(|e| e.text.contains(" ncolor=")) {
            return Status::NotReached; // the on|off was done, but NColor never ran for the function
        }
        let entered = got.iter().all(|w| **w == Word::Entered);
        if kind == "frame" && entered {
            // the decision was never reached: no such frame for this function
            return if last.text.ends_with(" on") { Status::Refused } else { Status::Same };
        }
        if kind == "shrinkwrap" && entered {
            // MdmGenProlog did not ask MdmCanShrinkWrap (or MscShrinkWrap placed nothing): all saved at the entry
            return Status::Same;
        }
        if got.iter().any(|w| matches!(w, Word::Applied | Word::Prio | Word::Spill | Word::Unspill | Word::Issued)) {
            Status::Applied
        } else if has(&got, Word::Refused) {
            Status::Refused
        } else if has(&got, Word::Same) {
            Status::Same
        } else {
            Status::Other(got.first().map_or(Word::Same, |w| (*w).clone()))
        }
    }
}

/// Why a line did nothing: the DLL's words.
fn reason(es: &[Event]) -> &str {
    es.iter().find(|e| matches!(e.word, Word::Refused | Word::Bad | Word::Unsupported)).map_or("", |e| e.text.as_str())
}

fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
fn tail(s: &str, n: usize) -> String {
    s.chars().skip(s.chars().count().saturating_sub(n)).collect()
}
fn because(why: &str) -> String {
    if why.is_empty() { String::new() } else { format!("   ({})", tail(why, 200)) }
}

/// A directive line's part of the run's record (--json).
#[derive(Clone, Debug, Serialize)]
pub struct Row {
    pub line: String,
    pub status: Status,
    pub events: Vec<String>,
}

pub fn rows(lines: &[Line], said: &Said) -> Vec<Row> {
    lines.iter().enumerate().map(|(k, l)| Row { line: l.text.clone(), status: Status::of(l, said.of(k)), events: said.of(k).iter().map(Event::to_string).collect() }).collect()
}

/// The closing lines of a report: how many directives did what, each one that did nothing, a dropped profile.
pub fn summary(rows: &[Row], said: &Said, lines: &[Line]) -> Vec<String> {
    let mut out = vec![];
    if rows.iter().any(|r| r.status != Status::List) {
        let n = |s: &Status| rows.iter().filter(|r| r.status == *s).count();
        let l: Vec<String> = [Status::Applied, Status::Same, Status::Refused, Status::NotReached, Status::Bad].iter()
            .filter(|s| n(s) > 0).map(|s| format!("{} {}", n(s), s)).collect();
        out.push(format!("# SUMMARY: {}", l.join(", ")));
    }
    for (k, r) in rows.iter().enumerate().filter(|x| x.1.status.failed()) {
        out.push(format!("#   {}: {}{}", r.status.to_string().to_uppercase(), head(&r.line, 200), because(reason(said.of(k)))));
    }
    if said.dropped {
        out.push(format!("#   {DROPPED}"));
    }
    if rows.iter().zip(lines).any(|(r, l)| l.kind() == "spill" && r.status == Status::Applied) {
        out.push("# NOTE: a value whose register `spill` took may take one from a neighbour instead (NColTryToImproveAllocation), even while others \
                  are free: `ncolsteps.py SRC --func F --directives FILE --lost` lists each loss (x86)".into());
    }
    out
}

/// (status, why) of an `order` / `hold` line the DLL logged no event for, from the picks of its region (`# c2force pick FUNC
/// R LEX`): same when the region issued the chain's nodes in the chain's order by itself, else not reached, with the reason.
fn order_status(o: &OrderLine, log: &str) -> (Status, String) {
    let picks: Vec<u32> = picks(log).filter(|p| p.1 == o.region && same_func(p.0, &o.func)).map(|p| p.2).collect();
    let (Some(lo), Some(hi)) = (picks.iter().min(), picks.iter().max()) else {
        return (Status::NotReached, format!("no scheduling region {} was scheduled in {}", o.region, o.func));
    };
    let at: Vec<Option<usize>> = o.chain.iter().map(|x| picks.iter().position(|p| p == x)).collect();
    let gone: Vec<String> = o.chain.iter().zip(&at).filter(|x| x.1.is_none()).map(|x| x.0.to_string()).collect();
    if !gone.is_empty() {
        return (Status::NotReached, format!("region {} has no node of lex {}: its {} node(s) are lex {}..{}", o.region, gone.join(", "), picks.len(), lo, hi));
    }
    (if at.is_sorted() { Status::Same } else { Status::NotReached }, String::new())
}

/// The scheduler's picks: (function, region, lex).
pub fn picks(log: &str) -> impl Iterator<Item = (&str, u32, u32)> {
    log.lines().filter_map(|l| {
        let mut w = l.strip_prefix("# c2force pick ")?.split(' ');
        let r = (w.next()?, w.next()?.parse().ok()?, w.next()?.parse().ok()?);
        w.next().is_none().then_some(r)
    })
}

/// What a refused layout or slot line says about the lines before it. c2 allocates registers (reg, prio, spill, unspill,
/// recalc), then packs the frame (slot and the colour kinds), then merges tails and jumps over the final code, and only then
/// is the layout read: so the block count is that of the build the other lines give, and a spilled value's home is a frame
/// element only in a build whose register lines spill it.
fn stage_notes(notes: &[String], log: &str) -> Vec<String> {
    let mut more = vec![];
    let funcs: std::collections::BTreeSet<&str> = notes.iter().filter_map(|n| rx!(r"^refused: layout (\S+) .*\(.*no such block\)$").captures(n)).map(|m| m.get(1).unwrap().as_str()).collect();
    for f in funcs {
        let nb: std::collections::BTreeSet<&str> = rx!(r"(?m)^# c2force block (\S+) (\d+) ").captures_iter(log).filter(|m| same_func(&m[1], f)).map(|m| m.get(2).unwrap().as_str()).collect();
        more.push(format!(
            "layout {f}: {} block(s) where the layout is read, which is after the registers, the frame and the tail merges: every other line can \
             change the count, and the layout changes no name. Another count than the build the line was written on: a reg / prio / spill / slot \
             line took effect differently (a note above, or a name that now names another value): compare that build's cand and frame rows", nb.len()
        ));
    }
    if notes.iter().any(|n| rx!(r"^refused: (?:slot|sswap|corder|cwidth) .*no frame element of that name").is_match(n)) {
        more.push("slot: a value's home (tvN: the home of candidate tN; a variable's own NAME$scope) is an element only in a build whose reg / prio \
                   / spill lines leave it without a register: when the cand rows equal the other build's (REG and spilled too), the element is there".into());
    }
    more
}

/// The notes of a `names` / `numbers` listing about the lines it was given: one per line the forced compile refused or did not
/// reach, under a first one that counts them, and one when c2 dropped the profile. None when every line applied: the listing
/// is of the build they give.
pub fn line_notes(asked: &[Line], log: &str, what: &str) -> Vec<String> {
    let said = Said::read(log);
    let (mut out, mut n) = (vec![], 0);
    for (k, l) in asked.iter().enumerate().filter(|x| !x.1.is_list()) {
        n += 1;
        let (st, why) = match &l.what {
            What::Force(Directive::Order(o)) if said.of(k).is_empty() => order_status(o, log),
            _ => (Status::of(l, said.of(k)), reason(said.of(k)).to_string()),
        };
        if st.failed() {
            out.push(format!("{}: {}{}", st, head(&l.text, 200), because(&why)));
        }
    }
    if !out.is_empty() {
        out.insert(0, format!("{} of {} line(s) did not apply: these are the {} of the build without them", out.len(), n, what));
        let more = stage_notes(&out, log);
        out.extend(more);
    }
    if said.dropped {
        out.push(DROPPED.into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(line: &str, es: &[&str]) -> String {
        let log: String = es.iter().map(|e| format!("# c2force 0 {e}\n")).collect();
        Status::of(&Line::read(line), Said::read(&log).of(0)).to_string()
    }

    #[test]
    fn statuses() {
        assert_eq!(st("reg f a esi", &["directive reg f a esi"]), "not reached");
        assert_eq!(st("reg f a esi", &["same f a", "applied f a"]), "applied");
        assert_eq!(st("spill f a", &["spill f a web 1"]), "applied");
        assert_eq!(st("frame f align on", &["entered f on"]), "refused");
        assert_eq!(st("frame f align pad", &["entered f pad"]), "same");
        assert_eq!(st("counts f entry=1", &["applied g: 1 copy inlined into f", "refused f: no entry count"]), "applied");
        assert_eq!(st("counts f entry=1", &["applied f", "refused f: dropped"]), "refused");
        assert_eq!(st("speed f on ncolor=off", &["applied f on (ncolor= waits"]), "not reached");
        assert_eq!(st("reg", &["bad (reg)"]), "BAD");
        assert_eq!(st("blocks f", &[]), "list");
        assert_eq!(st("layout f 0", &["layout f: block 0's jcc inverted"]), "layout");
    }

    #[test]
    fn notes_of_order_lines() {
        let log = "# c2force pick _f 0 3\n# c2force pick _f 0 1\n";
        let l = |t: &str| line_notes(&[Line::read(t)], log, "numbers");
        assert!(l("order f 0 3 < 1").is_empty());
        assert_eq!(l("order f 0 1 < 3")[1], "not reached: order f 0 1 < 3");
        assert_eq!(l("order f 0 1 < 9")[1], "not reached: order f 0 1 < 9   (region 0 has no node of lex 9: its 2 node(s) are lex 1..3)");
        assert!(l("order f 7 1 < 3")[1].contains("no scheduling region 7 was scheduled in f"));
    }
}
