//! `names:`: every name a c2force line of a function can use, in the build the given lines make.
use crate::events::line_notes;
use crate::line::{same_func, Line};
use crate::stop::{rx, Result};
use c2force::directive::{Directive, Place, SlotLine};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

/// No frame element and no register has these names: the DLL answers a slot line for the first with its list of elements, and
/// a reg line for the second with the candidate, unchanged.
pub const NO_ELEMENT: &str = "no!such!element";
const NO_REGISTER: &str = "no!such";
/// reg lines the DLL takes (c2trace.dll MAXFD)
const MAXFD: usize = 512;

/// A stack element the frame packer placed.
#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    /// as a slot / sswap / corder line takes it
    pub name: String,
    /// after the lines' own slot moves
    pub at: Place,
    pub size: Option<i64>,
    /// a slot line's @INDEX
    pub index: usize,
}

/// A region NColor allocated.
#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    /// as a reg / spill / prio line takes it
    pub name: String,
    /// the lifetime's number, the region's first and last tuple (hexadecimal)
    pub web: String,
    pub first: String,
    pub last: String,
    /// the register it had after the lines' own reg / spill lines; None: spilled
    pub reg: Option<String>,
    /// its place among the rows of that name (`reg FUNC NAME#K REG`)
    pub nth: usize,
}

#[derive(Debug, Default, PartialEq)]
pub struct Names {
    pub func: String,
    pub frame: Vec<Element>,
    pub candidates: Vec<Candidate>,
    pub notes: Vec<String>,
}

impl fmt::Display for Names {
    /// Always the head line, also when both lists are empty.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "# names {}: {} frame element(s), {} register candidate(s); webs and tuples in hex", self.func, self.frame.len(), self.candidates.len())?;
        for e in &self.frame {
            writeln!(f, "frame {} {} {} @{}", e.name, e.at, e.size.map_or("?".into(), |s| s.to_string()), e.index)?;
        }
        for c in &self.candidates {
            writeln!(f, "cand {} {} {} {} {} #{}", c.name, c.web, c.first, c.last, c.reg.as_deref().unwrap_or("spilled"), c.nth)?;
        }
        self.notes.iter().try_for_each(|n| writeln!(f, "# note: {n}"))
    }
}

/// The DLL's list of a function's frame elements, in its refusal of a slot line that names none.
pub struct Elements {
    pub said: usize,
    pub at: Vec<(String, Place)>,
}

impl Elements {
    pub fn read(log: &str, func: Option<&str>) -> Option<Elements> {
        let m = rx!(r"(?m)^# c2force \d+ refused (\S+) \S+ elem -1: missing \(no frame element of that name; the (\d+) elements: (.*)\)$")
            .captures_iter(log).find(|m| func.is_none_or(|f| same_func(&m[1], f)))?;
        let one = |x: &str| x.rsplit_once('@').and_then(|(n, o)| Some((n.to_string(), o.parse().ok()?)));
        Some(Elements { said: m[2].parse().unwrap_or(0), at: m[3].split_whitespace().filter_map(one).collect() })
    }
}

/// (element -> its size, element -> where a line put it) from the DLL's answers to slot lines.
type Sizes = (BTreeMap<usize, i64>, BTreeMap<usize, Place>);

fn sizes(log: &str, func: &str, into: &mut Sizes) {
    let r = rx!(r"(?m)^# c2force \d+ (applied|same|refused) (\S+) \S+ elem (\d+) size (-?\d+) (?:-?|p)\d+(?: -> ((?:-?|p)\d+))?");
    for m in r.captures_iter(log).filter(|m| same_func(&m[2], func)) {
        let (Ok(e), Ok(size)) = (m[3].parse(), m[4].parse()) else { continue };
        into.0.insert(e, size);
        if let (true, Some(Ok(to))) = (&m[1] == "applied", m.get(5).map(|t| t.as_str().parse())) {
            into.1.insert(e, to);
        }
    }
}

fn candidates(log: &str, func: &str) -> Vec<Candidate> {
    let r = rx!(r"(?m)^# c2force \d+ (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #\d+ (\S+)(?: -> (\S+)| want \S+)? avail \S+ tup ([0-9a-f]+) ([0-9a-f]+)");
    let (mut out, mut seen): (Vec<Candidate>, HashMap<(String, String), usize>) = Default::default();
    for m in r.captures_iter(log).filter(|m| same_func(&m[2], func)) {
        let reg = m.get(7).filter(|_| &m[1] == "applied").map_or(&m[6], |t| t.as_str());
        let reg = (!reg.starts_with("r#")).then(|| reg.to_string());
        let region = (m[5].to_string(), m[8].to_string());
        if let Some(k) = seen.get(&region) {
            out[*k].reg = reg; // c2 asked again for a region (after a spill line took its register)
            continue;
        }
        let nth = out.iter().filter(|c| c.name == m[3]).count() + 1;
        seen.insert(region, out.len());
        out.push(Candidate { name: m[3].into(), web: m[4].into(), first: m[8].into(), last: m[9].into(), reg, nth });
    }
    out
}

/// The lists of `func` (c2's name of it) in the build `lines` give (none: the stock build), elements in the packer's order and
/// candidates in the order NColor took them. `compile(lines, tag)` gives the traced log of one forced compile. Nothing is
/// forced beyond `lines`: the two probe lines are refused by the DLL before it changes anything, and the second compile's slot
/// lines name each element's own offset. One compile, two when the frame has elements (their sizes). The notes begin with
/// every line that did not apply: the lists are then of the build without it.
pub fn names(func: &str, lines: &[Line], compile: &mut dyn FnMut(&[Line], &str) -> Result<String>) -> Result<Names> {
    let asked: Vec<Line> = lines.iter().filter(|l| !l.is_ours()).cloned().collect();
    let probe = |t: String| Line::read(&t);
    let mut all = asked.clone();
    all.push(probe(format!("slot {func} {NO_ELEMENT} 0")));
    let mut own = vec![];
    if asked.iter().filter(|l| l.kind() == "reg").count() < MAXFD {
        all.push(probe(format!("reg {func} * {NO_REGISTER}")));
    } else {
        own.push(format!("{MAXFD} reg lines or more: only the candidates they name are listed"));
    }
    let log = compile(&all, "names")?;
    let mut out = Names { func: func.into(), notes: line_notes(&asked, &log, "names"), ..Default::default() };
    out.notes.extend(own);
    match Elements::read(&log, Some(func)) {
        None => out.notes.push(
            "no frame list: c2's frame packer placed no element for this function (every value is in a register, a parameter read where the \
             caller put it, or the packer never ran)".into()),
        Some(l) => {
            if l.at.len() != l.said {
                out.notes.push(format!("the DLL's element list is cut short: {} of {} elements", l.at.len(), l.said));
            }
            let mut got = Sizes::default();
            sizes(&log, func, &mut got);
            let need: Vec<usize> = (0..l.at.len()).filter(|k| !got.0.contains_key(k)).collect();
            if !need.is_empty() {
                // (after the lines' own: an element one of them moves is answered `duplicate`, with its size)
                let mut more = asked.clone();
                more.extend(need.iter().map(|k| probe(format!("slot {func} @{k} {}", l.at[*k].1))));
                let mut again = Sizes::default();
                sizes(&compile(&more, "names2")?, func, &mut again);
                got.0.extend(again.0);
            }
            out.frame = l.at.into_iter().enumerate()
                .map(|(k, (name, o))| Element { name, at: got.1.get(&k).copied().unwrap_or(o), size: got.0.get(&k).copied(), index: k }).collect();
        }
    }
    out.candidates = candidates(&log, func);
    if out.candidates.is_empty() {
        out.notes.push("no register candidates: NColor allocated no region in this function (compiled without optimisation, or it has no value to keep in a register)".into());
    }
    Ok(out)
}

/// `sswap FUNC A B` -> two slot lines: each variable at the other's offset in the frame the other lines give.
pub fn expand_sswaps(lines: &[Line], func: &str, compile: &mut dyn FnMut(&[Line]) -> Result<String>) -> Result<Vec<Line>> {
    if !lines.iter().any(|l| l.kind() == "sswap") {
        return Ok(lines.to_vec());
    }
    let mut probe: Vec<Line> = lines.iter().filter(|l| l.kind() != "sswap").cloned().collect();
    probe.push(Line::read(&format!("slot {func} {NO_ELEMENT} 0")));
    let at = Elements::read(&compile(&probe)?, None);
    if let Some(l) = at.as_ref().filter(|l| l.at.len() != l.said) {
        return Err(format!("c2force: sswap: frame element list truncated ({} of {})", l.at.len(), l.said).into());
    }
    let at = at.map(|l| l.at).unwrap_or_default();
    let find = |v: &str| -> Result<&(String, Place)> {
        let hit: Vec<&(String, Place)> = match v.strip_prefix('@').map(str::parse::<usize>) {
            Some(Ok(k)) => at.get(k).into_iter().collect(),
            _ => {
                let same: Vec<_> = at.iter().filter(|e| e.0 == v).collect();
                let stem = |n: &str| n.trim_start_matches('_').split('$').next().unwrap_or("").to_string();
                let plain = v.trim_end_matches('$');
                if same.is_empty() && !plain.contains('$') { at.iter().filter(|e| stem(&e.0) == plain.trim_start_matches('_')).collect() } else { same }
            }
        };
        match hit[..] {
            [one] => Ok(one),
            [] => Err(format!("c2force: sswap {v}: no such frame element ({})", at.iter().map(|e| e.0.as_str()).collect::<Vec<_>>().join(" ")).into()),
            _ => Err(format!("c2force: sswap {v}: several elements of that name").into()),
        }
    };
    let mut out = vec![];
    for l in lines {
        match l.directive() {
            Some(Directive::Sswap(s)) => {
                let ((a, oa), (b, ob)) = (find(&s.a.0)?, find(&s.b.0)?);
                let slot = |v: &str, at: Place| Line::from(Directive::Slot(SlotLine { func: func.into(), var: v.into(), at }));
                out.extend([slot(a, *ob), slot(b, *oa)]);
            }
            _ if l.kind() == "sswap" => return Err(format!("c2force: '{l}': want `sswap FUNC A B`").into()),
            _ => out.push(l.clone()),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "# c2force 1 refused _f no!such!element elem -1: missing (no frame element of that name; the 2 elements: _a$1@-8 _b$@-4)\n";

    #[test]
    fn lists_of_a_log() {
        let mut logs = vec![
            "# c2force 0 applied _f _b$ elem 1 size 4 -4 -> -8\n# c2force 2 same _f a$1 web 1f gr 2 #1 esi avail 1 tup 3 a\n\
             # c2force 2 refused _f a$1 web 1f gr 3 #2 r#ff want x avail 1 tup 4 b\n".to_string() + LIST,
            "# c2force 1 same _f _a$1 elem 0 size 2 -8\n".into(),
        ].into_iter();
        let n = names("_f", &[Line::read("slot _f _b$ -8")], &mut |_, _| Ok(logs.next().unwrap())).unwrap();
        assert_eq!(n.to_string(), "# names _f: 2 frame element(s), 2 register candidate(s); webs and tuples in hex\n\
            frame _a$1 -8 2 @0\nframe _b$ -8 4 @1\ncand a$1 1f 3 a esi #1\ncand a$1 1f 4 b spilled #2\n");
    }

    /// cl 17.00 x64: parameter homes among the elements.
    #[test]
    fn homes() {
        let l = Elements::read(&LIST.replace("@-8", "@p1"), None).unwrap();
        assert_eq!(l.at, [("_a$1".to_string(), Place::Home(1)), ("_b$".into(), Place::Off(-4))]);
        let mut s = Sizes::default();
        sizes("# c2force 0 applied f a elem 0 size 8 p1 -> p2 slot 1 8\n", "f", &mut s);
        assert_eq!(s, ([(0, 8)].into(), [(0, Place::Home(2))].into()));
    }

    #[test]
    fn a_swap_is_two_slots() {
        let go = |t: &str| expand_sswaps(&[Line::read(t)], "_f", &mut |_| Ok(LIST.into())).map(|l| l.iter().map(|x| x.text.clone()).collect::<Vec<_>>());
        assert_eq!(go("sswap _f a b").unwrap(), ["slot _f _a$1 -4", "slot _f _b$ -8"]);
        assert_eq!(go("sswap _f @0 _b$").unwrap(), ["slot _f _a$1 -4", "slot _f _b$ -8"]);
        assert!(go("sswap _f a zork").is_err());
    }
}
