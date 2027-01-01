//! A line of a directive file as this driver takes it: c2force's `Directive`, or one of the two lists the DLL has no kind
//! for. The text goes to c2trace.dll as it was given; a line that is no directive goes there too, and is answered `bad`.
use c2force::directive::{BadLine, Directive, List, SpeedLine, FUNC_MAX, INPATH_MAX, VAR_MAX};
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum What {
    Force(Directive),
    /// `names FUNC`: every frame element and register candidate (names.rs)
    Names,
    /// `numbers FUNC`: blocks, counters, scheduling regions, flow sites (numbers.rs)
    Numbers,
    Unread(BadLine),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub text: String,
    pub what: What,
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl From<Directive> for Line {
    fn from(d: Directive) -> Line {
        Line { text: d.to_string(), what: What::Force(d) }
    }
}

/// The kinds that act on cl 17.00, in the order the messages name them.
pub const KINDS: &str = "csplit spill unspill swap reg slot cwidth cjoin prio fpreg inline tailmerge codemotion blockmove headmerge ftail \
    crossjump copyprop cse frame recalc recalcload blocks flowlog inlinelog countslog countsmap ncollog ncolsteps names numbers layout speed \
    counts scratch corder order hold conv sswap shrinkwrap";

/// The kinds whose argument is A=B.
const TWO: &str = "reg slot cwidth cjoin prio fpreg inline tailmerge codemotion blockmove headmerge ftail crossjump copyprop cse frame recalc recalcload";

pub fn known(kind: &str) -> bool {
    KINDS.split(' ').any(|k| k == kind)
}

impl Line {
    pub fn read(text: &str) -> Line {
        let what = match text.split_whitespace().next() {
            Some("names") => What::Names,
            Some("numbers") => What::Numbers,
            _ => text.parse().map_or_else(What::Unread, What::Force),
        };
        Line { text: text.into(), what }
    }

    /// `--force KIND:ARGS` for the function `func`.
    pub fn from_force(text: &str, func: &str) -> Result<Line, String> {
        let kind = text.split(':').next().unwrap_or("");
        match text {
            "names:" | "names" => return Ok(Line { text: format!("names {func}"), what: What::Names }),
            "numbers:" | "numbers" => return Ok(Line { text: format!("numbers {func}"), what: What::Numbers }),
            _ if kind == "scratch" => return Err(
                "c2force: cl 17.00 has no scratch registers: its temporaries are allocated like variables, so force reg:tN=REG \
                 (--force 'reg:*=REG' lists every name)".into()),
            _ if !known(kind) => return Err(format!("c2force: --force '{text}': want one of {KINDS}")),
            _ => {}
        }
        Directive::from_force(text, func).map(Line::from).or_else(|e| {
            // a word no directive has (a register that does not exist): the line goes to the DLL, which answers it
            let arg = text.split_once(':').map_or("", |x| x.1);
            let two = TWO.split(' ').any(|k| k == kind).then(|| arg.rsplit_once('=')).flatten().filter(|(a, b)| !a.is_empty() && !b.is_empty());
            match two {
                Some((a, b)) => Ok(Line::read(&format!("{kind} {func} {a} {b}"))),
                None => Err(format!("c2force: --force {e}")),
            }
        })
    }

    pub fn kind(&self) -> &str {
        self.text.split_whitespace().next().unwrap_or("")
    }
    pub fn directive(&self) -> Option<&Directive> {
        match &self.what {
            What::Force(d) => Some(d),
            _ => None,
        }
    }
    /// Nothing is forced: c2 (or this driver) lists something.
    pub fn is_list(&self) -> bool {
        match &self.what {
            What::Force(d) => matches!(d, Directive::List(_)),
            What::Names | What::Numbers => true,
            What::Unread(_) => List::ALL.iter().any(|l| l.name() == self.kind()),
        }
    }
    /// One of the two lists that no line of the DLL's gives.
    pub fn is_ours(&self) -> bool {
        matches!(self.what, What::Names | What::Numbers)
    }
    pub fn asks_ncolor(&self) -> bool {
        matches!(self.directive(), Some(Directive::Speed(SpeedLine { ncolor: Some(_), .. })))
    }
    pub fn asks_params(&self) -> bool {
        matches!(self.directive(), Some(Directive::Conv(c)) if c.params)
    }

    /// What c2trace.dll would not read of it: a name past its limits.
    pub fn too_long(&self) -> Option<String> {
        if let Some(d) = self.directive() {
            return d.too_long();
        }
        let w: Vec<&str> = self.text.split_whitespace().collect();
        if w.get(1).is_some_and(|f| f.len() > FUNC_MAX) {
            return Some(format!("FUNC of {} characters (c2trace.dll reads at most {})", w[1].len(), FUNC_MAX));
        }
        let most = match self.kind() {
            "counts" | "countslog" | "countsmap" | "layout" => return None,
            "inline" => INPATH_MAX,
            _ => VAR_MAX,
        };
        w.iter().skip(2).map(|x| x.len()).find(|n| *n > most).map(|n| format!("a word of {n} characters (c2trace.dll reads at most {most})"))
    }
}

/// Do the two spell one function's name? The DLL takes `f` for c2's `_f`.
pub fn same_func(a: &str, b: &str) -> bool {
    a == b || a.strip_prefix('_') == Some(b) || b.strip_prefix('_') == Some(a)
}

/// Whether a line is of one of these kinds and for this function.
pub fn has(lines: &[Line], func: &str, kinds: &[&str]) -> bool {
    lines.iter().any(|l| kinds.contains(&l.kind()) && l.text.split_whitespace().nth(1).is_some_and(|f| same_func(f, func)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_keeps_its_text() {
        let l = Line::read("slot  _f _x$ 0x10");
        assert_eq!((l.kind(), l.to_string().as_str()), ("slot", "slot  _f _x$ 0x10"));
        assert!(matches!(Line::read("reg").what, What::Unread(_)));
        assert!(Line::read("names _f").is_ours() && Line::read("blocks _f").is_list());
        assert_eq!(Line::from_force("corder:a<b", "_f").unwrap().text, "corder _f a < b");
        assert!(Line::from_force("wat:1", "_f").is_err() && Line::from_force("scratch:t1=eax", "_f").is_err() && Line::from_force("pad:1=4", "_f").is_err());
        assert_eq!(Line::from_force("reg:n=nosuch", "_f").unwrap().text, "reg _f n nosuch");
        assert!(has(&[Line::read("layout f 0")], "_f", &["layout"]));
    }
}
