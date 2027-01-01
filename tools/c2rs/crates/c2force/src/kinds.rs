//! The kinds of directive a derive looks for (`--derive KIND,..`).

use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Inline,
    /// the two-address destination: cl 13.10.3052 has its point, the other builds' runs do not mention it
    Dest,
    Swap,
    Reg,
    /// in the default under its guard: a run whose prio lines end worse than the same run without prio takes the other
    Prio,
    Slot,
    Colour,
    Unspill,
    Scratch,
    /// opt-in
    Riscify,
    /// opt-in: the cross-block placements
    Flow,
    Order,
    Fpreg,
    Spill,
}

impl Kind {
    pub const ALL: [Kind; 14] = [Kind::Inline, Kind::Dest, Kind::Swap, Kind::Reg, Kind::Prio, Kind::Slot, Kind::Colour, Kind::Unspill, Kind::Scratch, Kind::Riscify,
        Kind::Flow, Kind::Order, Kind::Fpreg, Kind::Spill];
    pub fn name(self) -> &'static str {
        match self {
            Kind::Inline => "inline",
            Kind::Dest => "dest",
            Kind::Swap => "swap",
            Kind::Reg => "reg",
            Kind::Prio => "prio",
            Kind::Slot => "slot",
            Kind::Colour => "colour",
            Kind::Unspill => "unspill",
            Kind::Scratch => "scratch",
            Kind::Riscify => "riscify",
            Kind::Flow => "flow",
            Kind::Order => "order",
            Kind::Fpreg => "fpreg",
            Kind::Spill => "spill",
        }
    }
    fn by_default(self, dest: bool) -> bool {
        match self {
            Kind::Riscify | Kind::Flow => false,
            Kind::Dest => dest,
            _ => true,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Kind {
    type Err = ();
    fn from_str(s: &str) -> Result<Kind, ()> {
        Kind::ALL.into_iter().find(|k| k.name() == s).ok_or(())
    }
}

/// The names, comma-separated: a `--derive` value.
pub fn joined(ks: &[Kind]) -> String {
    ks.iter().map(|k| k.name()).collect::<Vec<_>>().join(",")
}

/// The kinds a `--derive` value names, each once; no value: the default ones (`dest`: the build has that point). An unknown
/// name stops the run: a kind left out without a word ends in a false verdict.
pub fn parse(text: Option<&str>, dest: bool) -> Result<Vec<Kind>, String> {
    let Some(text) = text else { return Ok(Kind::ALL.into_iter().filter(|k| k.by_default(dest)).collect()) };
    let (mut out, mut bad) = (vec![], vec![]);
    for x in text.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        match x.parse() {
            Ok(k) if out.contains(&k) => {}
            Ok(k) => out.push(k),
            Err(()) => bad.push(x),
        }
    }
    let what = match (bad.len(), out.len()) {
        (0, 0) => "no kind".into(),
        (0, _) => return Ok(out),
        (n, _) => format!("unknown kind{} {}", if n > 1 { "s" } else { "" }, bad.join(", ")),
    };
    Err(format!("c2force: --derive {text}: {what} (the kinds: {})", joined(&Kind::ALL)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed() {
        assert_eq!(parse(Some(" reg, scratch,order,reg"), false), Ok(vec![Kind::Reg, Kind::Scratch, Kind::Order]));
        assert!(parse(Some("reg,scrach"), false).unwrap_err().contains("unknown kind scrach"));
        assert!(parse(Some(","), false).unwrap_err().contains("no kind"));
        assert_eq!(joined(&parse(None, false).unwrap()), "inline,swap,reg,prio,slot,colour,unspill,scratch,order,fpreg,spill");
        assert_eq!(parse(None, true).unwrap()[1], Kind::Dest);
    }
}
