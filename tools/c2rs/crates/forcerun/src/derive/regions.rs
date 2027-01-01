//! Region scoring (`--score regions`, docs/c2/c2force.md "Big functions"). A few instructions that no choice adds or removes
//! can dominate a big function's bdiff, and a line that makes one block exact is then "no better". So the original is cut into
//! its basic blocks, ours is aligned with it, and each block is scored alone. A block with another number or kind of
//! instructions is structural: it counts what it counted unforced.

use crate::record::Score;
use crate::score;
use c2force::score::keys_of;
use neartriage::listing::Listing;
use std::collections::BTreeSet;

/// `--score auto`: regions from this many instructions of the original.
pub const MIN: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    ShapeEqual,
    /// the same instructions in another order
    OrderOnly,
    Structural,
}

/// A block of the original: its keys, its instructions.
struct Block {
    keys: std::ops::Range<usize>,
    ins: std::ops::Range<usize>,
}

/// An instruction with registers, constants and displacements blanked, and where it is; pads and data left out.
type Keys = Vec<(Vec<String>, usize)>;

pub struct Regions {
    orig: Listing,
    keys: Keys,
    blocks: Vec<Block>,
    kinds: Vec<Kind>,
    /// each block's score in the unforced compile
    base: Vec<Score>,
}

fn mask(k: &[String]) -> Vec<String> {
    static RE: std::sync::OnceLock<(regex::Regex, regex::Regex)> = std::sync::OnceLock::new();
    let (reg, num) = RE.get_or_init(|| (regex::Regex::new(r"(?i)\b(?:e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p|xmm\d|st\(\d\)|st)\b").unwrap(),
        regex::Regex::new(r"(?i)(^|[^\w$@?])-?(?:0x[0-9a-f]+|\d+)\b").unwrap()));
    k.iter().enumerate().map(|(i, o)| if i == 0 { o.clone() } else {
        num.replace_all(&reg.replace_all(o, "R"), "${1}N").replace("-N", "+N").replace("R-R", "R+R")
    }).collect()
}

fn prep(l: &Listing) -> Keys {
    let dec = l.dec();
    let (lo, hi) = match l.va0 {
        Some(v) if v >= 0x0400_0000 => (v & 0xff00_0000, (v & 0xff00_0000) + 0x0400_0000),
        _ => (0x0040_0000, 0x0400_0000),
    };
    dec.iter().enumerate().filter(|(_, d)| d.0 != "db").filter_map(|(i, d)| {
        let one = c2force::score::Listing { dec: std::slice::from_ref(d), addrs: None, relocs: l.relocs, symat: None };
        let k = keys_of(false, &one, lo, hi, &Default::default()).0.pop()?;
        (k != ["npad"]).then(|| (mask(&k), i))
    }).collect()
}

/// A block starts at the function's start, at every jump target inside it and after every jump or return.
fn blocks_of(orig: &Listing) -> Vec<std::ops::Range<usize>> {
    let n = orig.rows.len();
    let mut starts = BTreeSet::from([0]);
    if let Some(addrs) = &orig.addrs {
        for (i, (mn, ops)) in orig.rows.iter().enumerate() {
            if mn.starts_with('j') || mn.starts_with("loop") || mn == "ret" {
                starts.insert(i + 1);
                let to = ops.trim().to_lowercase();
                if let Some(t) = to.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok()) {
                    starts.extend(addrs.iter().rposition(|a| *a == t));
                }
            }
        }
    }
    let s: Vec<usize> = starts.into_iter().filter(|x| *x < n).collect();
    s.iter().enumerate().map(|(k, a)| *a..s.get(k + 1).copied().unwrap_or(n)).collect()
}

/// Some instructions of a listing as one of its own. first: the offset in ours that the original's first instruction lines up
/// with, so that byte shifts are counted inside the block.
fn part(l: &Listing, r: std::ops::Range<usize>, first: Option<i64>) -> Listing {
    let addrs = l.addrs.as_ref().map(|a| a[r.clone()].to_vec());
    let va0 = match (first, addrs.as_ref().and_then(|a| a.first())) {
        (Some(f), Some(a)) => Some(a - f),
        (Some(_), None) => None,
        (None, _) => l.va0,
    };
    Listing { rows: l.rows[r.clone()].to_vec(), decoded: l.decoded.as_ref().map(|d| d[r].to_vec()), addrs, va0, listing: l.listing, ..Default::default() }
}

/// One listing laid against the original's blocks.
struct Laid<'a> {
    l: &'a Listing,
    keys: Keys,
    /// our keys of each block
    cuts: Vec<std::ops::Range<usize>>,
    kinds: Vec<Kind>,
}

impl Regions {
    pub fn new(base: &Listing, orig: &Listing) -> Regions {
        let keys = prep(orig);
        let blocks = blocks_of(orig).into_iter().filter_map(|ins| {
            let at = |i: usize| keys.partition_point(|k| k.1 < i);
            let keys = at(ins.start)..at(ins.end);
            (!keys.is_empty()).then_some(Block { keys, ins })
        }).collect();
        let mut r = Regions { orig: orig.clone(), keys, blocks, kinds: vec![], base: vec![] };
        let laid = r.lay(base);
        let scores = (0..r.blocks.len()).map(|k| r.one(&laid, k)).collect();
        let kinds = laid.kinds;
        (r.kinds, r.base) = (kinds, scores);
        r
    }
    /// (blocks, structural ones)
    pub fn count(&self) -> (usize, usize) {
        (self.kinds.len(), self.kinds.iter().filter(|k| **k == Kind::Structural).count())
    }

    fn lay<'a>(&self, l: &'a Listing) -> Laid<'a> {
        let keys = prep(l);
        let joined = |k: &Keys| k.iter().map(|x| x.0.join("\x1f")).collect::<Vec<String>>();
        let (a, b) = (joined(&keys), joined(&self.keys));
        let (x, y) = metrics::intern(&a, &b);
        // (the original's key, ours)
        let same: Vec<(usize, usize)> = metrics::opcodes(&x, &y).into_iter().filter(|o| o.0 == metrics::Tag::Equal).flat_map(|(_, i1, i2, j1, _)| (0..i2 - i1).map(move |q| (j1 + q, i1 + q))).collect();
        // what only ours has between two aligned instructions goes with the ones it replaces, in order, else to the next block
        let mut starts: Vec<usize> = self.blocks.iter().map(|b| {
            let q = same.partition_point(|m| m.0 < b.keys.start);
            let (first, skipped) = match q.checked_sub(1).map(|p| same[p]) {
                Some((o, i)) => (i + 1, b.keys.start - o - 1),
                None => (0, b.keys.start),
            };
            let extra = same.get(q).map_or(keys.len(), |m| m.1).saturating_sub(first);
            keys.len().min(first + extra.min(skipped))
        }).collect();
        starts.push(keys.len());
        let cuts: Vec<_> = starts.windows(2).map(|w| w[0]..w[1].max(w[0])).collect();
        let names = |k: &[(Vec<String>, usize)]| k.iter().map(|x| x.0[0].clone()).collect::<Vec<_>>();
        let kinds = self.blocks.iter().zip(&cuts).map(|(b, c)| {
            let (mut ours, mut want) = (names(&keys[c.clone()]), names(&self.keys[b.keys.clone()]));
            if ours == want {
                return Kind::ShapeEqual;
            }
            ours.sort();
            want.sort();
            if ours == want { Kind::OrderOnly } else { Kind::Structural }
        }).collect();
        Laid { l, keys, cuts, kinds }
    }

    fn one(&self, x: &Laid, k: usize) -> Score {
        let at = |c: usize| x.keys.get(c).map_or(x.l.rows.len(), |q| q.1);
        let ours = at(x.cuts[k].start)..at(x.cuts[k].end);
        let first = x.l.addrs.as_ref().and_then(|a| a.get(ours.start)).copied();
        score::score(&part(x.l, ours, None), &part(&self.orig, self.blocks[k].ins.clone(), first))
    }

    /// The blocks' scores together. A block worse than unforced counts double (a line that fixes one and breaks another is not
    /// kept for the first); one that a choice made structural counts its size and 2 on top of what it counted.
    pub fn score(&self, l: &Listing) -> Score {
        let laid = self.lay(l);
        let mut s = Score { bdiff: 0, rdiff: 0 };
        for (k, b) in self.blocks.iter().enumerate() {
            let was = self.base[k];
            let (x, y) = if laid.kinds[k] == Kind::Structural {
                let extra = if self.kinds[k] == Kind::Structural { 0 } else { 3 + b.keys.len() as i64 };
                (was.bdiff + extra, was.rdiff + extra)
            } else {
                let n = self.one(&laid, k);
                (n.bdiff + (n.bdiff - was.bdiff).max(0), n.rdiff + (n.rdiff - was.rdiff).max(0))
            };
            s = Score { bdiff: s.bdiff + x, rdiff: s.rdiff + y };
        }
        s
    }
}
