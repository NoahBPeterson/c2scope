//! Block orders that would put our blocks where the original has them.
use super::host::Function;
use std::collections::{BTreeMap, BTreeSet};

/// Where the original has each of our blocks (None: no place of its own), and the blocks whose conditional jump it has the
/// other way round.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    pub at: Vec<Option<i64>>,
    pub inverted: BTreeSet<usize>,
}

/// seq with the blocks of `rest` put in at every place, each nearest to its place in our own order first.
struct Put {
    rest: Vec<usize>,
    /// per block put in: the sequence without it, the places for it still to try (the last first)
    at: Vec<(Vec<usize>, Vec<usize>)>,
    whole: Option<Vec<usize>>,
}

impl Put {
    fn new(seq: Vec<usize>, rest: Vec<usize>) -> Put {
        let mut p = Put { rest, at: vec![], whole: None };
        p.go(seq);
        p
    }
    fn go(&mut self, seq: Vec<usize>) {
        let Some(&k) = self.rest.get(self.at.len()) else {
            self.whole = Some(seq);
            return;
        };
        let near = (0..seq.len()).filter(|&i| seq[i] < k).max_by_key(|&i| seq[i]).map_or(1, |i| i + 1);
        let mut spots: Vec<usize> = (1..=seq.len()).collect();
        spots.sort_by_key(|&i| std::cmp::Reverse((i.abs_diff(near), i)));
        self.at.push((seq, spots));
    }
}

impl Iterator for Put {
    type Item = Vec<usize>;
    fn next(&mut self) -> Option<Vec<usize>> {
        loop {
            if let Some(w) = self.whole.take() {
                return Some(w);
            }
            let k = *self.rest.get(self.at.len().checked_sub(1)?)?;
            let (seq, spots) = self.at.last_mut()?;
            match spots.pop() {
                Some(i) => {
                    let mut s = seq.clone();
                    s.insert(i, k);
                    self.go(s);
                }
                None => {
                    self.at.pop();
                }
            }
        }
    }
}

/// Candidate ORDER texts of a `layout` line: the blocks by their place in the original, blocks without one tried everywhere.
/// jcc: a block's jump target; an inverted block gets a `~` where neither successor follows it (the original's jcc goes to the
/// block it fell into, its jmp to the target). A block without a place whose neighbours in our order are both cold is tried in
/// the cold part first (the lone `ret` of a __try's filter, MSVC-2012-Decomp 0x100f7350).
pub fn orders(f: &Function, p: &Place, jcc: &BTreeMap<usize, usize>) -> Box<dyn Iterator<Item = String>> {
    let within = |cold: bool| -> Vec<usize> {
        let mut l: Vec<(i64, usize)> = p.at.iter().enumerate().filter_map(|(k, a)| Some(((*a)?, k)))
            .filter(|(a, _)| if cold { f.cold.iter().any(|c| c.holds(*a)) } else { f.main.holds(*a) }).collect();
        l.sort_unstable();
        l.into_iter().map(|x| x.1).collect()
    };
    let (mut base, tail) = (within(false), within(true));
    if base.first() != Some(&0) {
        base.retain(|k| *k != 0);
        base.insert(0, 0);
    }
    let free: Vec<usize> = (1..p.at.len()).filter(|&k| p.at[k].is_none()).collect();
    let (inverted, jcc) = (p.inverted.clone(), jcc.clone());
    let mark = move |seq: &[usize]| -> String {
        let one = |(i, &k): (usize, &usize)| {
            let next = seq.get(i + 1).copied();
            let follows = next == Some(k + 1) || next == jcc.get(&k).copied();
            format!("{k}{}", if inverted.contains(&k) && !follows { "~" } else { "" })
        };
        seq.iter().enumerate().map(one).collect::<Vec<_>>().join(",")
    };
    let placed: BTreeSet<usize> = base.iter().chain(&tail).copied().collect();
    let cold = |k: Option<&usize>| tail.contains(k.unwrap_or(&0));
    let mid: Vec<usize> = free.iter().copied().filter(|&k| cold(placed.range(..k).next_back()) && cold(placed.range(k + 1..).next())).collect();
    let mut there = tail.clone();
    for &k in &mid {
        let at = there.iter().enumerate().filter(|x| *x.1 < k).max_by_key(|x| *x.1).map_or(there.len(), |x| x.0 + 1);
        there.insert(at, k);
    }
    let hot: Vec<usize> = free.iter().copied().filter(|k| !mid.contains(k)).collect();
    let first = (!mid.is_empty()).then(|| Put::new(base.clone(), hot)).into_iter().flatten().map(move |s| (s, there.clone()));
    Box::new(first.chain(Put::new(base, free).map(move |s| (s, tail.clone()))).map(move |(s, cold)| {
        if cold.is_empty() { mark(&s) } else { format!("{}/{}", mark(&s), mark(&cold)) }
    }))
}

/// One of each in turn, until all have ended.
pub struct RoundRobin<I>(pub std::collections::VecDeque<I>);

impl<I: Iterator> Iterator for RoundRobin<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<I::Item> {
        while let Some(mut i) = self.0.pop_front() {
            if let Some(x) = i.next() {
                self.0.push_back(i);
                return Some(x);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::host::Piece;
    use super::*;

    fn all(at: [i64; 7]) -> Vec<String> {
        let piece = |va, n| Piece { va, bytes: vec![0; n] };
        let f = Function { name: "f".into(), main: piece(0x100, 0x50), cold: vec![piece(0x900, 0x40)] };
        orders(&f, &Place { at: at.iter().map(|a| Some(*a).filter(|a| *a > 0)).collect(), inverted: BTreeSet::new() }, &BTreeMap::new()).collect()
    }

    /// MSVC-2012-Decomp 0x100f7350: a block without a place between two cold ones goes to the cold part, else to the hot one.
    #[test]
    fn a_block_without_a_place() {
        let cold = all([0x100, 0x130, 0x110, 0x900, 0, 0x920, 0x120]);
        assert_eq!(cold[0], "0,2,6,1/3,4,5");
        assert!(cold.contains(&"0,2,4,6,1/3,5".to_string()));
        assert_eq!(all([0x100, 0x130, 0, 0x900, 0x910, 0x920, 0x120])[0], "0,6,1,2/3,4,5");
    }

    #[test]
    fn every_place_is_tried_once() {
        let l: Vec<_> = Put::new(vec![0, 3], vec![1, 2]).collect();
        assert_eq!(l.len(), 6);
        assert_eq!(l[0], [0, 1, 2, 3]);
        assert_eq!(RoundRobin([1..3, 5..9].into()).collect::<Vec<_>>(), [1, 5, 2, 6, 7, 8]);
    }

    #[test]
    fn an_inverted_jump() {
        let f = Function { name: "f".into(), main: Piece { va: 0, bytes: vec![0; 9] }, cold: vec![] };
        let p = Place { at: vec![Some(0), Some(3), Some(2)], inverted: [0, 1].into() };
        assert_eq!(orders(&f, &p, &[(0, 2)].into()).next().unwrap(), "0,2,1");
        assert_eq!(orders(&f, &p, &[(0, 1), (1, 2)].into()).next().unwrap(), "0~,2,1~");
    }
}
