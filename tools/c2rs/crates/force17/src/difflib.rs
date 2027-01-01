//! Python's difflib.unified_diff(a, b, n=0) as spans: SequenceMatcher with its "popular elements" rule (autojunk), which
//! crates/metrics leaves out. The counts of changed rows a report gives are its.
use std::collections::HashMap;

struct Matcher<'a> {
    a: &'a [String],
    b: &'a [String],
    /// places in b of an element; without those that 1% of a long b are
    at: HashMap<&'a str, Vec<usize>>,
}

impl Matcher<'_> {
    fn longest(&self, alo: usize, ahi: usize, blo: usize, bhi: usize) -> (usize, usize, usize) {
        let (mut bi, mut bj, mut size) = (alo, blo, 0);
        let mut run: HashMap<usize, usize> = HashMap::new();
        for i in alo..ahi {
            let mut now = HashMap::new();
            for &j in self.at.get(self.a[i].as_str()).into_iter().flatten().filter(|j| (blo..bhi).contains(*j)) {
                let k = if j > 0 { run.get(&(j - 1)).copied().unwrap_or(0) } else { 0 } + 1;
                now.insert(j, k);
                if k > size {
                    (bi, bj, size) = (i + 1 - k, j + 1 - k, k);
                }
            }
            run = now;
        }
        while bi > alo && bj > blo && self.a[bi - 1] == self.b[bj - 1] {
            (bi, bj, size) = (bi - 1, bj - 1, size + 1);
        }
        while bi + size < ahi && bj + size < bhi && self.a[bi + size] == self.b[bj + size] {
            size += 1;
        }
        (bi, bj, size)
    }
}

/// The spans (a from, a to, b from, b to) that differ, in order.
pub fn changes(a: &[String], b: &[String]) -> Vec<(usize, usize, usize, usize)> {
    let mut at: HashMap<&str, Vec<usize>> = HashMap::new();
    for (j, x) in b.iter().enumerate() {
        at.entry(x).or_default().push(j);
    }
    if b.len() >= 200 {
        at.retain(|_, v| v.len() <= b.len() / 100 + 1);
    }
    let m = Matcher { a, b, at };
    let (mut todo, mut same) = (vec![(0, a.len(), 0, b.len())], vec![(a.len(), b.len(), 0)]);
    while let Some((alo, ahi, blo, bhi)) = todo.pop() {
        let (i, j, k) = m.longest(alo, ahi, blo, bhi);
        if k > 0 {
            same.push((i, j, k));
            if alo < i && blo < j {
                todo.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                todo.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    same.sort_unstable();
    let (mut i, mut j, mut out) = (0, 0, vec![]);
    for (x, y, k) in same {
        if i < x || j < y {
            out.push((i, x, j, y));
        }
        (i, j) = (x + k, y + k);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans() {
        let l = |s: &str| s.chars().map(String::from).collect::<Vec<_>>();
        assert_eq!(changes(&l("qabxcd"), &l("abycdf")), [(0, 1, 0, 0), (3, 4, 2, 3), (6, 6, 5, 6)]);
        // x is a popular element of a long b: it starts no match (but may go on one, here the empty one at the start)
        let b = vec!["x".to_string(); 300];
        assert_eq!(changes(&l("xx"), &b), [(2, 2, 2, 300)]);
    }
}
