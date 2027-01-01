//! The O(n*m) parts of tools/x64metrics.py, over sequences of interned symbols (each distinct string one u32; the
//! Python extension, crates/pyext, interns them):
//!
//! - `lev`: x64metrics.lev, the unit-cost Levenshtein distance,
//! - `opcodes`: difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() as CPython 3.11 computes it
//!   (find_longest_match, get_matching_blocks, get_opcodes ported line by line: the same blocks, the same ties).
//!
//! `c2scope metrics lev A B` / `c2scope metrics opcodes A B` run them on two files' lines. `x64::metrics` is the whole of
//! x64metrics.metrics, over two listings.

pub mod x64;

/// x64metrics.lev: Levenshtein distance (insert / delete / substitute, cost 1).
pub fn lev<T: PartialEq>(a: &[T], b: &[T]) -> usize {
    let (a, b) = if a.len() < b.len() { (b, a) } else { (a, b) };
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, x) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let sub = prev[j] + (x != y) as usize;
            let v = (prev[j + 1] + 1).min(cur[j] + 1).min(sub);
            cur[j + 1] = v;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Replace,
    Delete,
    Insert,
    Equal,
}

impl Tag {
    pub fn name(self) -> &'static str {
        match self {
            Tag::Replace => "replace",
            Tag::Delete => "delete",
            Tag::Insert => "insert",
            Tag::Equal => "equal",
        }
    }
}

struct Matcher<'a> {
    a: &'a [u32],
    b: &'a [u32],
    b2j: Vec<Vec<usize>>,
    // j2len rows: value, and the row (i + 1) it was written for (0 = never)
    prev: Vec<(usize, usize)>,
    cur: Vec<(usize, usize)>,
}

impl<'a> Matcher<'a> {
    fn new(a: &'a [u32], b: &'a [u32]) -> Matcher<'a> {
        let n = a.iter().chain(b.iter()).map(|&x| x as usize + 1).max().unwrap_or(0);
        let mut b2j = vec![vec![]; n];
        for (j, &x) in b.iter().enumerate() {
            b2j[x as usize].push(j);
        }
        Matcher { a, b, b2j, prev: vec![(0, 0); b.len() + 1], cur: vec![(0, 0); b.len() + 1] }
    }

    fn find_longest_match(&mut self, alo: usize, ahi: usize, blo: usize, bhi: usize) -> (usize, usize, usize) {
        let (a, b) = (self.a, self.b);
        let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0usize);
        // row stamps: row i is stamped i + 1 + offset, unique across calls
        let base = self.stamp_base();
        for i in alo..ahi {
            let row = base + (i - alo) + 1;
            for &j in &self.b2j[a[i] as usize] {
                if j < blo {
                    continue;
                }
                if j >= bhi {
                    break;
                }
                let pv = if j > 0 && self.prev[j - 1].1 == row - 1 && row - 1 > base { self.prev[j - 1].0 } else { 0 };
                let k = pv + 1;
                self.cur[j] = (k, row);
                if k > bestsize {
                    besti = i + 1 - k;
                    bestj = j + 1 - k;
                    bestsize = k;
                }
            }
            std::mem::swap(&mut self.prev, &mut self.cur);
        }
        self.bump(ahi - alo);
        while besti > alo && bestj > blo && a[besti - 1] == b[bestj - 1] {
            besti -= 1;
            bestj -= 1;
            bestsize += 1;
        }
        while besti + bestsize < ahi && bestj + bestsize < bhi && a[besti + bestsize] == b[bestj + bestsize] {
            bestsize += 1;
        }
        (besti, bestj, bestsize)
    }

    fn stamp_base(&self) -> usize {
        STAMP.with(|s| s.get())
    }

    fn bump(&self, n: usize) {
        STAMP.with(|s| s.set(s.get() + n + 2));
    }
}

thread_local! {
    static STAMP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks()
pub fn matching_blocks(a: &[u32], b: &[u32]) -> Vec<(usize, usize, usize)> {
    let (la, lb) = (a.len(), b.len());
    let mut m = Matcher::new(a, b);
    let mut queue = vec![(0, la, 0, lb)];
    let mut blocks = vec![];
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let (i, j, k) = m.find_longest_match(alo, ahi, blo, bhi);
        if k > 0 {
            blocks.push((i, j, k));
            if alo < i && blo < j {
                queue.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    blocks.sort();
    let (mut i1, mut j1, mut k1) = (0, 0, 0);
    let mut out = vec![];
    for (i2, j2, k2) in blocks {
        if i1 + k1 == i2 && j1 + k1 == j2 {
            k1 += k2;
        } else {
            if k1 > 0 {
                out.push((i1, j1, k1));
            }
            (i1, j1, k1) = (i2, j2, k2);
        }
    }
    if k1 > 0 {
        out.push((i1, j1, k1));
    }
    out.push((la, lb, 0));
    out
}

/// tools/icount.py `align`: the global alignment that maximises the summed similarity of its pairs. Scores are the
/// Python ones (4, 3, 2, 1.5, 0.5) doubled, so exact; ties go to skipping an item of a, then of b, then to pairing.
/// None when a side is not five lists of one length.
pub fn level_align(a: &[Vec<u32>], b: &[Vec<u32>]) -> Option<Vec<(usize, usize)>> {
    const SCORE: [u32; 5] = [8, 6, 4, 3, 1];
    let ok = |s: &[Vec<u32>]| s.len() == 5 && s.iter().all(|l| l.len() == s[0].len());
    if !ok(a) || !ok(b) {
        return None;
    }
    let (n, m) = (a[0].len(), b[0].len());
    let w = m + 1;
    let mut back = vec![0u8; n * w];
    let (mut prev, mut cur) = (vec![0u32; w], vec![0u32; w]);
    for i in 0..n {
        cur[0] = 0;
        for j in 1..=m {
            let (mut best, mut how) = (prev[j], 1);
            if cur[j - 1] > best {
                (best, how) = (cur[j - 1], 2);
            }
            if let Some(k) = (0..5).find(|&k| a[k][i] == b[k][j - 1]) {
                let s = prev[j - 1] + SCORE[k];
                if s > best {
                    (best, how) = (s, 3);
                }
            }
            cur[j] = best;
            back[i * w + j] = how;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    let (mut i, mut j, mut out) = (n, m, vec![]);
    while i > 0 && j > 0 {
        match back[(i - 1) * w + j] {
            3 => {
                out.push((i - 1, j - 1));
                i -= 1;
                j -= 1;
            }
            1 => i -= 1,
            _ => j -= 1,
        }
    }
    out.reverse();
    Some(out)
}

/// difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
pub fn opcodes(a: &[u32], b: &[u32]) -> Vec<(Tag, usize, usize, usize, usize)> {
    let (mut i, mut j) = (0, 0);
    let mut out = vec![];
    for (ai, bj, size) in matching_blocks(a, b) {
        let tag = if i < ai && j < bj {
            Some(Tag::Replace)
        } else if i < ai {
            Some(Tag::Delete)
        } else if j < bj {
            Some(Tag::Insert)
        } else {
            None
        };
        if let Some(t) = tag {
            out.push((t, i, ai, j, bj));
        }
        i = ai + size;
        j = bj + size;
        if size > 0 {
            out.push((Tag::Equal, ai, i, bj, j));
        }
    }
    out
}

/// Intern two sequences of strings to u32 symbols (equal strings, equal symbols).
pub fn intern<'x, S: AsRef<str>>(a: &'x [S], b: &'x [S]) -> (Vec<u32>, Vec<u32>) {
    let mut ids: std::collections::HashMap<&'x str, u32> = std::collections::HashMap::new();
    let mut f = |x: &'x [S]| -> Vec<u32> {
        x.iter().map(|s| {
            let n = ids.len() as u32;
            *ids.entry(s.as_ref()).or_insert(n)
        }).collect()
    };
    let x = f(a);
    let y = f(b);
    (x, y)
}

/// `c2scope metrics lev|opcodes FILE_A FILE_B` (one element per line)
pub fn run(args: Vec<String>) -> i32 {
    if args.len() != 3 || !matches!(args[0].as_str(), "lev" | "opcodes") {
        eprintln!("usage: c2scope metrics lev|opcodes FILE_A FILE_B   (one sequence element per line)");
        return 2;
    }
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_else(|e| {
        eprintln!("{}: {}", p, e);
        std::process::exit(1)
    });
    let (ta, tb) = (read(&args[1]), read(&args[2]));
    let la: Vec<&str> = ta.lines().collect();
    let lb: Vec<&str> = tb.lines().collect();
    let (a, b) = intern(&la, &lb);
    if args[0] == "lev" {
        println!("{}", lev(&a, &b));
    } else {
        for (t, i1, i2, j1, j2) in opcodes(&a, &b) {
            println!("{} {} {} {} {}", t.name(), i1, i2, j1, j2);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ids(s: &str, t: &str) -> (Vec<u32>, Vec<u32>) {
        let a: Vec<String> = s.chars().map(|c| c.to_string()).collect();
        let b: Vec<String> = t.chars().map(|c| c.to_string()).collect();
        intern(&a, &b)
    }
    #[test]
    fn difflib_doc() {
        let (a, b) = ids("abxcd", "abcd");
        assert_eq!(matching_blocks(&a, &b), vec![(0, 0, 2), (3, 2, 2), (5, 4, 0)]);
        let (a, b) = ids("qabxcd", "abycdf");
        let o: Vec<(&str, usize, usize, usize, usize)> = opcodes(&a, &b).into_iter().map(|(t, a, b, c, d)| (t.name(), a, b, c, d)).collect();
        assert_eq!(o, vec![("delete", 0, 1, 0, 0), ("equal", 1, 3, 0, 2), ("replace", 3, 4, 2, 3), ("equal", 4, 6, 3, 5), ("insert", 6, 6, 5, 6)]);
        assert_eq!(lev(&a, &b), 3);
    }
}
