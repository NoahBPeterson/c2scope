//! Small things the modules share: an insertion-ordered counter, Python's number readings, sequence matching.
use std::hash::Hash;

/// collections.Counter: counts in the order of first insertion.
#[derive(Clone)]
pub struct Counter<K: Eq + Hash + Clone>(pub indexmap::IndexMap<K, i64>);

impl<K: Eq + Hash + Clone> Default for Counter<K> {
    fn default() -> Self {
        Counter(indexmap::IndexMap::new())
    }
}

impl<K: Eq + Hash + Clone> Counter<K> {
    pub fn of(it: impl IntoIterator<Item = K>) -> Self {
        let mut c = Self::default();
        for k in it {
            c.add(k, 1);
        }
        c
    }
    pub fn add(&mut self, k: K, n: i64) {
        *self.0.entry(k).or_insert(0) += n;
    }
    pub fn get(&self, k: &K) -> i64 {
        self.0.get(k).copied().unwrap_or(0)
    }
    pub fn total(&self) -> i64 {
        self.0.values().sum()
    }
    pub fn pop(&mut self, k: &K) -> i64 {
        self.0.shift_remove(k).unwrap_or(0)
    }
    /// Equal as Python compares counters: a missing key is 0.
    pub fn same(&self, o: &Self) -> bool {
        self.0.iter().all(|(k, v)| o.get(k) == *v) && o.0.iter().all(|(k, v)| self.get(k) == *v)
    }
    /// The positive part of self - o.
    pub fn minus(&self, o: &Self) -> Self {
        Counter(self.0.iter().filter_map(|(k, v)| Some((k.clone(), v - o.get(k))).filter(|x| x.1 > 0)).collect())
    }
    /// The size of the multiset intersection.
    pub fn common(&self, o: &Self) -> i64 {
        self.0.iter().map(|(k, v)| (*v).min(o.get(k)).max(0)).sum()
    }
    pub fn most_common(&self) -> Vec<(K, i64)> {
        let mut v: Vec<_> = self.0.iter().map(|(k, n)| (k.clone(), *n)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v
    }
}

pub use listing::pyint;

/// An immediate or displacement as a signed 32-bit number; None when it is masked.
pub fn signed(t: &str) -> Option<i64> {
    let v = pyint(t)?;
    Some(if (0x8000_0000..1i64 << 32).contains(&v) { v - (1i64 << 32) } else { v })
}

/// `-?(?:0x[0-9a-f]+|\d+)`, whole.
pub fn is_num(t: &str) -> bool {
    let b = t.strip_prefix('-').unwrap_or(t);
    match b.strip_prefix("0x") {
        Some(h) => !h.is_empty() && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        None => !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()),
    }
}

pub use metrics::Tag;

/// SequenceMatcher(None, a, b, autojunk=False).get_opcodes().
pub fn opcodes<'a, T: Eq + Hash>(a: &'a [T], b: &'a [T]) -> Vec<(Tag, usize, usize, usize, usize)> {
    let mut ids: std::collections::HashMap<&'a T, u32> = std::collections::HashMap::new();
    let x: Vec<u32> = a.iter().map(|k| { let n = ids.len() as u32; *ids.entry(k).or_insert(n) }).collect();
    let y: Vec<u32> = b.iter().map(|k| { let n = ids.len() as u32; *ids.entry(k).or_insert(n) }).collect();
    metrics::opcodes(&x, &y)
}

/// The pairs of equal elements of the same alignment.
pub fn matched<T: Eq + Hash>(a: &[T], b: &[T]) -> Vec<(usize, usize)> {
    opcodes(a, b).into_iter().filter(|o| matches!(o.0, Tag::Equal)).flat_map(|o| (0..o.2 - o.1).map(move |k| (o.1 + k, o.3 + k))).collect()
}

/// SequenceMatcher(..).ratio().
pub fn ratio<T: Eq + Hash>(a: &[T], b: &[T]) -> f64 {
    let n = a.len() + b.len();
    if n == 0 { 1.0 } else { 2.0 * matched(a, b).len() as f64 / n as f64 }
}

/// Python's `%.{p}g`.
pub fn fmt_g(v: f64, p: usize) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    let e = format!("{:.*e}", p - 1, v);
    let (m, x) = e.split_once('e').unwrap_or((&e, "0"));
    let x: i32 = x.parse().unwrap_or(0);
    let trim = |s: &str| if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_string() } else { s.to_string() };
    if x < -4 || x >= p as i32 {
        format!("{}e{}{:02}", trim(m), if x < 0 { '-' } else { '+' }, x.abs())
    } else {
        trim(&format!("{:.*}", (p as i32 - 1 - x).max(0) as usize, v))
    }
}
