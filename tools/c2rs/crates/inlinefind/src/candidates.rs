//! The candidates of both sources, one per code, those that would match by chance left out (Finder.collect).
use crate::expr::Arena;
use crate::pattern::{Alias, Helper, Names, Source};
use crate::search::Matcher;
use crate::slim::Slim;
use crate::sym::Sym;
use std::collections::{HashMap, HashSet};

/// A candidate whose own code is worth fewer bits than this is not searched.
pub const MIN_BITS: f64 = 16.0;

#[derive(Default)]
pub struct Collector {
    pub list: Vec<Helper>,
    /// code -> its candidate, None when it is too generic
    keys: HashMap<Vec<u8>, Option<usize>>,
    seen: HashSet<(bool, Sym)>,
    good: HashSet<(bool, Sym)>,
}

impl Collector {
    #[allow(clippy::too_many_arguments)]
    pub fn take(
        &mut self,
        ar: &mut Arena,
        m: &mut Matcher,
        names: &Names,
        src: Source,
        name: Sym,
        va: Option<u32>,
        size: u32,
        raw: &Slim,
        spliced: Vec<Sym>,
    ) {
        let me = (src == Source::Image, name);
        self.seen.insert(me);
        let mut h = Helper::new(ar, name, va, size, src, raw, names, spliced);
        let key = h.key(ar);
        match self.keys.get(&key) {
            None => {
                m.prepare(ar, &mut h, raw);
                let big = h.whole >= MIN_BITS;
                self.keys.insert(key, big.then_some(self.list.len()));
                if big {
                    self.list.push(h);
                    self.good.insert(me);
                }
            }
            Some(Some(n)) => {
                self.good.insert(me);
                let old = &mut self.list[*n];
                if name != old.name && old.same.iter().all(|x| x.name != name) {
                    old.same.push(Alias { name, va, src });
                }
            }
            Some(None) => (),
        }
    }

    /// (names searched or left out, of these too generic)
    pub fn counts(&self) -> (usize, usize) {
        (self.seen.len(), self.seen.difference(&self.good).count())
    }
}
