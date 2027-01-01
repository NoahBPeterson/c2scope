//! Our code and c2's blocks: which block stands where.
use super::host::{Code, Function};
use crate::numbers::End;
use crate::object::{sweep, Relocs};
use crate::stop::rx;
use neartriage::decode::{disasm, Dis};
use std::collections::BTreeMap;

const NOPS: [&[u8]; 6] = [&[0x90], &[0x8b, 0xff], &[0x8d, 0x49, 0], &[0x8d, 0x64, 0x24, 0], &[0x8d, 0x9b, 0, 0, 0, 0], &[0x8d, 0xa4, 0x24, 0, 0, 0, 0]];

/// A block's instructions, and how it ends.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Row {
    pub instrs: usize,
    pub end: End,
}

/// Where each of our blocks starts in our code (None: it is gone).
pub type Starts = Vec<Option<i64>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Jcc,
    Jmp,
    Ret,
    Next,
}

/// One instruction of ours.
#[derive(Clone, Debug, PartialEq)]
pub struct Ins {
    pub at: i64,
    pub flow: Flow,
    /// where a plain jump goes
    pub to: Option<i64>,
}

fn flow(mn: &str) -> Flow {
    match mn {
        "jmp" => Flow::Jmp,
        "ret" => Flow::Ret,
        m if m.starts_with('j') => Flow::Jcc,
        _ => Flow::Next,
    }
}

/// A conditional jump's condition, 0x70 to 0x7f (jcxz and loops: 0x1e0 to 0x1e3); None: another instruction.
pub fn jcc(b: &[u8]) -> Option<u16> {
    match *b {
        [c @ 0x70..=0x7f, ..] => Some(c as u16),
        [0x0f, c @ 0x80..=0x8f, ..] => Some(c as u16 - 0x10),
        [c @ 0xe0..=0xe3, ..] => Some(0x100 | c as u16),
        _ => None,
    }
}

/// Whether the two conditions are each other's opposite.
pub fn inverse(a: u16, b: u16) -> bool {
    a < 0x80 && a ^ 1 == b
}

fn number(t: &str) -> Option<i64> {
    match t.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).ok(),
        None if t.len() == 1 => t.parse().ok(), // (an address below 10 is written without 0x)
        None => None,
    }
}

impl Code {
    pub fn insn(&self, at: i64) -> Option<(Dis, &[u8])> {
        let b = self.bytes.get(usize::try_from(at).ok()?..)?;
        let d = disasm(b, at as u64, false)?;
        let n = d.len;
        Some((d, b.get(..n)?))
    }
    pub fn relocated(&self, at: i64, n: usize) -> bool {
        self.relocs.iter().any(|r| (at..at + n as i64).contains(&r.at))
    }
    pub fn len(&self) -> i64 {
        self.bytes.len() as i64
    }

    /// Whether the code from a up to hi is only padding.
    fn padding(&self, mut a: i64, hi: i64) -> bool {
        while a < hi {
            match self.insn(a) {
                Some((_, b)) if NOPS.contains(&b) => a += b.len() as i64,
                _ => return false,
            }
        }
        a == hi
    }

    /// Its instructions as the block counts see them. Left out, because no block of c2's list holds them: padding, the jump
    /// tables of its switches and their case numbers, and a `jmp` over nothing but padding (how a loop's head is aligned when
    /// the pad is long).
    pub fn rows(&self) -> Vec<Ins> {
        let rel = Relocs {
            symbol: self.relocs.iter().map(|r| (r.at, r.symbol.clone())).collect(),
            table: self.relocs.iter().filter(|r| r.address).map(|r| (r.at, r.to)).collect(),
        };
        let mut out = vec![];
        for &(base, n) in &self.pieces {
            for (off, text) in sweep(false, self.bytes.get(base..base + n).unwrap_or(&[]), base as i64, &rel, 0) {
                let at = base as i64 + off;
                if text.starts_with("dd ") || text.starts_with("db ") {
                    continue;
                }
                let Some((d, b)) = self.insn(at) else { continue };
                if NOPS.contains(&b) || b == [0xcc] {
                    continue;
                }
                let to = if d.mn.starts_with('j') && !self.relocated(at, d.len) { number(&d.ops) } else { None };
                let next = at + d.len as i64;
                if d.mn == "jmp" && to.is_some_and(|t| t > next && self.padding(next, t)) {
                    continue;
                }
                out.push(Ins { at, flow: flow(&d.mn), to });
            }
        }
        out
    }
}

/// At most this many ways are looked at.
const WAYS: usize = 50;

/// Every way our blocks can line up with our code. A jump c2 no longer needs is gone, and so may be a block of one
/// instruction. short: at most this many other blocks may also be one instruction short (an instruction c2 dropped late).
pub fn lineups(ins: &[Ins], rows: &[Row], short: usize) -> Vec<Starts> {
    struct Walk<'a> {
        ins: &'a [Ins],
        rows: &'a [Row],
        now: Starts,
        out: Vec<Starts>,
    }
    fn walk(w: &mut Walk, k: usize, at: usize, left: usize) {
        if w.out.len() >= WAYS {
            return;
        }
        let Some(&Row { instrs: n, end }) = w.rows.get(k) else {
            if at == w.ins.len() {
                w.out.push(w.now.clone());
            }
            return;
        };
        let mut ways = vec![(n, false, 0)];
        if end == End::Jmp || n == 1 {
            ways.push((n.saturating_sub(1), true, 0));
        }
        if left > 0 && n > 1 {
            ways.push((n - 1, false, 1));
        }
        for (take, gone, used) in ways {
            if at + take > w.ins.len() {
                continue;
            }
            let last = if take > 0 { w.ins[at + take - 1].flow } else { Flow::Next };
            let jumps = matches!(last, Flow::Jmp | Flow::Ret);
            if !gone && ((end == End::Jcc) != (last == Flow::Jcc) || (end == End::Jmp) != jumps && end != End::Ends) {
                continue;
            }
            w.now.push((take > 0).then(|| w.ins[at].at));
            walk(w, k + 1, at + take, left - used);
            w.now.pop();
        }
    }
    let mut w = Walk { ins, rows, now: vec![], out: vec![] };
    walk(&mut w, 0, 0, short);
    w.out
}

/// `lineups` when the counts do not add up: c2 counts a tuple where the code may have two instructions (`mov eax, 1` is `xor
/// eax, eax; inc eax` at /O1), and a jump may come out as a copy of the small block it goes to: a return block (`pop esi;
/// ret`), or one that jumps on. Here a block ends at its own kind of jump (jcc; jmp, or a ret: the copied return; ends: ret)
/// and a block that falls through ends near its count; every jump must reach the start of the block c2 says it does (a jcc: or
/// have it next). `to`: the block each block's jump goes to.
pub fn lineups_by_jumps(ins: &[Ins], rows: &[Row], to: &BTreeMap<usize, i64>) -> Vec<Starts> {
    struct Walk<'a> {
        ins: &'a [Ins],
        rows: &'a [Row],
        to: &'a BTreeMap<usize, i64>,
        /// the index of each block's first instruction, and of the jump that ends it
        start: Vec<Option<usize>>,
        ends: BTreeMap<usize, usize>,
        out: Vec<Starts>,
    }
    impl Walk<'_> {
        /// The blocks that block k's jump at index e may go to: c2's, or that block's own target, when what stands here is
        /// long enough to be a copy of it.
        fn aims(&self, k: usize, e: usize) -> Vec<usize> {
            let block = |b: usize| self.to.get(&b).and_then(|t| usize::try_from(*t).ok());
            let Some(t) = block(k).filter(|_| self.ins[e].to.is_some() && self.ins[e].flow != Flow::Ret) else { return vec![] };
            if let (End::Jmp, Flow::Jmp, Some(r), Some(next), Some(s)) = (self.rows[k].end, self.ins[e].flow, self.rows.get(t), block(t), self.start[k]) {
                let (here, copy) = ((e + 1 - s) as i64, (self.rows[k].instrs + r.instrs) as i64 - 1);
                if r.end == End::Jmp && (here - copy).abs() <= 2 {
                    return vec![t, next];
                }
            }
            vec![t]
        }
        /// The jump at index e goes to the block that starts at index i (a jcc c2 inverted later: its target follows it, and
        /// it goes where the block after it went).
        fn hits(&self, e: usize, i: usize) -> bool {
            self.ins.get(i).is_some_and(|x| Some(x.at) == self.ins[e].to) || self.ins[e].flow == Flow::Jcc && i == e + 1
        }
        /// Block k's jump at index e goes where c2 says, as far as that is known yet. now: a block about to start, and where.
        fn reach(&self, k: usize, e: usize, now: Option<(usize, usize)>) -> bool {
            let ts = self.aims(k, e);
            let last = now.map_or(k, |n| n.0);
            ts.is_empty() || ts.iter().any(|&t| match now {
                Some((b, i)) if b == t => self.hits(e, i),
                _ if t >= self.rows.len() => true,
                _ => self.start[t].map_or(t > last, |s| self.hits(e, s)),
            })
        }
        fn walk(&mut self, k: usize, i: usize) {
            if self.out.len() >= WAYS {
                return;
            }
            let Some(&Row { instrs: n, end }) = self.rows.get(k) else {
                if i == self.ins.len() && self.ends.iter().all(|(&b, &e)| self.reach(b, e, None)) {
                    self.out.push(self.start.iter().map(|x| x.map(|x| self.ins[x].at)).collect());
                }
                return;
            };
            if !self.ends.iter().filter(|(&b, &e)| self.aims(b, e).contains(&k)).all(|(&b, &e)| self.reach(b, e, Some((k, i)))) {
                return;
            }
            let br = (i..self.ins.len()).find(|&j| self.ins[j].flow != Flow::Next);
            // the index of the block's last instruction (i - 1: it has none)
            let mut last: Vec<i64> = vec![];
            if let Some(b) = br {
                let f = self.ins[b].flow;
                if end == End::Jcc && f == Flow::Jcc || end == End::Jmp && matches!(f, Flow::Jmp | Flow::Ret) || end == End::Ends && f == Flow::Ret {
                    last.push(b as i64);
                }
            }
            if matches!(end, End::Falls | End::Jmp) {
                // (a jmp c2 dropped: its block ends without one)
                let (i, drop) = (i as i64, (end == End::Jmp) as i64);
                let want = i + n as i64 - 1 - drop;
                let mut near: Vec<i64> = (i - drop..br.unwrap_or(self.ins.len()) as i64).filter(|e| (e - want).abs() <= 2).collect();
                near.sort_by_key(|e| ((e - want).abs(), *e));
                last.extend(near);
            }
            for l in last {
                let next = (l + 1) as usize;
                match usize::try_from(l).ok().filter(|e| *e >= i) {
                    Some(e) => {
                        self.start[k] = Some(i);
                        if matches!(self.ins[e].flow, Flow::Jcc | Flow::Jmp) {
                            self.ends.insert(k, e);
                            if self.reach(k, e, None) {
                                self.walk(k + 1, next);
                            }
                            self.ends.remove(&k);
                        } else {
                            self.walk(k + 1, next);
                        }
                        self.start[k] = None;
                    }
                    None => self.walk(k + 1, next),
                }
            }
        }
    }
    let mut w = Walk { ins, rows, to, start: vec![None; rows.len()], ends: BTreeMap::new(), out: vec![] };
    w.walk(0, 0);
    w.out
}

/// Where the block that starts at lo ends in our code: the next block's start (blocks need not be in number order:
/// FgCodeMotion pulls some up after the layout).
pub fn end_of(starts: &Starts, lo: i64, code: &Code) -> i64 {
    starts.iter().flatten().copied().filter(|x| *x > lo).min().unwrap_or(code.len())
}

/// Our blocks in the order of our code, and their rows there: the order forced, with each block FgCodeMotion pulled up behind
/// a jmp after the layout moved there (the jmp is gone, which lineups allow); a block the layout gave a jmp (`~`) ends with it.
pub fn pulled(log: &str, seq: &[usize], rows: &[Row]) -> (Vec<usize>, Vec<Row>) {
    let (mut seq, mut rows) = (seq.to_vec(), rows.to_vec());
    let n = |m: &regex::Captures, k: usize| m[k].parse::<usize>().unwrap_or(usize::MAX);
    for m in rx!(r"(?m)^# c2force \d+ layout .*: block (\d+) (?:jumps to \d+|'s jcc inverted to \d+, its jmp)").captures_iter(log) {
        if let Some(r) = rows.get_mut(n(&m, 1)) {
            *r = Row { instrs: r.instrs + 1, end: End::Jmp };
        }
    }
    for m in rx!(r"(?m)^# c2force \d+ layout .*: block (\d+) pulled up behind block (\d+)'s jmp").captures_iter(log) {
        let (t, j) = (n(&m, 1), n(&m, 2));
        if t != j && seq.contains(&t) && seq.contains(&j) {
            seq.retain(|b| *b != t);
            let at = seq.iter().position(|b| *b == j).map_or(seq.len(), |k| k + 1);
            seq.insert(at, t);
        }
    }
    (seq, rows)
}

/// The original's other places for our block at lo..hi when it ends in a return: every instruction start where the original has
/// the same bytes. FgCodeMotion copies a small return over a jmp to it, so the original's own return block may be any of its
/// copies (the one the jmp before it falls into).
pub fn copies(f: &Function, code: &Code, lo: i64, hi: i64) -> Vec<i64> {
    let mut a = lo;
    loop {
        let Some((d, b)) = code.insn(a).filter(|_| a < hi) else { return vec![] };
        if code.relocated(a, d.len) {
            return vec![];
        }
        a += d.len as i64;
        if matches!(b[0], 0xc2 | 0xc3) {
            break;
        }
    }
    let want = &code.bytes[lo as usize..a as usize];
    let mut out = vec![];
    for p in f.pieces() {
        let mut o = 0;
        while let Some(d) = p.bytes.get(o..).and_then(|b| disasm(b, (p.va + o as i64) as u64, false)) {
            if p.bytes[o..].starts_with(want) {
                out.push(p.va + o as i64);
            }
            o += d.len;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::host::Reloc;
    use super::*;

    fn code(hex: &str, tables: &[i64]) -> Code {
        let bytes = crate::api::bytes(hex).unwrap();
        let relocs = tables.iter().map(|&at| {
            let to = i32::from_le_bytes(bytes[at as usize..at as usize + 4].try_into().unwrap());
            Reloc { at, symbol: "$L".into(), address: true, to: Some(to as i64) }
        }).collect();
        Code { name: "f".into(), pieces: vec![(0, bytes.len())], bytes, relocs }
    }
    fn rows(r: &[(usize, End)]) -> Vec<Row> {
        r.iter().map(|&(instrs, end)| Row { instrs, end }).collect()
    }

    /// MSVC-2012-Decomp 0x10100610: a jump table is no code, a hole in it does not end it.
    #[test]
    fn a_table_with_a_hole() {
        // jmp [eax*4+16]; xor eax, eax; ret; mov eax, 1; ret; the table: 7, a hole (`default: __assume(0)`), 10
        let c = code("ff24851000000033c0c3b801000000c307000000000000000a000000", &[3, 16, 24]);
        let ins = c.rows();
        assert_eq!(ins.iter().map(|i| (i.at, i.flow)).collect::<Vec<_>>(), [(0, Flow::Jmp), (7, Flow::Next), (9, Flow::Ret), (10, Flow::Next), (15, Flow::Ret)]);
        assert_eq!(lineups(&ins, &rows(&[(1, End::Jmp), (2, End::Ends), (2, End::Ends)]), 0), [[Some(0), Some(7), Some(10)]]);
    }

    /// 0x10148220: a jmp over padding is no block's.
    #[test]
    fn a_jump_over_padding() {
        assert_eq!(code("eb059090909090c3", &[]).rows(), [Ins { at: 7, flow: Flow::Ret, to: None }]);
    }

    /// 0x1005bb60: block 1's `jmp` to block 3 came out as a copy of block 3 (`mov byte [ecx], 0; jmp 17`).
    #[test]
    fn a_copied_block_that_jumps_on() {
        let c = code("85c9740640c60100eb0748c60100eb0142c3", &[]);
        let r = rows(&[(2, End::Jcc), (2, End::Jmp), (1, End::Falls), (2, End::Jmp), (1, End::Falls), (1, End::Ends)]);
        let got = lineups_by_jumps(&c.rows(), &r, &[(0, 2), (1, 3), (3, 5)].into());
        assert!(got.contains(&[0, 4, 10, 11, 16, 17].map(Some).to_vec()), "{got:?}");
    }

    #[test]
    fn a_block_pulled_up() {
        let r = rows(&[(1, End::Jcc), (1, End::Falls), (1, End::Ends)]);
        let log = "# c2force 0 layout _f: block 2 pulled up behind block 0's jmp\n# c2force 0 layout _f: block 1 jumps to 2\n";
        assert_eq!(pulled(log, &[0, 1, 2], &r), (vec![0, 2, 1], rows(&[(1, End::Jcc), (2, End::Jmp), (1, End::Ends)])));
    }
}
