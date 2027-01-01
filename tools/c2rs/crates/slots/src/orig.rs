//! The original function's frame operands (docs/c2/slots.md section 6): read from an orig.s or an image, the push
//! depth (x86) or the frame registers (x64) walked so that every operand gets an address relative to the
//! return-address slot, and our listing aligned with it, which gives each of our elements the original's offset.

use crate::listing::{self, frame_deltas, OPSYM};
use crate::types::*;
use indexmap::IndexMap;
use inlinefind::image::Img;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;
use trace::regmap::{self, Asm, Counts};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Insn(pub u64, pub String, pub String);

static HEXVA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(0x)?[0-9a-fA-F]+$").unwrap());

/// Lines `VA mnemonic operands` (or `VA bytes mnemonic operands`).
pub fn parse_orig(text: &str) -> R<Vec<Insn>> {
    let split = |s: &str| -> (String, String) {
        let s = s.trim_start();
        let (a, b) = s.split_once(char::is_whitespace).unwrap_or((s, ""));
        (a.to_string(), b.trim_start().to_string())
    };
    let mut out = vec![];
    for (n, ln) in text.lines().enumerate() {
        let (va, rest) = split(ln);
        let (mut mn, mut ops) = split(&rest);
        if mn.is_empty() || !HEXVA.is_match(&va) {
            continue;
        }
        let bytes = mn.len() >= 2 && mn.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        if !ops.is_empty() && bytes && !mn.bytes().all(|c| c.is_ascii_lowercase()) {
            (mn, ops) = split(&ops); // 'VA bytes mnemonic operands'
        }
        let va = u64::from_str_radix(va.strip_prefix("0x").unwrap_or(&va), 16)
            .map_err(|_| Error(format!("line {}: not an address", n + 1)))?;
        out.push(Insn(va, mn.to_lowercase(), ops.trim().to_lowercase()));
    }
    Ok(out)
}

pub fn read_orig(path: &str) -> R<Vec<Insn>> {
    parse_orig(&listing::read_text(path)?)
}

/// An image: its bytes at full addresses (`va` shares the image's upper half).
struct Mem {
    img: Img,
    high: u64,
}

impl Mem {
    fn open(path: &str, va: u64) -> R<Mem> {
        Ok(Mem { img: Img::open(path).map_err(Error)?, high: va & !0xffff_ffff })
    }
    fn read(&self, a: u64, n: usize) -> std::borrow::Cow<'_, [u8]> {
        self.img.read(a as u32, n)
    }
    fn u32_at(&self, a: u64) -> u64 {
        u64::from(self.img.word(a as u32))
    }
    fn base(&self) -> u64 {
        self.high | u64::from(self.img.base)
    }
    fn decode(&self, a: u64, x64: bool) -> Option<(Insn, u64)> {
        let d = neartriage::decode::disasm(&self.read(a, 16), a, x64)?;
        Some((Insn(a, d.mn, d.ops), d.len as u64))
    }
}

pub fn hexnum(t: &str) -> Option<i64> {
    match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok().map(|x| x as i64),
        None => t.parse().ok(),
    }
}

/// A branch or call target written as a number.
fn target(ops: &str) -> Option<u64> {
    ops.starts_with("0x").then(|| hexnum(ops).map(|x| x as u64)).flatten()
}

static TABLE86: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\+ (0x[0-9a-f]+)\]").unwrap());
static RIPLEA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(r\w+), \[rip ([+-]) (0x[0-9a-f]+)\]$").unwrap());
static TABLE64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\w+, dword ptr \[(r\w+) \+ r\w+\*4 \+ (0x[0-9a-f]+)\]$").unwrap());

/// The original function: recursive descent from `va` in an image.
pub fn image_orig(image: &str, va: u64, x64: bool) -> R<Vec<Insn>> {
    let mem = Mem::open(image, va)?;
    let base = mem.base();
    let near = |v: u64| va <= v && v < va + 0x100000;
    let (mut seen, mut work): (BTreeMap<u64, Insn>, Vec<u64>) = (BTreeMap::new(), vec![va]);
    while let Some(mut a) = work.pop() {
        let mut ibase: HashSet<String> = HashSet::new(); // x64: registers holding the image base
        while !seen.contains_key(&a) {
            let Some((i, len)) = mem.decode(a, x64) else { break };
            seen.insert(a, i.clone());
            let Insn(_, m, ops) = &i;
            if x64 {
                // a jump table: `lea rB, [rip + d]` (= the image base), `mov ecx, [rB + rI*4 + T]` (RVAs), `add rcx,
                // rB`, `jmp rcx`; every entry inside the function's neighbourhood is a case
                let rip = (m == "lea").then(|| RIPLEA.captures(ops)).flatten();
                let is_base = rip.as_ref().is_some_and(|r| {
                    let d = hexnum(&r[3]).unwrap_or(0);
                    (a + len).wrapping_add_signed(if &r[2] == "+" { d } else { -d }) == base
                });
                if let Some(r) = rip.filter(|_| is_base) {
                    ibase.insert(r[1].to_string());
                } else if let Some(t) = (m == "mov").then(|| TABLE64.captures(ops)).flatten() {
                    if ibase.contains(&t[1]) {
                        let table = base + hexnum(&t[2]).unwrap_or(0) as u64;
                        work.extend((0..4096).map(|k| base + mem.u32_at(table + 4 * k)).take_while(|v| near(*v)));
                    }
                }
            }
            if m == "ret" || (m == "jmp" && !ops.starts_with("0x")) {
                if m == "jmp" && ops.contains("*4 +") {
                    // jump table: jmp dword ptr [reg*4 + T]
                    if let Some(t) = TABLE86.captures(ops).and_then(|t| hexnum(&t[1])) {
                        work.extend((0..4096).map(|k| mem.u32_at(t as u64 + 4 * k)).take_while(|v| near(*v)));
                    }
                }
                break;
            }
            if let Some(t) = m.starts_with('j').then(|| target(ops)).flatten() {
                work.push(t);
                if m == "jmp" {
                    break;
                }
            }
            a += len;
        }
    }
    Ok(seen.into_values().collect())
}

/// The N of a direct callee's first `ret N` (after a jmp thunk).
pub struct CalleePop {
    mem: Mem,
    memo: HashMap<u64, i64>,
}

impl CalleePop {
    pub fn open(image: &str) -> R<CalleePop> {
        Ok(CalleePop { mem: Mem::open(image, 0)?, memo: HashMap::new() })
    }

    fn pop(&mut self, t: u64, hop: u32) -> i64 {
        if let Some(r) = self.memo.get(&t) {
            return *r;
        }
        let (mut r, mut a) = (0, t);
        while a < t + 0x4000 {
            let Some((Insn(_, mn, ops), len)) = self.mem.decode(a, false) else { break };
            if mn == "ret" {
                r = if ops.is_empty() { 0 } else { hexnum(&ops).unwrap_or(0) };
                break;
            }
            if let Some(next) = (mn == "jmp" && a == t && hop < 4).then(|| target(&ops)).flatten() {
                r = self.pop(next, hop + 1);
                break;
            }
            a += len;
        }
        self.memo.insert(t, r);
        r
    }
}

/// What the walk of the original found, besides the operands.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OrigInfo {
    pub reached: usize,
    pub total: usize,
    pub conflicts: usize,
    /// x86: the `mov eax, N` + __chkstk frame; x64: the `sub rsp, F`
    pub frame: Option<i64>,
    /// x64: callee-saved bytes pushed, the frame registers, the deepest point
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pushed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fregs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<i64>,
    pub pairs: usize,
    pub ours: usize,
    pub orig: usize,
    pub shift: i64,
    pub pshift: i64,
    /// x64: per element the region its key lies in (1: a home / stack argument)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<IndexMap<ElemId, i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub absolute: Option<i64>,
}

/// (index into the instructions, the keys of its frame operands)
pub type Keys = Vec<(usize, Vec<i64>)>;

pub static FRAMEOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[(esp|ebp)(?:\s*\+\s*e[a-z]{2}(?:\s*\*\s*\d)?)?(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]").unwrap()
});

/// The signed displacement of a FRAMEOP / FRAMEOP64 match.
pub fn disp(m: &regex::Captures) -> i64 {
    let v = m.get(3).and_then(|x| hexnum(x.as_str())).unwrap_or(0);
    if m.get(2).is_some_and(|x| x.as_str() == "-") { -v } else { v }
}

static CHKSTK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^eax, (0x[0-9a-f]+|\d+)$").unwrap());
static COOKIE_LOAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^e[a-d]x, dword ptr \[0x[0-9a-f]+\]$").unwrap());
static COOKIE_XOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^e[a-d]x, e[bs]p$").unwrap());
static ESPDEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^esp\b").unwrap());

/// Addresses of the prologue's frame instructions (callee-saved pushes, sub esp / __chkstk, push ebp; mov ebp, esp,
/// an aligned frame's `and esp`, the /GS cookie): pushes there are not call arguments. The scheduler mixes other
/// instructions into the prologue (M&B 004362e0: `mov eax, [esp+0x18]` first, then `sub esp, 8; push ebx; mov ebx,
/// [esp+0x20]; push ebp; ..`): those are stepped over, so the scan ends only at a call, a jump, a pop or a push that
/// cannot be the prologue's (a register pushed twice, or `push ecx` after the frame or other code).
fn prologue(ins: &[Insn], chkstk: bool) -> HashSet<u64> {
    let (mut out, mut saved) = (HashSet::new(), HashSet::new());
    let (mut other, mut alloc) = (false, false);
    for (k, Insn(a, mn, ops)) in ins.iter().take(32).enumerate() {
        let (mn, ops) = (mn.as_str(), ops.as_str());
        if (k == 0 && chkstk) || (k == 1 && chkstk && mn == "call") {
            out.insert(*a);
            alloc = true;
            continue;
        }
        if mn == "push" {
            if matches!(ops, "ebx" | "ebp" | "esi" | "edi") && saved.insert(ops) {
                out.insert(*a);
                continue;
            }
            if ops == "ecx" && !(other || alloc || !saved.is_empty()) {
                out.insert(*a); // `push ecx` for a 4-byte frame: first, before anything else
                alloc = true;
                continue;
            }
            break;
        }
        if ((mn == "sub" || mn == "and") && ops.starts_with("esp,")) || (mn == "mov" && ops == "ebp, esp") {
            out.insert(*a);
            alloc = alloc || mn == "sub";
            continue;
        }
        // the /GS cookie load (`mov eax, [cookie]`, `xor eax, ebp|esp`) sits inside an aligned frame's prologue
        if (mn == "mov" && COOKIE_LOAD.is_match(ops)) || (mn == "xor" && COOKIE_XOR.is_match(ops)) {
            out.insert(*a);
            continue;
        }
        if matches!(mn, "call" | "pop" | "ret" | "leave" | "enter") || mn.starts_with('j') || mn.starts_with("push")
            || mn.starts_with("pop") || ESPDEST.is_match(ops) || (mn == "lea" && ops.starts_with("esp"))
        {
            break;
        }
        other = true; // an instruction the scheduler moved in: stepped over
    }
    out
}

fn most_common<T: std::hash::Hash + Eq + Clone>(it: impl Iterator<Item = T>) -> Option<T> {
    it.collect::<Counts<T>>().ranked().into_iter().next().map(|x| x.0)
}

/// x86: every frame operand's key, its address relative to the return-address slot at entry (0 = the return address,
/// +4 the first stack argument; esp operands: displacement minus push depth; ebp operands: displacement plus where
/// ebp points). Depth: push / pop / sub / add esp, calls (callee pops when no `add esp` follows: the pushes since the
/// previous call), `mov eax, N` + call at the start (__chkstk).
fn walk86(ins: &[Insn], callee_pop: Option<&mut CalleePop>) -> (Keys, OrigInfo) {
    let mut info = OrigInfo { total: ins.len(), ..Default::default() };
    let Some(first) = ins.first() else { return (vec![], info) };
    let by: HashMap<u64, usize> = ins.iter().enumerate().map(|(k, i)| (i.0, k)).collect();
    let next: HashMap<u64, u64> = ins.windows(2).map(|w| (w[0].0, w[1].0)).collect();
    info.frame = (first.1 == "mov").then(|| CHKSTK.captures(&first.2).and_then(|m| hexnum(&m[1]))).flatten();
    let prologue = prologue(ins, info.frame.is_some());
    // call targets the caller cleans up after (an `add esp, N` within a few instructions of some call to them): cdecl
    let mut cdecl: HashSet<&str> = HashSet::new();
    for (k, Insn(_, mn, ops)) in ins.iter().enumerate() {
        if mn != "call" {
            continue;
        }
        for Insn(_, m2, o2) in ins.iter().skip(k + 1).take(63) {
            if m2 == "add" && o2.starts_with("esp,") {
                cdecl.insert(ops);
                break;
            }
            if matches!(m2.as_str(), "call" | "ret" | "push") || m2.starts_with('j') {
                break;
            }
        }
    }
    let mut callee_pop = callee_pop;
    // address -> (bytes below the return-address slot, ebp's depth)
    let mut depth: IndexMap<u64, (i64, Option<i64>)> = IndexMap::new();
    let mut work: Vec<(u64, i64, i64, Option<i64>)> = vec![(first.0, 0, 0, None)];
    let mut seeded = false;
    while !work.is_empty() || !seeded {
        if work.is_empty() {
            // code the descent did not reach (switch cases through jump tables): walk it at the body depth
            seeded = true;
            let Some(body) = most_common(depth.values().map(|x| x.0)) else { break };
            let eb = most_common(depth.values().filter_map(|x| x.1));
            work = ins.iter().rev().filter(|i| !depth.contains_key(&i.0)).map(|i| (i.0, body, 0, eb)).collect();
            if work.is_empty() {
                break;
            }
        }
        let Some((mut a, mut d, mut since, mut ebp)) = work.pop() else { break };
        if seeded && depth.contains_key(&a) {
            continue;
        }
        while let Some(&k) = by.get(&a) {
            if let Some(x) = depth.get(&a) {
                info.conflicts += usize::from(x.0 != d);
                break;
            }
            depth.insert(a, (d, ebp));
            let Insn(_, mn, ops) = &ins[k];
            let (mn, ops) = (mn.as_str(), ops.as_str());
            if mn == "push" {
                d += 4;
                if !prologue.contains(&a) {
                    since += 4;
                }
            } else if mn == "pop" {
                d -= 4;
            } else if (mn == "sub" || mn == "add") && ops.starts_with("esp, ") {
                if let Some(n) = hexnum(&ops[5..]) {
                    d += if mn == "sub" { n } else { -n };
                    if mn == "add" {
                        since = 0;
                    }
                }
            } else if mn == "mov" && ops == "ebp, esp" {
                ebp = Some(d);
            } else if mn == "lea" && ops.starts_with("ebp, [esp") {
                ebp = Some(d - FRAMEOP.captures(ops).map_or(0, |m| disp(&m)));
            } else if mn == "call" {
                let start = depth.get(&first.0).is_some_and(|x| x.0 == 0);
                match info.frame {
                    Some(frame) if a == ins[1.min(ins.len() - 1)].0 && start => d += frame,
                    _ => match (callee_pop.as_deref_mut(), target(ops)) {
                        (Some(c), Some(t)) => d -= c.pop(t, 0),
                        _ if !cdecl.contains(ops) => d -= since, // stdcall / thiscall / virtual: the callee pops
                        _ => {}
                    },
                }
                since = 0;
            }
            if mn == "ret" {
                break;
            }
            if let Some(t) = mn.starts_with('j').then(|| target(ops)).flatten() {
                work.push((t, d, since, ebp));
                if mn == "jmp" {
                    break;
                }
            } else if mn == "jmp" {
                break;
            }
            let Some(&n) = next.get(&a) else { break };
            a = n;
        }
    }
    info.reached = depth.len();
    let mut out = vec![];
    for (k, Insn(a, _, ops)) in ins.iter().enumerate() {
        let Some(&(d, ebp)) = depth.get(a) else { continue };
        let keys: Vec<i64> = FRAMEOP.captures_iter(ops).filter_map(|m| match (&m[1], ebp) {
            ("esp", _) => Some(disp(&m) - d),
            (_, Some(e)) => Some(disp(&m) - e),
            _ => None,
        }).collect();
        if !keys.is_empty() {
            out.push((k, keys));
        }
    }
    (out, info)
}

// ---------------------------------------------------------------------------------------- x64
// Win64 code: the frame is fixed after the prologue (callee-saved pushes, `sub rsp, F` or `mov eax, F; call __chkstk;
// sub rsp, rax`; callee-saved registers also saved into the home slots before it, or into the frame later,
// shrink-wrapped); no pushes or callee pops in the body. Frame registers: `mov rbp, rsp` / `lea rbp, [rsp+N]` (alloca,
// rbp frames), `and rbp, -cap` (dynamic alignment: rbp's distance to rsp is unknown, its operands get keys of their
// own), and any other register set from rsp the same way (r13 next to an aligned rbp). Keys as on x86; a dynamically
// aligned register's operands are keyed ALIGNED + displacement.

static FRAMEOP64: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[(r[a-z0-9]+)(?:\s*\+\s*r[a-z0-9]+(?:\s*\*\s*\d)?)?(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]").unwrap()
});
pub const ALIGNED: i64 = -(1 << 20);
const R64: &str = r"r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])";
static REG64FULL: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("^(?:{R64})$")).unwrap());
static EAXIMM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^eax, (0x[0-9a-f]+|\d+)$").unwrap());

/// Is `part` the 64-bit register `reg` or a part of it?
fn part_of(part: &str, reg: &str) -> bool {
    let Some(n) = reg.strip_prefix('r') else { return part == reg };
    if part == reg {
        return true;
    }
    match n {
        "ax" | "bx" | "cx" | "dx" => {
            let l = &n[..1];
            part == n || part == format!("e{n}") || part == format!("{l}l") || part == format!("{l}h")
        }
        "si" | "di" | "bp" | "sp" => part == n || part == format!("e{n}") || part == format!("{n}l"),
        _ => ["d", "w", "b"].iter().any(|x| part.strip_suffix(x) == Some(reg)),
    }
}

/// Does `mn ops` write the 64-bit register reg (or a part of it)? (Destination = the first operand.)
fn writes(mn: &str, ops: &str, reg: &str) -> bool {
    if mn == "pop" {
        return part_of(ops.trim(), reg);
    }
    if matches!(mn, "cmp" | "test" | "push" | "call" | "bt" | "ucomiss" | "ucomisd" | "comiss" | "comisd") || mn.starts_with('j') {
        return false;
    }
    let (dst, src) = ops.split_once(',').unwrap_or((ops, ""));
    part_of(dst.trim(), reg) || (matches!(mn, "xchg" | "xadd") && ops.contains(',') && part_of(src.trim(), reg))
}

/// Frame registers and their depth (None: dynamically aligned).
type FrameRegs = BTreeMap<String, Option<i64>>;

pub struct Walk64 {
    pub keys: Keys,
    pub info: OrigInfo,
    /// instruction index -> (depth, frame registers)
    pub states: HashMap<usize, (i64, FrameRegs)>,
}

pub fn walk64(ins: &[Insn]) -> Walk64 {
    let mut info = OrigInfo { total: ins.len(), ..Default::default() };
    let Some(first) = ins.first() else {
        info.fregs = Some(vec![]);
        info.body = Some(0);
        return Walk64 { keys: vec![], info, states: HashMap::new() };
    };
    let by: HashMap<u64, usize> = ins.iter().enumerate().map(|(k, i)| (i.0, k)).collect();
    let next: HashMap<u64, u64> = ins.windows(2).map(|w| (w[0].0, w[1].0)).collect();
    let mut depth: IndexMap<u64, (i64, FrameRegs)> = IndexMap::new();
    let mut work: Vec<(u64, i64, FrameRegs)> = vec![(first.0, 0, FrameRegs::new())];
    let (mut pushed, mut frame) = (None::<i64>, None::<i64>);
    let mut fregs: BTreeSet<String> = BTreeSet::new();
    let mut seeded = false;
    while !work.is_empty() || !seeded {
        if work.is_empty() {
            // code the descent did not reach (jump tables: `jmp rcx`): walked at the body's state
            seeded = true;
            let Some(st) = most_common(depth.values().cloned()) else { break };
            work = ins.iter().rev().filter(|i| !depth.contains_key(&i.0)).map(|i| (i.0, st.0, st.1.clone())).collect();
            if work.is_empty() {
                break;
            }
        }
        let Some((mut a, mut d, mut fp)) = work.pop() else { break };
        if seeded && depth.contains_key(&a) {
            continue;
        }
        let mut eax = None;
        while let Some(&k) = by.get(&a) {
            if let Some(x) = depth.get(&a) {
                info.conflicts += usize::from(x.0 != d);
                break;
            }
            depth.insert(a, (d, fp.clone()));
            let Insn(_, mn, ops) = &ins[k];
            let (mn, ops) = (mn.as_str(), ops.as_str());
            let o: Vec<&str> = ops.split(',').map(str::trim).collect();
            let two = o.len() == 2;
            if mn == "push" {
                d += 8;
                if frame.is_none() {
                    pushed = Some(pushed.unwrap_or(0) + 8);
                }
            } else if mn == "pop" {
                d -= 8;
            } else if (mn == "sub" || mn == "add") && two && o[0] == "rsp" {
                // mov eax, F; call __chkstk; sub rsp, rax
                let n = if o[1] == "rax" && eax.is_some() { eax } else { hexnum(o[1]) };
                if let Some(n) = n {
                    d += if mn == "sub" { n } else { -n };
                    if mn == "sub" && frame.is_none() {
                        frame = Some(n);
                        pushed = Some(pushed.unwrap_or(0));
                    }
                }
            } else if (mn == "mov" || mn == "lea") && two && o[0] == "rsp" {
                // epilogue: rsp from a frame register
                let m = (mn == "lea").then(|| FRAMEOP64.captures(o[1])).flatten().filter(|m| m[0] == *o[1]);
                let (src, dv) = m.as_ref().map_or((o[1].to_string(), 0), |m| (m[1].to_string(), disp(m)));
                if let Some(Some(x)) = fp.get(&src) {
                    d = x - dv;
                }
            }
            if mn == "mov" && EAXIMM.is_match(ops) {
                eax = hexnum(o[1]);
            }
            // frame registers
            let held: Vec<String> = fp.keys().cloned().collect();
            for r in held {
                if mn == "and" && o[0] == r {
                    fp.insert(r, None); // dynamically aligned
                } else if writes(mn, ops, &r)
                    && !(matches!(mn, "mov" | "lea") && o[0] == r && o.get(1).is_some_and(|s| s.starts_with("rsp") || s.starts_with("[rsp")))
                {
                    fp.remove(&r);
                }
            }
            if two && REG64FULL.is_match(o[0]) && o[0] != "rsp" {
                if mn == "mov" && o[1] == "rsp" {
                    fp.insert(o[0].to_string(), Some(d));
                    fregs.insert(o[0].to_string());
                } else if mn == "lea" && o[1].starts_with("[rsp") {
                    if let Some(m) = FRAMEOP64.captures(o[1]).filter(|m| m[0] == *o[1]) {
                        if !o[1].contains('*') && o[1].matches('+').count() + o[1].matches('-').count() <= 1 {
                            fp.insert(o[0].to_string(), Some(d - disp(&m)));
                            if o[0] == "rbp" || o[0] == "r13" {
                                fregs.insert(o[0].to_string());
                            }
                        }
                    }
                }
            }
            if mn == "ret" {
                break;
            }
            let direct = ops.starts_with("0x") && ops[2..].bytes().all(|c| c.is_ascii_hexdigit());
            if let Some(t) = (mn.starts_with('j') && direct).then(|| target(ops)).flatten() {
                work.push((t, d, fp.clone()));
                if mn == "jmp" {
                    break;
                }
            } else if mn == "jmp" {
                break;
            }
            let Some(&n) = next.get(&a) else { break };
            a = n;
        }
    }
    let mut keys = vec![];
    for (k, Insn(a, mn, ops)) in ins.iter().enumerate() {
        let Some((d, fp)) = depth.get(a) else { continue };
        if mn == "nop" || mn.starts_with("prefetch") {
            continue;
        }
        let ks: Vec<i64> = FRAMEOP64.captures_iter(ops).filter_map(|m| {
            let (r, v) = (&m[1], disp(&m));
            if r == "rsp" {
                return Some(v - d);
            }
            fp.get(r).map(|x| x.map_or(ALIGNED + v, |x| v - x))
        }).collect();
        if !ks.is_empty() {
            keys.push((k, ks));
        }
    }
    // the body depth: the deepest point (x64 has no pushes after the prologue; shrink-wrapped paths are shallower)
    info.body = Some(depth.values().map(|x| x.0).max().unwrap_or(0));
    info.reached = depth.len();
    info.frame = frame;
    info.pushed = pushed;
    info.fregs = Some(fregs.into_iter().collect());
    let states = ins.iter().enumerate().filter_map(|(k, i)| depth.get(&i.0).map(|s| (k, s.clone()))).collect();
    Walk64 { keys, info, states }
}

/// The frame operands' keys and the walk's summary.
pub fn orig_slots(ins: &[Insn], callee_pop: Option<&mut CalleePop>, x64: bool) -> (Keys, OrigInfo) {
    if x64 {
        let w = walk64(ins);
        (w.keys, w.info)
    } else {
        walk86(ins, callee_pop)
    }
}

static SIZEWORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(xmmword|ymmword|mmword|tbyte|dword|qword|word|byte|short)\s+ptr\b|\bshort\b|\boffset\b").unwrap()
});
static BRACKETED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^,]*\[[^\]]*\][^,]*").unwrap());
static REG64ANY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^(?:(?:{R64}|r(?:[89]|1[0-5])[dwb]|e?[abcd]x|[abcd][lh]|e?[sd]i|[sd]il|e?[sb]p|[sb]pl|[xy]mm\d+|st\(\d\)))$"
    ))
    .unwrap()
});

/// regmap's shape with the x64 registers (its register set is the 32-bit one: r12 would be an immediate).
fn shape64(mn: &str, ops: &str) -> String {
    let ops = SIZEWORDS.replace_all(&ops.to_lowercase(), "").into_owned();
    let ops = BRACKETED.replace_all(&ops, "M").into_owned();
    let parts: Vec<&str> = ops.split(',').map(|o| {
        let o = o.trim();
        if o == "M" { "M" } else if REG64ANY.is_match(o) { "R" } else if o.is_empty() { "" } else { "I" }
    }).collect();
    format!("{} {}", mn.to_lowercase(), parts.join(","))
}

/// Aligned instructions with the same mnemonic and operand shape.
pub fn align_ins(ours: &[Asm], orig: &[Asm], x64: bool) -> Vec<(usize, usize)> {
    if !x64 {
        return regmap::align(ours, orig);
    }
    let a: Vec<String> = ours.iter().map(|x| shape64(&x.0, &x.1)).collect();
    let b: Vec<String> = orig.iter().map(|x| shape64(&x.0, &x.1)).collect();
    let mut ids: HashMap<&str, u32> = HashMap::new();
    let (mut ia, mut ib) = (vec![], vec![]);
    for (v, out) in [(&a, &mut ia), (&b, &mut ib)] {
        for x in v {
            let n = ids.len() as u32;
            out.push(*ids.entry(x.as_str()).or_insert(n));
        }
    }
    let mut pairs = vec![];
    for (t, i1, i2, j1, j2) in metrics::opcodes(&ia, &ib) {
        match t {
            metrics::Tag::Equal => pairs.extend((i1..i2).zip(j1..j2)),
            metrics::Tag::Replace if i2 - i1 == j2 - j1 => pairs.extend((i1..i2).zip(j1..j2).filter(|(i, j)| a[*i] == b[*j])),
            _ => {}
        }
    }
    pairs
}

static LSTOP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)([_$A-Za-z0-9?@]+)\[(rsp|rbp|r1[0-5]|esp|ebp)\b([^\]]*)\]").unwrap());
static SCALE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\w+\s*\*\s*\d+").unwrap());
static TERM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[+-]\s*(?:0x[0-9a-fA-F]+|\d+)\b(\s*\*)?").unwrap());

/// {(our instruction, operand number): byte offset into its element}. The listing writes an operand as `name$[REG+X]`
/// = REG + name$ + X, name$ relative to the region's frame register (FUNC+0x74 locals, +0x78 homes: rsp, or rbp in an
/// alloca / dynamically aligned frame); when that register is rsp but the code addresses through another (inflate:
/// `push ..; mov rbp, rsp; sub rsp, 128`, then `hbuf$[rbp-128]`), X also holds rsp - REG, read off our own walk. The
/// rest of X is the field: `this$[rbp-127]` votes for the struct's base, `format$[rsp+8]` (va_start) for the home.
fn our_fields(s: &Snapshot, lst: &neartriage::listing::Listing, ours: &[Asm]) -> HashMap<(usize, usize), i64> {
    let mut out = HashMap::new();
    let (Some(_), Some(addrs)) = (&lst.decoded, &lst.addrs) else { return out };
    if addrs.is_empty() {
        return out;
    }
    let mine: Vec<Insn> = addrs.iter().zip(lst.cs_text()).map(|(a, (mn, ops))| Insn(*a as u64, mn, ops)).collect();
    let w = walk64(&mine);
    let okeys: HashMap<usize, Vec<i64>> = w.keys.into_iter().collect();
    let fr = s.f.frame.as_ref();
    for (i, x) in ours.iter().enumerate() {
        let ms: Vec<regex::Captures> = LSTOP.captures_iter(&x.1).collect();
        let ks = okeys.get(&i).map_or(&[][..], |k| k);
        let Some((d, fp)) = w.states.get(&i) else { continue };
        if ms.is_empty() || ms.len() != ks.len() {
            continue;
        }
        for (q, (m, &k)) in ms.iter().zip(ks).enumerate() {
            let reg = m[2].to_lowercase();
            let rest = SCALE.replace_all(&m[3], "").into_owned();
            let total: i64 = TERM.captures_iter(&rest).filter(|t| t.get(1).is_none()).map(|t| {
                let v = t[0].replace(' ', "");
                let n = hexnum(&v[1..]).unwrap_or(0);
                if v.starts_with('-') { -n } else { n }
            }).sum();
            let mut base = 0;
            let by_rsp = fr.and_then(|f| if k > 0 { f.prsp } else { f.lrsp }).unwrap_or(true);
            if reg != "rsp" && by_rsp {
                if let Some(Some(x)) = fp.get(&reg) {
                    base = x - d;
                }
            }
            out.insert((i, q), total - base);
        }
    }
    out
}

/// The original's offset of one element: (offset in our packer's coordinates, votes for it, all votes).
pub type OrigMap = IndexMap<ElemId, (i64, usize, usize)>;

fn region(k: i64) -> i64 {
    if k < ALIGNED / 2 { 2 } else { i64::from(k > 0) }
}

/// Align our listing (`text`, at `asm`) with the original and give each element the original's offset.
pub fn orig_map(s: &Snapshot, asm: &str, ins: &[Insn], callee_pop: Option<&mut CalleePop>, x64: bool)
                -> R<(OrigMap, OrigInfo)> {
    let orig: Vec<Asm> = ins.iter().map(|i| Asm(i.1.clone(), i.2.clone())).collect();
    let text = listing::read_text(asm)?;
    let (ours, pairs, field) = if x64 {
        // the listing's text carries the slot names; the decoding of its bytes (the original's form) gives the shapes
        let l = listing::instrs(asm, &s.func, true)?;
        let ours: Vec<Asm> = l.rows.iter().map(|r| {
            let (mn, ops) = neartriage::listing::canon_listing(&r.0, &r.1);
            Asm(mn, ops).norm()
        }).collect();
        let shaped: Vec<Asm> = if l.decoded.is_some() {
            l.cs_text().into_iter().map(|(a, b)| Asm(a, b)).collect()
        } else {
            ours.clone()
        };
        let pairs = align_ins(&shaped, &orig, true);
        let field = our_fields(s, &l, &ours);
        (ours, pairs, field)
    } else {
        // in capstone's operand order, as orig (test, xchg)
        let ours: Vec<Asm> = listing::listing_offsets(&text, &s.func)?.values().map(|t| {
            let mn = t.split_whitespace().next().unwrap_or("");
            let ops = t.split_once(' ').map_or("", |x| x.1.trim_start());
            let (mn, ops) = neartriage::listing::canon_listing(mn, ops);
            Asm(mn, ops).norm()
        }).collect();
        let pairs = regmap::align(&ours, &orig);
        (ours, pairs, HashMap::new())
    };
    let (keys, mut info) = orig_slots(ins, callee_pop, x64);
    let okeys: HashMap<usize, Vec<i64>> = keys.into_iter().collect();
    // lower case: `ours` went through norm, which lower-cases operands
    let by_name: HashMap<String, ElemId> = s.listing.iter().map(|(i, l)| (l.lname.to_lowercase(), *i)).collect();
    let mut votes: IndexMap<ElemId, Counts<i64>> = IndexMap::new();
    let (mut below, mut above) = (Counts::<i64>::default(), Counts::<i64>::default()); // by "above the return address"
    for &(i, j) in &pairs {
        let ns: Vec<String> = OPSYM.captures_iter(&ours[i].1).map(|m| m[1].to_string()).collect();
        let ks = okeys.get(&j).map_or(&[][..], |k| k);
        if ns.is_empty() || ns.len() != ks.len() {
            continue;
        }
        for (q, (n, &key)) in ns.iter().zip(ks).enumerate() {
            let Some(&e) = by_name.get(n) else { continue };
            let key = key - field.get(&(i, q)).copied().unwrap_or(0); // x64: the field our operand touches
            votes.entry(e).or_default().add(key);
            if let Some(loff) = s.listing[&e].loff {
                if key > 0 { &mut above } else { &mut below }.add(key - loff);
            }
        }
    }
    let top = |v: &Counts<i64>| v.ranked()[0];
    // the listing gives locals relative to the return-address slot in an ESP frame and params relative to 4 below it
    // (ebp-style), so the two regions get their own shift. The locals' shift: the one that puts the most elements at
    // our offset (then the most votes): counting votes alone lets a few scalars with many uses outvote every array
    let fit = |c: i64| {
        votes.iter().filter(|(e, v)| {
            let key = top(v).0;
            key <= 0 && s.listing[*e].loff.is_some_and(|l| key - c == l)
        }).count()
    };
    let mut cl = None::<((usize, usize), i64)>;
    for (&c, &n) in &below.0 {
        let k = (fit(c), n);
        if cl.is_none_or(|x| k > x.0) {
            cl = Some((k, c));
        }
    }
    let cl = cl.map_or(0, |x| x.1);
    let cp = above.ranked().first().map_or(if s.f.is_ebp() { cl } else { cl - 4 }, |x| x.0);
    let mut out = OrigMap::new();
    info.pairs = pairs.len();
    info.ours = ours.len();
    info.orig = orig.len();
    info.shift = cl;
    info.pshift = cp;
    let fr = s.f.frame.as_ref().filter(|_| s.f.rules().argarea);
    if let (Some(fr), Some(body)) = (fr, info.body) {
        // x64: absolute, no fitted shift. A key is relative to the return-address slot, so a home's key is its packer
        // offset (8 + 8i) whatever the original's frame size; a local sits at body rsp + A + packed, so packed = key +
        // the original's body depth - A, with A (the outgoing-argument area) taken as ours; a dynamically aligned
        // frame register's operands: packed = displacement - the locals' delta
        let dl = frame_deltas(fr).0;
        let mut regions = IndexMap::new();
        for (&e, v) in &votes {
            let (key, n) = top(v);
            let r = region(key);
            regions.insert(e, r);
            let off = match r {
                1 => key,
                2 => key - ALIGNED - dl,
                _ => key + body - fr.a,
            };
            out.insert(e, (off, n, v.total()));
        }
        info.region = Some(regions);
        // the shift the x86 fit would take, in the listing's coordinates: -(body depth) when the frames agree
        // (no local seen: the shift is a 0 fallback, not a fit)
        info.absolute = (fr.dyn_.unwrap_or(0) == 0 && !below.0.is_empty()).then(|| -(body - fr.a + dl));
        return Ok((out, info));
    }
    // x86: the listing's offsets are the packer's (ESP frames relative to the return-address slot)
    for (&e, v) in &votes {
        let (key, n) = top(v);
        out.insert(e, (key - if key > 0 { cp } else { cl }, n, v.total()));
    }
    Ok((out, info))
}
