//! `c2trace.py merges`: every tail and head merge the late flow optimiser tried, and why each stopped
//! (docs/c2/il_fg.md 7.5). The hooks of each build, the events of a trace log as a tree, the verdicts, the report.

use crate::events::{by_thread, Line as LogLine, LogError, Phase, Word};
use crate::il::{Arch, Instr, Line, Name, Operand, Part, Reg, Stream, TupleId, VecWidth};
use c2core::Build;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

// ------------------------------------------------------------------------------------------------ hooks

/// The hooks of a merges trace, in the order they are given to the tracer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Hook {
    /// FgDoLateFlowOpts(FUNC, mode): a run starts.
    Late,
    /// FgDoLateFlowOptsOnce: an iteration starts (with the IL).
    Once,
    /// FgTryCommonTailMerge(label).
    TryTail,
    /// FgDoCommonTailMerge(J1, J2).
    DoTail,
    /// Inside it, where the backward walk ended.
    Walk,
    /// Inside it, the size rule.
    Size,
    /// FgMdInstrsMatch(a, b): one compare.
    Match,
    /// FgTryTailMerge(jmp).
    FTail,
    /// FgCrossJumpRemove(jmp).
    Cross,
    /// FgTryCommonHeadMerge(label).
    TryHead,
    /// FgDoCommonHeadMerge(a, b).
    DoHead,
    /// FgTryHeadMerge(jcc).
    JccHead,
    /// Encode: the final IL, with encoded lengths.
    Final,
}

pub const HOOKS: [Hook; 13] = [Hook::Late, Hook::Once, Hook::TryTail, Hook::DoTail, Hook::Walk, Hook::Size, Hook::Match, Hook::FTail,
                               Hook::Cross, Hook::TryHead, Hook::DoHead, Hook::JccHead, Hook::Final];

/// One build's hook texts, `Late` .. `JccHead` (`Once` and `Final` get the build's IL spec behind them).
pub struct Site {
    pub build: &'static str,
    /// The mode dop2_FinalFlowOpts passes FgDoLateFlowOpts: the run reported without --all.
    pub final_mode: u32,
    pub hooks: [&'static str; 12],
}

/// The builds `merges` is ported to. walk = matches, J1-side and J2-side tuple, whole-block point of J1 and J2; size =
/// the size rule's total and _Speed (the limit is 20 with it, else 2).
pub const SITES: [Site; 7] = [
    Site { build: "14.00", final_mode: 2, hooks: [
        "@FgDoLateFlowOpts@8=eax,ecx>0>4$", "@FgDoLateFlowOptsOnce@20", "@FgTryCommonTailMerge@8=s1/xeax",
        "@FgDoCommonTailMerge@20=ecx,edx,s1/xeax", "10b30a1f=s9,edi,esi,s12,s13", "10b30b6a=ebp,ebx",
        "@FgMdInstrsMatch@8=eax,ebx,eax>0x28>0x18>4$,ebx>0x28>0x18>4$/xeax", "@FgTryTailMerge@16=s1/xeax",
        "@FgCrossJumpRemove@4=s1/xeax", "@FgTryCommonHeadMerge@4=edx/xeax", "@FgDoCommonHeadMerge@8=s1,s2/xeax",
        "@FgTryHeadMerge@16=s1/xeax"] },
    // 13.10: read in the BBT-scattered code (il_fg.md 7.5); 3052 found by the unique masked byte context of 3077
    Site { build: "13.10.3077", final_mode: 2, hooks: x13("107b8aac=s6,esi,ebx,s9,s10", "1079f7c5=ebp,edi") },
    Site { build: "13.10.3052", final_mode: 2, hooks: x13("107ac90f=s6,esi,ebx,s9,s10", "107afab8=ebp,edi") },
    // VC7.0 (port-1300-9466.md): the same entries; FgDoCommonTailMerge has a /GS frame, so the walk's stack words are
    // one higher. Its FG_MERGE_ENUM has one value fewer, so the final run's mode is 1 (10756efc `mov eax, 1`)
    Site { build: "13.00.9466", final_mode: 1, hooks: x13("10779e02=s7,esi,ebx,s10,s11", "10779f2a=ebp,edi") },
    // PDB names, ebp frames: FgDoCommonTailMerge(ecx = A, edx = B, [pass, &out]); the walk keeps B in esi
    Site { build: "15.00.30729.1", final_mode: 2, hooks: [
        "?FgDoLateFlowOpts@@YIXPAUtagFUNC@@W4FG_MERGE_ENUM@@@Z=eax,ecx>0>4$",
        "?FgDoLateFlowOptsOnce@@YIHPAUtagFUNC@@W4FG_MERGE_ENUM@@PAUtagFGDAGGRAPH@@2PAH@Z",
        "?FgTryCommonTailMerge@@YIHPAUtagFUNC@@PAUtagTUPLE@@@Z=s1/xeax",
        "?FgDoCommonTailMerge@@YIHPAUtagFUNC@@PAUtagTUPLE@@1KPAH@Z=edx,ecx,s1/xeax",
        "5107d4bd=ebp>-0x5c,esi,ebx,ebp>-0x74,ebp>-0x6c", "5107d609=ecx,edi",
        "?FgMdInstrsMatch@@YIEPAUtagTUPLE@@0@Z=eax,ebx,eax>0x28>0x18>4$,ebx>0x28>0x18>4$/xeax",
        "?FgTryTailMerge@@YIHPAUtagTUPLE@@PAUtagFGDAGGRAPH@@1PAH@Z=s1/xeax",
        "?FgCrossJumpRemove@@YIPAUtagTUPLE@@PAU1@@Z=s1/xeax", "?FgTryCommonHeadMerge@@YIHPAUtagTUPLE@@@Z=edx/xeax",
        "?FgDoCommonHeadMerge@@YIHPAUtagTUPLE@@0@Z=s1,s2/xeax",
        "?FgTryHeadMerge@@YIHPAUtagTUPLE@@PAUtagFGDAGGRAPH@@1PAH@Z=s1/xeax"] },
    // PDB names; plain fastcall. FgDoCommonTailMerge(ecx = FUNC, edx = B (J1, its copy is removed), [esp+4] = A (J2),
    // [pass, &out]). The walk (B in esi, A in edi) ends at 100b4fb0 whatever stopped it: [ebp-8] matches, [ebp-0x30] /
    // [ebp-0x34] the whole-block points; the size rule at 100b5140: ebx = total + the larger credit, _Speed = TLS+0xdd08.
    // At the exit *out (a3) is 1 when the roles swapped (J1's walk reached J2's label: J2's copy is the one removed)
    Site { build: "17.00.61030-x64", final_mode: 2, hooks: [
        "?FgDoLateFlowOpts@@YIXPAUtagFUNC@@W4FG_MERGE_ENUM@@@Z=edx,ecx>0>4$",
        "?FgDoLateFlowOptsOnce@@YIHPAUtagFUNC@@W4FG_MERGE_ENUM@@PAUtagFGDAGGRAPH@@2PAH@Z",
        "?FgTryCommonTailMerge@@YIHPAUtagFUNC@@PAVTuple@@@Z=edx/xeax",
        "?FgDoCommonTailMerge@@YIHPAUtagFUNC@@PAVTuple@@1KPAH@Z=edx,s1,s2/xeax,a3>0",
        "100b4fb0=ebp>-8,esi,edi,ebp>-0x30,ebp>-0x34", "100b5140=ebx,esi>0xdd08",
        "?FgMdInstrsMatch@@YIEPAVTuple@@0@Z=ecx,edx,ecx>0x30>0x24>4$,edx>0x30>0x24>4$/xeax",
        "?FgTryTailMerge@@YIHPAVTuple@@PAUtagFGDAGGRAPH@@1PAH@Z=ecx/xeax",
        "?FgCrossJumpRemove@@YIPAVTuple@@PAV1@@Z=ecx/xeax", "?FgTryCommonHeadMerge@@YIHPAUtagFUNC@@PAVTuple@@@Z=edx/xeax",
        "?FgDoCommonHeadMerge@@YIHPAUtagFUNC@@PAVTuple@@1@Z=edx,s1/xeax",
        "?FgTryHeadMerge@@YIHPAVTuple@@PAUtagFGDAGGRAPH@@1PAH@Z=ecx/xeax"] },
    // 17.00's signatures, tuples shifted by -4. FgDoCommonTailMerge 101c1798: the walk ends at 101c1948 ([ebp-8]
    // matches, [ebp-0x34] / [ebp-0x38] whole-block points); size rule 101c1b9d (edx total + credit, eax _Speed)
    Site { build: "19.38.33145-x64", final_mode: 2, hooks: [
        "@FgDoLateFlowOpts@8=edx,ecx>0>0xc$", "@FgDoLateFlowOptsOnce@20", "@FgTryCommonTailMerge@8=edx/xeax",
        "@FgDoCommonTailMerge@20=edx,s1,s2/xeax,a3>0", "101c1948=ebp>-8,esi,edi,ebp>-0x34,ebp>-0x38", "101c1b9d=edx,eax",
        "@FgMdInstrsMatch@8=ecx,edx,ecx>0x2c>0x20>0xc$,edx>0x2c>0x20>0xc$/xeax", "@FgTryTailMerge@16=ecx/xeax",
        "@FgCrossJumpRemove@4=ecx/xeax", "@FgTryCommonHeadMerge@4=edx/xeax", "@FgDoCommonHeadMerge@8=edx,s1/xeax",
        "@FgTryHeadMerge@16=ecx/xeax"] },
];

/// The 13.x builds' hooks: all but the two probes are the same functions.
const fn x13(walk: &'static str, size: &'static str) -> [&'static str; 12] {
    ["@FgDoLateFlowOpts@8=eax,ecx>0>4$", "@FgDoLateFlowOptsOnce@8", "@FgTryCommonTailMerge@4=s1/xeax",
     "@FgDoCommonTailMerge@16=s1,s2,s3/xeax", walk, size,
     "@FgMdInstrsMatch@8=eax,s1,eax>0x28>0x18>4$,s1>0x28>0x18>4$/xeax", "@FgTryTailMerge@4=s1/xeax",
     "@FgCrossJumpRemove@4=s1/xeax", "@FgTryCommonHeadMerge@4=edx/xeax", "@FgDoCommonHeadMerge@8=s1,s2/xeax",
     "@FgTryHeadMerge@4=s1/xeax"]
}

pub fn site(b: &Build) -> Result<&'static Site, String> {
    SITES.iter().find(|s| s.build == b.name).ok_or_else(|| format!(
        "merges: c2 build {} is not ported (FgDoCommonTailMerge mid-function walk/size probes are only ported to {}; use \
`c2trace.py il --at @FgDoLateFlowOpts@8,@Encode@4` for pass-level IL)", b.name, SITES.iter().map(|s| s.build).collect::<Vec<_>>().join(", ")))
}

/// The hook texts of a merges trace, one per `HOOKS`.
pub fn hook_texts(b: &Build) -> Result<Vec<String>, String> {
    let s = site(b)?;
    let spec = crate::ilcmd::IlHooks::of(b)?.spec;
    let mut out: Vec<String> = s.hooks.iter().map(|h| h.to_string()).collect();
    out[1] += &spec;
    // x86: the event scratch reads at Encode (the plain dump)
    let scratch = b.get("hooks").and_then(|h| h.get("scratch")).and_then(|h| h.get(3)).and_then(|h| h.as_str());
    out.push(match scratch {
        _ if b.get("arch").and_then(|a| a.as_str()) == Some("x64") => format!("@Encode@4{}", spec),
        Some(h) => h.to_string(),
        None if b.table.is_none() => "@Encode@4=g10d123ac>0>0>4$,g10d123ac>0>8>0>0x1c%".to_string(),
        None => return Err(format!("c2 {}: no 'scratch' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name)),
    });
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ events

/// Where the backward walk of a tail merge ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walk {
    pub matches: Option<u32>,
    /// J1's side is a whole block (it starts at a label or behind a branch).
    pub whole_block: bool,
}

/// The size rule: the matched bytes with the credit, against 20 (/O2) or 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub total: u32,
    pub speed: bool,
}

impl Size {
    pub fn limit(self) -> u32 {
        if self.speed { 20 } else { 2 }
    }
}

/// What a call of the late flow optimiser was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attempt {
    TryTail { label: TupleId },
    DoTail { j1: TupleId, j2: TupleId, walk: Option<Walk>, size: Option<Size>, swapped: bool },
    /// `names`: the instructions' first-source symbols (a call's target), None when there is none to read.
    Match { a: TupleId, b: TupleId, names: [Option<Name>; 2] },
    FallTail { jump: TupleId },
    CrossJump { jump: TupleId },
    TryHead { label: TupleId },
    DoHead { a: TupleId, b: TupleId },
    JccHead { jcc: TupleId },
}

/// One call, with the calls inside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub what: Attempt,
    /// What it returned (None: its exit was not seen).
    pub ret: Option<u32>,
    /// The iteration of FgDoLateFlowOptsOnce it is in, from 1.
    pub iteration: usize,
    pub sub: Vec<Event>,
}

impl Event {
    /// FgMdInstrsMatch returns a byte.
    fn matched(&self) -> bool {
        self.ret.is_some_and(|r| r & 0xff != 0)
    }
    fn done(&self) -> bool {
        self.ret.is_some_and(|r| r != 0)
    }
}

/// One run of FgDoLateFlowOpts over a function.
#[derive(Clone, Debug, Default)]
pub struct Run {
    pub func: String,
    pub mode: u32,
    /// The IL at the start of each iteration.
    pub dumps: Vec<Stream>,
    /// Offsets in the final code (Encode's dump).
    pub offsets: HashMap<TupleId, u32>,
    pub events: Vec<Event>,
    index: HashMap<TupleId, At>,
}

/// The last dump a tuple is in, and its place there.
#[derive(Clone, Copy, Debug)]
struct At {
    dump: usize,
    line: usize,
}

impl Run {
    fn line(&self, t: TupleId) -> Option<&Line> {
        self.index.get(&t).map(|a| &self.dumps[a.dump].0[a.line])
    }
    fn instr(&self, t: TupleId) -> Option<&Instr> {
        self.line(t).and_then(Line::as_instr)
    }
}

/// A call on the stack while the log is read.
struct Open {
    hook: Hook,
    depth: u32,
    event: Event,
}

/// Every run of FgDoLateFlowOpts in the log of a merges trace.
pub fn parse(log: &str, arch: Arch) -> Result<Vec<Run>, LogError> {
    /// Whose IL lines come next.
    enum Il {
        No,
        Iteration,
        Final(usize),
    }
    let mut runs: Vec<Run> = vec![];
    let mut stack: Vec<Open> = vec![];
    let mut il = Il::No;
    let mut finals: HashMap<usize, Stream> = HashMap::new();

    fn close(stack: &mut Vec<Open>, runs: &mut [Run]) {
        if let Some(o) = stack.pop() {
            match stack.last_mut() {
                Some(p) => p.event.sub.push(o.event),
                None => {
                    if let Some(r) = runs.last_mut() {
                        r.events.push(o.event);
                    }
                }
            }
        }
    }

    for (n, r) in by_thread(log)? {
        let bad = |why: &str| LogError { line: n, what: why.to_string() };
        let kind = |k: usize| HOOKS.get(k).copied().ok_or_else(|| bad(&format!(
            "this log was not traced with merges' hooks (event hook {} is not one of its {}): a c2force or other tool's \
c2trace.log cannot be read with --from. Trace the merges instead: `c2trace.py merges SRC --func F [--keep DIR] -- FLAGS`, with \
C2FORCE=FILE.c2force in the environment for the forced build", k, HOOKS.len())));
        match r {
            LogLine::Dump(l) => {
                let line = || Line::parse(l, arch).map_err(|e| bad(&e.to_string()));
                match il {
                    Il::No => {}
                    Il::Iteration => {
                        if let Some(d) = runs.last_mut().and_then(|r| r.dumps.last_mut()) {
                            d.0.push(line()?);
                        }
                    }
                    Il::Final(k) => finals.entry(k).or_default().0.push(line()?),
                }
            }
            LogLine::Event(e) if e.phase == Phase::Enter => {
                let hook = kind(e.hook)?;
                let v = e.values();
                il = Il::No;
                let word = |i: usize| v.word(i);
                let tuple = |i: usize| word(i).map(TupleId).ok_or_else(|| bad(&format!("value {} of {:?} is no tuple address", i + 1, hook)));
                let what = match hook {
                    Hook::Late => {
                        while !stack.is_empty() {
                            close(&mut stack, &mut runs);
                        }
                        runs.push(Run { func: v.name(1)?.to_string(), mode: word(0).ok_or_else(|| bad("FgDoLateFlowOpts without its mode"))?, ..Run::default() });
                        continue;
                    }
                    Hook::Final => {
                        let name = e.func();
                        if let Some(k) = runs.iter().rposition(|r| r.func == name) {
                            finals.insert(k, Stream::default());
                            il = Il::Final(k);
                        }
                        continue;
                    }
                    _ if runs.is_empty() => continue,
                    Hook::Once => {
                        if let Some(r) = runs.last_mut() {
                            r.dumps.push(Stream::default());
                        }
                        il = Il::Iteration;
                        continue;
                    }
                    Hook::Walk | Hook::Size => {
                        // a probe inside the innermost open FgDoCommonTailMerge
                        while stack.last().is_some_and(|o| o.depth >= e.depth) && stack.last().is_some_and(|o| o.hook != Hook::DoTail) {
                            close(&mut stack, &mut runs);
                        }
                        let open = stack.iter_mut().rev().find_map(|o| match &mut o.event.what {
                            Attempt::DoTail { walk, size, .. } => Some((walk, size)),
                            _ => None,
                        });
                        if let Some((walk, size)) = open {
                            if hook == Hook::Walk {
                                *walk = Some(Walk { matches: word(0), whole_block: word(3).is_some_and(|x| x != 0) });
                            } else {
                                *size = word(0).map(|total| Size { total, speed: word(1).is_some_and(|x| x != 0) });
                            }
                        }
                        continue;
                    }
                    Hook::TryTail => Attempt::TryTail { label: tuple(0)? },
                    Hook::DoTail => Attempt::DoTail { j1: tuple(0)?, j2: tuple(1)?, walk: None, size: None, swapped: false },
                    Hook::Match => {
                        let name = |i: usize| v.opt(i).and_then(Word::text).map(Name::new);
                        Attempt::Match { a: tuple(0)?, b: tuple(1)?, names: [name(2), name(3)] }
                    }
                    Hook::FTail => Attempt::FallTail { jump: tuple(0)? },
                    Hook::Cross => Attempt::CrossJump { jump: tuple(0)? },
                    Hook::TryHead => Attempt::TryHead { label: tuple(0)? },
                    Hook::DoHead => Attempt::DoHead { a: tuple(0)?, b: tuple(1)? },
                    Hook::JccHead => Attempt::JccHead { jcc: tuple(0)? },
                };
                while stack.last().is_some_and(|o| o.depth >= e.depth) {
                    close(&mut stack, &mut runs);
                }
                let iteration = runs.last().map_or(0, |r| r.dumps.len());
                stack.push(Open { hook, depth: e.depth, event: Event { what, ret: None, iteration, sub: vec![] } });
            }
            LogLine::Event(e) => {
                let hook = kind(e.hook)?;
                if runs.is_empty() {
                    continue;
                }
                while stack.last().is_some_and(|o| o.depth > e.depth) {
                    close(&mut stack, &mut runs);
                }
                if let Some(o) = stack.last_mut().filter(|o| o.depth == e.depth && o.hook == hook) {
                    let v = e.values();
                    o.event.ret = v.word(0);
                    if let Attempt::DoTail { swapped, .. } = &mut o.event.what {
                        *swapped = v.word(1) == Some(1);
                    }
                    close(&mut stack, &mut runs);
                }
            }
            LogLine::Thread(_) | LogLine::Base(_) | LogLine::Note(_) => {}
        }
    }
    while !stack.is_empty() {
        close(&mut stack, &mut runs);
    }
    for (k, r) in runs.iter_mut().enumerate() {
        if let Some(s) = finals.remove(&k) {
            r.offsets = s.offsets();
        }
        for (dump, s) in r.dumps.iter().enumerate() {
            for (line, l) in s.0.iter().enumerate() {
                let t = match l {
                    Line::Instr(i) => i.tuple,
                    Line::Label(l) => l.tuple,
                    _ => continue,
                };
                r.index.insert(t, At { dump, line });
            }
        }
    }
    Ok(runs)
}

// ------------------------------------------------------------------------------------------------ verdicts

/// Why two instructions do not match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mismatch {
    Instruction(String),
    CallTarget(String),
    Register(String),
    Operand(String),
    /// The dump shows no difference.
    SameText { stack_pointer: bool },
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Mismatch::Instruction(d) => write!(f, "instruction {}", d),
            Mismatch::CallTarget(d) => write!(f, "call target {}", d),
            Mismatch::Register(d) => write!(f, "register {}", d),
            Mismatch::Operand(d) => write!(f, "operand {}", d),
            Mismatch::SameText { stack_pointer: true } =>
                f.write_str("same text (uses esp / rsp: refused under _FCantMergeStackRef, or a field the dump does not show)"),
            Mismatch::SameText { stack_pointer: false } => f.write_str("same text (a field the dump does not show: type bits +0xa, +0x3e)"),
        }
    }
}

/// A register whose number the compare sees: a general one, or an SSE register.
fn compared(r: &Reg) -> bool {
    r.is_general() || matches!(r, Reg::Vec { view: None, width: VecWidth::Xmm, num: 0..=15, lane: None })
}

/// The general registers (not their 8 and 16-bit parts, but for r8 .. r15) an operand names, its address's included.
fn registers(o: &Operand) -> Vec<&Reg> {
    let own = o.reg().filter(|r| matches!(r, Reg::Gpr(_, Part::Dword | Part::Full64) | Reg::Numbered(..)));
    own.into_iter().chain(o.mem().into_iter().flat_map(|m| m.address().filter_map(|a| a.reg()))).collect()
}

/// An operand as the verdict names it: a register, or the text without type and value.
fn bare(o: &Operand) -> String {
    match o.reg() {
        Some(r) => r.to_string(),
        None => o.text(),
    }
}

/// Why FgMdInstrsMatch said no to `a` (J1's side) and `b` (J2's); `names`: the first-source symbols it compared.
pub fn mismatch(a: Option<&Instr>, b: Option<&Instr>, names: &[Option<Name>; 2]) -> Mismatch {
    let (Some(a), Some(b)) = (a, b) else { return Mismatch::Instruction("(not in the dump)".into()) };
    if a.op != b.op {
        return Mismatch::Instruction(format!("{} / {}", a.op, b.op));
    }
    let call = a.op.is_call();
    if call {
        if let [Some(x), Some(y)] = names {
            if x != y {
                return Mismatch::CallTarget(format!("{} / {}", x, y));
            }
        }
        if let (Some(x), Some(y)) = (a.callee(), b.callee()) {
            if x != y {
                return Mismatch::CallTarget(format!("{} / {}", x, y));
            }
        }
    }
    let side = |x: &[Operand], y: &[Operand]| -> Option<Mismatch> {
        let (p, q) = x.iter().zip(y).find(|(p, q)| p != q)?;
        let (rp, rq) = (p.reg(), q.reg());
        if let (Some(rp), Some(rq)) = (rp, rq) {
            if rp != rq && compared(rp) && compared(rq) {
                return Some(Mismatch::Register(format!("{} / {}", rp, rq)));
            }
        }
        if call && p.mem().is_none() && !(p.sym().is_some_and(|s| s.name().is_none()) && bare(p) == bare(q)) {
            return Some(Mismatch::CallTarget(format!("{} / {}", bare(p), bare(q))));
        }
        let (mp, mq) = (registers(p), registers(q));
        if mp != mq && !mp.is_empty() && !mq.is_empty() {
            return Some(Mismatch::Register(format!("{} / {}", p, q)));
        }
        Some(Mismatch::Operand(format!("{} / {}", p, q)))
    };
    if let Some(m) = side(&a.dsts, &b.dsts).or_else(|| side(&a.srcs, &b.srcs)) {
        return m;
    }
    let count = |i: &Instr| i.dsts.len() + i.srcs.len();
    if count(a) != count(b) {
        return Mismatch::Operand(format!("{} / {} operands", count(a), count(b)));
    }
    if a.notes != b.notes {
        let text = |i: &Instr| if i.notes.is_empty() { "-".to_string() } else { i.notes.to_string() };
        return Mismatch::Operand(format!("{} / {}", text(a), text(b)));
    }
    Mismatch::SameText { stack_pointer: a.dsts.iter().chain(&a.srcs).any(|o| registers(o).iter().any(|r| r.is_stack_pointer())) }
}

/// How the attempt to merge two jumps' tails ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Merged { swapped: bool },
    Differ(Mismatch),
    /// The walk came to a branch or return on J1's side: a whole block.
    WholeBlock,
    OtherJump,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Verdict::Merged { swapped: false } => f.write_str("merged"),
            Verdict::Merged { swapped: true } => f.write_str("merged (roles swapped: J2's copy removed)"),
            Verdict::Differ(m) => write!(f, "stop: {}", m),
            Verdict::WholeBlock => f.write_str("stop: branch/return on J1's side (whole block)"),
            Verdict::OtherJump => f.write_str("stop: other jump / start"),
        }
    }
}

/// One FgDoCommonTailMerge call, read.
#[derive(Clone, Debug)]
pub struct Pair {
    pub j1: TupleId,
    pub j2: TupleId,
    pub matched: u32,
    pub verdict: Verdict,
    pub size: Option<Size>,
    /// The compares, J1's side first.
    pub compared: Vec<(TupleId, TupleId)>,
}

pub fn pair(run: &Run, e: &Event) -> Option<Pair> {
    let Attempt::DoTail { j1, j2, walk, size, swapped } = &e.what else { return None };
    let cmps: Vec<(&Event, TupleId, TupleId, &[Option<Name>; 2])> = e.sub.iter().filter_map(|s| match &s.what {
        Attempt::Match { a, b, names } => Some((s, *a, *b, names)),
        _ => None,
    }).collect();
    let matched = walk.and_then(|w| w.matches).unwrap_or_else(|| cmps.iter().filter(|c| c.0.matched()).count() as u32);
    let verdict = match cmps.last() {
        _ if e.done() => Verdict::Merged { swapped: *swapped },
        Some((s, a, b, names)) if s.ret.is_some() && !s.matched() => Verdict::Differ(mismatch(run.instr(*a), run.instr(*b), names)),
        _ if walk.is_some_and(|w| w.whole_block) => Verdict::WholeBlock,
        _ => Verdict::OtherJump,
    };
    Some(Pair { j1: *j1, j2: *j2, matched, verdict, size: *size, compared: cmps.iter().map(|c| (c.1, c.2)).collect() })
}

/// The lines of the dump at the start of an iteration.
fn at_start(run: &Run, iteration: usize) -> &[Line] {
    iteration.checked_sub(1).and_then(|k| run.dumps.get(k)).map_or(&[], |s| &s.0)
}

/// The instruction or label before `seq[i]` in its block (c2's TupFindPrevLabelOrInstrBB).
fn before(seq: &[Line], i: usize) -> Option<usize> {
    (0..i).rev().find_map(|j| match &seq[j] {
        Line::Instr(_) | Line::Label(_) => Some(Some(j)),
        Line::Block(_) => Some(None),
        _ => None,
    }).flatten()
}

fn find_instr(seq: &[Line], t: TupleId) -> Option<(usize, &Instr)> {
    seq.iter().enumerate().find_map(|(k, l)| l.as_instr().filter(|i| i.tuple == t).map(|i| (k, i)))
}

fn find_label(seq: &[Line], t: TupleId) -> Option<usize> {
    seq.iter().position(|l| matches!(l, Line::Label(l) if l.tuple == t))
}

/// `op operands`, as the reasons quote an instruction.
fn quote(i: &Instr) -> String {
    format!("{} {}", i.op, i.operands())
}

/// An instruction that defines a value: no branch, call, return, push or pop.
fn assigns(i: &Instr) -> bool {
    let control = matches!(i.op.machine().map(|m| m.trim_start_matches('_').to_ascii_lowercase()).as_deref(),
                           Some("jcc" | "jmp" | "call" | "ret" | "switch" | "epush" | "epop" | "push" | "pop"));
    !control && !i.dsts.is_empty()
}

/// Why FgCrossJumpRemove (il_fg.md 7.3) returned 0 at `jump`, read off the IL at the start of its iteration in the
/// order c2 tests: every test is one of shape or legality (no size or profitability rule); the last is
/// ItfPartialInterf between the arms' operands, or a profile's biased branch. What the same iteration changed before
/// the call is not seen.
fn cross_why(run: &Run, iteration: usize, jump: TupleId) -> String {
    let seq = at_start(run, iteration);
    let Some((j, jmp)) = find_instr(seq, jump) else { return "(the jmp is not in the dump)".into() };
    let i1 = before(seq, j);
    let Some((i1, a)) = i1.and_then(|k| seq[k].as_instr().map(|i| (k, i))) else {
        return format!("the jmp's arm is empty ({} before the jmp)", if i1.is_some() { "a label" } else { "nothing" });
    };
    let target = jmp.target();
    let shown = target.map_or("None".to_string(), |t| t.to_string());
    let l2 = target.and_then(|t| find_label(seq, t));
    let Some((i2, b)) = l2.and_then(|l| before(seq, l)).and_then(|k| seq[k].as_instr().map(|i| (k, i))) else {
        return format!("nothing but a label before the jmp's target L{}", shown);
    };
    if !assigns(a) || !assigns(b) {
        return format!("not two assignments: `{}` before the jmp, `{}` before its target", quote(a), quote(b));
    }
    if !a.dsts[0].same_place(&b.dsts[0]) {
        return format!("different destinations: `{}` before the jmp, `{}` before its target L{}", quote(a), quote(b), shown);
    }
    let lab = before(seq, i2).and_then(|k| match &seq[k] {
        Line::Label(l) => Some((k, l.tuple)),
        _ => None,
    });
    let Some((_, lab)) = lab.filter(|(k, _)| before(seq, *k) == Some(j)) else {
        return format!("the target's arm is not one instruction right after the jmp (`{}` before L{}, entered by more code)", quote(b), shown);
    };
    match before(seq, i1).and_then(|k| seq[k].as_instr()) {
        Some(c) if c.op.is_jcc() && c.target() == Some(lab) =>
            "the arms interfere (an operand of one is the other's destination: ItfPartialInterf), or a biased branch".into(),
        _ => "no jcc to the label after the jmp right before the jmp's arm".into(),
    }
}

/// The first instructions of the two successors of a jcc FgTryHeadMerge found nothing to hoist from (it hoists
/// instructions that are identical among the heads, DAG-ready, and do not interfere with the branch's flags; the
/// target must be reached by this branch only). No size rule.
fn head_why(run: &Run, iteration: usize, jcc: TupleId) -> String {
    let seq = at_start(run, iteration);
    let Some((j, i)) = find_instr(seq, jcc) else { return "(the jcc is not in the dump)".into() };
    let fall = seq[j + 1..].iter().find_map(Line::as_instr);
    let take = i.target().and_then(|t| find_label(seq, t)).and_then(|l| seq[l + 1..].iter().find_map(Line::as_instr));
    match (fall, take) {
        (Some(f), Some(t)) => format!("the successors start `{}` / `{}`", quote(f), quote(t)),
        _ => "(a successor is not in the dump)".into(),
    }
}

// ------------------------------------------------------------------------------------------------ report

pub struct ReportOptions {
    /// Every pair, not only those a source edit can change.
    pub pairs: bool,
    /// Only what involves an instruction at one of these listing offsets.
    pub offsets: Option<BTreeSet<u32>>,
}

/// `<tuple> l<line> @<offset>`.
fn place(run: &Run, t: TupleId) -> String {
    let line = run.instr(t).map_or(String::new(), |i| format!(" l{}", i.line));
    let off = run.offsets.get(&t).map_or(" gone".to_string(), |o| format!(" @{:05x}", o));
    format!("{}{}{}", t, line, off)
}

fn text(run: &Run, t: TupleId) -> String {
    match run.line(t) {
        Some(Line::Instr(i)) if i.notes.is_empty() => quote(i),
        Some(Line::Instr(i)) => format!("{} ; {}", quote(i), i.notes),
        Some(Line::Label(_)) => "label ".into(),
        _ => "?".into(),
    }
}

/// The report's lines: per iteration of FgDoLateFlowOptsOnce; one equal to the one before is folded.
pub fn report(run: &Run, o: &ReportOptions) -> Vec<String> {
    let mut out = vec![];
    let mut prev: Option<Vec<String>> = None;
    for it in run.events.iter().map(|e| e.iteration).collect::<BTreeSet<_>>() {
        let lines: Vec<String> = run.events.iter().filter(|e| e.iteration == it).flat_map(|e| event_lines(run, e, o)).collect();
        if lines.is_empty() {
            continue;
        }
        if prev.as_ref() == Some(&lines) {
            out.push(format!("-- iteration {} of FgDoLateFlowOptsOnce: the same", it));
            continue;
        }
        out.push(format!("-- iteration {} of FgDoLateFlowOptsOnce", it));
        out.extend(lines.iter().cloned());
        prev = Some(lines);
    }
    out
}

fn event_lines(run: &Run, e: &Event, o: &ReportOptions) -> Vec<String> {
    let wanted = |ts: &[TupleId]| o.offsets.as_ref().is_none_or(|w| ts.iter().any(|t| run.offsets.get(t).is_some_and(|x| w.contains(x))));
    let hits = |e: &Event| e.sub.iter().filter(|s| matches!(s.what, Attempt::Match { .. }) && s.matched()).count();
    let answer = |e: &Event| if e.done() { "merged" } else { "no" };
    let one = |name: &str, t: TupleId, count: bool, why: String| -> Vec<String> {
        if !(e.done() || o.pairs) || !wanted(&[t]) {
            return vec![];
        }
        let n = if count { format!(", {} instruction(s) matched", hits(e)) } else { String::new() };
        vec![format!("{} at {}: {}{}{}", name, place(run, t), answer(e), n, if why.is_empty() { why } else { format!(": {}", why) })]
    };
    match &e.what {
        Attempt::TryTail { label } => {
            let pairs: Vec<Pair> = e.sub.iter().filter_map(|s| pair(run, s)).collect();
            let shown: Vec<&Pair> = pairs.iter().filter(|p| {
                o.pairs || p.matched > 0 || matches!(p.verdict, Verdict::Merged { .. } | Verdict::Differ(Mismatch::CallTarget(_) | Mismatch::Register(_)))
            }).filter(|p| wanted(&[p.j1, p.j2].into_iter().chain(p.compared.iter().flat_map(|c| [c.0, c.1])).collect::<Vec<_>>())).collect();
            if pairs.is_empty() || o.offsets.is_some() && shown.is_empty() {
                return vec![];
            }
            let merged = pairs.iter().filter(|p| matches!(p.verdict, Verdict::Merged { .. })).count();
            let mut out = vec![format!("tail L{}: {} pair(s){}{}", label, pairs.len(),
                                       if merged > 0 { format!(", {} merged", merged) } else { String::new() },
                                       if shown.len() == pairs.len() { String::new() } else { format!(", {} shown (--pairs: all)", shown.len()) })];
            for p in shown {
                let size = p.size.map_or(String::new(), |s| format!("; size {} {} {}", s.total, if s.total > s.limit() { ">" } else { "<=" }, s.limit()));
                out.push(format!("  J1 {}  J2 {}: {} matched: {}{}", place(run, p.j1), place(run, p.j2), p.matched, p.verdict, size));
                if let (Verdict::Differ(_), Some((a, b))) = (&p.verdict, p.compared.last()) {
                    out.push(format!("      J1 side {}: {}", place(run, *a), text(run, *a)));
                    out.push(format!("      J2 side {}: {}", place(run, *b), text(run, *b)));
                }
            }
            out
        }
        Attempt::FallTail { jump } => one("fall-through tail (FgTryTailMerge)", *jump, true, String::new()),
        Attempt::CrossJump { jump } => one("cross jump (FgCrossJumpRemove)", *jump, false,
                                           if e.done() { String::new() } else { cross_why(run, e.iteration, *jump) }),
        Attempt::JccHead { jcc } => one("head of a jcc (FgTryHeadMerge)", *jcc, true,
                                        if e.done() || hits(e) > 0 { String::new() } else { head_why(run, e.iteration, *jcc) }),
        Attempt::TryHead { label } => e.sub.iter().filter_map(|s| match &s.what {
            Attempt::DoHead { a, b } if (s.done() || o.pairs) && wanted(&[*a, *b]) =>
                Some(format!("head L{}: {}  {}: {}, {} matched", label, place(run, *a), place(run, *b), answer(s), hits(s))),
            _ => None,
        }).collect(),
        // seen only inside the calls above
        Attempt::DoTail { .. } | Attempt::Match { .. } | Attempt::DoHead { .. } => vec![],
    }
}

/// `c2trace.py merges` on a log: the report of every run of the functions `func` selects.
pub fn run_report(log: &str, func: &str, all: bool, o: &ReportOptions, b: &Build) -> Result<String, String> {
    let runs = parse(log, Arch::of(b)).map_err(|e| e.to_string())?;
    let runs: Vec<&Run> = runs.iter().filter(|r| c2core::func_match(func, &r.func)).collect();
    if runs.is_empty() {
        return Err(format!("function {func:?} not seen at FgDoLateFlowOpts"));
    }
    let final_mode = SITES.iter().find(|s| s.build == b.name).map_or(2, |s| s.final_mode);
    let mut out = String::new();
    for r in runs.iter().filter(|r| all || r.mode == final_mode) {
        let _ = writeln!(out, "== {}  FgDoLateFlowOpts mode {} (a tuple is shown as: address, l<n> source line offset in the function, \
@off listing offset or gone)", r.func, r.mode);
        let lines = report(r, o);
        let _ = writeln!(out, "{}", if lines.is_empty() { "  (no merge candidates)".to_string() } else { lines.join("\n") });
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ for icount.py

/// One event as icount.py's merge_twins reads it.
#[derive(Serialize)]
pub struct EventOut {
    pub kind: Hook,
    pub args: Vec<u32>,
    pub ret: Option<u32>,
    pub sub: Vec<EventOut>,
}

#[derive(Serialize)]
pub struct RunOut {
    pub name: String,
    pub mode: u32,
    pub ev: Vec<EventOut>,
}

impl EventOut {
    fn of(e: &Event) -> EventOut {
        let (kind, args) = match &e.what {
            Attempt::TryTail { label } => (Hook::TryTail, vec![label.0]),
            Attempt::DoTail { j1, j2, .. } => (Hook::DoTail, vec![j1.0, j2.0]),
            Attempt::Match { a, b, .. } => (Hook::Match, vec![a.0, b.0]),
            Attempt::FallTail { jump } => (Hook::FTail, vec![jump.0]),
            Attempt::CrossJump { jump } => (Hook::Cross, vec![jump.0]),
            Attempt::TryHead { label } => (Hook::TryHead, vec![label.0]),
            Attempt::DoHead { a, b } => (Hook::DoHead, vec![a.0, b.0]),
            Attempt::JccHead { jcc } => (Hook::JccHead, vec![jcc.0]),
        };
        EventOut { kind, args, ret: e.ret, sub: e.sub.iter().map(EventOut::of).collect() }
    }
}

pub fn runs_out(runs: &[Run]) -> Vec<RunOut> {
    runs.iter().map(|r| RunOut { name: r.func.clone(), mode: r.mode, ev: r.events.iter().map(EventOut::of).collect() }).collect()
}
