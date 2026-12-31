//! RegAssign's scratch-register picks, read from a `scratch` trace (docs/c2/regalloc.md 6).
//!
//! `parse` gives one `Run` per RegSimpleAssignBody call of the function (the EH funclets, then the body), and with a
//! scratch_x trace what each pick was decided from and why (`Detail`). Color's allocations and the IL dumps of the
//! other phases, traced in the same compile, say where the registers come from that are no picks (scratch_origin.rs).

use crate::events::{lines, Addr, Line, LogError, Phase, Values, Word};
use crate::final_il::Instr;
use crate::regs_hooks::{HookLists, OriginRole};
use crate::x86reg::{Gpr, Reg, GF0, GF_ORDER, INT_ORDER, SCRATCH};
use c2core::Build;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

/// What the reading of a log depends on besides its hooks.
#[derive(Clone, Copy, Debug)]
pub struct Target {
    /// where _RegSym lies from the image's start, and the base c2 is linked at
    reg_sym: i64,
    image_base: i64,
    /// the build keeps no regAvail[]: every integer register is available
    all_available: bool,
}

impl Target {
    pub fn of(b: &Build) -> Result<Target, String> {
        let mut t = Target { reg_sym: 0x10D0_9F70, image_base: 0x10B0_0000, all_available: false };
        if b.get("hooks").and_then(|h| h.get("scratch_x")).is_some() {
            let hex = |v: Option<&serde_json::Value>, what: &str| {
                v.and_then(|v| crate::py_hex(v.as_str()?)).ok_or_else(|| format!("{}: no {what} in the build table", b.name))
            };
            t.reg_sym = hex(b.get("globals").and_then(|g| g.get("_RegSym")), "globals._RegSym")?;
            t.image_base = hex(b.get("image_base"), "image_base")?;
            t.all_available = b.get("scratch_avail_all").and_then(|v| v.as_bool()).unwrap_or(false);
        }
        Ok(t)
    }
}

/// Which hook numbers of the log are Color's (the three of HookLists::color) and the origin hooks (HookLists::origin).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Extra {
    pub color_at: Option<usize>,
    pub origin_at: Option<usize>,
    /// the roles from origin_at on
    #[serde(default)]
    pub roles: Vec<OriginRole>,
}

impl Extra {
    /// After a list of `n` scratch hooks: Color's hooks, then the origin hooks.
    pub fn after(n: usize, h: &HookLists) -> Extra {
        Extra { color_at: Some(n), origin_at: Some(n + h.color.len()), roles: h.origin.iter().map(|o| o.0).collect() }
    }
}

/// What a hook of the scratch lists is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hook {
    /// RegSimpleAssignBody: a run starts
    Run,
    RegAssign,
    /// CmdSetNextPos: the pick moved the cursor
    CursorMoved,
    /// Encode's entry: the final IL
    FinalIl,
    Block,
    Spill,
    FixConflict,
    /// the /O2 conflict builder starts
    Conflicts,
    /// .. every live temp conflicts with this register (a definition, a kill set, a last use)
    ConflictLive,
    /// .. a temp's last use: it is live from here up
    TempLive,
    /// .. the temp of the last `TempLive` conflicts with this register
    ConflictTemp,
    /// .. a temp's definition: it is no longer live
    TempDead,
    Color(ColorHook),
    Origin(OriginRole),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColorHook {
    Function,
    Pop,
    Colour,
}

impl Extra {
    fn hook(&self, k: usize) -> Option<Hook> {
        use Hook::*;
        if let Some(o) = self.origin_at.filter(|o| k >= *o) {
            return self.roles.get(k - o).copied().map(Origin);
        }
        if let Some(c) = self.color_at.filter(|c| k >= *c) {
            return [ColorHook::Function, ColorHook::Pop, ColorHook::Colour].get(k - c).copied().map(Color);
        }
        const LIST: [Hook; 15] = [Run, RegAssign, CursorMoved, FinalIl, Block, Spill, FixConflict, Conflicts, ConflictLive, ConflictLive,
                                  ConflictLive, ConflictLive, TempLive, ConflictTemp, TempDead];
        LIST.get(k).copied()
    }
}

/// How a pick got its register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum How {
    /// the next free one from the cursor, which moved
    #[serde(rename = "ROT")]
    Rotation,
    #[serde(rename = "pref")]
    Preference,
    #[serde(rename = "fit")]
    FirstFit,
    /// a call's float result
    #[serde(rename = "call")]
    CallResult,
}

impl fmt::Display for How {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.pad(match self {
            How::Rotation => "ROT",
            How::Preference => "pref",
            How::FirstFit => "fit",
            How::CallResult => "call",
        })
    }
}

/// Who holds a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    /// a coloured variable or a pre-assigned temp
    Physical,
    /// the temp of an earlier pick
    Temp(Option<i64>),
}

fn temp_name(t: Option<i64>) -> String {
    t.map_or("t?".into(), |t| format!("t{t}"))
}

impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Holder::Physical => f.write_str("phys"),
            Holder::Temp(t) => f.write_str(&temp_name(*t)),
        }
    }
}

impl Serialize for Holder {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// The register list a temp picks from: the integer one for the type classes 1, 2 and 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TempClass {
    Int,
    Other(u8),
}

impl fmt::Display for TempClass {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            TempClass::Int => f.write_str("int"),
            TempClass::Other(c) => write!(f, "c{c:x}"),
        }
    }
}

impl Serialize for TempClass {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// An x87 pick (type class 5, cl 14.00 and 15.00): GF0..GF7 with a cursor of their own.
#[derive(Clone, Debug, Serialize)]
pub struct GfPick {
    pub opnum: Option<i64>,
    pub cur_gf: Option<Reg>,
    pub cur_gf_after: Option<Reg>,
}

const CALL: i64 = 0xe;

/// What RegAssign decided from (a scratch_x trace), and why it took the register it did.
#[derive(Clone, Debug, Serialize)]
pub struct Detail {
    /// the run's block, from 1
    pub block: usize,
    #[serde(rename = "type")]
    pub ty: i64,
    pub cls: TempClass,
    pub byte: bool,
    /// the preference the conflict builder had set before the pick
    pub pref_pre: Option<Reg>,
    pub busy: IndexMap<Reg, Holder>,
    pub avail: Vec<Reg>,
    pub cur_after: Option<Reg>,
    pub spill: bool,
    #[serde(flatten)]
    pub gf: Option<GfPick>,
    /// the registers its temp conflicts with; None: no conflict sets (not /O2)
    pub conf: Option<Vec<Reg>>,
    /// the free scratch registers (GF registers) without a conflict
    pub cand: Vec<Reg>,
    /// the temp whose register the preference copies
    pub pref_src: Option<String>,
    /// empty: the cursor's register, by rotation
    pub why: String,
}

/// One RegAssign call.
#[derive(Clone, Debug, Serialize)]
pub struct Pick {
    pub n: usize,
    pub tmp: Option<i64>,
    /// the cursor before the pick
    pub cur: Option<Reg>,
    pub pref: Option<Reg>,
    /// the instruction, and its line in the IL at pick time
    pub instr: Option<Addr>,
    pub text: Option<String>,
    pub rot: bool,
    /// None: the call did not return, or its register could not be read
    pub reg: Option<Reg>,
    pub how: How,
    #[serde(flatten)]
    pub detail: Option<Detail>,
}

impl Pick {
    /// (opcode, line, operands) of the instruction at pick time.
    pub fn instr_parts(&self) -> (&str, Option<&str>, &str) {
        self.text.as_deref().and_then(Instr::of).map_or(("?", None, ""), |i| (i.op, i.line, i.body))
    }
    /// The IL name of the temp it defines, which differs from `t<tmp>` when several IL temps share one tmpreg.
    pub fn il_temp(&self) -> Option<&str> {
        first_temp(self.instr_parts().2)
    }
    pub fn temp_name(&self) -> Option<String> {
        self.tmp.map(|t| format!("t{t}"))
    }
    fn gf(&self) -> Option<&GfPick> {
        self.detail.as_ref()?.gf.as_ref()
    }
    /// The cursor before and after it, of the pick's own register list.
    pub fn cursors(&self) -> (Option<Reg>, Option<Reg>) {
        match self.gf().filter(|g| g.cur_gf.is_some()) {
            Some(g) => (g.cur_gf, g.cur_gf_after),
            None => (self.cur, self.detail.as_ref().and_then(|d| d.cur_after)),
        }
    }
    fn find_how(&self) -> How {
        if self.rot && self.gf().is_none() {
            How::Rotation
        } else if self.pref.is_some() && self.pref == self.reg {
            How::Preference
        } else if self.gf().is_some_and(|g| g.opnum == Some(CALL)) {
            How::CallResult
        } else {
            How::FirstFit
        }
    }
}

/// ` t12:1004 <- ..`: t12.
pub fn first_temp(body: &str) -> Option<&str> {
    let n = body.trim_start().split_once(':')?.0;
    crate::final_il::is_temp(n).then_some(n)
}

#[derive(Clone, Debug, Serialize)]
pub struct Fix {
    pub after_pick: usize,
    pub reg: Option<Reg>,
}

/// A GetReg call of Riscify (cl 13.10): the register it gives a load split off a memory operand.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GetReg {
    pub busy: Vec<Reg>,
    pub byte: bool,
    /// the cursor's index in `order`
    pub cur: Option<i64>,
    pub tup: Option<Addr>,
    /// register numbers
    pub order: Vec<Option<i64>>,
    pub count: Option<i64>,
    pub used: Vec<Option<i64>>,
    pub reg: Option<Reg>,
}

/// What the origin hooks saw of a function: its IL at a phase, None where the build has no hook or it was not reached.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Origin {
    /// at RewriteAsReal, the end of Color
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ra: Option<Vec<String>>,
    /// at Riscify's entry
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp: Option<Vec<String>>,
    /// after Riscify
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rm: Option<Vec<String>>,
    #[serde(default)]
    pub gr: Vec<GetReg>,
}

impl Origin {
    fn dump(&mut self, role: OriginRole) -> Option<&mut Option<Vec<String>>> {
        match role {
            OriginRole::Ra => Some(&mut self.ra),
            OriginRole::Rp => Some(&mut self.rp),
            OriginRole::Rm => Some(&mut self.rm),
            OriginRole::Gr => None,
        }
    }
}

/// The registers Color gave each variable, by its regs name.
pub type Colours = IndexMap<String, BTreeSet<Reg>>;

/// One RegSimpleAssignBody call.
#[derive(Clone, Debug, Serialize)]
pub struct Run {
    pub picks: Vec<Pick>,
    /// the conflict builder ran (/O2)
    pub conflicts: bool,
    pub blocks: usize,
    pub spills: usize,
    pub fixes: Vec<Fix>,
    pub speed: Option<i64>,
    pub color: Colours,
    pub origin: Origin,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Trace {
    pub runs: Vec<Run>,
    /// the IL at Encode's entry
    #[serde(rename = "final")]
    pub final_il: Vec<String>,
}

impl Trace {
    /// The runs a report shows: those with picks, or the first; and which of them is the body, the one with the most
    /// picks (merging the funclets' picks with the body's shifted every number, cursor and offset).
    pub fn with_picks(mut self) -> (Trace, Option<usize>) {
        if self.runs.iter().any(|r| !r.picks.is_empty()) {
            self.runs.retain(|r| !r.picks.is_empty());
        } else {
            self.runs.truncate(1);
        }
        let body = body_of(&self.runs);
        (self, body)
    }
}

/// The run with the most picks, the first of them.
pub fn body_of(runs: &[Run]) -> Option<usize> {
    (0..runs.len()).rev().max_by_key(|k| runs[*k].picks.len())
}

/// A run while it is read.
struct Open {
    run: Run,
    /// the conflict builder's sets: register -> temps
    conf: Option<BTreeMap<i64, BTreeSet<Option<i64>>>>,
    live: BTreeSet<Option<i64>>,
    last: Option<i64>,
    /// a temp's symbol -> the temp
    symbols: HashMap<i64, Holder>,
    colours: Option<usize>,
    origin: Option<usize>,
}

/// The function whose events follow, and its record's place when --func selects it.
#[derive(Default)]
struct Current {
    name: Option<String>,
    at: Option<usize>,
}

struct Reader<'a> {
    func: &'a str,
    extra: &'a Extra,
    target: Target,
    reg_sym: i64,
    runs: Vec<Open>,
    /// the runs' events are read (the last run's function is selected)
    on: bool,
    final_il: Option<Vec<String>>,
    in_final: bool,
    /// the pick whose instruction the next dump line is
    pending: Option<(usize, usize)>,
    /// picks whose call has not returned
    calls: Vec<(usize, usize)>,
    colour_of: Current,
    colours: Vec<Colours>,
    popped: HashMap<i64, String>,
    origin_of: Current,
    origins: Vec<Origin>,
    origin_names: HashMap<String, usize>,
    /// the dump the next lines belong to
    dump: Option<(usize, OriginRole)>,
}

/// A register by the name c2 gave it; None where there was none to read.
fn reg_name(v: &Values, i: usize) -> Result<Option<Reg>, LogError> {
    match v.opt(i) {
        Some(Word::Text(s)) if s == "?" || s.is_empty() => Ok(None),
        Some(Word::Text(s)) => match Reg::named(s) {
            Some(r) => Ok(Some(r)),
            None => v.err(format!("not a register: {s:?}")),
        },
        _ => Ok(None),
    }
}

fn opt_int(v: &Values, i: usize) -> Option<i64> {
    v.opt(i).and_then(Word::int)
}

impl Reader<'_> {
    fn dump_line(&mut self, d: &str) {
        if let Some((k, role)) = self.dump {
            if let Some(x) = self.origins[k].dump(role).and_then(Option::as_mut) {
                x.push(d.to_string());
            }
        } else if self.in_final {
            self.final_il.get_or_insert_with(Vec::new).push(d.to_string());
        } else if let Some(p) = self.pending.take() {
            self.pick(p).text = Some(d.to_string());
        }
    }

    fn pick(&mut self, (r, p): (usize, usize)) -> &mut Pick {
        &mut self.runs[r].run.picks[p]
    }

    fn selects(&self, v: &Values) -> Result<(String, bool), LogError> {
        let name = if v.is_empty() { "?" } else { v.name(0)? };
        Ok((name.to_string(), c2core::func_match(self.func, name)))
    }

    fn origin_event(&mut self, role: OriginRole, phase: Phase, v: &Values) -> Result<(), LogError> {
        if role == OriginRole::Gr {
            let Some(k) = self.origin_of.at else { return Ok(()) };
            let calls = &mut self.origins[k].gr;
            match phase {
                Phase::Enter if v.len() >= 7 => {
                    let w = v.list(0)?;                        // the busy set: its first word's base, .., the word
                    let busy = if w.len() >= 3 && w[0] == Some(0) { w[2].unwrap_or(0) } else { 0 };
                    calls.push(GetReg { busy: Reg::numbered().filter(|(n, _)| busy >> n & 1 != 0).map(|r| r.1).collect(), byte: opt_int(v, 1).unwrap_or(0) != 0,
                                        cur: opt_int(v, 2), tup: v.maybe_addr(3)?, order: v.list(4)?, count: opt_int(v, 5), used: v.list(6)?, reg: None });
                }
                Phase::Enter => {}
                Phase::Exit { .. } => if let Some(c) = calls.last_mut() {
                    c.reg = opt_int(v, 0).filter(|r| *r != 0).and_then(Reg::number);      // 0: no register is free
                },
            }
            return Ok(());
        }
        if phase != Phase::Enter {
            return Ok(());
        }
        let (name, hit) = self.selects(v)?;
        if self.origin_of.name.as_ref() != Some(&name) {
            let at = hit.then(|| self.origin_index(&name));
            self.origin_of = Current { name: Some(name), at };
        }
        if let Some(k) = self.origin_of.at {
            if let Some(d) = self.origins[k].dump(role) {
                *d = Some(vec![]);
            }
            self.dump = Some((k, role));
        }
        Ok(())
    }

    fn origin_index(&mut self, name: &str) -> usize {
        *self.origin_names.entry(name.to_string()).or_insert_with(|| {
            self.origins.push(Origin::default());
            self.origins.len() - 1
        })
    }

    fn color_event(&mut self, h: ColorHook, phase: Phase, v: &Values) -> Result<(), LogError> {
        match (h, phase) {
            (ColorHook::Function, Phase::Enter) => {
                let (name, hit) = self.selects(v)?;
                if self.colour_of.name.as_ref() != Some(&name) {
                    self.popped.clear();
                    let at = hit.then(|| {
                        self.colours.push(Colours::new());
                        self.colours.len() - 1
                    });
                    self.colour_of = Current { name: Some(name), at };
                }
            }
            (ColorHook::Pop, Phase::Enter) if self.colour_of.at.is_some() && v.len() >= 9 => {
                let (key, name) = (v.maybe(6)?, v.at(8)?);
                if let Some(gr) = v.maybe(0)? {
                    if key.is_some() || name.text().is_some() {
                        self.popped.insert(gr, crate::regs::sym_name(name, key, v.maybe(7)?));
                    } else {
                        self.popped.remove(&gr);
                    }
                }
            }
            (ColorHook::Colour, Phase::Exit { .. }) if v.len() >= 2 => {
                let web = v.maybe(0)?.and_then(|gr| self.popped.get(&gr));
                if let (Some(k), Some(web), Some(r)) = (self.colour_of.at, web, reg_name(v, 1)?.filter(|r| *r != Reg::NoReg)) {
                    self.colours[k].entry(web.clone()).or_default().insert(r);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn event(&mut self, hook: Hook, phase: Phase, v: &Values) -> Result<(), LogError> {
        match hook {
            Hook::Origin(role) => return self.origin_event(role, phase, v),
            Hook::Color(h) => return self.color_event(h, phase, v),
            Hook::Run if phase == Phase::Enter => {
                let (name, hit) = self.selects(v)?;
                (self.on, self.in_final) = (hit, false);
                if hit {
                    let origin = self.extra.origin_at.map(|_| self.origin_index(&name));
                    let run = Run { picks: vec![], conflicts: false, blocks: 0, spills: 0, fixes: vec![], speed: opt_int(v, 1), color: Colours::new(), origin: Origin::default() };
                    self.runs.push(Open { run, conf: None, live: BTreeSet::new(), last: None, symbols: HashMap::new(), colours: self.colour_of.at, origin });
                }
                return Ok(());
            }
            Hook::FinalIl if phase == Phase::Enter => {
                self.in_final = self.selects(v)?.1 && self.final_il.is_none();
                if self.in_final {
                    self.final_il = Some(vec![]);
                }
                self.on = false;
                return Ok(());
            }
            _ => {}
        }
        if phase == Phase::Enter {
            self.in_final = false;
        }
        if self.on {
            self.run_event(hook, phase, v)?;
        }
        Ok(())
    }

    fn run_event(&mut self, hook: Hook, phase: Phase, v: &Values) -> Result<(), LogError> {
        let k = self.runs.len().wrapping_sub(1);
        if matches!(phase, Phase::Exit { .. }) {
            if hook == Hook::RegAssign {
                if let Some(at) = self.calls.pop() {
                    self.picked(at, v)?;
                }
            }
            return Ok(());
        }
        let open_call = self.calls.last().copied();
        let Some(o) = self.runs.get_mut(k) else { return Ok(()) };
        match hook {
            Hook::RegAssign => {
                let n = o.run.picks.len();
                let mut p = Pick { n: n + 1, tmp: v.maybe(0)?, cur: reg_name(v, 1)?, pref: None, instr: v.maybe_addr(2)?, text: None, rot: false, reg: None,
                                   how: How::FirstFit, detail: None };
                if v.len() > 10 {
                    p.detail = Some(o.detail(v, self.reg_sym, self.target.all_available)?);
                    if let Some(s) = opt_int(v, 4).filter(|s| *s != 0) {
                        o.symbols.insert(s, Holder::Temp(p.tmp));
                    }
                }
                o.run.picks.push(p);
                self.pending = Some((k, n));
                self.calls.push((k, n));
            }
            Hook::CursorMoved => if let Some(at) = open_call {
                self.pick(at).rot = true;
            },
            Hook::Block => o.run.blocks += 1,
            Hook::Spill => {
                o.run.spills += 1;
                if let Some(d) = open_call.and_then(|at| self.pick(at).detail.as_mut()) {
                    d.spill = true;
                }
            }
            Hook::FixConflict => o.run.fixes.push(Fix { after_pick: o.run.picks.len(), reg: opt_int(v, 0).and_then(Reg::number) }),
            Hook::Conflicts => o.conf = Some(BTreeMap::new()),
            Hook::ConflictLive => if let (Some(c), Some(r)) = (&mut o.conf, v.maybe(0)?) {
                c.entry(r).or_default().extend(o.live.iter().copied());
            },
            Hook::TempLive => {
                o.last = v.maybe(0)?;
                o.live.insert(o.last);
            }
            Hook::ConflictTemp => if let (Some(c), Some(r)) = (&mut o.conf, v.maybe(0)?) {
                c.entry(r).or_default().insert(o.last);
            },
            Hook::TempDead => {
                o.live.remove(&v.maybe(0)?);
            }
            Hook::Run | Hook::FinalIl | Hook::Color(_) | Hook::Origin(_) => {}
        }
        Ok(())
    }

    /// RegAssign returned: its register, its preference, and the cursors.
    fn picked(&mut self, at: (usize, usize), v: &Values) -> Result<(), LogError> {
        let p = self.pick(at);
        p.reg = reg_name(v, 0)?;
        p.pref = reg_name(v, 1)?;
        if let Some(d) = &mut p.detail {
            d.cur_after = opt_int(v, 3).map(|n| Reg::number(n).unwrap_or(Reg::Int(Gpr::Eax)));     // past the list's end: its start
            if let Some(g) = &mut d.gf {
                g.cur_gf_after = reg_name(v, 5)?;
            }
        }
        Ok(())
    }
}

impl Open {
    /// The values a scratch_x list adds to RegAssign's entry.
    fn detail(&self, v: &Values, reg_sym: i64, all_available: bool) -> Result<Detail, LogError> {
        let holder = |w: i64| if (reg_sym..reg_sym + 92 * 0x60).contains(&w) { Holder::Physical } else { self.symbols.get(&w).copied().unwrap_or(Holder::Temp(None)) };
        let word = |l: Vec<Option<i64>>| l.into_iter().enumerate().skip(1).filter_map(|(n, w)| Some((Reg::number(n as i64)?, w.filter(|w| *w != 0)?))).collect::<Vec<_>>();
        let mut busy: IndexMap<Reg, Holder> = word(v.list(8)?).into_iter().map(|(r, w)| (r, holder(w))).collect();
        let mut avail: Vec<Reg> = if all_available { (1..=8).filter_map(Reg::number).collect() } else { word(v.list(9)?).into_iter().map(|x| x.0).collect() };
        let ty = opt_int(v, 5).unwrap_or(0) >> 16;
        let cls = match ty >> 12 {
            1 | 2 | 6 => TempClass::Int,
            c => TempClass::Other((c & 0xff) as u8),
        };
        let mut gf = None;
        if cls == TempClass::Other(5) && v.len() > 28 {
            let slots = |from: usize| (0..8).filter_map(move |i| Some((Reg::number(GF0 + i as i64)?, opt_int(v, from + i).filter(|w| *w != 0)?)));
            busy.extend(slots(11).map(|(r, w)| (r, holder(w))));
            avail = slots(19).map(|x| x.0).collect();
            gf = Some(GfPick { opnum: opt_int(v, 27), cur_gf: reg_name(v, 28)?, cur_gf_after: None });
        }
        Ok(Detail { block: self.run.blocks, ty, cls, byte: opt_int(v, 6).unwrap_or(0) & 0x8000 != 0, pref_pre: opt_int(v, 7).and_then(Reg::number),
                    busy, avail, cur_after: None, spill: false, gf, conf: None, cand: vec![], pref_src: None, why: String::new() })
    }

    fn close(mut self, colours: &[Colours], origins: &[Origin]) -> Run {
        self.run.conflicts = self.conf.is_some();
        self.run.color = self.colours.map(|k| colours[k].clone()).unwrap_or_default();
        self.run.origin = self.origin.map(|k| origins[k].clone()).unwrap_or_default();
        // the IL name of a pick's destination -> its temp: they differ when several IL temps share one tmpreg symbol
        let mut temps: HashMap<String, String> = HashMap::new();
        for p in &mut self.run.picks {
            p.how = p.find_how();
            if p.detail.is_none() {
                continue;
            }
            let conf = self.conf.as_ref().map(|c| c.iter().filter(|(_, t)| t.contains(&p.tmp)).filter_map(|(r, _)| Reg::number(*r)).collect());
            let src = p.preference_source().and_then(|t| temps.get(t).cloned());
            let name = p.instr_parts().2.trim_start().split_once(':').map(|x| x.0).filter(|n| !n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || c == '_')).map(str::to_string);
            if let Some(n) = name {
                temps.insert(n, p.tmp.map_or("tNone".into(), |t| format!("t{t}")));
            }
            p.explain(conf, src);
        }
        self.run
    }
}

enum State {
    Free,
    Busy(Holder),
    Conflict,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            State::Free => f.write_str("free"),
            State::Busy(h) => write!(f, "busy {h}"),
            State::Conflict => f.write_str("conflict"),
        }
    }
}

impl Pick {
    /// The temp whose register the preference copies, if RegAssign took the preference from a source operand that an
    /// earlier pick had just turned into a register (`t2 <- eax=t1`, `lea t2 <- [eax=t1+8]`).
    fn preference_source(&self) -> Option<&str> {
        let pref = self.pref?;
        if self.detail.as_ref().is_some_and(|d| d.pref_pre.is_some()) {
            return None;
        }
        let src = self.instr_parts().2.split_once("<-")?.1.trim_start();
        let (reg, rest) = src.strip_prefix('[').unwrap_or(src).split_once('=')?;
        let name = rest.split_once(':')?.0;
        (Reg::named(reg) == Some(pref) && crate::final_il::is_temp(name)).then_some(name)
    }

    /// The candidates, and why the pick is not the cursor's register by rotation: RegAssign's rule restated on the
    /// traced inputs (`rasim scratch` replays it with a state of its own).
    fn explain(&mut self, conf: Option<Vec<Reg>>, pref_src: Option<String>) {
        let (how, reg, pref, cur) = (self.how, self.reg, self.pref, self.cur);
        let op = self.instr_parts().0.to_string();
        let Some(d) = &mut self.detail else { return };
        let of_list = |list: &[Reg]| conf.as_ref().map(|c| c.iter().copied().filter(|r| list.contains(r)).collect::<Vec<_>>());
        d.conf = if d.gf.is_some() { of_list(&GF_ORDER) } else if d.cls == TempClass::Int { of_list(&INT_ORDER) } else { conf };
        if d.byte && d.cls == TempClass::Int {              // a byte temp cannot use esi edi ebp
            let mut c = d.conf.take().unwrap_or_default();
            c.extend([Gpr::Esi, Gpr::Edi, Gpr::Ebp].map(Reg::Int));
            c.sort_by_key(Reg::to_string);
            c.dedup();
            d.conf = Some(c);
        }
        let (busy, conflicts) = (&d.busy, d.conf.as_deref().unwrap_or(&[]));
        let state = |r: Reg| match busy.get(&r) {
            Some(h) => State::Busy(*h),
            None if conflicts.contains(&r) => State::Conflict,
            None => State::Free,
        };
        let is_call = d.gf.as_ref().is_some_and(|g| g.opnum == Some(CALL));
        let list: &[Reg] = if d.gf.is_some() { &GF_ORDER } else { &SCRATCH };
        d.cand = list.iter().copied().filter(|r| matches!(state(*r), State::Free) || is_call && !busy.contains_key(r)).collect();
        d.pref_src = pref_src;
        let mut why: Vec<String> = vec![];
        let int = d.cls == TempClass::Int;
        if d.gf.is_none() && !int {
            why.push(format!("not an integer temp (type {:04x}): another register list and cursor", d.ty));
        } else if let (How::Preference, Some(r)) = (how, reg) {
            let from = match (&d.pref_pre, &d.pref_src) {
                (Some(_), _) => "set by the conflict builder: copy from/to that register".to_string(),
                (None, Some(t)) => format!("source register of this {op}, held by {t}"),
                (None, None) => format!("source register of this {op}"),
            };
            why.push(format!("preferred {r} ({from})"));
        } else {
            if let Some(r) = pref {
                let listed = if d.gf.is_some() { GF_ORDER.contains(&r) } else { INT_ORDER.contains(&r) };
                why.push(format!("preference {r} refused: {}", match state(r) {
                    State::Free if listed && !d.avail.contains(&r) => "not available".into(),
                    s if listed && !matches!(s, State::Free) => s.to_string(),
                    _ => "?".to_string(),
                }));
            }
            if d.gf.is_some() {
                for r in GF_ORDER.iter().copied().take_while(|r| Some(*r) != reg) {
                    match state(r) {
                        State::Conflict if is_call => {}
                        State::Free => {}
                        s => why.push(format!("{r} {s}")),
                    }
                }
                let got = reg.filter(|r| GF_ORDER.contains(r)).map(state);
                match got {
                    _ if is_call => why.push("call result: first free GF (conflicts ignored)".into()),
                    _ if d.spill => why.push("no GF register free without a conflict: RegSpill (not modelled)".into()),
                    Some(State::Conflict) => why.push("first fit ignoring GF conflicts (not modelled)".into()),
                    None | Some(State::Busy(_)) => why.push("no free GF register (not modelled)".into()),
                    Some(State::Free) => {}
                }
            } else if how == How::Rotation {
                let k = cur.and_then(Reg::scratch_index).unwrap_or(0);
                why.extend((0..3).map(|i| SCRATCH[(k + i) % 3]).take_while(|r| Some(*r) != reg).map(|r| format!("{r} {}", state(r))));
            } else {
                why.push(format!("no scratch register free ({}): {}", SCRATCH.map(|r| format!("{r} {}", state(r))).join(", "),
                                 if d.spill { "spill" } else { "first fit over eax ecx edx esi edi ebx ebp" }));
            }
        }
        d.why = why.join("; ");
    }
}

/// The runs of the function `func` selects, and its final IL.
pub fn parse(log: &str, func: &str, extra: &Extra, target: Target) -> Result<Trace, LogError> {
    let mut r = Reader { func, extra, target, reg_sym: target.reg_sym, runs: vec![], on: false, final_il: None, in_final: false, pending: None, calls: vec![],
                         colour_of: Current::default(), colours: vec![], popped: HashMap::new(), origin_of: Current::default(), origins: vec![],
                         origin_names: HashMap::new(), dump: None };
    for ln in lines(log) {
        match ln?.1 {
            Line::Dump(d) => r.dump_line(d),
            Line::Base(b) => r.reg_sym = target.reg_sym - target.image_base + i64::from(b),    // where _RegSym is in this run
            Line::Note(_) | Line::Thread(_) => {}
            Line::Event(e) => {
                r.dump = None;
                match extra.hook(e.hook) {
                    Some(h) => r.event(h, e.phase, &e.values())?,
                    None => r.in_final &= e.phase != Phase::Enter,
                }
            }
        }
    }
    let Reader { runs, colours, origins, final_il, .. } = r;
    Ok(Trace { runs: runs.into_iter().map(|o| o.close(&colours, &origins)).collect(), final_il: final_il.unwrap_or_default() })
}
