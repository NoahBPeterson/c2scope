//! The hooks of an NColor trace and what each of them tells.
use crate::build::{Kind, Target, NAPP, NAVAIL, NBLK, NRNG, NTUP};
use crate::build::{BLOCK, X64_1700};

/// What a hook's event is. A log names a hook by its number: `Plan::roles` has them in that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Candidate,
    FirstChoice,
    Region,
    GiveBack,
    Rewrite,
    /// the liveness arrays after prioritization
    State,
    /// NColor's entry
    Func,
    Preferences,
    /// the IL at NColSubsumption's entry, before copies are coalesced
    Before,
    RegSet,
    PerFunc,
    Coverage,
    NewBest,
    Separate,
    Kept,
    Rest,
    DpaTry,
    DpaCover,
    DpaC,
    DpaB,
    DpaA,
    /// the candidate as NColPrioritizeCandidates sees it
    Priority,
    /// --absent: GrgIdentifyCandidates' leaf walk, the leaves TyMdCanEnReg passed, those made candidates, and the IL
    /// before GlobalOptimize
    Leaf,
    Enregisterable,
    MadeCandidate,
    EarlyIl,
    /// some other tool's hook
    Other,
}

/// The numbers the roles have in a list with every hook of --export --il --cov --dpa.
pub const NUMBERED: [Role; 21] = [
    Role::Candidate, Role::FirstChoice, Role::Region, Role::GiveBack, Role::Rewrite, Role::State, Role::Func, Role::Preferences,
    Role::Before, Role::RegSet, Role::PerFunc, Role::Coverage, Role::NewBest, Role::Separate, Role::Kept, Role::Rest,
    Role::DpaTry, Role::DpaCover, Role::DpaC, Role::DpaB, Role::DpaA,
];
pub const EARLY: [Role; 4] = [Role::Leaf, Role::Enregisterable, Role::MadeCandidate, Role::EarlyIl];

/// The roles of a log another tool traced: NUMBERED's, and from `absent` on EARLY's, `prio` Priority's.
pub fn numbered(absent: Option<usize>, prio: Option<usize>) -> Vec<Role> {
    let n = NUMBERED.len().max(absent.map_or(0, |a| a + EARLY.len())).max(prio.map_or(0, |p| p + 1));
    (0..n).map(|k| match absent {
        Some(a) if k >= a => EARLY.get(k - a).copied().unwrap_or(Role::Other),
        _ if prio == Some(k) => Role::Priority,
        _ => NUMBERED.get(k).copied().unwrap_or(Role::Other),
    }).collect()
}

/// What the trace is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub why: bool,
    pub absent: bool,
    pub export: bool,
    pub il: bool,
    pub cov: bool,
    pub dpa: bool,
}

/// The hooks of one trace.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    pub hooks: Vec<String>,
    pub roles: Vec<Role>,
    /// c2trace.dll's settings, where the environment has none
    pub env: Vec<(&'static str, String)>,
}

/// The probes inside NColor's x64-target code (17.00.61030). Each names the instruction it sits on; the last one an
/// address displaces runs in the trampoline.
pub mod x64 {
    use super::NRNG_COV as NCLU;
    /// NColSubsumption's entry (after NColInitializeSyms / NColBuildInfo): the IL the lifetime indices, live counts and
    /// availability come from
    pub const BEFORE: &str = "1009ab40=tdccc>0>0>4$,tdccc>0>8>0>0x1c%";
    /// every kind-0xa (REGSET) leaf NColBuildInfo's backward walk meets (`mov ecx, [esi+0x24]` before SbvNextEx: esi = the
    /// leaf, [esp+0xc] = the tuple's number, [esp+0x1c] = the tuple): its register set, which the IL dump prints as
    /// `regset:0`. A call's clobbers: the Win64 volatiles, or for a callee compiled before in the same unit the registers it uses.
    /// Sparse nodes {+0 base, +4 low, +8 high, +0xc next}
    pub const REGSET: &str = "100d7b53=s7,s3,esi>0x24>0*16:0:4:12,esi>0x24>0*16:8:8:12";
    /// NColMdPerFuncInit's entry (ecx = FUNC; after NColCanon): the words its rbp reservation reads: FUNC+0xe4 (0x80
    /// floating point, 0x4801000 EH), FUNC+0xe8, the frame-reference score NColCanon summed (TLS+0x1196c) and TLS+0x1073c
    /// (docs/c2/ncolor.md 12.5)
    pub const PERFUNC: &str = "100925b0=ecx>0xe4,ecx>0xe8,t1196c>0,t1073c>0";
    /// NColBestCoverage, one register done (`cmp ecx, [ebp-0x98]`): ecx = its best cluster's score (benefit - cost;
    /// 0x80000000 none), [ebp-0x20] = the physreg SYM, [ebp-0x98] = the best score so far, and its clusters ([ebp-0x4c], next at
    /// +0): begin / end tuple (+0x10 / +0x14), benefit / cost (+0x18 / +0x1c), first / last block (+8 / +0xc)
    pub fn coverage() -> String {
        format!("1006a348=ecx,ebp>-0x20>0x20,ebp>-0x98,ebp>-0x4c*{NCLU}:16:20,ebp>-0x4c*{NCLU}:24:28,ebp>-0x4c*{NCLU}:8:12")
    }
    /// a new best: edx = its cluster
    pub const NEW_BEST: &str = "1006aeb3=ecx,ebp>-0x20>0x20,edx>0x10,edx>0x14,edx>0x18,edx>0x1c";
    /// NColSeparateProcessedRegion's entry: the covered ranges in TLS+0xf668 (0x18-byte entries, 400 read), [esp+8] their
    /// number; edx = R
    pub const SEPARATE: &str = "100c7a20=s2,edx>0x24,edx>0x28,tf668>0#2400";
    /// after its first NColRangesToMinTupleRegions: eax = the list the region keeps
    pub const KEPT: &str = "100c7a55=eax*400";
    /// where the second one's result goes into the new region: esi = the rest's list
    pub const REST: &str = "100c7acb=esi*400";
    /// NColDeterminePhysregAvail's order loop (docs/c2/ncolor.md 7): a register that passed the usable test, a physreg that
    /// covers every range, the fallbacks C (ecx = its gap), B, A; the result is the FirstChoice event
    pub const DPA: [&str; 5] = ["10069635=esi", "10069750=esi>0x20", "100699d0=esi>0x20,ecx", "10069a35=esi>0x20", "100699fb=esi>0x20"];
    /// NColor's entry (ecx = FUNC): FUNC+0xe4, whose bit 0x80 stops NColMdAdjustPriority
    pub const FN_FLAGS: &str = ",ecx>0xe4";
}
/// Clusters read per register.
const NRNG_COV: usize = 24;

impl Target {
    /// What the candidate event also reads: the appearance list, the ranges, its preference window, the tied register,
    /// the anti-preference set, its record and the array of them (the lifetime index), its SYM.
    pub fn why_specs(&self) -> Vec<String> {
        let mut v = vec![format!("ecx>0x1c*{NAPP}:4"), format!("ecx>0x10*{NRNG}")];
        match &self.kind {
            Kind::Modern(m) => v.extend([
                format!("ecx>{:#x}>8", m.l_prefwin), format!("ecx>{:#x}>0xc", m.l_prefwin), format!("ecx>{:#x}>4", m.l_tied),
                "ecx>4>0x48".into(),
            ]),
            Kind::X64 | Kind::X86 => {
                let (num, anti) = self.sym_offsets;
                v.extend(["ecx>0x3c>8".into(), "ecx>0x3c>0xc".into(), format!("ecx>0x38>{num:#x}"), format!("ecx>4>{anti:#x}")]);
            }
        }
        v.extend(["ecx".into(), format!("t{:x}>0", self.tls(0xf640)), "ecx>4".into()]);
        v
    }

    /// The state event's words for --export: the initial availability lists, the preference windows, the
    /// anti-preference sets.
    pub fn state_export_specs(&self) -> Vec<String> {
        let list = |at: u32, regs: Vec<crate::record::RegNum>| {
            let at = self.tls(at);
            regs.into_iter().map(move |r| format!("t{at:x}>0>{}*{NAVAIL}", 4 * r.0))
        };
        let anti = self.anti_words().iter().map(|s| s.to_string());
        list(0xf65c, self.avail_regs()).chain(list(0xf6a0, self.prefwin_regs())).chain(anti).collect()
    }

    /// The state hook reading `nblk` blocks and `ntup` tuples.
    pub fn state_hook(&self) -> String {
        let ninfo = self.modern().map_or(BLOCK, |m| m.block_dwords) * NBLK;
        self.probes.state.replace("%(nblk)d", &NBLK.to_string()).replace("%(ntup)d", &NTUP.to_string())
            .replace("%(ninfo)d", &ninfo.to_string()).replace("%%", "%")
    }

    /// The leaf walk's probes, and the IL at dop2_PreLowerGlobalOpts' entry: before GlobalOptimize, where every source local
    /// still has operands.
    fn absent_hooks(&self) -> Option<Vec<String>> {
        let mut v = self.leaf_walk.clone()?;
        let il = self.il_spec.strip_prefix('=').unwrap_or(&self.il_spec);
        // (`+`: the extended dump, whose notes say where an address is taken)
        v.push(format!("@dop2_PreLowerGlobalOpts@4={il}{}", if il.ends_with('%') { "+" } else { "" }));
        Some(v)
    }
}

impl Plan {
    fn add(&mut self, role: Role, hook: impl Into<String>) {
        self.roles.push(role);
        self.hooks.push(hook.into());
    }

    pub fn of(t: &Target, o: Options) -> Result<Plan, String> {
        if t.is_x86() && (o.absent || o.cov || o.dpa) {
            return Err("c2ncol: --absent, --cov and --dpa are x64 only (their probes sit inside NColor's x64-target code); on \
                17.00-x86 --why, --export and --export --il work".into());
        }
        let mut p = Plan::default();
        for (r, h) in NUMBERED.iter().zip(&t.probes.ncol) {
            p.add(*r, h);
        }
        if !(o.why || o.export || o.absent) {
            return Ok(p);
        }
        let (m, il) = (t.modern(), o.export && o.il);
        p.hooks[0] += &format!(",{}", t.why_specs().join(","));
        let mut state = t.state_hook();
        if o.export {
            state += &format!(",{}", t.state_export_specs().join(","));
        }
        if il {
            // the whole tuple stream (NColDoLiveness numbers every tuple from 1) with its raw words, each leaf's symbol, the marks
            state += &format!(",t{}>0>8>0>0x1c%", t.curfunc);
            p.env = vec![("C2TRACE_ILRAW", m.map_or(12, |m| m.ilraw).to_string()), ("C2TRACE_ILSYMW", "11".into()), ("C2TRACE_ILPAS", "28".into())];
        }
        p.add(Role::State, state);
        p.add(Role::Func, t.probes.func.clone() + if il { m.map_or(x64::FN_FLAGS, |m| &m.fn_flags) } else { "" });
        p.add(Role::Preferences, &t.probes.pref);
        if il {
            p.inner(t, o);
        }
        if let Some(h) = m.and_then(|m| m.prio_hook.as_ref()) {
            p.add(Role::Priority, h);
        }
        if o.absent {
            let h = t.absent_hooks().ok_or("c2ncol: --absent needs hooks.regs_cand in the build table (17.00)")?;
            for (k, h) in h.into_iter().enumerate() {
                p.add(EARLY.get(k).copied().unwrap_or(Role::Other), h);
            }
        }
        Ok(p)
    }

    /// The probes inside NColor (--il, --cov, --dpa).
    fn inner(&mut self, t: &Target, o: Options) {
        let (il, cov, dpa): ([String; 3], [String; 5], Vec<String>) = match &t.kind {
            Kind::Modern(m) => ([&m.pre_hook, &m.regset_hook, &m.perfunc_hook].map(Clone::clone),
                [&m.covreg_hook, &m.covbest_hook, &m.separate_hook, &m.minkept_hook, &m.minrest_hook].map(Clone::clone), m.dpa_hooks.clone()),
            Kind::X64 if t.build == X64_1700 => ([x64::BEFORE, x64::REGSET, x64::PERFUNC].map(String::from),
                [x64::coverage(), x64::NEW_BEST.into(), x64::SEPARATE.into(), x64::KEPT.into(), x64::REST.into()], x64::DPA.map(String::from).to_vec()),
            Kind::X64 | Kind::X86 => return,
        };
        let on = |b: bool| if b { usize::MAX } else { 0 };
        let all = il.into_iter().chain(cov.into_iter().take(on(o.cov || o.dpa))).chain(dpa.into_iter().take(on(o.dpa)));
        for (r, h) in NUMBERED[8..].iter().zip(all) {
            self.add(*r, h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::tests::target;

    #[test]
    fn roles_stand_beside_their_hooks() {
        let t = target("17.00");
        let all = Options { export: true, il: true, cov: true, dpa: true, ..Default::default() };
        let p = Plan::of(&t, all).unwrap();
        assert_eq!(p.roles, NUMBERED);
        assert_eq!(p.hooks[8], x64::BEFORE);
        // with --absent every probe is there once
        let p = Plan::of(&t, Options { absent: true, ..all }).unwrap();
        let mut h = p.hooks.clone();
        h.sort();
        h.dedup();
        assert_eq!((h.len(), &p.roles[21..]), (p.hooks.len(), &EARLY[..]));
        assert!(Plan::of(&target("17.00-x86"), Options { cov: true, export: true, ..Default::default() }).is_err());
        assert_eq!(Plan::of(&target("19.38"), Options { why: true, ..Default::default() }).unwrap().roles.last(), Some(&Role::Priority));
    }

    #[test]
    fn numbered_roles() {
        let r = numbered(Some(8), None);
        assert_eq!((r[7], r[8], r[11], r.len()), (Role::Preferences, Role::Leaf, Role::EarlyIl, 21));
        assert_eq!(numbered(None, Some(11))[11], Role::Priority);
    }
}
