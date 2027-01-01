//! What a traced compile hooks for the slots records, per build (tools/c2builds/*.json: keys `slots` and
//! `hooks.slots`; the default build's are here).

use crate::types::{err, Error, Rules, R};
use serde::{Deserialize, Serialize};
use toolchain::workspace::Workspace;

/// The role of a hook, in the order the tables list them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Start,
    Pnew,
    PnewLod,
    Ptry,
    Pjoin,
    PjoinLod,
    Elem,
    Ctry,
    Cjoin,
    CjoinLod,
    CnewLod,
    GsJoin,
    GsNew,
    Done,
    Redo,
    Sorted,
    Col,
    Mem,
    /// optional: the frame decision (name, argument area A, F, pushed bytes, B, ..)
    Frame,
    /// optional: F at encoding (0 once TryRemoveArgumentAreaFromStackFrame ran)
    Fend,
    /// a second offset-loop hook pair, for builds with split EBP / ESP loops (12.00.8966)
    Col2,
    Mem2,
}

const ROLES: [Role; 22] = [
    Role::Start, Role::Pnew, Role::PnewLod, Role::Ptry, Role::Pjoin, Role::PjoinLod, Role::Elem, Role::Ctry,
    Role::Cjoin, Role::CjoinLod, Role::CnewLod, Role::GsJoin, Role::GsNew, Role::Done, Role::Redo, Role::Sorted,
    Role::Col, Role::Mem, Role::Frame, Role::Fend, Role::Col2, Role::Mem2,
];

/// The set of a SparseBitVector: node width, the offset of `next`, words per node.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Sbv {
    pub bits: i64,
    pub next: i64,
    pub words: i64,
}

#[derive(Clone, Debug)]
pub struct BuildInfo {
    pub name: String,
    pub hooks: Vec<String>,
    pub roles: Vec<Role>,
    pub sbv: Sbv,
    pub v13: bool,
    pub sym: String,
    /// the field names of the `sorted` role, where the table names them
    pub sorted: Option<Vec<String>>,
    pub gsbit: Option<i64>,
    pub gs_join_probe: bool,
    pub besp: bool,
    pub dbl8: i64,
    pub regsym_stride: i64,
    pub symsize: i64,
    pub pushed_scale: i64,
    pub alloca_bits: [i64; 2],
    pub rules: Rules,
}

/// The table's `slots` key.
#[derive(Deserialize)]
struct Cfg {
    sbv: Sbv,
    #[serde(default)]
    v13: bool,
    sym: Option<String>,
    sorted: Option<Vec<String>>,
    gsbit: Option<i64>,
    #[serde(default)]
    gs_join_probe: bool,
    #[serde(default)]
    besp: bool,
    dbl8: Option<String>,
    regsym_stride: Option<i64>,
    symsize: Option<i64>,
    pushed_scale: Option<i64>,
    alloca_bits: Option<[i64; 2]>,
    #[serde(flatten)]
    rules: Rules,
}

#[derive(Deserialize)]
struct Hooks {
    /// a null entry: the role does not exist on that build
    slots: Option<Vec<Option<String>>>,
}

#[derive(Deserialize)]
struct Table {
    slots: Option<Cfg>,
    hooks: Option<Hooks>,
}

/// {SYM:x}: sym, index, size, uses, kind|fl5|fl6|fl7, key, name, alignCode, ty, SSR+0x28 ($T number)
const SYM9: &str = "{x},{x}>0x3c,{x}>0x20,{x}>0x38,{x}>4,{x}>0x1c,{x}>0>4$,{x}>0x2c,{x}>0x10,{x}>0>0x28";

/// 14.00.50727.762 (addresses: docs/c2/slots.md section 2; frame.md section 4)
const HOOKS: [&str; 18] = [
    "@ColorStackElements@12=g10d123ac>0>0>4$,s1,g10d0faac>0,g10d0faa8>0,s2",
    "10beaf5a={SYM:eax},eax>0>0x1c,eax>0>0x18",       // param colour: SYM in eax
    "10beb009={LOD:eax}",                              // its LiveOnDef (SbvCopy source)
    "10beb143=ebx,edi,esi>4",                          // param colour tried: colour, element index, colour size
    "10beb1d8=ebx,{SYM:ebp}",                          // local joins a param home
    "10beb222={LOD:eax}",
    "@colorElemental@12={SYM:s1},g10d0fa98>0,g10d0faa8>0",
    "10beb791=ebp,edi>4",                              // colour tried (newest first): colour, its size
    "10beb81b=ebp",                                    // joined
    "10beb865={LOD:eax}",
    "10beb992={LOD:eax}",                              // new colour
    "@StkGSBufferLevel@4/xa0",                         // GS level of a joining buffer (exit eax)
    "10bebb02=eax",                                    // GS level of a new colour (al)
    "10beb25e=s5,s6,s7,s9",                            // colouring done: T, param colours offered, bEbp, param-home joins
    "10beb2d7=s5",                                     // undo: T >= 112 with a param home in an ESP frame
    "10beb36e=g10d0fa98>0,s5,s7,g10d0faa8>0,s16>0x5c,s16>0xac,g10d0fa94>0,g10d195cc>0>0x44c,g10d0d728>0,s16>0x48",
    "10beb584=s5,s8,eax",                              // offset loop: colour, base, members
    "10beb618=esi,esi>0x3c,ecx",                       // member: SYM, index, offset
];

/// TryEbpAdjust's inputs (frame.md 4.9), appended to the `sorted` hook (after TryEbpAdjust, before the offset loop),
/// and the member flag `SYM+0x37 & 0x40000`, appended to the `elem` hook. Per build: FUNC, the globals, &RegSym[ebp].
struct AdjHooks {
    func: &'static str,
    ebpsym: u32,
    elem: &'static str,
    /// canon, mdpad, alignpad, pogo, fpo, asmebp, globopt, wvmsafe, speed, stackcheck, threshold
    g: [&'static str; 11],
}

fn adj_hooks(build: &str) -> Option<AdjHooks> {
    match build {
        "14.00" => Some(AdjHooks {
            func: "s16", ebpsym: 0x10d0a1b0, elem: "s1",
            g: ["10d0d730", "10d0f8ec", "10d0fa90", "10d0ffdc", "10d0d70c", "10d0f8e8", "10d0d708", "10d07a24",
                "10d0d71c", "10d0d724", "10d08cc4"],
        }),
        "15.00.30729.1" => Some(AdjHooks {
            func: "ebp>8", ebpsym: 0x51250880, elem: "s1",
            g: ["51253d24", "51255938", "51255adc", "51256028", "51253d00", "51255934", "51253cfc", "5124e034",
                "51253d10", "51253d18", "512470c4"],
        }),
        _ => None,
    }
}

impl AdjHooks {
    fn sorted_fields(&self) -> String {
        let f = self.func;
        let mut v: Vec<String> = ["0>0x44", "0>0x20", "0>0x60", "0x52", "0x60", "0x64", "0x4c", "0x5c>0x1c"]
            .iter().map(|x| format!("{f}>{x}")).collect();
        let canon = self.g[0];
        v.extend([format!("g{canon}>0"), format!("g{canon}>0>0x1c"), format!("g{canon}>0>0x18")]);
        v.extend(self.g[1..].iter().map(|g| format!("g{g}>0")));
        v.push(format!("g{:x}", self.ebpsym)); // &RegSym[ebp], relocated
        v.join(",")
    }

    fn add(&self, hooks: Vec<String>, roles: &[Role]) -> Vec<String> {
        let (sf, ef) = (self.sorted_fields(), format!("{}>0>0x37", self.elem));
        hooks.into_iter().zip(roles).map(|(h, r)| match r {
            Role::Sorted => format!("{h},{sf}"),
            Role::Elem => format!("{h},{ef}"),
            _ => h,
        }).collect()
    }
}

impl BuildInfo {
    pub fn load(ws: &Workspace) -> R<BuildInfo> {
        let id = ws.build_id();
        if id.is_default() {
            let roles = ROLES[..18].to_vec();
            let hooks = HOOKS.iter().map(|s| s.to_string()).collect();
            return Ok(BuildInfo {
                name: "14.00".into(),
                hooks: adj_hooks("14.00").map_or_else(Vec::new, |a| a.add(hooks, &roles)),
                roles,
                sbv: Sbv { bits: 64, next: 0xc, words: 4 },
                v13: false,
                sym: SYM9.into(),
                sorted: None,
                gsbit: None,
                gs_join_probe: false,
                besp: false,
                dbl8: 0,
                regsym_stride: 0x64,
                symsize: 0x64,
                pushed_scale: 1,
                alloca_bits: [0x1000, 0x100],
                rules: Rules::default(),
            });
        }
        let name = id.as_str().to_string();
        let rel = format!("tools/c2builds/{name}.json");
        let text = std::fs::read_to_string(ws.path(&rel))
            .map_err(|_| Error(format!("C2_BUILD={name}: no build table {rel}")))?;
        let t: Table = serde_json::from_str(&text).map_err(|e| Error(format!("{rel}: {e}")))?;
        let (cfg, all) = match (t.slots, t.hooks.and_then(|h| h.slots)) {
            (Some(c), Some(h)) => (c, h),
            _ => return err(format!(
                "c2slots: build {name} is not ported (StackPack mid-function probes in ColorStackElements/colorElemental \
and FUNC frame offsets are not in tools/c2builds/{name}.json; use `c2trace.py il --c2 {name}` for pass-level IL)")),
        };
        let (mut hooks, mut roles) = (vec![], vec![]);
        for (k, h) in all.into_iter().enumerate() {
            if let Some(h) = h.filter(|h| !h.is_empty()) {
                hooks.push(h);
                roles.push(*ROLES.get(k).ok_or_else(|| Error(format!("{rel}: hooks.slots has more entries than roles")))?);
            }
        }
        if let Some(a) = adj_hooks(&name) {
            hooks = a.add(hooks, &roles);
        }
        let dbl8 = i64::from_str_radix(cfg.dbl8.as_deref().unwrap_or("0"), 16)
            .map_err(|_| Error(format!("{rel}: slots.dbl8 is not hexadecimal")))?;
        Ok(BuildInfo {
            name,
            hooks,
            roles,
            sbv: cfg.sbv,
            v13: cfg.v13,
            sym: cfg.sym.unwrap_or_else(|| SYM9.into()),
            sorted: cfg.sorted,
            gsbit: cfg.gsbit,
            gs_join_probe: cfg.gs_join_probe,
            besp: cfg.besp,
            dbl8,
            regsym_stride: cfg.regsym_stride.or(cfg.symsize).unwrap_or(0x64),
            symsize: cfg.symsize.or(cfg.regsym_stride).unwrap_or(0x64),
            pushed_scale: cfg.pushed_scale.unwrap_or(1),
            alloca_bits: cfg.alloca_bits.unwrap_or([0x1000, 0x100]),
            rules: cfg.rules,
        })
    }

    /// The hooks with `{SYM:r}` and `{LOD:r}` written out.
    pub fn expanded_hooks(&self) -> Vec<String> {
        let lod = |x: &str| {
            let nx = format!(">{:#x}", self.sbv.next);
            (0..12).map(|k| format!("{x}>0{}#{}", nx.repeat(k), self.sbv.words)).collect::<Vec<_>>().join(",")
        };
        self.hooks.iter().map(|h| {
            let mut out = String::new();
            let mut rest = h.as_str();
            while let Some(i) = rest.find('{') {
                let Some(j) = rest[i..].find('}').map(|j| i + j) else { break };
                let inner = &rest[i + 1..j];
                out.push_str(&rest[..i]);
                if let Some(x) = inner.strip_prefix("LOD:") {
                    out.push_str(&lod(x));
                } else if let Some(x) = inner.strip_prefix("SYM:") {
                    out.push_str(&self.sym.replace("{x}", x));
                } else {
                    out.push_str(&rest[i..=j]);
                }
                rest = &rest[j + 1..];
            }
            out.push_str(rest);
            out
        }).collect()
    }
}
