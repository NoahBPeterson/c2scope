//! Instructions as neartriage compares them: bdiff's keys split into typed operands, a side's blocks and shapes.
use crate::listing::Listing;
pub use ::listing::fam;
use crate::util::{is_num, pyint};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

macro_rules! rx {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}
pub(crate) use rx;

pub const REG: &str = r"r(?:[89]|1[0-5])[dwb]?|[re]?[abcd]x|[abcd][lh]|[re]?[sd]il?|[re]?[sb]pl?|st\(\d\)|[xy]mm\d+";

pub fn is_reg(t: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(&format!(r"\A(?:{})\z", REG)).unwrap()).is_match(t)
}

pub fn width(r: &str) -> &str {
    if r.starts_with("st(") || r.starts_with("xmm") || r.starts_with("ymm") {
        return &r[..2];
    }
    if rx!(r"\A(?:[abcd][lh]|[sd]il|[sb]pl|r\d+b)\z").is_match(r) {
        "8"
    } else if rx!(r"\A(?:[abcd]x|[sd]i|[sb]p|r\d+w)\z").is_match(r) {
        "16"
    } else if r.starts_with('r') && !rx!(r"\Ar\d+d\z").is_match(r) {
        "64"
    } else {
        "32"
    }
}

pub fn is_saved(x64: bool, f: &str) -> bool {
    matches!(f, "b" | "si" | "di" | "bp") || x64 && matches!(f, "r12" | "r13" | "r14" | "r15")
}

pub fn is_scratch(x64: bool, f: &str) -> bool {
    matches!(f, "a" | "c" | "d") || x64 && matches!(f, "r8" | "r9" | "r10" | "r11")
}

pub const CC: &[(&str, &str)] = &[("e", "ne"), ("ne", "e"), ("l", "ge"), ("ge", "l"), ("g", "le"), ("le", "g"), ("b", "ae"),
    ("ae", "b"), ("a", "be"), ("be", "a"), ("s", "ns"), ("ns", "s"), ("p", "np"), ("np", "p"), ("o", "no"), ("no", "o")];

pub fn cc_inv(c: &str) -> Option<&'static str> {
    CC.iter().find(|x| x.0 == c).map(|x| x.1)
}

pub fn cc_mirror(c: &str) -> Option<&'static str> {
    Some(match c {
        "l" => "g", "g" => "l", "le" => "ge", "ge" => "le", "b" => "a", "a" => "b", "be" => "ae", "ae" => "be",
        "e" => "e", "ne" => "ne", _ => return None,
    })
}

pub fn cc_words(c: &str) -> &str {
    match c {
        "l" => "<", "le" => "<=", "g" => ">", "ge" => ">=", "b" => "< unsigned", "be" => "<= unsigned", "a" => "> unsigned",
        "ae" => ">= unsigned", "e" => "==", "ne" => "!=", _ => c,
    }
}

pub fn is_jcc(mn: &str) -> bool {
    mn.strip_prefix('j').is_some_and(|c| cc_inv(c).is_some()) || matches!(mn, "jecxz" | "jcxz" | "jrcxz" | "loop")
}

pub fn is_jump(mn: &str) -> bool {
    mn == "jmp" || is_jcc(mn)
}

pub fn is_ret(mn: &str) -> bool {
    mn == "ret" || mn == "retn"
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Form {
    J,
    Cmov,
    Set,
}

impl Form {
    pub fn prefix(self) -> &'static str {
        match self {
            Form::J => "j",
            Form::Cmov => "cmov",
            Form::Set => "set",
        }
    }
}

/// (form, condition) of an instruction that reads the flags.
pub fn cond(mn: &str) -> Option<(Form, &str)> {
    [Form::Cmov, Form::Set, Form::J].into_iter().find_map(|f| {
        mn.strip_prefix(f.prefix()).filter(|c| cc_inv(c).is_some()).map(|c| (f, c))
    })
}

pub fn same_form(a: &str, b: &str) -> bool {
    matches!((cond(a), cond(b)), (Some(x), Some(y)) if x.0 == y.0)
}

pub const COMMUTATIVE: &[&str] = &["add", "and", "or", "xor", "imul", "test", "xchg", "addss", "addsd", "mulss", "mulsd", "addps",
    "mulps", "addpd", "mulpd", "fadd", "fmul", "faddp", "fmulp", "paddd", "pand", "por", "pxor", "andps", "orps", "xorps", "minss",
    "maxss", "minsd", "maxsd", "vaddss", "vaddsd", "vmulss", "vmulsd", "vminss", "vmaxss", "vminsd", "vmaxsd", "vaddps", "vmulps",
    "vaddpd", "vmulpd", "vpaddd", "vpand", "vpor", "vpxor", "vandps", "vorps", "vxorps"];
pub const LOADS: &[&str] = &["mov", "movss", "movsd", "fld", "fild", "movzx", "movsx", "movaps", "movups", "movapd", "movupd", "movd",
    "movq", "vmovss", "vmovsd", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovd", "vmovq", "vmovdqa", "vmovdqu"];
pub const CMPS: &[&str] = &["cmp", "test", "fcom", "fcomp", "fucom", "fucomp", "fcomi", "fcomip", "fucomi", "fucomip", "comiss",
    "comisd", "ucomiss", "ucomisd", "vcomiss", "vcomisd", "vucomiss", "vucomisd", "ficom", "ficomp", "fcompi", "fucompi"];

pub fn commutative(mn: &str) -> bool {
    COMMUTATIVE.contains(&mn)
}
pub fn is_load(mn: &str) -> bool {
    LOADS.contains(&mn)
}
pub fn is_cmp(mn: &str) -> bool {
    CMPS.contains(&mn)
}

pub fn x87_rev(mn: &str) -> Option<&'static str> {
    Some(match mn {
        "fsub" => "fsubr", "fsubr" => "fsub", "fsubp" => "fsubrp", "fsubrp" => "fsubp", "fdiv" => "fdivr", "fdivr" => "fdiv",
        "fdivp" => "fdivrp", "fdivrp" => "fdivp", "fisub" => "fisubr", "fisubr" => "fisub", "fidiv" => "fidivr", "fidivr" => "fidiv",
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Reg,
    Mem,
    Imm,
    /// masked: A address, T call target, L jump target
    Masked,
    Other,
}

/// One operand of a bdiff key.
#[derive(Clone, Debug)]
pub struct Op {
    pub kind: Kind,
    pub text: String,
    /// a register operand's name ('' otherwise)
    pub reg: String,
    /// a memory operand's `dword ptr fs:`
    pub size: String,
    pub regs: Vec<String>,
    pub disp: String,
}

impl Op {
    pub fn new(text: &str) -> Op {
        let mut o = Op { kind: Kind::Other, text: text.to_string(), reg: String::new(), size: String::new(), regs: vec![], disp: String::new() };
        if let Some(m) = rx!(r"\A((?:\w+ ptr )?)((?:[cdefgs]s:)?)\[(.*)\]\z").captures(text) {
            o.kind = Kind::Mem;
            o.size = format!("{}{}", &m[1], &m[2]);
            let mut disp = String::new();
            for t in rx!(r"[+-]?[^+-]+").find_iter(&m[3]) {
                let t = t.as_str();
                let b = t.trim_start_matches('+');
                if is_reg(b.split('*').next().unwrap_or("")) {
                    o.regs.push(b.to_string());
                } else {
                    disp.push_str(t);
                }
            }
            o.disp = disp.trim_start_matches('+').to_string();
        } else if is_reg(text) {
            o.kind = Kind::Reg;
            o.reg = text.to_string();
        } else if matches!(text, "A" | "T" | "L") {
            o.kind = Kind::Masked;
        } else if is_num(text) {
            o.kind = Kind::Imm;
        }
        o
    }

    /// The family of the k-th register of a memory operand.
    pub fn fam_of(&self, k: usize) -> &str {
        fam(self.regs[k].split('*').next().unwrap_or(""))
    }

    pub fn width(&self) -> Option<i64> {
        match self.kind {
            Kind::Reg => width(&self.reg).parse().ok(),
            Kind::Mem => match self.size.to_lowercase().as_str() {
                "byte ptr " => Some(8),
                "word ptr " => Some(16),
                "dword ptr " => Some(32),
                "qword ptr " => Some(64),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Ins {
    pub key: Vec<String>,
    pub mn: String,
    pub ops: Vec<Op>,
    /// index of the jump target on this side (None: none, or outside)
    pub target: Option<usize>,
    pub va: Option<i64>,
    pub mid: Vec<String>,
    pub coarse: Vec<String>,
    pub omid: Vec<String>,
    pub block: usize,
}

impl Ins {
    pub fn new(key: Vec<String>, va: Option<i64>) -> Ins {
        let mn = key[0].clone();
        let ops = key[1..].iter().map(|o| Op::new(o)).collect();
        Ins { key, mn, ops, target: None, va, mid: vec![], coarse: vec![], omid: vec![], block: 0 }
    }
    pub fn op_texts(&self) -> String {
        self.ops.iter().map(|o| o.text.as_str()).collect::<Vec<_>>().join(", ")
    }
    pub fn reg_is(&self, q: usize, f: &str) -> bool {
        self.ops.get(q).is_some_and(|o| o.kind == Kind::Reg && fam(&o.reg) == f)
    }
    pub fn reg_name(&self, q: usize) -> &str {
        self.ops.get(q).map_or("", |o| o.reg.as_str())
    }
}

#[derive(Clone, Default, Debug)]
pub struct Side {
    pub x: Vec<Ins>,
    /// ebp when the function sets up a frame pointer
    pub frame_reg: Option<String>,
    /// its frame size (sub esp, N in the prologue)
    pub frame: Option<String>,
    pub walked: bool,
    pub listing: bool,
    /// index -> the callee's name, where the listing names it
    pub callee: HashMap<usize, String>,
}

impl std::ops::Deref for Side {
    type Target = Vec<Ins>;
    fn deref(&self) -> &Vec<Ins> {
        &self.x
    }
}

pub fn is_table_jump(x64: bool, s: &Side) -> bool {
    s.iter().enumerate().any(|(k, x)| {
        x.mn == "jmp" && !x.ops.is_empty() && (x.ops[0].kind == Kind::Mem && x.ops[0].regs.iter().any(|r| r.contains("*4"))
            || x64 && x.ops[0].kind == Kind::Reg && k > 0 && s[k - 1].mn == "add")
    })
}

fn frame_info(ins: &[Ins]) -> (Option<String>, Option<String>) {
    let (mut fr, mut size): (Option<String>, Option<String>) = (None, None);
    for (k, x) in ins.iter().take(20).enumerate() {
        if x.mn == "call" && k > 0 && size.is_none() && ins[k - 1].mn == "mov" && ins[k - 1].ops.len() == 2
            && ins[k - 1].reg_name(0) == "eax" && ins[k - 1].ops[1].kind == Kind::Imm
        {
            size = Some(ins[k - 1].ops[1].text.clone()); // `mov eax, N; call __chkstk`
            continue;
        }
        if x.mn == "call" || is_jump(&x.mn) {
            break;
        }
        if x.mn == "mov" && x.ops.len() == 2 && matches!(x.reg_name(0), "ebp" | "rbp") && matches!(x.reg_name(1), "esp" | "rsp") {
            fr = Some(x.reg_name(0).to_string());
        }
        if x.mn == "lea" && x.ops.len() == 2 && x.reg_name(0) == "rbp" && x.ops[1].kind == Kind::Mem
            && x.ops[1].regs.first().is_some_and(|r| r == "rsp")
        {
            fr = Some("rbp".into()); // x64: the frame pointer set inside the frame
        }
        if x.mn == "sub" && x.ops.len() == 2 && matches!(x.reg_name(0), "esp" | "rsp") && x.ops[1].kind == Kind::Imm && size.is_none() {
            size = Some(x.ops[1].text.clone());
        }
    }
    (fr, size)
}

/// A Side from a listing. rng: the address range bkeys masks (None: the image's).
pub fn side(x64: bool, lst: &Listing, va0: Option<i64>, rng: Option<&(i64, i64, HashSet<i64>)>) -> Side {
    let (keys, at, tg) = lst.bside(x64, va0, rng);
    let mut byk: HashMap<usize, i64> = HashMap::new();
    for (va, k) in at.iter() {
        byk.entry(*k).or_insert(*va); // (the smallest address of a key: `at` is ordered)
    }
    let mut out = Side { x: keys.into_iter().enumerate().map(|(i, k)| Ins::new(k, byk.get(&i).copied())).collect(), ..Side::default() };
    for (i, t) in tg {
        if let Some(k) = at.get(&t) {
            out.x[i].target = Some(*k);
        }
    }
    let (fr, size) = frame_info(&out.x);
    out.frame_reg = lst.frame_reg.clone().or(fr);
    out.frame = size;
    if let Some(dec) = &lst.decoded {
        if dec.len() == out.x.len() {
            for (k, d) in dec.iter().enumerate() {
                if d.0 == "call"
                    && rx!(r"[?@_A-Za-z]").is_match(&rx!(r"0x[0-9a-f]+|\b(?:dword|ptr|e[a-ds][xip]|e[sd]i)\b").replace_all(&d.1, ""))
                {
                    out.callee.insert(k, d.1.trim().to_string());
                }
            }
        }
    }
    out.listing = lst.listing;
    out.walked = lst.walked;
    let fr = out.frame_reg.clone();
    set_shapes(&mut out, fr.as_deref());
    let mut b = 0;
    let leaders: HashSet<usize> = out.x.iter().filter_map(|x| x.target).collect();
    for (i, x) in out.x.iter_mut().enumerate() {
        if i > 0 && leaders.contains(&i) {
            b += 1;
        }
        x.block = b;
        if is_jump(&x.mn) || is_ret(&x.mn) {
            b += 1;
        }
    }
    out
}

pub fn set_shapes(s: &mut Side, fr: Option<&str>) {
    s.frame_reg = fr.map(str::to_string);
    for x in &mut s.x {
        shapes(x, fr.is_some());
    }
}

pub fn is_frame(o: &Op, fr: bool) -> bool {
    o.kind == Kind::Mem && !o.regs.is_empty() && {
        let f = o.fam_of(0);
        f == "sp" || fr && f == "bp"
    }
}

/// mid masks registers (by width), frame displacements, the jcc condition, x87 reversed forms and the order of a
/// compare's / commutative op's operands; coarse also masks immediates and member displacements.
pub fn shapes(x: &mut Ins, fr: bool) {
    let mut mn = if is_jcc(&x.mn) {
        "jcc".to_string()
    } else if let Some((f, _)) = cond(&x.mn) {
        format!("{}cc", f.prefix())
    } else {
        x.mn.clone()
    };
    mn = match mn.as_str() {
        "fsubr" => "fsub".into(), "fsubrp" => "fsubp".into(), "fdivr" => "fdiv".into(), "fdivrp" => "fdivp".into(),
        "fisubr" => "fisub".into(), "fidivr" => "fidiv".into(), _ => mn,
    };
    let (mut mid, mut coarse) = (vec![mn.clone()], vec![mn]);
    for o in &x.ops {
        match o.kind {
            Kind::Reg => {
                let s = if fam(&o.reg) == "sp" { "esp".to_string() } else { format!("R{}", width(&o.reg)) };
                mid.push(s.clone());
                coarse.push(s);
            }
            Kind::Mem => {
                let regs: Vec<String> = o.regs.iter().map(|r| {
                    if fam(r.split('*').next().unwrap_or("")) != "sp" {
                        match r.split('*').nth(1) {
                            Some(k) => format!("R*{}", k),
                            None => "R".to_string(),
                        }
                    } else {
                        "esp".to_string()
                    }
                }).collect();
                let regs = regs.join("+");
                if is_frame(o, fr) {
                    mid.push(format!("{}[{}+S]", o.size, regs));
                    coarse.push(mid.last().cloned().unwrap_or_default());
                } else {
                    let d = if o.disp.is_empty() { String::new() } else { format!("+{}", o.disp) };
                    mid.push(format!("{}[{}{}]", o.size, regs, d));
                    coarse.push(format!("{}[{}+M]", o.size, regs));
                }
            }
            Kind::Imm => {
                mid.push(o.text.clone());
                coarse.push("I".into());
            }
            _ => {
                mid.push(o.text.clone());
                coarse.push(o.text.clone());
            }
        }
    }
    x.omid = mid[1..].to_vec();
    if is_cmp(&x.mn) || commutative(&x.mn) {
        mid[1..].sort();
        coarse[1..].sort();
    }
    if x.mn == "sub" && x.ops.len() == 2 && x.ops[0].kind == Kind::Reg && fam(&x.ops[0].reg) == "sp" {
        mid[2] = "I".into(); // the frame size: paired, then told apart
        coarse[2] = "I".into();
    }
    x.mid = mid;
    x.coarse = coarse;
}

/// A number of a bdiff key above tsweep's image range: rewrite operand q of instruction k.
pub fn rekey(s: &mut Side, k: usize, q: usize, text: &str, mn: Option<&str>) {
    let x = &s.x[k];
    let mut key = x.key.clone();
    key[q + 1] = text.to_string();
    if let Some(mn) = mn {
        key[0] = mn.to_string();
    }
    let mut y = Ins::new(key, x.va);
    y.target = x.target;
    y.block = x.block;
    shapes(&mut y, s.frame_reg.is_some());
    s.x[k] = y;
}

pub fn dnum(t: &str) -> Option<i64> {
    pyint(t)
}
