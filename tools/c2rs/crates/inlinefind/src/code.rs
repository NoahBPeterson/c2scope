//! Decoding: tools/codeflow.py's `decode`, `image_insns`, `Obj` and `splice` (x86 and x64). The mnemonics and operands
//! are spelled as capstone spells them, because the analysis and the Python go by those names.
use crate::expr::{Arena, Id, Key, Node};
use crate::image::Img;
use crate::slim::Arch;
use crate::sym::{s, Sym};
use iced_x86::{Code, CodeSize, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// a general register: its family ("eax" for al, ax, eax, rax), bits, one of ah bh ch dh
    R(Sym, u16, bool),
    /// a constant or symbol; None: a branch whose target is not known
    I(Option<Id>),
    M(Mem),
    /// st(k)
    F(u32),
    /// an xmm or ymm register
    X(Sym),
    /// any other register
    O(Sym),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mem {
    pub base: Option<Sym>,
    pub index: Option<Sym>,
    pub scale: u32,
    pub disp: Id,
    pub bits: u16,
    /// fs or gs
    pub seg: Option<Sym>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ins {
    pub addr: u32,
    pub size: u32,
    pub mn: Sym,
    pub ops: Box<[Op]>,
    /// a jump table's targets
    pub table: Option<Box<[u32]>>,
}

impl Ins {
    pub fn end(&self) -> u32 {
        self.addr.wrapping_add(self.size)
    }
    pub fn is_ret(&self) -> bool {
        self.mn.as_str().starts_with("ret")
    }
}

/// {address: Ins}, in the order of the addresses.
#[derive(Clone, Default, Debug)]
pub struct Insns(Vec<Ins>);

impl Insns {
    pub fn new(mut v: Vec<Ins>) -> Insns {
        if !v.is_sorted_by_key(|i| i.addr) {
            v.sort_by_key(|i| i.addr);
        }
        Insns(v)
    }
    pub fn find(&self, addr: u32) -> Option<usize> {
        self.0.binary_search_by_key(&addr, |i| i.addr).ok()
    }
    pub fn get(&self, addr: u32) -> Option<&Ins> {
        self.find(addr).map(|n| &self.0[n])
    }
    pub fn iter(&self) -> std::slice::Iter<'_, Ins> {
        self.0.iter()
    }
    pub fn all(&self) -> &[Ins] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The bytes the function's `ret` takes off the stack; None when its returns differ or there is none.
    pub fn pops(&self, ar: &Arena) -> Option<i64> {
        let mut r = None;
        for i in self.iter().filter(|i| i.is_ret()) {
            let n = match i.ops.first() {
                None => 0,
                Some(Op::I(Some(k))) => ar.as_c(*k)? as i64,
                _ => return None,
            };
            if r.is_some_and(|m| m != n) {
                return None;
            }
            r = Some(n);
        }
        r
    }
}

fn family(r: Register) -> Option<Sym> {
    Some(match r.full_register() {
        Register::RAX => s::EAX,
        Register::RCX => s::ECX,
        Register::RDX => s::EDX,
        Register::RBX => s::EBX,
        Register::RSP => s::ESP,
        Register::RBP => s::EBP,
        Register::RSI => s::ESI,
        Register::RDI => s::EDI,
        Register::R8 => s::R8,
        Register::R9 => s::R9,
        Register::R10 => s::R10,
        Register::R11 => s::R11,
        Register::R12 => s::R12,
        Register::R13 => s::R13,
        Register::R14 => s::R14,
        Register::R15 => s::R15,
        _ => return None,
    })
}

fn low_name(r: impl std::fmt::Debug) -> Sym {
    Sym::new(&format!("{:?}", r).to_lowercase())
}

fn reg_op(r: Register) -> Op {
    if r.is_gpr() {
        if let Some(f) = family(r) {
            return Op::R(f, r.size() as u16 * 8, matches!(r, Register::AH | Register::BH | Register::CH | Register::DH));
        }
    }
    if r.is_st() {
        return Op::F(r.number() as u32);
    }
    if r.is_vector_register() {
        static NAMES: OnceLock<HashMap<Register, Sym>> = OnceLock::new();
        let names = NAMES.get_or_init(|| Register::values().filter(|r| r.is_vector_register()).map(|r| (r, low_name(r))).collect());
        return Op::X(names.get(&r).copied().unwrap_or(s::EMPTY));
    }
    Op::O(low_name(r))
}

/// The name capstone gives an instruction.
fn mnemonic(i: &Instruction) -> Sym {
    static NAMES: OnceLock<Vec<Sym>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let mut v = vec![s::EMPTY; Mnemonic::values().map(|m| m as usize).max().unwrap_or(0) + 1];
        for m in Mnemonic::values() {
            v[m as usize] = low_name(m);
        }
        for (m, t) in [(Mnemonic::Popad, "popal"), (Mnemonic::Pushad, "pushal"), (Mnemonic::Popa, "popaw"), (Mnemonic::Pusha, "pushaw"),
                       (Mnemonic::Fndisi, "fdisi8087_nop"), (Mnemonic::Fneni, "feni8087_nop"), ] {
            v[m as usize] = Sym::new(t);
        }
        v
    });
    let name = names[i.mnemonic() as usize];
    if matches!(i.code(), Code::Mov_r64_imm64 | Code::Mov_RAX_moffs64 | Code::Mov_moffs64_RAX | Code::Mov_EAX_moffs32 | Code::Mov_AL_moffs8
        | Code::Mov_moffs32_EAX | Code::Mov_moffs8_AL | Code::Mov_AX_moffs16 | Code::Mov_moffs16_AX) && i.memory_displ_size() != 4
    {
        return Sym::new("movabs");
    }
    if matches!(i.code(), Code::Retfq | Code::Retfq_imm16) {
        return Sym::new("retfq");
    }
    let far = matches!(i.code(), Code::Call_m1664 | Code::Jmp_m1664);
    if far || i.op_count() > 0 && matches!(i.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32) {
        return Sym::new(&format!("l{}", name));
    }
    let prefix = match i.mnemonic() {
        _ if i.has_lock_prefix() => "lock",
        Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq | Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd
        | Mnemonic::Scasq
            if i.has_rep_prefix() && i.is_string_instruction() =>
        {
            "repe"
        }
        Mnemonic::Movsd if i.has_repne_prefix() => return name,
        _ if !i.is_string_instruction() => return name,
        _ if i.has_repne_prefix() => "repne",
        _ if i.has_rep_prefix() => "rep",
        _ => return name,
    };
    Sym::new(&format!("{} {}", prefix, name))
}

/// The instructions of a linear sweep over `code` at `base`. reloc: {offset of a relocated field: its value}.
pub fn decode(ar: &mut Arena, code: &[u8], base: u32, arch: Arch, reloc: &HashMap<u32, Id>) -> Insns {
    let mut d = Decoder::with_ip(if arch == Arch::X64 { 64 } else { 32 }, code, base as u64, DecoderOptions::NONE);
    let (mut out, mut i) = (Vec::with_capacity(code.len() / 3), Instruction::default());
    let mut pos = 0;
    while pos < code.len() {
        if d.set_position(pos).is_err() {
            break;
        }
        d.set_ip(base as u64 + pos as u64);
        d.decode_out(&mut i);
        if i.is_invalid() {
            pos += refused(ar, code, pos, base, arch, &mut out);
            continue;
        }
        if unknown(&i) {
            pos += 1;
            continue;
        }
        let k = d.get_constant_offsets(&i);
        let fix = |has: bool, at: usize| if has && !reloc.is_empty() { reloc.get(&((pos + at) as u32)).copied() } else { None };
        let dfix = fix(k.has_displacement(), k.displacement_offset());
        let ifix = fix(k.has_immediate(), k.immediate_offset());
        let sib_end = match (k.has_displacement(), k.has_immediate()) {
            (true, _) => k.displacement_offset(),
            (_, true) => k.immediate_offset(),
            _ => i.len(),
        };
        let riz = arch == Arch::X64 && no_index(&i, &code[pos..pos + sib_end]);
        out.push(convert(ar, &i, dfix, ifix, riz));
        pos += i.len();
    }
    Insns(out)
}

/// The low 32 bits of an immediate operand, extended as capstone extends it.
fn immediate(i: &Instruction, n: u32) -> u32 {
    let k = i.immediate(n) as u32;
    match i.mnemonic() {
        Mnemonic::And | Mnemonic::Or | Mnemonic::Xor if i.op_kind(n) == OpKind::Immediate8to16 => k & 0xffff,
        Mnemonic::Enter if n == 0 => k as i16 as u32,
        Mnemonic::Enter => k as u8 as i8 as u32,
        Mnemonic::Test if i.code() == Code::Test_rm8_imm8_F6r1 => k as u8 as i8 as u32,
        _ => k,
    }
}

fn convert(ar: &mut Arena, i: &Instruction, dfix: Option<Id>, ifix: Option<Id>, riz: bool) -> Ins {
    let mut ops = Vec::with_capacity(i.op_count() as usize);
    for n in 0..i.op_count() {
        let string = |base: Register| (family(base), None, 1, 0);
        let (base, index, scale, disp) = match i.op_kind(n) {
            OpKind::Register => {
                ops.push(reg_op(i.op_register(n)));
                continue;
            }
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                let mut to = i.near_branch_target() as u32;
                if i.op_kind(n) == OpKind::NearBranch16 {
                    // capstone does not cut the target to 16 bits, and takes a distance of 16 bits as positive
                    let (end, short) = (i.next_ip() as u32, i.is_jcc_short() || i.is_jmp_short() || i.is_loop() || i.is_loopcc() || i.is_jcx_short());
                    let far = (to as u16).wrapping_sub(end as u16);
                    to = end.wrapping_add(if short { far as i16 as u32 } else { far as u32 });
                }
                let k = ifix.unwrap_or_else(|| ar.c(to));
                ops.push(Op::I(Some(k)));
                continue;
            }
            OpKind::FarBranch16 | OpKind::FarBranch32 => {
                let to = if i.op_kind(n) == OpKind::FarBranch16 { i.far_branch16() as u32 } else { i.far_branch32() };
                for k in [i.far_branch_selector() as u32, to] {
                    let k = ifix.unwrap_or_else(|| ar.c(k));
                    ops.push(Op::I(Some(k)));
                }
                continue;
            }
            OpKind::MemorySegSI | OpKind::MemorySegESI | OpKind::MemorySegRSI => string(Register::ESI),
            OpKind::MemorySegDI | OpKind::MemorySegEDI | OpKind::MemorySegRDI => string(Register::EDI),
            OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI => string(Register::EDI),
            OpKind::Memory => {
                let part = |r: Register| match r {
                    Register::None | Register::RIP => None,
                    r => family(r).or_else(|| Some(low_name(r))),
                };
                let mut disp = i.memory_displacement64() as u32;
                if i.memory_base() == Register::EIP {
                    disp = disp.wrapping_sub(i.next_ip() as u32); // (only rip is resolved)
                }
                (part(i.memory_base()), part(i.memory_index()), i.memory_index_scale(), disp)
            }
            _ => {
                let k = ifix.unwrap_or_else(|| ar.c(immediate(i, n)));
                ops.push(Op::I(Some(k)));
                continue;
            }
        };
        let index = index.or_else(|| riz.then(|| Sym::new("riz")));
        let disp = dfix.unwrap_or_else(|| ar.c(disp));
        let es = matches!(i.op_kind(n), OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI);
        let seg = match if es { Register::ES } else { i.memory_segment() } {
            Register::FS => Some(s::FS),
            Register::GS => Some(s::GS),
            _ => None,
        };
        let far = if i.code_size() == CodeSize::Code64 { 8 } else { 4 };
        let size = match i.mnemonic() {
            Mnemonic::Lea => i.op_register(0).size(),
            Mnemonic::Invlpg => 1,
            Mnemonic::Frstor | Mnemonic::Fnsave | Mnemonic::Fxsave | Mnemonic::Fxrstor => 4,
            Mnemonic::Les | Mnemonic::Lds | Mnemonic::Lss | Mnemonic::Lfs | Mnemonic::Lgs => far,
            Mnemonic::Call if i.memory_size().size() == 6 => far,
            Mnemonic::Jmp if i.memory_size().size() == 6 && far == 8 => 8,
            Mnemonic::Fldenv | Mnemonic::Fnstenv => 28,
            _ => i.memory_size().size(),
        };
        ops.push(Op::M(Mem { base, index, scale, disp, bits: size as u16 * 8, seg }));
    }
    let mut mn = mnemonic(i);
    as_capstone(i, &mut mn, &mut ops);
    Ins { addr: i.ip() as u32, size: i.len() as u32, mn, ops: ops.into(), table: None }
}

/// Does the address have a SIB byte that names no index, where a plain one would do? capstone gives those the index
/// `riz` in 64-bit code (met in data between the code). head: the instruction's bytes up to the SIB byte.
fn no_index(i: &Instruction, head: &[u8]) -> bool {
    let base = i.memory_base();
    if i.memory_index() != Register::None || base.size() != 8 || base == Register::RIP {
        return false;
    }
    if i.memory_index_scale() > 1 {
        return true;
    }
    match head {
        [.., 0x0f, _, _] => false,
        [.., modrm, sib] => {
            let low = base.number() as u8 & 7;
            low != 4 && *sib == 0x20 | low && modrm & 7 == 4 && modrm >> 6 != 3 && head.len() > 2
        }
        _ => false,
    }
}

/// Encodings iced reads and capstone does not (met in data between the code).
fn unknown(i: &Instruction) -> bool {
    match i.code() {
        Code::Movsxd_r32_rm32 | Code::Movsxd_r16_rm16 | Code::Fstp_sti_DFD0 | Code::Fstp_sti_DFD8 | Code::Fcom_st0_sti_DCD0
        | Code::Fcomp_st0_sti_DCD8 | Code::Fcomp_st0_sti_DED0 | Code::Fxch_st0_sti_DDC8 | Code::Fxch_st0_sti_DFC8 => true,
        Code::Reservednop_rm16_r16_0F1F | Code::Reservednop_rm32_r32_0F1F | Code::Reservednop_rm64_r64_0F1F => false,
        _ => i.mnemonic() == Mnemonic::Reservednop && i.op0_kind() == OpKind::Register,
    }
}

/// Two encodings that iced refuses and capstone reads (in data between the code), `mov cs, r/m16` the main one. Adds the
/// instruction at pos and gives the bytes to go on by: its length, or 1.
fn refused(ar: &mut Arena, code: &[u8], pos: usize, base: u32, arch: Arch, out: &mut Vec<Ins>) -> usize {
    if let [0x66, 0x0f, 0x01 | 0xae | 0xc7, ..] | [0xf2 | 0xf3, 0x0f, 0xae, ..] = code[pos..] {
        // fxsave and its like with a prefix that iced does not take
        let end = code.len().min(pos + 15);
        let mut one = decode(ar, &code[pos + 1..end], base.wrapping_add(pos as u32), arch, &HashMap::new()).0;
        one.truncate(1);
        return match one.pop() {
            Some(mut i) if i.addr == base.wrapping_add(pos as u32) => {
                i.size += 1;
                out.push(i);
                out.last().map_or(1, |i| i.size as usize)
            }
            _ => 1,
        };
    }
    let rex = |c: u8| arch == Arch::X64 && c >> 4 == 4;
    let mut b: Vec<u8> = code[pos..].iter().take(15).copied().collect();
    let n = b.iter().take_while(|c| matches!(c, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3)).count();
    let n = n + b.get(n).is_some_and(|c| rex(*c)) as usize;
    if b.get(n) != Some(&0x8e) || b.get(n + 1).is_none_or(|m| m >> 3 & 7 != 1) {
        return 1;
    }
    b[n + 1] ^= 1 << 3; // the same with es
    let mut one = decode(ar, &b, base.wrapping_add(pos as u32), arch, &HashMap::new()).0;
    one.truncate(1);
    match one.pop() {
        Some(mut i) if i.mn.as_str() == "mov" && i.addr == base.wrapping_add(pos as u32) => {
            if let Some(o) = i.ops.first_mut() {
                *o = Op::O(Sym::new("cs"));
            }
            let n = i.size as usize;
            out.push(i);
            n
        }
        _ => 1,
    }
}

/// The operands capstone lists, where iced has another number of them; the predicates it puts into the name.
fn as_capstone(i: &Instruction, mn: &mut Sym, ops: &mut Vec<Op>) {
    use Mnemonic::*;
    match i.mnemonic() {
        Faddp | Fmulp | Fsubp | Fsubrp | Fdivp | Fdivrp => ops.truncate(1),
        // the forms on st(0): the other register alone (d8 /r), not those on st(i) (dc /r)
        Fadd | Fmul | Fsub | Fsubr | Fdiv | Fdivr | Fcom | Fcomp | Fucom | Fucomp | Fcomi | Fcomip | Fucomi
        | Fucomip
            if matches!(ops[..], [Op::F(0), Op::F(_)]) && !matches!(i.code(), Code::Fadd_sti_st0 | Code::Fmul_sti_st0 | Code::Fsub_sti_st0
                | Code::Fsubr_sti_st0 | Code::Fdiv_sti_st0 | Code::Fdivr_sti_st0) =>
        {
            ops.remove(0);
        }
        Xlatb => ops.clear(),
        Fstpnce => ops.push(Op::F(0)),
        Movmskps | Movmskpd | Pinsrw | Pextrw | Pmovmskb => {
            for o in ops {
                if let Op::R(_, bits, _) = o {
                    *bits = 32;
                }
            }
        }
        Maskmovq | Maskmovdqu if ops.len() == 3 => {
            ops.remove(0);
        }
        Reservednop => {
            *mn = Sym::new("nop");
            ops.truncate(1);
        }
        Arpl | Verr | Verw | Lldt | Ltr | Lmsw => {
            for o in ops {
                if let Op::R(_, bits, _) = o {
                    *bits = 16;
                }
            }
        }
        Cmpps | Cmppd | Cmpss | Cmpsd if ops.len() == 3 => {
            let k = i.immediate8() as usize;
            if let Some(p) = ["eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord"].get(k) {
                *mn = Sym::new(&format!("cmp{}{}", p, &mn.as_str()[3..]));
                ops.pop();
            }
        }
        _ => {}
    }
}

/// The instructions of a function of an image, its jump tables read.
pub fn image_insns(ar: &mut Arena, img: &Img, va: u32, size: u32) -> Insns {
    let code = img.read(va, size as usize);
    let mut ins = decode(ar, &code, va, img.arch, &HashMap::new());
    let table = |mut at: u32, add: u32| {
        let mut out = vec![];
        while out.len() < 1024 {
            let e = img.word(at).wrapping_add(add);
            if !(va <= e && (e as u64) < va as u64 + size as u64 && ins.find(e).is_some()) {
                break;
            }
            out.push(e);
            at = at.wrapping_add(4);
        }
        out
    };
    let mut tables: Vec<_> = tables86(ar, &ins).into_iter().map(|(n, t)| (n, table(t, 0))).collect();
    if img.arch == Arch::X64 {
        // `mov r, [B + i*4 + JT]; add r, B; jmp r`, the entries RVAs
        tables.extend(tables64(ar, &ins).into_iter().map(|(n, t)| (n, table(t.wrapping_add(img.base), img.base))));
    }
    for (n, t) in tables {
        ins.0[n].table = Some(t.into());
    }
    ins
}

/// (number of a `jmp [i*4 + table]`, the table)
fn tables86(ar: &Arena, ins: &Insns) -> Vec<(usize, u32)> {
    let jumps = ins.iter().enumerate().filter(|(_, i)| i.mn == s::JMP);
    jumps
        .filter_map(|(n, i)| match i.ops.first() {
            Some(Op::M(m)) if m.index.is_some() => ar.as_c(m.disp).map(|t| (n, t)),
            _ => None,
        })
        .collect()
}

/// (number of a `jmp reg`, the displacement of the nearest scaled load among the six instructions before it)
fn tables64(ar: &Arena, ins: &Insns) -> Vec<(usize, u32)> {
    let mut out = vec![];
    for (n, i) in ins.iter().enumerate() {
        if let (s::JMP, Some(Op::R(..))) = (i.mn, i.ops.first()) {
            let t = ins.0[n.saturating_sub(6)..n].iter().rev().find_map(|b| {
                b.ops.iter().find_map(|o| match o {
                    Op::M(m) if m.index.is_some() && m.scale == 4 => ar.as_c(m.disp),
                    _ => None,
                })
            });
            out.extend(t.map(|t| (n, t)));
        }
    }
    out
}

/// A COFF object's functions, the relocated fields as symbols, and the constants they name.
pub struct Obj {
    pub arch: Arch,
    /// (name, section, offset, size); of functions with one name the last one's place, as in the Python dict
    pub fns: Vec<(Sym, usize, u32, u32)>,
    /// symbol -> the bytes of its section from it on (constants)
    pub data: HashMap<Sym, Vec<u8>>,
    sections: Vec<Section>,
    names: HashMap<u32, Sym>,
    places: HashMap<u32, (Option<usize>, u32)>,
}

struct Section {
    name: String,
    data: Vec<u8>,
    relocs: Vec<(u32, u32, u16)>,
    code: bool,
}

const FUNCLET: [&str; 11] = [
    "$", "__ehhandler$", "__unwindfunclet$", "__catch$", "__tryend$", "?dtor$", "?catch$", "?fin$", "?filt$", "?unwind$",
    "?catchall$",
];

fn latin1(b: &[u8]) -> String {
    b.iter().map(|c| *c as char).collect()
}

impl Obj {
    pub fn open(path: &str) -> Result<Obj, String> {
        let b = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        Obj::parse(&b).map_err(|e| format!("{}: {}", path, e))
    }

    pub fn parse(b: &[u8]) -> Result<Obj, String> {
        let u16_ = |o: usize| b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).ok_or("cut short");
        let u32_ = |o: usize| b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).ok_or("cut short");
        let (mach, nsec) = (u16_(0)?, u16_(2)?);
        let (symoff, nsym, opt) = (u32_(8)? as usize, u32_(12)?, u16_(16)? as usize);
        let arch = match (mach, nsec) {
            (0, 0xffff) => return Err("a /GL or /bigobj object is not supported (compile without them)".into()),
            (0x14c, _) => Arch::X86,
            (0x8664, _) => Arch::X64,
            _ => return Err(format!("machine 0x{:x} is neither x86 nor x64", mach)),
        };
        let strtab = symoff + nsym as usize * 18;
        let long = |o: usize| {
            let t = b.get(strtab + o..).ok_or("a name outside the string table")?;
            Ok::<String, &str>(latin1(t.split(|c| *c == 0).next().unwrap_or(&[])))
        };
        let short = |raw: &[u8]| latin1(&raw[..raw.iter().rposition(|c| *c != 0).map_or(0, |n| n + 1)]);
        let mut sections = vec![];
        for i in 0..nsec as usize {
            let h = 20 + opt + i * 40;
            let raw = b.get(h..h + 40).ok_or("cut short")?;
            let name = if raw[0] == b'/' {
                long(short(&raw[1..8]).trim().parse().map_err(|_| "a section name that is no number")?)?
            } else {
                short(&raw[..8])
            };
            let (size, at, rel, n) = (u32_(h + 16)? as usize, u32_(h + 20)? as usize, u32_(h + 24)? as usize, u16_(h + 32)?);
            let data = if at == 0 { vec![] } else { b.get(at.min(b.len())..(at + size).min(b.len())).unwrap_or(&[]).to_vec() };
            let relocs = (0..n as usize)
                .map(|k| Ok((u32_(rel + k * 10)?, u32_(rel + k * 10 + 4)?, u16_(rel + k * 10 + 8)?)))
                .collect::<Result<Vec<_>, &str>>()?;
            sections.push(Section { name, data, relocs, code: u32_(h + 36)? & 0x20 != 0 });
        }
        let (mut names, mut places, mut starts) = (HashMap::new(), HashMap::new(), vec![]);
        let mut at: HashMap<Sym, (usize, u32)> = HashMap::new();
        let mut i = 0u32;
        while i < nsym {
            let o = symoff + i as usize * 18;
            let raw = b.get(o..o + 18).ok_or("cut short")?;
            let name = Sym::new(&if raw[..4] == [0; 4] { long(u32_(o + 4)? as usize)? } else { short(&raw[..8]) });
            let (val, sec, typ, cls) = (u32_(o + 8)?, u16_(o + 12)? as i16, u16_(o + 14)?, raw[16]);
            let si = if sec > 0 { Some(sec as usize - 1) } else { None };
            names.insert(i, name);
            places.insert(i, (si, val));
            if let Some(si) = si {
                if !sections.get(si).ok_or("a symbol outside the sections")?.code {
                    at.insert(name, (si, val));
                } else if (cls == 2 || cls == 3) && typ & 0x20 != 0 {
                    starts.push((si, val, name));
                }
            }
            i += 1 + raw[17] as u32;
        }
        let mut fns: Vec<(Sym, usize, u32, u32)> = vec![];
        for (si, off, name) in &starts {
            let end = starts.iter().filter(|x| x.0 == *si && x.1 > *off).map(|x| x.1).min();
            let end = end.unwrap_or(sections[*si].data.len() as u32);
            if !FUNCLET.iter().any(|f| name.as_str().starts_with(f)) {
                let new = (*name, *si, *off, end.saturating_sub(*off));
                match fns.iter_mut().find(|f| f.0 == *name) {
                    Some(f) => *f = new,
                    None => fns.push(new),
                }
            }
        }
        let mut data = HashMap::new();
        for (n, (sec, val)) in at {
            let sc = &sections[sec];
            let constant = ["??_C@", "__real@", "_real@", "__xmm@"].iter().any(|p| n.as_str().starts_with(p));
            if sc.relocs.is_empty() && (sc.name.starts_with(".rdata") || sc.name.starts_with(".data") && constant) {
                let lo = (val as usize).min(sc.data.len());
                data.insert(n, sc.data[lo..(lo + 64).min(sc.data.len())].to_vec());
            }
        }
        Ok(Obj { arch, fns, data, sections, names, places })
    }

    pub fn function(&self, name: Sym) -> Option<(Sym, usize, u32, u32)> {
        self.fns.iter().find(|f| f.0 == name).copied()
    }

    /// The instructions of a function at 0, its relocated fields as symbols, its jump tables read.
    pub fn insns(&self, ar: &mut Arena, name: Sym) -> Option<Insns> {
        let (_n, si, off, size) = self.function(name)?;
        let sc = self.sections.get(si)?;
        let code = sc.data.get(off as usize..(off as usize + size as usize).min(sc.data.len()))?;
        let starts: HashMap<(usize, u32), Sym> = self.fns.iter().map(|f| ((f.1, f.2), f.0)).collect();
        let (mut rel, mut tables) = (HashMap::new(), HashMap::new());
        for (at, k, typ) in &sc.relocs {
            if !(off <= *at && *at < off + size) {
                continue;
            }
            let sym = self.names.get(k).copied().unwrap_or_else(|| Sym::new("?"));
            let field = sc.data.get(*at as usize..*at as usize + 4).map_or(0, |x| i32::from_le_bytes([x[0], x[1], x[2], x[3]]));
            let (sec, val) = self.places.get(k).copied().unwrap_or((None, 0));
            let to = val as i64 + field as i64;
            let is_code = sec.is_some_and(|x| self.sections[x].code);
            let start = sec.and_then(|x| starts.get(&(x, val))).filter(|_| is_code && field == 0);
            let v = if sec == Some(si) && is_code && off as i64 <= to && to <= (off + size) as i64 && matches!(typ, 2 | 3 | 6 | 7) {
                // a label of this function (a jump table's address or entry)
                tables.insert(at - off, to as u32 - off);
                ar.c(to as u32 - off)
            } else if let Some(n) = start {
                ar.atom(s::SYM, Key::Str(*n))
            } else {
                let e = ar.atom(s::SYM, Key::Str(sym));
                if sec.is_none() || *typ != 0x14 {
                    ar.add_c(e, field as u32)
                } else {
                    e
                }
            };
            rel.insert(at - off, v);
        }
        let mut ins = decode(ar, code, 0, self.arch, &rel);
        let mut found = tables86(ar, &ins);
        if self.arch == Arch::X64 {
            found.extend(tables64(ar, &ins));
        }
        for (n, t) in found {
            let entries = (0u32..).map_while(|k| tables.get(&t.wrapping_add(4 * k)).copied());
            ins.0[n].table = Some(entries.collect());
        }
        Some(ins)
    }
}

/// The instructions of `name` with each direct call of a function `inlinable(sym)` replaced by that function's own
/// (machine level: the arguments are where the call put them, the return address keeps its slot), and the names of the
/// functions put in. Addresses of copies are offset. (The Python's defaults: depth 5, most 3000.)
pub fn splice<'a>(
    ar: &mut Arena,
    get: &dyn Fn(Sym) -> Option<&'a Insns>,
    name: Sym,
    inlinable: &dyn Fn(Sym) -> bool,
    depth: usize,
    most: usize,
) -> (Insns, Vec<Sym>) {
    let mut p = Splicer { get, inlinable, name, depth, most, out: vec![], used: vec![], next: 1 };
    if let Some(src) = get(name) {
        p.put(ar, src, 0, None, &mut vec![]);
    }
    (Insns::new(p.out), p.used)
}

struct Splicer<'a, 'b> {
    get: &'b dyn Fn(Sym) -> Option<&'a Insns>,
    inlinable: &'b dyn Fn(Sym) -> bool,
    name: Sym,
    depth: usize,
    most: usize,
    out: Vec<Ins>,
    used: Vec<Sym>,
    next: u32,
}

impl Splicer<'_, '_> {
    fn put(&mut self, ar: &mut Arena, src: &Insns, base: u32, ret_to: Option<u32>, chain: &mut Vec<Sym>) {
        for i in src.iter() {
            let addr = i.addr.wrapping_add(base);
            let mut j = i.clone();
            j.addr = addr;
            for t in j.table.iter_mut().flat_map(|t| t.iter_mut()) {
                *t = t.wrapping_add(base);
            }
            let target = match i.ops.first() {
                Some(Op::I(t)) => Some(*t),
                _ => None,
            };
            if let (true, Some(t)) = (i.mn.as_str().starts_with('j'), target) {
                match t.and_then(|t| ar.as_c(t)) {
                    Some(k) => j.ops = [Op::I(Some(ar.c(k.wrapping_add(base))))].into(),
                    None if base != 0 && i.mn == s::JMP => j.mn = s::JMPOUT, // a tail call inside a copy
                    None => {}
                }
            }
            if let (s::CALL, Some(Some(t))) = (i.mn, target) {
                if let Node::A(s::SYM, Key::Str(t)) = ar.node(t) {
                    let room = chain.len() < self.depth && self.out.len() < self.most;
                    if t != self.name && !chain.contains(&t) && room && (self.inlinable)(t) {
                        if let Some(body) = (self.get)(t).filter(|b| !b.is_empty()) {
                            let b = self.next << 20;
                            self.next += 1;
                            self.used.push(t);
                            let to = ar.c(b);
                            j = Ins { addr, size: i.size, mn: s::SPLICE, ops: [Op::I(Some(to))].into(), table: None };
                            chain.push(t);
                            self.put(ar, body, b, Some(addr.wrapping_add(i.size)), chain);
                            chain.pop();
                        }
                    }
                }
            }
            if let (Some(to), true) = (ret_to, j.is_ret()) {
                let to = ar.c(to);
                let n = i.ops.first().copied().unwrap_or_else(|| Op::I(Some(ar.c(0))));
                j = Ins { addr, size: i.size, mn: s::UNSPLICE, ops: [Op::I(Some(to)), n].into(), table: None };
            }
            self.out.push(j);
        }
    }
}
