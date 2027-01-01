//! One instruction as capstone spells it (Intel syntax): inlinefind's decoder gives capstone's mnemonic and operand
//! list; registers, memory operands and immediates are written here at their full width.
use iced_x86::{Decoder, DecoderOptions, Instruction, OpKind, Register};
use inlinefind::code::Op;
use std::collections::HashMap;

pub struct Dis {
    pub mn: String,
    pub ops: String,
    pub len: usize,
    /// (offset, size) of the displacement and of the immediate in the instruction
    pub disp: Option<(usize, usize)>,
    pub imm: Option<(usize, usize)>,
}

/// capstone's numbers: decimal below 10, hex from 10.
pub fn num(v: i64) -> String {
    let a = v.unsigned_abs();
    let s = if a < 10 { a.to_string() } else { format!("{:#x}", a) };
    if v < 0 { format!("-{}", s) } else { s }
}

fn unum(v: u64) -> String {
    if v < 10 { v.to_string() } else { format!("{:#x}", v) }
}

fn reg_name(r: Register) -> String {
    let n = format!("{:?}", r).to_lowercase();
    match n.as_str() {
        "spl" | "bpl" | "sil" | "dil" => n,
        _ if r.is_st() => format!("st({})", r.number()),
        _ if n.starts_with('r') && n.ends_with('l') => format!("{}b", &n[..n.len() - 1]),
        _ => n,
    }
}

fn gpr(fam: &str, bits: u16, high: bool) -> String {
    let body = &fam[1..]; // "ax" .. "di"; r8 .. r15 are their own names
    if let Some(n) = fam.strip_prefix('r') {
        let _ = n;
        return match bits { 8 => format!("{}b", fam), 16 => format!("{}w", fam), 32 => format!("{}d", fam), _ => fam.to_string() };
    }
    match bits {
        64 => format!("r{}", body),
        32 => fam.to_string(),
        16 => body.to_string(),
        _ if high => format!("{}h", &body[..1]),
        _ if matches!(body, "si" | "di" | "sp" | "bp") => format!("{}l", body),
        _ => format!("{}l", &body[..1]),
    }
}

fn mem_size(bits: u16) -> &'static str {
    match bits {
        8 => "byte ptr ", 16 => "word ptr ", 32 => "dword ptr ", 48 => "fword ptr ", 64 => "qword ptr ", 80 => "xword ptr ",
        128 => "xmmword ptr ", 256 => "ymmword ptr ", 512 => "zmmword ptr ", _ => "",
    }
}

/// The instruction at `code[0..]` (address `at`); None where capstone would give none.
pub fn disasm(code: &[u8], at: u64, x64: bool) -> Option<Dis> {
    if code.is_empty() {
        return None;
    }
    let bytes = &code[..code.len().min(16)];
    let mut ar = inlinefind::expr::Arena::new();
    let arch = if x64 { inlinefind::slim::Arch::X64 } else { inlinefind::slim::Arch::X86 };
    let low = at as u32;
    let got = inlinefind::code::decode(&mut ar, bytes, low, arch, &HashMap::new());
    let first = got.all().first().filter(|i| i.addr == low)?;
    let mut d = Decoder::with_ip(if x64 { 64 } else { 32 }, bytes, at, DecoderOptions::NONE);
    let mut i = Instruction::default();
    d.decode_out(&mut i);
    let len = first.size as usize;
    let k = if i.is_invalid() { None } else { Some(d.get_constant_offsets(&i)) };
    // capstone's name of `f3 c3`, the two-byte return
    let mn = match first.mn.as_str() {
        "ret" if bytes[0] == 0xf3 => "repz ret".to_string(),
        "fcomip" => "fcompi".to_string(),
        "fucomip" => "fucompi".to_string(),
        other => other.to_string(),
    };
    let branch = (0..i.op_count()).any(|n| matches!(i.op_kind(n), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64));
    let logic = matches!(mn.as_str(), "and" | "or" | "xor" | "test" | "mov" | "movabs");
    let mut bits_of_first = if x64 { 64 } else { 32 };
    let mut out = vec![];
    for op in first.ops.iter() {
        out.push(match op {
            Op::R(f, bits, high) => {
                if out.is_empty() {
                    bits_of_first = *bits;
                }
                gpr(f.as_str(), *bits, *high)
            }
            Op::F(n) => format!("st({})", n),
            Op::X(n) | Op::O(n) => {
                let n = n.as_str();
                n.to_string()
            }
            Op::I(v) => {
                let v32 = v.and_then(|v| ar.as_c(v)).map_or(0, |v| v as u32);
                if branch {
                    let t = if x64 { i.near_branch_target() } else { v32 as u64 };
                    unum(t)
                } else {
                    // the immediate at its full width
                    let mut full = v32 as i32 as i64;
                    for n in 0..i.op_count() {
                        if matches!(i.op_kind(n), OpKind::Immediate64 | OpKind::Immediate32to64 | OpKind::Immediate8to64) {
                            full = i.immediate(n) as i64;
                        }
                    }
                    if logic {
                        let w = if out.is_empty() { 32 } else { bits_of_first.max(8) };
                        unum(if w >= 64 { full as u64 } else { full as u64 & ((1u64 << w) - 1) })
                    } else if let Some(w) = full_width(&i).filter(|_| full < 0) {
                        unum(full as u64 & ((1u64 << w) - 1)) // not sign-extended: capstone writes it unsigned
                    } else if mn.starts_with("ret") || mn == "enter" || mn == "int" || full >= 0 {
                        unum(if full < 0 { v32 as u64 } else { full as u64 })
                    } else {
                        num(full)
                    }
                }
            }
            Op::M(m) => {
                if mn.starts_with("mov") || mn.contains(' ') || mn.starts_with("cmps") || mn.starts_with("stos") {
                    bits_of_first = if out.is_empty() { m.bits } else { bits_of_first };
                } else if out.is_empty() {
                    bits_of_first = m.bits;
                }
                memory(&i, m, mn.as_str())
            }
        });
    }
    if mn == "fxch" && out.len() == 2 && out[0] == "st(0)" {
        out.remove(0);
    }
    let field = |has: bool, off: usize, size: usize| (has && size > 0).then_some((off, size));
    Some(Dis {
        ops: out.join(", "),
        mn,
        len,
        disp: k.as_ref().and_then(|k| field(k.has_displacement(), k.displacement_offset(), k.displacement_size())),
        imm: k.as_ref().and_then(|k| field(k.has_immediate(), k.immediate_offset(), k.immediate_size())),
    })
}

/// The width of an immediate that fills its operand (no sign extension from a shorter one).
fn full_width(i: &Instruction) -> Option<u32> {
    (0..i.op_count()).find_map(|n| match i.op_kind(n) {
        OpKind::Immediate8 => Some(8),
        OpKind::Immediate16 => Some(16),
        OpKind::Immediate32 => Some(32),
        _ => None,
    })
}

fn memory(i: &Instruction, m: &inlinefind::code::Mem, mn: &str) -> String {
    let size = if mn == "lea" { "" } else { mem_size(m.bits) };
    let string = mn.ends_with("movsb") || mn.ends_with("movsw") || mn.ends_with("movsd") && i.is_string_instruction()
        || mn.contains("stos") || mn.contains("lods") || mn.contains("scas") || mn.contains("cmps") && i.is_string_instruction()
        || mn.ends_with("movsq");
    if string {
        let base = m.base.map_or("", |b| b.as_str());
        let base = if i.code_size() == iced_x86::CodeSize::Code64 { base.replacen('e', "r", 1) } else { base.to_string() };
        let es = if base.ends_with("di") { "es:" } else { "" };
        return format!("{}{}[{}]", size, es, base);
    }
    let seg = match i.segment_prefix() {
        Register::None => String::new(),
        r => format!("{}:", reg_name(r)),
    };
    let mut body = String::new();
    let base = i.memory_base();
    let index = i.memory_index();
    if base != Register::None {
        body = reg_name(base);
    }
    if index != Register::None {
        if !body.is_empty() {
            body.push_str(" + ");
        }
        body.push_str(&reg_name(index));
        if i.memory_index_scale() > 1 {
            body.push_str(&format!("*{}", i.memory_index_scale()));
        }
    }
    let wide = matches!(i.memory_displ_size(), 8) || i.code_size() == iced_x86::CodeSize::Code64;
    let mut disp = if wide { i.memory_displacement64() as i64 } else { i.memory_displacement32() as i32 as i64 };
    if base == Register::RIP || base == Register::EIP {
        disp = i.memory_displacement64().wrapping_sub(i.next_ip()) as i64;
        if base == Register::EIP {
            disp = disp as i32 as i64;
        }
    }
    if body.is_empty() {
        let v = if wide { i.memory_displacement64() } else { i.memory_displacement32() as u64 };
        body = unum(v);
    } else if disp != 0 {
        body.push_str(if disp < 0 { " - " } else { " + " });
        body.push_str(&unum(disp.unsigned_abs()));
    }
    format!("{}{}[{}]", size, seg, body)
}
