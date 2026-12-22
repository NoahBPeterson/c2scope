//! What the analysis needs of a PE image: the sections' own bytes, which addresses are read-only data, the imports by
//! the address of their slot. Uninitialised data is read as zeros and takes no memory.
use crate::slim::Arch;
use crate::sym::Sym;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};

struct Part {
    lo: u32,
    hi: u64,
    raw: Vec<u8>,
}

pub struct Img {
    pub path: String,
    /// the low 32 bits of the image base: every address here is one of 32 bits
    pub base: u32,
    pub end: u64,
    pub arch: Arch,
    parts: Vec<Part>,
    code: Vec<(u32, u64)>,
    ro: Vec<(u32, u64)>,
    pub imports: HashMap<u32, Sym>,
}

fn at(b: &[u8], o: usize, n: usize) -> Result<u64, String> {
    let x = o.checked_add(n).and_then(|e| b.get(o..e)).ok_or("not a PE image (cut short)")?;
    Ok(x.iter().rev().fold(0, |a, c| a << 8 | *c as u64))
}

/// The name of a function imported by number, where it is known.
fn ordinal(dll: &str, n: u32) -> String {
    let mut here = false;
    for ln in include_str!("ordinals.txt").lines() {
        if let Some(names) = ln.strip_prefix("dll ") {
            here = names.split(' ').any(|d| d == dll);
        } else if let Some((k, name)) = ln.split_once(' ').filter(|_| here) {
            if k.parse() == Ok(n) {
                return name.into();
            }
        }
    }
    format!("ord{}", n)
}

impl Img {
    pub fn open(path: &str) -> Result<Img, String> {
        Img::load(path).map_err(|e| format!("{}: {}", path, e))
    }

    fn load(path: &str) -> Result<Img, String> {
        let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut read = |from: u64, n: u64| -> Result<Vec<u8>, String> {
            let mut b = vec![];
            f.seek(SeekFrom::Start(from)).map_err(|e| e.to_string())?;
            f.by_ref().take(n).read_to_end(&mut b).map_err(|e| e.to_string())?;
            Ok(b)
        };
        let h = read(0, 0x1000)?;
        if h.get(..2) != Some(b"MZ") {
            return Err("not a PE image".into());
        }
        let pe = at(&h, 0x3c, 4)?;
        let h = read(pe, 24 + 0xffff + 96 * 40)?;
        if h.get(..4) != Some(b"PE\0\0") {
            return Err("not a PE image".into());
        }
        let u = |o: usize, n: usize| at(&h, o, n);
        let arch = if u(4, 2)? == 0x8664 { Arch::X64 } else { Arch::X86 };
        let (nsec, opt) = (u(6, 2)? as usize, u(20, 2)? as usize);
        let plus = u(24, 2)? == 0x20b;
        let base = if plus { u(24 + 24, 8)? } else { u(24 + 28, 4)? } as u32;
        let align = u(24 + 36, 4)?;
        let mut i = Img {
            path: path.into(),
            base,
            end: base as u64 + u(24 + 56, 4)?,
            arch,
            parts: vec![],
            code: vec![],
            ro: vec![],
            imports: HashMap::new(),
        };
        for n in 0..nsec {
            let o = 24 + opt + n * 40;
            let (vs, va, size, raw, ch) = (u(o + 8, 4)?, u(o + 12, 4)?, u(o + 16, 4)?, u(o + 20, 4)?, u(o + 36, 4)?);
            let lo = base.wrapping_add(va as u32);
            let hi = lo as u64 + vs.max(size);
            let from = if align < 0x200 { raw } else { raw / 0x200 * 0x200 }; // (the loader rounds it down, and pefile)
            i.parts.push(Part { lo, hi, raw: read(from, size)? });
            if ch & 0x2000_0000 != 0 {
                i.code.push((lo, hi));
            } else if ch & 0x8000_0000 == 0 {
                i.ro.push((lo, hi));
            }
        }
        let dir = 24 + if plus { 112 } else { 96 } + 8;
        if dir + 8 <= 24 + opt {
            let rva = u(dir, 4)? as u32;
            if rva != 0 {
                i.read_imports(rva, if plus { 8 } else { 4 });
            }
        }
        Ok(i)
    }

    fn text(&self, mut va: u32) -> String {
        let mut t = String::new();
        while let Some(c) = self.byte(va).filter(|c| *c != 0 && t.len() < 1024) {
            t.push(c as char);
            va = va.wrapping_add(1);
        }
        t
    }

    fn read_imports(&mut self, rva: u32, word: u32) {
        let mut d = self.base.wrapping_add(rva);
        for _ in 0..4096 {
            let (names, dll, slots) = (self.word(d), self.word(d.wrapping_add(12)), self.word(d.wrapping_add(16)));
            if slots == 0 || dll == 0 {
                break;
            }
            d = d.wrapping_add(20);
            let dll = self.text(self.base.wrapping_add(dll)).to_lowercase();
            let names = self.base.wrapping_add(if names != 0 { names } else { slots });
            for k in 0..65536u32 {
                let e = names.wrapping_add(k * word);
                let v = self.word(e);
                let top = if word == 8 { self.word(e.wrapping_add(4)) } else { v };
                if v == 0 && top == 0 {
                    break;
                }
                let name = if top & 0x8000_0000 != 0 {
                    ordinal(&dll, v & 0xffff)
                } else {
                    self.text(self.base.wrapping_add(v).wrapping_add(2))
                };
                self.imports.insert(self.base.wrapping_add(slots).wrapping_add(k * word), Sym::new(&name));
            }
        }
    }

    fn part(&self, va: u32) -> Option<&Part> {
        self.parts.iter().find(|p| p.lo <= va && (va as u64) < p.hi)
    }

    fn byte(&self, va: u32) -> Option<u8> {
        self.part(va).map(|p| p.raw.get((va - p.lo) as usize).copied().unwrap_or(0))
    }

    /// n bytes at va, fewer at the end of a section, none outside; what the file has no bytes for is 0.
    pub fn read(&self, va: u32, n: usize) -> std::borrow::Cow<'_, [u8]> {
        let Some(p) = self.part(va) else { return (&[][..]).into() };
        let n = n.min((p.hi - va as u64) as usize);
        let lo = (va - p.lo) as usize;
        if let Some(b) = p.raw.get(lo..lo + n) {
            return b.into();
        }
        let mut b = p.raw.get(lo.min(p.raw.len())..).unwrap_or(&[]).to_vec();
        b.resize(n, 0);
        b.into()
    }

    /// The little-endian dword at va (0 outside the image).
    pub fn word(&self, va: u32) -> u32 {
        self.read(va, 4).iter().rev().fold(0, |a, b| a << 8 | *b as u32)
    }

    pub fn inside(&self, v: u32) -> bool {
        self.base <= v && (v as u64) < self.end
    }
    pub fn readonly(&self, v: u32) -> bool {
        self.ro.iter().any(|(lo, hi)| *lo <= v && (v as u64) < *hi)
    }
    pub fn is_code(&self, v: u32) -> bool {
        self.code.iter().any(|(lo, hi)| *lo <= v && (v as u64) < *hi)
    }
}
