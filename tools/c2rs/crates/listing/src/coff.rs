//! COFF objects (tools/coff.py): sections with their relocations, function symbols, a split function's cold parts.
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub struct Section {
    pub name: String,
    pub data: Vec<u8>,
    pub relocs: Vec<(u32, u32, u16)>,
    pub code: bool,
}

#[derive(Clone)]
pub struct Func {
    pub name: String,
    pub sec: usize,
    pub off: usize,
    pub size: usize,
}

pub struct Object {
    pub x64: bool,
    pub sections: Vec<Section>,
    pub names: HashMap<u32, String>,
    /// symbol index -> (section index or None, value)
    pub places: HashMap<u32, (Option<usize>, i64)>,
    /// COMDAT section -> the section it is associated with
    pub owner: BTreeMap<usize, usize>,
    pub starts: Vec<(usize, usize, String)>,
    pub functions: Vec<Func>,
    /// symbol name -> (section, value) of a function symbol (parse_coff's table)
    pub symbols: HashMap<String, (usize, usize)>,
}

const FUNCLET: [&str; 11] = ["$", "__ehhandler$", "__unwindfunclet$", "__catch$", "__tryend$", "?dtor$", "?catch$", "?fin$",
    "?filt$", "?unwind$", "?catchall$"];

/// An x86 or AMD64 COFF object, or one of cl's anonymous objects (/GL, /bigobj), by its first bytes.
pub fn is_object(path: &str) -> bool {
    use std::io::Read;
    let mut h = [0u8; 20];
    if std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut h)).is_err() {
        return false;
    }
    let u16at = |o: usize| u16::from_le_bytes([h[o], h[o + 1]]);
    let (mach, nsec, opt) = (u16at(0), u16at(2), u16at(16));
    matches!(mach, 0x14c | 0x8664) && opt == 0 && nsec > 0 || (mach, nsec) == (0, 0xffff)
}

/// The size of a relocation's field.
pub fn reloc_size(x64: bool, typ: u16) -> usize {
    match (x64, typ) {
        (true, 1) => 8,
        (true, 0xA) => 2,
        (true, 0xC) => 1,
        (true, 0xB) => 4,
        (false, 0xA) => 2,
        _ => 4,
    }
}

impl Object {
    pub fn open(path: &str) -> Result<Object, String> {
        let b = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        Object::parse(&b).map_err(|e| format!("{}: {}", path, e))
    }

    fn parse(b: &[u8]) -> Result<Object, String> {
        let get = |o: usize, n: usize| -> Result<u64, String> {
            let s = o.checked_add(n).and_then(|e| b.get(o..e)).ok_or("not a COFF object (cut short)")?;
            Ok(s.iter().rev().fold(0, |a, c| a << 8 | *c as u64))
        };
        let (mach, nsec) = (get(0, 2)?, get(2, 2)? as usize);
        if (mach, nsec) == (0, 0xffff) {
            return Err("a /GL or /bigobj object is not supported (compile without them)".into());
        }
        if mach != 0x14c && mach != 0x8664 {
            return Err(format!("machine 0x{:x} is neither x86 nor x64", mach));
        }
        let x64 = mach == 0x8664;
        let (symoff, nsym, opt) = (get(8, 4)? as usize, get(12, 4)? as u32, get(16, 2)? as usize);
        let strtab = symoff + nsym as usize * 18;
        let cstr = |o: usize| -> String {
            let s = b.get(o..).unwrap_or(&[]);
            s.iter().take_while(|c| **c != 0).map(|c| *c as char).collect()
        };
        let mut sections = vec![];
        for i in 0..nsec {
            let h = 20 + opt + i * 40;
            let nm = b.get(h..h + 8).ok_or("not a COFF object (cut short)")?;
            let (size, rawp, relp, nrel, ch) = (get(h + 16, 4)? as usize, get(h + 20, 4)? as usize, get(h + 24, 4)? as usize,
                get(h + 32, 2)? as usize, get(h + 36, 4)?);
            let short: String = nm.iter().take_while(|c| **c != 0).map(|c| *c as char).collect();
            let name = match short.strip_prefix('/').and_then(|n| n.parse::<usize>().ok()) {
                Some(o) => cstr(strtab + o),
                None => short,
            };
            let data = if rawp != 0 { b.get(rawp..(rawp + size).min(b.len())).unwrap_or(&[]).to_vec() } else { vec![] };
            let mut relocs = vec![];
            for k in 0..nrel {
                let r = relp + k * 10;
                relocs.push((get(r, 4)? as u32, get(r + 4, 4)? as u32, get(r + 8, 2)? as u16));
            }
            sections.push(Section { name, data, relocs, code: ch & 0x20 != 0 });
        }
        let mut o = Object { x64, sections, names: HashMap::new(), places: HashMap::new(), owner: BTreeMap::new(), starts: vec![],
            functions: vec![], symbols: HashMap::new() };
        let mut i = 0u32;
        while i < nsym {
            let at = symoff + i as usize * 18;
            let raw = b.get(at..at + 8).ok_or("not a COFF object (cut short)")?;
            let name = if raw[..4] == [0; 4] {
                cstr(strtab + get(at + 4, 4)? as usize)
            } else {
                raw.iter().take_while(|c| **c != 0).map(|c| *c as char).collect()
            };
            let (val, sec, typ, cls, naux) = (get(at + 8, 4)? as usize, get(at + 12, 2)? as u16 as i16, get(at + 14, 2)?,
                get(at + 16, 1)?, get(at + 17, 1)? as u32);
            let sec = (sec > 0 && (sec as usize) <= o.sections.len()).then(|| sec as usize - 1);
            o.names.insert(i, name.clone());
            o.places.insert(i, (sec, val as i64));
            if let Some(s) = sec {
                if matches!(cls, 2 | 3) && typ & 0x20 != 0 && o.sections[s].code {
                    o.starts.push((s, val, name.clone()));
                    o.symbols.entry(name.clone()).or_insert((s, val));
                }
                if cls == 3 && naux > 0 && val == 0 && typ == 0 && get(at + 18 + 14, 1)? == 5 {
                    o.owner.insert(s, (get(at + 18 + 12, 2)? as usize).wrapping_sub(1));
                }
            }
            i += 1 + naux;
        }
        for (s, off, name) in &o.starts {
            let end = o.starts.iter().filter(|x| x.0 == *s && x.1 > *off).map(|x| x.1).min().unwrap_or(o.sections[*s].data.len());
            if !FUNCLET.iter().any(|f| name.starts_with(f)) {
                o.functions.push(Func { name: name.clone(), sec: *s, off: *off, size: end.saturating_sub(*off) });
            }
        }
        Ok(o)
    }

    pub fn name_of(&self, sym: u32) -> &str {
        self.names.get(&sym).map_or("", String::as_str)
    }

    /// (section index or None, offset) a relocation of section si refers to.
    pub fn target(&self, si: usize, r: (u32, u32, u16)) -> (Option<usize>, i64) {
        let (off, n) = (r.0 as usize, reloc_size(self.x64, r.2));
        let d = &self.sections[si].data;
        let s = d.get(off..(off + n).min(d.len())).unwrap_or(&[]);
        let mut add = s.iter().rev().fold(0u64, |a, c| a << 8 | *c as u64) as i64;
        if !s.is_empty() && s.len() < 8 {
            let sh = 64 - 8 * s.len() as u32;
            add = (add << sh) >> sh;
        }
        let (sec, val) = self.places.get(&r.1).copied().unwrap_or((None, 0));
        (sec, val + add)
    }

    fn refs(&self, si: usize, lo: usize, hi: usize) -> Vec<(usize, i64)> {
        let mut out = vec![];
        for r in &self.sections[si].relocs {
            if (lo..hi).contains(&(r.0 as usize)) {
                let (s, o) = self.target(si, *r);
                if let Some(s) = s {
                    if s != si && self.sections[s].code && !self.starts.iter().any(|x| x.0 == s && x.1 as i64 == o) {
                        out.push((s, o));
                    }
                }
            }
        }
        out
    }

    /// {section: offsets reached} from one function, through its cold parts.
    fn reach(&self, f: &Func) -> BTreeMap<usize, BTreeSet<i64>> {
        let mut got: BTreeMap<usize, BTreeSet<i64>> = BTreeMap::new();
        let mut todo = self.refs(f.sec, f.off, f.off + f.size);
        while let Some((s, o)) = todo.pop() {
            if s == f.sec || self.sections[s].name.starts_with(".text$x") || self.starts.iter().any(|x| x.0 == s) {
                continue;
            }
            let new = !got.contains_key(&s);
            got.entry(s).or_default().insert(o);
            if new && self.owner.get(&s) == Some(&f.sec) {
                todo.extend(self.refs(s, 0, self.sections[s].data.len()));
            }
        }
        got
    }

    /// ([(section, start, end)], [warning]) of the function's code outside its own section.
    pub fn cold(&self, name: &str) -> (Vec<(usize, usize, usize)>, Vec<String>) {
        let Some(f) = self.functions.iter().find(|f| f.name == name) else { return (vec![], vec![]) };
        let (mut out, mut warn): (Vec<(usize, usize, usize)>, Vec<String>) = (vec![], vec![]);
        let mut others: Option<Vec<BTreeMap<usize, BTreeSet<i64>>>> = None;
        for (s, at) in self.reach(f) {
            let end = self.sections[s].data.len();
            if self.owner.get(&s) == Some(&f.sec) {
                out.push((s, 0, end));
                continue;
            }
            let others = others.get_or_insert_with(|| self.functions.iter().filter(|g| g.name != name).map(|g| self.reach(g)).collect());
            let rest: Vec<&BTreeSet<i64>> = others.iter().filter_map(|g| g.get(&s)).collect();
            let lo = *at.iter().next().unwrap_or(&0);
            let max = *at.iter().next_back().unwrap_or(&0);
            let hi = rest.iter().filter_map(|g| g.iter().next().copied()).filter(|m| *m > lo).min().unwrap_or(end as i64);
            if rest.iter().any(|g| g.iter().next_back().is_some_and(|m| *m > lo) && g.iter().next().is_some_and(|m| *m < lo)) || max >= hi {
                warn.push(format!("the cold part of {} in section {} ({}) is mixed with other functions' and not read", name, s + 1,
                    self.sections[s].name));
            } else {
                let start = if rest.iter().any(|g| g.iter().next().is_some_and(|m| *m < lo)) { lo.max(0) as usize } else { 0 };
                out.push((s, start, (hi.max(0) as usize).min(end)));
            }
        }
        for (s, o) in &self.owner {
            if *o == f.sec && self.sections[*s].code && !out.iter().any(|x| x.0 == *s) && !self.sections[*s].data.is_empty()
                && !self.sections[*s].name.starts_with(".text$x")
            {
                warn.push(format!("section {} ({}, {} bytes) belongs to {} and nothing jumps there: not read", s + 1,
                    self.sections[*s].name, self.sections[*s].data.len(), name));
            }
        }
        (out, warn)
    }
}
