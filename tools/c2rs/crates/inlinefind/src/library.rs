//! The project's own functions (inlinefind.py's make_lib and Lib): read from its units' objects, each as compiled and
//! once more with the calls of other functions of the library replaced by their code.
use crate::code::{splice, Insns, Obj};
use crate::expr::Arena;
use crate::flow::{analyse, Callee};
use crate::slim::{get, num, Arch, Slim};
use crate::sym::Sym;
use std::collections::HashMap;

const MAGIC: &[u8] = b"c2scope inlinefind library 3\n";

pub struct Entry {
    pub name: Sym,
    pub size: u32,
    pub raw: Slim,
    /// with the calls of `spliced` replaced by their code
    pub whole: Option<Slim>,
    pub spliced: Vec<Sym>,
}

pub struct Library {
    pub arch: Arch,
    /// string constants, for telling one string from another
    pub data: HashMap<Sym, Vec<u8>>,
    pub fns: Vec<Entry>,
    /// units that are not in it because they did not compile
    pub missing: Vec<String>,
}

pub fn make(ar: &mut Arena, objs: &[String], max_size: u32) -> Library {
    let mut arch = Arch::X86;
    let mut data = HashMap::new();
    let mut order: Vec<(Sym, u32)> = vec![];
    let mut code: HashMap<Sym, (Insns, u32)> = HashMap::new();
    for path in objs {
        let o = match Obj::open(path) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("inlinefind: {e}");
                continue;
            }
        };
        arch = o.arch;
        data.extend(o.data.iter().map(|(k, v)| (*k, v.clone())));
        for (n, _, _, size) in &o.fns {
            if code.contains_key(n) || *size > max_size * 4 {
                continue;
            }
            if let Some(i) = o.insns(ar, *n) {
                code.insert(*n, (i, *size));
                order.push((*n, *size));
            }
        }
    }
    let pops: HashMap<Sym, i64> = code.iter().filter_map(|(n, c)| Some((*n, c.0.pops(ar)?))).collect();
    let pop = |c: Callee| match c {
        Callee::Name(n) => pops.get(&n).copied(),
        Callee::Va(_) => None,
    };
    let mut fns = vec![];
    for (name, size) in order {
        if size > max_size {
            continue;
        }
        let Some(f) = analyse(ar, &code[&name].0, 0, arch, None, &pop, &data) else { continue };
        let raw = f.slim(size);
        let (ins, used) =
            splice(ar, &|n| code.get(&n).map(|c| &c.0), name, &|n| code.get(&n).is_some_and(|c| c.1 <= max_size), 5, 3000);
        let mut e = Entry { name, size, raw, whole: None, spliced: vec![] };
        if !used.is_empty() {
            if let Some(f) = analyse(ar, &ins, 0, arch, None, &pop, &data) {
                e.whole = Some(f.slim(size));
                e.spliced = used;
            }
        }
        fns.push(e);
    }
    data.retain(|k, _| k.as_str().starts_with("??_C@"));
    Library { arch, data, fns, missing: vec![] }
}

fn text(o: &mut Vec<u8>, t: &[u8]) {
    num(o, t.len() as u64);
    o.extend_from_slice(t);
}

fn take<'a>(d: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = get(d)? as usize;
    let (a, b) = d.split_at_checked(n)?;
    *d = b;
    Some(a)
}

fn name(d: &mut &[u8]) -> Option<Sym> {
    Some(Sym::new(std::str::from_utf8(take(d)?).ok()?))
}

impl Library {
    pub fn save(&self, ar: &Arena, path: &str) -> Result<(), String> {
        let mut o = MAGIC.to_vec();
        num(&mut o, (self.arch == Arch::X64) as u64);
        num(&mut o, self.missing.len() as u64);
        self.missing.iter().for_each(|u| text(&mut o, u.as_bytes()));
        num(&mut o, self.data.len() as u64);
        let mut keys: Vec<&Sym> = self.data.keys().collect();
        keys.sort_by_key(|k| k.as_str());
        for k in keys {
            text(&mut o, k.as_str().as_bytes());
            text(&mut o, &self.data[k]);
        }
        num(&mut o, self.fns.len() as u64);
        for f in &self.fns {
            text(&mut o, f.name.as_str().as_bytes());
            num(&mut o, f.size as u64);
            num(&mut o, f.spliced.len() as u64);
            f.spliced.iter().for_each(|n| text(&mut o, n.as_str().as_bytes()));
            let mut b = vec![];
            f.raw.write(ar, &mut b);
            if let Some(w) = &f.whole {
                w.write(ar, &mut b);
            }
            text(&mut o, &b);
        }
        std::fs::write(path, o).map_err(|e| format!("{path}: {e}"))
    }

    /// The library of a file: its string constants, its functions still as bytes.
    pub fn open(path: &str) -> Result<Stored, String> {
        let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let again = |what: &str| format!("{path} {what}: run `inlinefind.py lib` again");
        let mut d = b.strip_prefix(MAGIC).ok_or_else(|| again("is not a library this version made"))?;
        (|| {
            get(&mut d)?;
            let missing = (0..get(&mut d)?).map(|_| String::from_utf8(take(&mut d)?.to_vec()).ok()).collect::<Option<Vec<_>>>()?;
            let mut data = HashMap::new();
            for _ in 0..get(&mut d)? {
                data.insert(name(&mut d)?, take(&mut d)?.to_vec());
            }
            let mut fns = vec![];
            for _ in 0..get(&mut d)? {
                let n = name(&mut d)?;
                let size = get(&mut d)? as u32;
                let spliced = (0..get(&mut d)?).map(|_| name(&mut d)).collect::<Option<Vec<_>>>()?;
                fns.push(Packed { name: n, size, spliced, bytes: take(&mut d)?.to_vec() });
            }
            Some(Stored { data, fns, missing })
        })()
        .ok_or_else(|| again("is damaged"))
    }
}

pub struct Stored {
    pub data: HashMap<Sym, Vec<u8>>,
    pub fns: Vec<Packed>,
    pub missing: Vec<String>,
}

pub struct Packed {
    pub name: Sym,
    pub size: u32,
    spliced: Vec<Sym>,
    bytes: Vec<u8>,
}

impl Packed {
    pub fn unpack(&self, ar: &mut Arena) -> Option<Entry> {
        let mut d = &self.bytes[..];
        let raw = Slim::read(&mut d, ar)?;
        let whole = if self.spliced.is_empty() { None } else { Some(Slim::read(&mut d, ar)?) };
        Some(Entry { name: self.name, size: self.size, raw, whole, spliced: self.spliced.clone() })
    }
}
