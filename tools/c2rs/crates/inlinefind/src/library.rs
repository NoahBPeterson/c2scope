//! The project's own functions (inlinefind.py's make_lib and Lib): read from its units' objects, each as compiled and
//! once more with the calls of other functions of the library replaced by their code.
use crate::code::{splice, Insns, Obj};
use crate::expr::Arena;
use crate::flow::{analyse, Callee};
use crate::slim::{get, num, Arch, Slim};
use crate::sym::Sym;
use std::collections::HashMap;

const MAGIC: &[u8] = b"c2scope inlinefind library 1\n";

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
    Library { arch, data, fns }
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
            f.raw.write(ar, &mut o);
            if let Some(w) = &f.whole {
                w.write(ar, &mut o);
            }
        }
        std::fs::write(path, o).map_err(|e| format!("{path}: {e}"))
    }

    /// Hand each function of the file to `each`, one at a time: together they are large.
    pub fn read(path: &str, ar: &mut Arena, mut each: impl FnMut(&mut Arena, Entry)) -> Result<HashMap<Sym, Vec<u8>>, String> {
        let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let mut d = b.strip_prefix(MAGIC).ok_or_else(|| {
            format!("{path} is not a library this version made: run `inlinefind.py lib` again")
        })?;
        (|| {
            get(&mut d)?;
            let mut data = HashMap::new();
            for _ in 0..get(&mut d)? {
                data.insert(name(&mut d)?, take(&mut d)?.to_vec());
            }
            for _ in 0..get(&mut d)? {
                let n = name(&mut d)?;
                let size = get(&mut d)? as u32;
                let spliced = (0..get(&mut d)?).map(|_| name(&mut d)).collect::<Option<Vec<_>>>()?;
                let raw = Slim::read(&mut d, ar)?;
                let whole = if spliced.is_empty() { None } else { Some(Slim::read(&mut d, ar)?) };
                each(ar, Entry { name: n, size, raw, whole, spliced });
            }
            Some(data)
        })()
        .ok_or_else(|| format!("{path} is damaged: run `inlinefind.py lib` again"))
    }
}
