//! The code of a COFF object's functions as rows of text, operands at relocations named by their symbol.
use neartriage::coff::Object;
use neartriage::decode::disasm;
use std::collections::{BTreeMap, BTreeSet};

/// (offset in the function, instruction or data)
pub type Rows = Vec<(i64, String)>;

/// What the relocations of a piece of code say, by offset.
#[derive(Default)]
pub struct Relocs {
    pub symbol: BTreeMap<i64, String>,
    /// a 32-bit address: its target's offset in the same piece, None outside it
    pub table: BTreeMap<i64, Option<i64>>,
}

fn relocs(o: &Object, sec: usize) -> Relocs {
    let mut r = Relocs::default();
    for x in &o.sections[sec].relocs {
        r.symbol.insert(x.0 as i64, o.name_of(x.1).to_string());
        if x.2 == if o.x64 { 3 } else { 6 } {
            // ADDR32NB / DIR32
            let (s, off) = o.target(sec, *x);
            r.table.insert(x.0 as i64, (s == Some(sec)).then_some(off));
        }
    }
    r
}

/// Every function of an object, in the symbol table's order. A function's cold pieces (the .text$zy sections its code jumps
/// to: what `counts` and `layout` move out of line) follow its own bytes, at offsets after them.
pub fn functions(path: &str) -> Result<Vec<(String, Rows)>, String> {
    let o = Object::open(path)?;
    let mut out: Vec<(String, Rows)> = vec![];
    for (sec, val, name) in &o.starts {
        let code = &o.sections[*sec].data;
        let end = o.starts.iter().filter(|x| x.0 == *sec && x.1 > *val).map(|x| x.1).min().unwrap_or(code.len());
        let mut rows = sweep(o.x64, code.get(*val..end).unwrap_or(&[]), *val as i64, &relocs(&o, *sec), 0);
        let mut cold = BTreeSet::new();
        for r in &o.sections[*sec].relocs {
            let to = o.places.get(&r.1).and_then(|p| p.0);
            if let Some(c) = to.filter(|c| c != sec && (*val..end).contains(&(r.0 as usize)) && o.sections[*c].name == ".text$zy") {
                cold.insert(c);
            }
        }
        let mut base = (end - val) as i64;
        for c in cold {
            rows.extend(sweep(o.x64, &o.sections[c].data, 0, &relocs(&o, c), 0).into_iter().map(|(a, t)| (base + a, t)));
            base += o.sections[c].data.len() as i64;
        }
        match out.iter_mut().find(|f| f.0 == *name) {
            Some(f) => f.1 = rows,
            None => out.push((name.clone(), rows)),
        }
    }
    Ok(out)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn number(t: &str) -> Option<i64> {
    t.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok())
}

/// One function's bytes, its jump tables read as data: a linear decode would run on through a table, so the code after one
/// would be lost or misread. An instruction never starts on a relocation: an address relocation where one would start is a
/// table entry, `dd 0xTARGET` (`dd SYMBOL` for a case in another section); a byte index table (an operand's address in the
/// function that no branch reaches) is one `db` row; the decode resumes at the next branch or table target. Instructions are
/// decoded at org + offset (an image's address; 0 in an object), the relocations keyed by val + offset.
pub fn sweep(x64: bool, code: &[u8], val: i64, rel: &Relocs, org: i64) -> Rows {
    let n = code.len() as i64;
    let (mut off, mut rows) = (0i64, vec![]);
    let (mut targets, mut datas) = (BTreeSet::new(), BTreeSet::new());
    while off < n {
        if rel.table.contains_key(&(off + val)) || datas.contains(&off) {
            // table data: entries, then up to the next code target
            while let Some(to) = rel.table.get(&(off + val)).filter(|_| off + 4 <= n) {
                rows.push((off, match to {
                    Some(t) => {
                        targets.insert(t - val);
                        format!("dd 0x{:x}", t - val)
                    }
                    None => format!("dd {}", rel.symbol.get(&(off + val)).map_or("", String::as_str)),
                }));
                off += 4;
            }
            if off < n && (datas.contains(&off) || !targets.contains(&off)) {
                let next = targets.range(off + 1..n).next().copied().unwrap_or(n);
                let next = rel.table.range(off + val + 1..next + val).next().map_or(next, |x| x.0 - val);
                if next > off {
                    rows.push((off, format!("db {}", hex(&code[off as usize..next as usize]))));
                }
                off = next;
            }
            continue;
        }
        let at = &code[off as usize..n.min(off + 16) as usize];
        let Some(i) = disasm(at, (org + off) as u64, x64) else {
            rows.push((off, format!("db {}", hex(&at[..1]))));
            off += 1;
            continue;
        };
        let end = off + i.len as i64;
        if i.mn.starts_with('j') || i.mn == "loop" {
            targets.extend(number(&i.ops).map(|t| t - org));
        }
        if i.mn != "call" {
            // a table's address in an operand: data from there
            for to in rel.table.range(off + val..end + val).filter_map(|x| *x.1).filter(|t| (off + 1..n).contains(&(t - val))) {
                let code = matches!(i.mn.as_str(), "lea" | "push" | "mov") && !i.ops.contains("ptr");
                if code { &mut targets } else { &mut datas }.insert(to - val);
            }
        }
        let name = rel.symbol.range(off + val..end + val).next().map(|x| x.1.as_str()).filter(|s| !s.is_empty());
        rows.push((off, format!("{}{}", format!("{} {}", i.mn, i.ops).trim(), name.map(|s| format!("  ; {s}")).unwrap_or_default())));
        off = end;
    }
    rows
}

/// Rows only on one side, without their offsets (`-` a's, `+` b's); jump targets are ignored, or with `exact` the symbols.
pub fn diff(a: &Rows, b: &Rows, exact: bool) -> Vec<String> {
    let key = |r: &Rows| -> Vec<String> {
        r.iter().map(|(_, t)| {
            if exact {
                return t.split_once("  ; ").map_or(t.as_str(), |x| x.0).to_string();
            }
            let (mn, rest) = t.split_once(' ').unwrap_or((t, ""));
            let hex = rest.strip_prefix("0x").map(|h| h.trim_start_matches(|c: char| c.is_ascii_digit() || ('a'..='f').contains(&c)));
            match hex {
                Some(tail) if (mn.starts_with('j') || mn == "loop" || mn == "dd") && !rest.starts_with("0x ") && rest != "0x" => format!("{mn}{tail}"),
                _ => t.clone(),
            }
        }).collect()
    };
    let (a, b) = (key(a), key(b));
    let mut out = vec![];
    for (i1, i2, j1, j2) in crate::difflib::changes(&a, &b) {
        out.extend(a[i1..i2].iter().map(|t| format!("-{t}")).chain(b[j1..j2].iter().map(|t| format!("+{t}"))));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_is_data() {
        // jmp [eax*4+7]; the table: 15, a target outside; ret at 15
        let code = [0xff, 0x24, 0x85, 7, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 0xc3];
        let rel = Relocs { symbol: [(3, "$L".into()), (7, "$M".into()), (11, "_far".into())].into(), table: [(3, Some(7)), (7, Some(15)), (11, None)].into() };
        let r = sweep(false, &code, 0, &rel, 0);
        assert_eq!(r[1..], [(7, "dd 0xf".into()), (11, "dd _far".into()), (15, "ret".into())]);
        assert_eq!(r[0].1, "jmp dword ptr [eax*4 + 7]  ; $L");
        // the table is the last thing
        assert_eq!(sweep(false, &code[..15], 0, &rel, 0).last(), Some(&(11, "dd _far".to_string())));
        assert!(diff(&vec![(0, "jne 0x10".into())], &vec![(4, "jne 0x20".into())], false).is_empty());
        assert_eq!(diff(&vec![(0, "call 0x10  ; a".into())], &vec![(4, "call 0x20".into())], true), ["-call 0x10", "+call 0x20"]);
    }
}
