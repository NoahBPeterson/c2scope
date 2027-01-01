//! `c2force.py --hookchk` for a cl 17.00 build: every point c2force hooks, in the build's pristine c2.dll, must be a place
//! where a jump can be written.
use crate::stop::{stop, Result};
use neartriage::decode::disasm;
use std::collections::{BTreeMap, BTreeSet};
use toolchain::builds::Hex;
use toolchain::error::io;
use toolchain::points::{ConvPoints, FramePoints, RegPoint};
use toolchain::{image, workspace::Workspace};

/// {name: address} of every place the build's table hooks.
fn points(ws: &Workspace) -> Result<BTreeMap<String, u32>> {
    let b = ws.build()?;
    let f = b.force();
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    let mut put = |name: &str, at: Option<Hex>| {
        if let Some(h) = at {
            out.insert(name.into(), h.0);
        }
    };
    put("reg", f.reg.as_ref().map(RegPoint::at));
    if let Some(s) = &f.slot {
        put("slot", Some(s.at));
        put("colour", s.colour);
        put("elem", s.elem.as_ref().map(|e| e.at));
    }
    put("layout", f.layout.as_ref().map(|l| l.at));
    put("speed", f.speed.as_ref().map(|s| s.0));
    if let Some(ConvPoints::V17(v)) = &f.conv {
        put("conv", v.first().copied());
        put("convend", v.get(5).copied());
    }
    put("convalign", f.conv_align.as_ref().and_then(|v| v.first().copied()));
    // the padded parameter order: RdrEntry, RdrFunction
    put("convparams_entry", f.conv_params.as_ref().and_then(|v| v.first().copied()));
    put("convparams_call", f.conv_params.as_ref().and_then(|v| v.get(1).copied()));
    put("order", f.order.as_ref().map(|o| o.at));
    put("swap", f.swap.as_ref().map(|s| s.at));
    put("pick", f.sched.as_ref().map(|s| s.pick));
    put("region", f.sched.as_ref().map(|s| s.region));
    put("invoke", f.invoke); // several files in one process: _InvokeCompilerPassW's entry
    put("spill", f.spill.as_ref().map(|s| s.at));
    put("fpreg", f.fpreg.as_ref().map(|s| s.at));
    put("recalcload", f.recalcload.as_ref().map(|s| s.at));
    put("recalc7", f.recalc7.as_ref().map(|s| s.at));
    for (k, at) in (1..).zip(f.speed_ncolor.iter().flat_map(|s| &s.points)) {
        put(&format!("speed_ncolor_{k}"), Some(*at)); // NColor's prologue, and where its two callers go on
    }
    if let Some(s) = &f.shrinkwrap {
        put("shrinkwrap_prolog", Some(s.prolog));
        put("shrinkwrap_gate", Some(s.gate));
        put("shrinkwrap_locs", Some(s.locs));
    }
    for (_, name, at) in f.flow.iter().flat_map(|x| x.all()) {
        put(&format!("flow_{name}"), Some(at.0));
    }
    if let Some(i) = &f.inline {
        for (name, at) in [("top", i.top), ("sict", i.sict), ("icgd", i.icgd), ("cc", i.cc), ("nodeat", i.nodeat)] {
            put(&format!("inline_{name}"), at);
        }
    }
    for c in f.counts.iter().flat_map(|c| &c.points) {
        put(&format!("counts_{}", c.point), Some(c.at));
    }
    if let Some(FramePoints::V17(v)) = &f.frame {
        // points 1, 2 and `pad`'s 3 to 6
        for (k, i) in (1..).zip([0usize, 1, 8, 9, 10, 12]) {
            put(&format!("frame_{k}"), v.get(i).copied());
        }
    }
    Ok(out)
}

/// (address, bytes) of .text.
fn text(b: &[u8]) -> Option<(u32, u32)> {
    let word = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?));
    let half = |o: usize| Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize);
    let pe = word(0x3c)? as usize;
    (0..half(pe + 6)?).map(|k| (pe + 24).checked_add(half(pe + 20).unwrap_or(0) + 40 * k)).find_map(|h| {
        let h = h?;
        (b.get(h..h + 8)? == b".text\0\0\0").then(|| Some((word(h + 12)?, word(h + 8)?)))?
    })
}

/// Whole instructions over the 5 displaced bytes, none of them a call (its return address would be in the stub), and no branch
/// into them. -> the problems.
pub fn check(ws: &Workspace) -> Result<Vec<String>> {
    let path = ws.original_c2(&ws.build_id());
    let raw = io(&path, std::fs::read(&path))?;
    let (Some(pe), Some((lo, size))) = (image::Pe::parse(&raw), text(&raw)) else { return stop(format!("{path}: no PE image")) };
    let pts = points(ws)?;
    let mut bad = vec![];
    let row = |va: u32| disasm(pe.read(va, 16), va as u64, false);
    let mut inner: BTreeMap<u32, &str> = BTreeMap::new();
    for (name, &va) in &pts {
        let mut n = 0u32;
        while n < 5 {
            let Some(i) = row(va + n) else { break };
            n += i.len as u32;
        }
        if n < 5 {
            bad.push(format!("{name}: {va:x} does not decode"));
        }
        inner.extend((va + 1..va + n).map(|x| (x, name.as_str())));
    }
    let (from, to) = (pe.base + lo, pe.base + lo + size.saturating_sub(6));
    let code = pe.read(from, size as usize);
    let rel = |o: usize| code.get(o..o + 4).map(|b| i32::from_le_bytes(b.try_into().unwrap_or_default()));
    let nc: Vec<u32> = pts.iter().filter(|p| p.0.starts_with("speed_ncolor_")).map(|p| *p.1).collect();
    if let Some((&first, back)) = nc.split_first() {
        // 1: FUNC still in ecx, 9 bytes into NColor, before its first call; the others: where each `call NColor` goes on
        let entry = first - 9;
        let (mut at, mut got) = (entry, vec![]);
        while at < first + 4 {
            let Some(i) = row(at) else { break };
            at += i.len as u32;
            got.push(format!("{} {}", i.mn, i.ops));
        }
        if got != ["push ebp", "mov ebp, esp", "sub esp, 0x1c", "push ebx", "push esi", "push edi", "push 8", "mov ebx, ecx"] {
            bad.push(format!("speed_ncolor_1: {first:x} is not after NColor's prologue"));
        }
        let after: BTreeSet<u32> = (0..(to - from) as usize).filter(|&o| code.get(o) == Some(&0xe8)).filter_map(|o| {
            let next = from + o as u32 + 5;
            (next.wrapping_add_signed(rel(o + 1)?) == entry).then_some(next)
        }).collect();
        for a in &after {
            if !back.contains(a) && !(pe.read(*a, 1) == [0x5f] && back.contains(&(a + 1))) {
                bad.push(format!("speed_ncolor: NColor called before {a:x}, where no point puts the flag back")); // (a `pop edi` may come first)
            }
        }
        if after.len() != back.iter().collect::<BTreeSet<_>>().len() {
            bad.push(format!("speed_ncolor: {} calls of NColor, {} points after them", after.len(), back.len()));
        }
    }
    for o in 0..(to - from) as usize {
        let va = from + o as u32;
        let to = match code.get(o..o + 2) {
            Some([0xe8 | 0xe9, _]) => rel(o + 1).map(|r| va.wrapping_add(5).wrapping_add_signed(r)),
            Some([0x0f, 0x80..=0x8f]) => rel(o + 2).map(|r| va.wrapping_add(6).wrapping_add_signed(r)),
            _ => None,
        };
        if let Some((t, name)) = to.and_then(|t| Some((t, inner.get(&t)?))) {
            bad.push(format!("{va:x} may branch into {name}'s displaced bytes ({t:x})"));
        }
    }
    for (name, &va) in &pts {
        // short branches: from whole instructions near the point
        let mut seq = vec![];
        for back in (1..=160).rev() {
            seq.clear();
            let mut at = va - back;
            while at < va + 160 {
                let Some(i) = row(at) else { break };
                let n = i.len as u32;
                seq.push((at, i));
                at += n;
            }
            if seq.iter().any(|s| s.0 == va) {
                break;
            }
        }
        for (at, i) in &seq {
            let to = i.ops.strip_prefix("0x").and_then(|h| u32::from_str_radix(h, 16).ok());
            if i.len == 2 && (i.mn.starts_with('j') || i.mn.starts_with("loop")) && to.is_some_and(|t| inner.get(&t) == Some(&name.as_str())) {
                bad.push(format!("{at:x} branches into {name}'s displaced bytes"));
            }
        }
    }
    Ok(bad)
}
