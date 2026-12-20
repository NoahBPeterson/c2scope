//! The target's integer registers for the ChoosePhysReg model (choose.rs, predict.rs, combo.rs): their numbers, names
//! and the colouring order (`_RegOrders[0]`).  x86 (c2's _RegName 10cec7b8, _IntRegOrder 10ce59a0) unless the
//! snapshot names another target: c2regs.py exports `regnames` (number -> name) and `regorder` (class -> numbers) for
//! a build table with `regs_model` (Xbox 360: r0 = 1, sp, toc, r3 = 4 .. r31 = 32; order r11 r10 .. r3 r31 .. r14).
//! Set once per process from the first snapshot read (`init`); a register set is a bit mask of register numbers.

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicPtr, Ordering};

/// A set of registers: bit r = register number r (numbers below 64).
#[cfg(not(rasim_wide))]
pub type RMask = u64;
/// Register numbers 0 .. NREG - 1 index the weight and PREF arrays (x86 uses 1..8, the Xbox 360 integers 1..32).
#[cfg(not(rasim_wide))]
pub const NREG: usize = 33;
/// The wide build (crate rasim128, `rasim128`): the same models over 128 registers, for a class view of the Xbox 360
/// vector class (vr0 .. vr127 renumbered 1 .. 128, classview.rs).  `rasim` runs it for that class; the x86 and
/// integer models keep their 64-bit masks and 33-entry arrays.
#[cfg(rasim_wide)]
pub type RMask = u128;
#[cfg(rasim_wide)]
pub const NREG: usize = 129;
/// The lowest register number the models look at: 1 (number 0 is no register: x86's, the Xbox 360 integers'); 0 in
/// the wide build, whose vector view numbers vr0 .. vr127 0 .. 127 to fit a u128 (classview.rs).
pub const R0: usize = if cfg!(rasim_wide) { 0 } else { 1 };

const X86_ORDER: [u32; 7] = [1, 2, 3, 7, 8, 4, 6];
const X86_NAMES: [&str; 9] = ["r0", "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

struct Regs {
    order: Vec<u32>,
    clobber: RMask, // the registers a call overwrites (x86: eax ecx edx)
    names: Vec<&'static str>, // by number; "r?" where the snapshot names none
    x86: bool,
    label: &'static str, // the class the models look at: "int", or "float" in a class view (classview.rs)
    alt: Option<(u32, Vec<u32>)>, // a second order for webs whose fl6 has none of these bits (8153's vector class)
}

#[derive(Deserialize)]
struct AltOrder {
    fl6_clear: u32,
    order: Vec<u32>,
}

// Set once from the first snapshot read (`init`); a class view (classview.rs) replaces it (`reinit`).  Leaked:
// order() and the names hand out &'static borrows, and a process makes one or two of these.
static REGS: AtomicPtr<Regs> = AtomicPtr::new(std::ptr::null_mut());

#[derive(Deserialize, Default)]
struct RegsOnly {
    #[serde(default)]
    regnames: Option<HashMap<String, String>>,
    #[serde(default)]
    regorder: Option<HashMap<String, Vec<u32>>>,
    #[serde(default)]
    regclobber: Option<Vec<u32>>,
    #[serde(default)]
    regorder_alt: Option<HashMap<String, AltOrder>>,
}

fn x86() -> Regs {
    Regs { order: X86_ORDER.to_vec(), clobber: 0xe, names: X86_NAMES.to_vec(), x86: true, label: "int", alt: None }
}

/// Read the register model from a snapshot's text (keys `regnames`, `regorder`); x86's when it has no `regorder`.
/// Only the first call counts.
pub fn init(snapshot_text: &str) {
    if REGS.load(Ordering::Acquire).is_null() {
        set(parse(snapshot_text, "int"));
    }
}

/// Replace the register model (a class view of another class: its registers renumbered 1..32, label "float").
pub fn reinit(snapshot_text: &str, label: &'static str) {
    set(parse(snapshot_text, label));
}

fn set(r: Regs) {
    REGS.store(Box::into_raw(Box::new(r)), Ordering::Release);
}

fn parse(snapshot_text: &str, label: &'static str) -> Regs {
    let r: RegsOnly = serde_json::from_str(snapshot_text).unwrap_or_default();
    match (r.regorder.as_ref().and_then(|o| o.get("0")), r.regnames.as_ref()) {
        (Some(o), Some(nm)) if !o.is_empty() => {
            let top = nm.keys().filter_map(|k| k.parse::<usize>().ok()).max().unwrap_or(0).max(NREG - 1);
            let mut names = vec!["r?"; top + 1];
            for (k, v) in nm {
                if let Ok(i) = k.parse::<usize>() {
                    names[i] = Box::leak(v.clone().into_boxed_str());
                }
            }
            Regs {
                order: o.iter().copied().filter(|&r| (r as usize) < NREG).collect(),
                clobber: mask(r.regclobber.as_deref().unwrap_or(&[])),
                names,
                x86: false,
                label,
                alt: r.regorder_alt.as_ref().and_then(|a| a.get("0")).map(|a| {
                    (a.fl6_clear, a.order.iter().copied().filter(|&r| (r as usize) < NREG).collect())
                }),
            }
        }
        _ => x86(),
    }
}

fn regs() -> &'static Regs {
    if REGS.load(Ordering::Acquire).is_null() {
        set(x86());
    }
    // SAFETY: set() stores a leaked Box and nothing frees it
    unsafe { &*REGS.load(Ordering::Acquire) }
}

/// The register class the models look at: "int" (class 0), "float" in a class view.
pub fn class_label() -> &'static str {
    regs().label
}

/// The colouring order of the integer class (ChoosePhysReg's walk: ties go to the earlier register).
pub fn order() -> &'static [u32] {
    &regs().order
}

/// ChoosePhysReg's walk for a web with GLOBREG byte +6 `fl6`: the class's order, or on 15.00.8153's vector class
/// the second one (vr63 .. vr32, vr0, vr13 .. vr1, vr31 .. vr14, vr127 .. vr64) when fl6 has no 0x80 (the target
/// hook 0x10bf3e0c swaps _RegOrders[5] per web; docs/c2/port-x360.md 5.2).
pub fn order_for(fl6: u32) -> &'static [u32] {
    match &regs().alt {
        Some((bits, o)) if fl6 & bits == 0 => o,
        _ => order(),
    }
}

/// True for x86 (the default): its rules about byte registers and ebx / ebp apply.
pub fn is_x86() -> bool {
    regs().x86
}

pub fn rname(r: u32) -> &'static str {
    regs().names.get(r as usize).copied().filter(|n| !n.is_empty()).unwrap_or("r?")
}

pub fn rnum(s: &str) -> Option<u32> {
    (R0 as u32..regs().names.len() as u32).find(|&r| rname(r) == s && rname(r) != "r?")
}

/// The highest register number of the integer class (x86: 8, edi; Xbox 360: 32, r31).
pub fn max_reg() -> u32 {
    order().iter().copied().max().unwrap_or(8).max(if is_x86() { 8 } else { 0 })
}

/// Every register of the order (x86: 0x1de).
pub fn all_mask() -> RMask {
    mask(order())
}

/// The registers a call overwrites (x86: eax ecx edx, 0xe; Xbox 360: r3 .. r12, of which the order has r3 .. r11).
pub fn clobber_mask() -> RMask {
    regs().clobber & all_mask()
}

pub fn mask(v: &[u32]) -> RMask {
    v.iter().filter(|&&r| r < RMask::BITS).fold(0, |m, r| m | 1 << r)
}

/// The order's register names in a mask, "none" for an empty one.
pub fn mask_names(m: RMask) -> String {
    let v: Vec<&str> = order().iter().filter(|&&r| m >> r & 1 == 1).map(|&r| rname(r)).collect();
    if v.is_empty() {
        "none".into()
    } else {
        v.join(" ")
    }
}
