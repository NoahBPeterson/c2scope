// The rasim crate's source with 128-bit register masks (regset.rs: RMask, NREG).
fn main() {
    println!("cargo::rustc-check-cfg=cfg(rasim_wide)");
    println!("cargo::rustc-cfg=rasim_wide");
}
