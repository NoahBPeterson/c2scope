//! `rasim128 ARGS..`: rasim with 128-bit register masks, for the Xbox 360 vector class (`rasim CMD SNAP --class 5`
//! runs it; docs/c2/port-x360-6251.md 5.5).
fn main() {
    rasim128::run(std::env::args().skip(1).collect());
}
