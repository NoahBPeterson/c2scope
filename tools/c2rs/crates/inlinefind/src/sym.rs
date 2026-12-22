//! Interned strings: register, operation and symbol names, float constants. One table for the process; a `Sym` is a
//! number, reading its text takes no lock.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// (Ordered by the numbers, not by the texts.)
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sym(pub u32);

macro_rules! symbols {
    ($($name:ident = $text:expr),* $(,)?) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        #[repr(u32)]
        enum Num { $($name),*, COUNT }
        /// The names the code itself uses; usable in patterns.
        pub mod s {
            use super::{Num, Sym};
            $(pub const $name: Sym = Sym(Num::$name as u32);)*
        }
        static FIXED: [&str; Num::COUNT as usize] = [$($text),*];
    };
}

symbols! {
    EMPTY = "",
    // registers
    EAX = "eax", ECX = "ecx", EDX = "edx", EBX = "ebx", ESI = "esi", EDI = "edi", EBP = "ebp", ESP = "esp",
    R8 = "r8", R9 = "r9", R10 = "r10", R11 = "r11", R12 = "r12", R13 = "r13", R14 = "r14", R15 = "r15",
    XMM0 = "xmm0", XMM1 = "xmm1", XMM2 = "xmm2", XMM3 = "xmm3", XMM4 = "xmm4", XMM5 = "xmm5", XMM6 = "xmm6",
    XMM7 = "xmm7", FLAGS = "flags", ST = "st", RA = "ra", POP = "pop", FS = "fs", GS = "gs",
    // kinds of atoms
    INIT = "init", PHI = "phi", MEM = "mem", BIG = "big", HI = "hi", LO = "lo", UNK = "unk", RET = "ret", CLOB = "clob",
    STR = "str", FRET = "fret", SYM = "sym", IMP = "imp", SEG = "seg",
    // operations
    AND = "and", OR = "or", XOR = "xor", MUL = "mul", SHL = "shl", SHR = "shr", SAR = "sar", ROL = "rol", ROR = "ror",
    ADC = "adc", SBB = "sbb", ZEXT = "zext", SEXT = "sext", TRUNC = "trunc", MERGE = "merge", BOOL = "bool", SEL = "sel",
    MULHU = "mulhu", MULHS = "mulhs", SDIV = "sdiv", UDIV = "udiv", SMOD = "smod", UMOD = "umod",
    FADD = "fadd", FSUB = "fsub", FMUL = "fmul", FDIV = "fdiv", FMIN = "fmin", FMAX = "fmax", FCHS = "fchs", FABS = "fabs",
    FSQRT = "fsqrt", I2F = "i2f", F2I = "f2i", FSW = "fsw", FSWBITS = "fswbits",
    // conditions
    E = "e", NE = "ne", L = "l", GE = "ge", LE = "le", G = "g", B = "b", AE = "ae", BE = "be", A = "a", S = "s", NS = "ns",
    P = "p", NP = "np", O = "o", NO = "no",
    CMP = "cmp", TEST = "test", RAW = "raw", FCMP = "fcmp",
    SUM = "sum", LD = "ld", ICALL = "icall", SWITCH = "switch",
    // instructions
    JMP = "jmp", CALL = "call", PUSH = "push", SPLICE = "splice", UNSPLICE = "unsplice", JMPOUT = "jmpout",
    // floats
    F0 = "0.0", F1 = "1.0", PI = "3.141592653589793",
}

const CHUNK: usize = 4096;
const CHUNKS: usize = 8192;
type Chunk = Box<[OnceLock<&'static str>]>;
static TEXT: [OnceLock<Chunk>; CHUNKS] = [const { OnceLock::new() }; CHUNKS];
static TABLE: OnceLock<Mutex<HashMap<&'static str, u32>>> = OnceLock::new();

fn table() -> &'static Mutex<HashMap<&'static str, u32>> {
    TABLE.get_or_init(|| Mutex::new(FIXED.iter().enumerate().map(|(n, t)| (*t, n as u32)).collect()))
}

impl Sym {
    pub fn new(text: &str) -> Sym {
        let mut t = table().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = t.get(text) {
            return Sym(*n);
        }
        let n = t.len();
        let kept: &'static str = Box::leak(text.to_owned().into_boxed_str());
        let k = n - FIXED.len();
        let chunk = TEXT
            .get(k / CHUNK)
            .expect("inlinefind: more than 33 million names")
            .get_or_init(|| (0..CHUNK).map(|_| OnceLock::new()).collect());
        let _ = chunk[k % CHUNK].set(kept);
        t.insert(kept, n as u32);
        Sym(n as u32)
    }

    pub fn as_str(self) -> &'static str {
        let n = self.0 as usize;
        if n < FIXED.len() {
            return FIXED[n];
        }
        let k = n - FIXED.len();
        TEXT.get(k / CHUNK).and_then(|c| c.get()).and_then(|c| c[k % CHUNK].get()).copied().unwrap_or("")
    }
}

impl std::fmt::Debug for Sym {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

impl std::fmt::Display for Sym {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(Sym::new("eax"), s::EAX);
        assert_eq!(s::PI.as_str(), "3.141592653589793");
        let a = Sym::new("?f@@YAXXZ");
        assert_eq!(a, Sym::new("?f@@YAXXZ"));
        assert_eq!(a.as_str(), "?f@@YAXXZ");
        let mut seen = std::collections::HashSet::new();
        assert!(FIXED.iter().all(|t| seen.insert(*t)));
    }
}
