# Which tool works on which compiler

One table for every tool and every compiler build c2scope supports, ordered by how much each tool helps when matching
a function, most useful first. Update it in the same commit as the change that moves a cell, and add the date and
commit to the change log at the end.

**Key:** ✅ works · ◐ partly (the note says what is missing) · — not ported · n/a does not apply to that compiler ·
**?** not checked yet (not known to be broken)

How the cells were filled (2026-12-20): the hook lists in each build table (`tools/c2builds/*.json`: `hooks`,
`force`, `lacks`), the port documents (`port-1300.md`, `port-1300-9466.md`, `port-1310.md`, `port-1500.md`,
`port-1700.md`, `port-x360.md`, `port-x360-6251.md`) and the test suites. 14.00.50727.762 is the default build and
has no table: every tool was written for it first.

| Tool (what it answers) | VC6 13.00.9044 | VS2002 13.00.9466 | VS2003 13.10 (3052, 3077) | VS2005 14.00.50727.762 | VS2008 15.00.30729.1 | VS2012 x86 17.00.61030 | VS2012 x64 17.00.61030 | Xbox 360 14.00.6251 (XDK 6274) | Xbox 360 15.00.8153 (XDK 9328) |
|---|---|---|---|---|---|---|---|---|---|
| **`c2force`**: force one compiler choice; "only the choices differ" proofs | — | ✅ | ✅ (+ `riscify`) | ✅ | ✅ (+ `frame`) | ✅ (`layout`, `counts`, `frame`, `shrinkwrap`, `speed`, `inline`, `reg`; registers derived by `derive17.py`) | ✅ | — | — |
| **`regs` + `rasim`**: which register each value gets, why, and the edit that changes it | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ as `c2ncol` / `ncolsim` (NColor, a different allocator) | ◐ pop order and priorities only (rasim check: 0 mismatches on 14 zlib functions); no register-choice model | ◐ same |
| **`icount`**: why an instruction is extra or missing (pass attribution, verdict) | ◐ counts, no pass attribution | ? | ✅ | ✅ | ✅ | ? | ✅ | ? | ? |
| **IL dump** (`c2trace il`, `il --diff`): the compiler's internal code at each pass | ◐ plain dump only | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ (16 passes) | ✅ (16 passes) |
| **`c2sched`**: why the instructions are in this order | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ as `c2sched17` | ✅ edges (rule 5) and a Xenon issue model: 109,417 / 109,417 issue slots on 332 GTA IV functions | ◐ edges: every node height; issue model 8,096 / 26,509 slots on GTA IV code (a load held back after a store to the same place is not modelled) |
| **`schedwant`**: the source edit that gives the original's order | ? | ? | ✅ | ✅ | ✅ | — | ✅ (over `c2sched17`) | ✅ `--want-lex`, `--dagdiff`, Xbox perturbations `dep:`, `barrier@`, `slot@`; no `--asm-vs` (x86 listings only) | ◐ same, trust only regions without the store-to-load wait |
| **`symkeys`**: operand order and the edits that flip it | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ (27,226 / 27,226 keys) | ✅ (27,233 / 27,233 keys) |
| **`slots` / `slotwant`**: stack-slot layout | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | — |
| **`scratch`**: eax / ecx / edx picks | ✅ | ✅ | ✅ | ✅ | ✅ | — | n/a | n/a | n/a |
| **Lifter** (`il2c_lift.py`, `lift2il64.py`): machine code to a first C++ draft | — | — | ✅ (Havok) | ✅ | ✅ | — | ✅ (`lift2il64`) | — | — |
| **`judge`**: is a non-matching draft still equivalent? | ? | ? | ? | ✅ | ✅ | ? | — (x86 only) | — | — |
| **Profile and block-order forcing** (`prove_layout.py`, `counts`, `c2count.py`, `shrinkwrap`) | n/a | n/a | n/a | `frame` pad only | `frame` pad only | ✅ | ◐ (`counts`, `layout`) | — | — |
| **`x360check` / `x360img`**: compare with an Xbox 360 game image | n/a | n/a | n/a | n/a | n/a | n/a | n/a | ✅ (Grand Theft Auto IV TU8) | ✅ (Left 4 Dead 2) |

## In progress (2026-12-20)

- Xbox 360, both builds: the register-choice model for `regs --why` and `rasim want` / `need` / `check --predict`.
- VS2012 x86: register tools (`c2ncol` / `ncolsim` if it runs NColor, else `regs` + `rasim`).
- `icount`: checked and fixed on every build marked **?** (13.00.9466, 17.00 x86, both Xbox builds), and pass
  attribution on 13.00.9044.

## Biggest gaps not yet started

1. `c2force` on the Xbox 360 builds.
2. `slots` / `slotwant` on the Xbox 360 builds and VS2012 x86.
3. A PowerPC lifter.
4. `judge` on x64 and PowerPC.

## Change log

- 2026-12-20: first version (c2scope 3f4195e2).
- 2026-12-20: Xbox 360 `c2sched` edges and issue model, `schedwant` on both Xbox builds (dded4d25).
