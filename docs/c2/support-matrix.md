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

| Tool (what it answers) | VC6 SP5 12.00.8966 | VC6 13.00.9044 | VS2002 13.00.9466 | VS2003 13.10 (3052, 3077) | VS2005 14.00.50727.762 | VS2008 15.00.30729.1 | VS2012 x86 17.00.61030 | VS2012 x64 17.00.61030 | VS2017 x64 19.16.27054 | VS2019 x64 19.29.30159 | Xbox 360 14.00.6251 (XDK 6274) | Xbox 360 15.00.8153 (XDK 9328) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **`neartriage`**: which kind of difference a near miss is, from two listings (no compile) | ✅ (x86 rules) | ✅ (x86 rules) | ✅ | ✅ (M&B bench read) | ✅ | ✅ (Spore 110 / 110 c2force rows) | ✅ (registers point at `c2ncol`) | ✅ (FO4 43 / 43 c2force rows) | ✅ (`.asm` + `.obj`, `--by-case`, AVX2 `ymm`/VEX aware, partial-x64 hints) | ✅ (`.asm` + `.obj`, `--by-case`, AVX2 `ymm`/VEX aware, partial-x64 hints) | — (LSC4's `nearcause.py` for PowerPC) | — |
| **`inlinefind`**: which known functions are inlined in the original's function (no compile but the project's own /Ob0) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs, Mount & Blade) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs) | ✅ (Python engine, `/O2` vs `/Ob0` PE32+ verified) | ✅ (Python engine, `/O2` vs `/Ob0` PE32+ verified) | — (x86 / x64 only) | — |
| **`c2force`**: force one compiler choice; "only the choices differ" proofs | ✅ reg, prio, spill, unspill, slot, corder, cwidth, csplit, cjoin, scratch, order, hold, swap, fpreg; no inline, flow, riscify, frame | — | ✅ | ✅ (+ `riscify`; 3052: `dest`) | ✅ | ✅ (+ `frame`) | ✅ (`layout`, `counts`, `frame`, `shrinkwrap`, `speed` (also for NColor alone), `inline`, `reg`; registers derived by `derive17.py`) | ✅ | — (fails cleanly) | — (fails cleanly) | — | — |
| **`regs` + `rasim`**: which register each value gets, why, and the edit that changes it | ✅ (`rasim check --predict` reproduces every column of the suite's functions; no `--pieces`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ as `c2ncol` / `ncolsim` (this compiler runs NColor, not Color): 97.0% of zlib's choices replayed, 98.6% simulated; Python only | ✅ as `c2ncol` / `ncolsim` (NColor, a different allocator) | ◐ (`ncolsim.py ilbench` IL-boundary model: `46/49` `93.9%` on `01_leaf_parity`, `1,428/1,494` `95.6%` across 16 synthetic TUs / 86 funcs; deep `NCol*` internal hooks remain static so `c2ncol` fails cleanly) | ◐ (`ncolsim.py ilbench` IL-boundary model: `46/49` `93.9%` on `01_leaf_parity`, `1,459/1,521` `95.9%` across 16 synthetic TUs / 86 funcs; deep `NCol*` internal hooks remain static so `c2ncol` fails cleanly) | ✅ every integer pick (zlib 1,424 / 1,424) and float pick (GTA IV 2,766 / 2,766, a class view) predicted; `check --predict` 0 misses (zlib /O2 and /O1, 243 GTA IV integer passes); `--why`, `need`, `want`, `--class 1`; `realize_ppc.py` against the game's words; vector registers (vr0 .. vr127, `--class 5`, the 128-bit build `rasim128`): GTA IV 2,186 / 2,186 picks, every decision | ✅ same (zlib 1,304 / 1,304; `--predict` 0 misses on zlib, 1 split-round miss in 2,409 GTA IV pops; float 1,829 / 1,829; vector 2,528 / 2,528 with 8153's second vector order; some vector values are not Color webs here) |
| **`icount`**: why an instruction is extra or missing (pass attribution, verdict) | ◐ counts and verdicts; no pass attribution (GlobalOptimize's sub-passes are not hooked) | ✅ (30 passes from `icount_passes`) | ✅ | ✅ | ✅ | ✅ | ✅ (x64's pipeline: Schedule, Encode, NColor) | ✅ | ✅ (`PIPE_X64_MODERN`, pass attribution verified) | ✅ (`PIPE_X64_MODERN`, pass attribution verified) | ✅ PowerPC listings, `--image` for the game's words; GTA IV 147 near misses: 142 equal counts, 5 explained | ✅ same (37 passes from `icount_passes`) |
| **IL dump** (`c2trace il`, `il --diff`): the compiler's internal code at each pass | ✅ (conditions, targets, callees, constants) | ✅ (the extended dump since 2026-12-21) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ (`%` and `%+`, `loadcse`, `c2ltcg`) | ✅ (`%` and `%+`, `loadcse`, `c2ltcg`; FH4 `ehinfo` differs post-lowering) | ✅ (16 passes) | ✅ (16 passes) |
| **`c2sched`**: why the instructions are in this order | ✅ (/G5 and /G6 models) | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ as `c2sched17` | ◐ (`c2sched17.py diff`: `@Schedule@8 -> @Encode@4` order diff + dynamic `_OpSchedInfoK8`; internal probes guarded) | ◐ (`c2sched17.py diff`: `@Schedule@8 -> @Encode@4` order diff + dynamic `_OpSchedInfoK8`; internal probes guarded) | ✅ edges (rule 5) and a Xenon issue model: 109,417 / 109,417 issue slots on 332 GTA IV functions | ✅ edges: every node height; issue model 299,626 / 299,662 slots on 40 vector-heavy GTA IV sources (x360_ops.cpp 1,139 / 1,140); the load-hit-store window is read from the trace, not predicted |
| **`schedwant`**: the source edit that gives the original's order | ✅ | ? | ? | ✅ | ✅ | ✅ | — | ✅ (over `c2sched17`) | — | — | ✅ `--want-lex`, `--dagdiff`, `--asm-vs` / `--image` (alliebyte's PowerPC aligner: 1,783 / 1,787 GTA IV regions placed, 0 wrong), Xbox perturbations `dep:`, `barrier@`, `slot@`, `noslot:` | ◐ same (aligner: 827 / 837 regions placed on own compiles, 0 wrong), trust the replay only in regions without the store-to-load wait |
| **`symkeys`**: operand order and the edits that flip it | ✅ (every key replayed; inlinees named) | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — (fails cleanly) | — (fails cleanly) | ✅ (27,226 / 27,226 keys) | ✅ (27,233 / 27,233 keys) |
| **`addrwhy`**: which decision fixes base and index of an address (the allocator or the folded add's sort) | ✅ | ✅ (no c2force there: no oracle line) | ✅ | ✅ (3077 traced) | ✅ | ✅ | — | ✅ | — | — | ✅ (X-form rA / rB; no c2force: levers lines) | ✅ (same) |
| **`slots` / `slotwant`**: stack-slot layout | ✅ (no /GS) | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — (fails cleanly) | — (fails cleanly) | — | — |
| **`regback`**: the condition each of the original's registers needs, and which draft variables it did not have | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | n/a | n/a | n/a | n/a | n/a |
| **`scratch`**: eax / ecx / edx picks | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | n/a | n/a | n/a | n/a | n/a |
| **Lifter** (`il2c_lift.py`, `lift2il64.py`): machine code to a first C++ draft | ? | — | — | ✅ (Havok) | ✅ | ✅ | — | ✅ (`lift2il64`) | ◐ (`lift2il64` + `x64check --c2 19.16`, `ehinfo64` FH3: `6/7` clean + `2/6` 128-bit/scalar AVX2 VEX `MATCH`; 256/512-bit `ymm`/`zmm` unported) | ◐ (`lift2il64` + `x64check --c2 19.29`, `ehinfo64` FH4: `7/7` clean + `4/6` 128-bit/scalar AVX2 VEX `MATCH`; 256/512-bit `ymm`/`zmm` unported) | — | — |
| **`judge`**: is a non-matching draft still equivalent? | ? | ? | ? | ? | ✅ | ✅ | ? | — (x86 only) | — (x86 only) | — (x86 only) | — | — |
| **Profile and block-order forcing** (`prove_layout.py`, `counts`, `c2count.py`, `shrinkwrap`) | n/a | n/a | n/a | n/a | `frame` pad only | `frame` pad only | ✅ | ◐ (`counts`, `layout`) | — | — | — | — |
| **`x360check` / `x360img`**: compare with an Xbox 360 game image | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | ✅ (Grand Theft Auto IV TU8) | ✅ (Left 4 Dead 2) |

## In progress (2026-12-20)

- The lifter's copy rules (worktree-agent-ac2c4b2a3931cd3ef).

## Biggest gaps not yet started

1. `c2force` on the Xbox 360 builds.
2. `slots` / `slotwant` on the Xbox 360 builds and VS2012 x86.
3. A PowerPC lifter.
4. `judge` on x64 and PowerPC.

## Change log

- 2026-12-22: `symkeys levers` searches once more with hash keys when frame, tmp and glob give no answer, and names the source line of a
  hash answer; `addrwhy` traces one function (Mount & Blade 0x44df30: over 280 s to 16 s). Reported by Mount & Blade.
- 2026-12-22: symkeys, opsites, addrwhy, sulever and the other users of symkeys' trace log only `--func`'s function, from its
  SymInit on (c2trace.dll directives `begin` / `named` / `bfunc`; tracer.md "Function filter", symkeys.md "Big units"):
  12.00.8966, 13.00.9044, 13.00.9466, 13.10.3052, 13.10.3077, 14.00, 15.00, 17.00.61030 x64 and both Xbox 360 builds. Their
  c2trace.dll must be reinstalled for the speed; an older one gives the same results from a full log and says so. Reported
  by the Mount & Blade decompilation (agent_logic.cpp: minutes and hundreds of MB of log for one function).
- 2026-12-22: `inlinefind` (docs/c2/inlinefind.md): names the known functions inlined in a function of an original, for any
  x86 or x64 image and the project's own cl; checked on code of 13.10.3052, 14.00, 15.00 and 17.00 x86 / x64. Rust engine
  (`c2scope inlinefind`), Python kept as its reference. Requested by the Mount & Blade decompilation.
- 2026-12-21: the 12.00.8966 column: the suite's 69 failures sorted and fixed (port-1200-8966.md section 7); its c2trace.dll and
  13.00.9044's must be reinstalled. 13.00.9044: the extended IL dump, `il2c` round trips with branches, `addrwhy`,
  constants in `regs`.
- 2026-12-23: neartriage --image prints a `return type:` note on the x86 builds (neartriage.md 3.2; asked for by Mount & Blade).
- 2026-12-21: neartriage prints `value types` evidence under any class (neartriage.md 3.1; asked for by Mount & Blade).
- 2026-12-22: Visual C++ 6.0 SP5 without the Processor Pack (c2.dll 12.00.8966), by kylechoidev (PR #18):
  port-1200-8966.md lists what runs.
- 2026-12-22: c2force on 17.00 x86: several files in one cl process, each with its own lines (`compile_many` in
  c2force17.py and prove_layout.py; c2force.md "Several files in one process"); other builds compile one by one. Requested
  by MSVC-2012-Decomp.
- 2026-12-22: c2force takes 8,192 flow lines (512 before), 17.00 stops when lines are dropped, and the flowlog list says
  what `cse ... call 0` means (combined). Reported by MSVC-2012-Decomp.
- 2026-12-20: first version (c2scope 3f4195e2).
- 2026-12-20: Xbox 360 `c2sched` edges and issue model, `schedwant` on both Xbox builds (dded4d25).
- 2026-12-20: PR #25 (6251 two-slot replay, ready-list fields) merged (04ef8b4b).
- 2026-12-20: Xbox 360 register-choice model (da9a137b); VS2012 x86 register tools as `c2ncol` / `ncolsim` (3c72394b).
- 2026-12-20: Xbox 360 `schedwant --asm-vs` refused (it read x86 listings and placed 1 of 23 windows right, found by
  the LSC4 team); `c2sched` names unused-label nodes (`OPUSERLABEL`).
- 2026-12-20: Xbox 360 `schedwant --asm-vs` / `--image` again, through the PowerPC aligner by alliebyte (LSC4),
  adapted from alliebyte/c2scope research/6251/alignment (0f6be228); `noslot:` perturbation; 62 / 52 more opcode
  names in the Xbox tables (7a03f062).
- 2026-12-20: Xbox 360 `rasim check --predict` (Color's decision events on both builds), the float class, `realize_ppc.py`: regs + rasim ✅ on both Xbox builds (a546ac32).
- 2026-12-20: `addrwhy` (x64 base / index, symkeys.md 14), `realize --from-c2force` (x64), opsites reads x64 folded
  addresses.
- 2026-12-20: Xbox 360 vector registers (vr0 .. vr127): `tools/ppcvmx.py` decoder in x360check, vector opcode names, the third avail chunk, `rasim` class 5 through the 128-bit build `rasim128` (6251 2,186 / 2,186, 8153 2,528 / 2,528 with its second vector order); the 8153 `c2sched --verify` replay counted repeated ready-list adds (8,096 / 26,509 -> 299,626 / 299,662): c2sched cell ✅.
- 2026-12-20: c2force on 17.00 x86: `recalc` (NColor's two size tests: a constant or one-definition value in a register or
  rebuilt at its uses), `recalcload` (a reload rebuilt from its definition, NColLoadCanBeRecalcd), `ncollog`, and
  constant lifetimes named `k<value>` in reg / spill / unspill / prio; constregs reads NColor's fold test on 17.00 x86.
- 2026-12-20: `icount` on every build: pass attribution on 13.00.9044 and both Xbox builds (table key
  `icount_passes`), PowerPC listings, 17.00 x86 on x64's pipeline, Color hooked again on 13.10 / 13.00.9466 / 15.00
  (icount.md 3.2).
- 2026-12-20: `addrwhy` on the x86 builds (13.00.9466, 13.10, 14.00, 15.00: RegAssign / Color for scaled addresses, the sort
  for unscaled; opsites pairs an optimiser-made folded add by a named operand) and both Xbox 360 builds (X-form rA / rB
  from the folded add's sort), symkeys.md 14.3, 14.4.
- 2026-12-20: `neartriage` (docs/c2/neartriage.md): listing-only near-miss triage on the x86 builds and x64, after LSC4's `nearcause` / `ppc_diagnostics` and alliebyte's PR #2132.
- 2026-12-21: `neartriage` checked on odd C++ compiled by cl 17.00 (tests/oddsyntax/, 68,236 pairs): cmovcc / setcc
  conditions, opposite conditions, moved pairs; bdiff / rdiff no longer mask a constant in the image's address range
  when our side knows its relocations.
- 2026-12-21: `neartriage`: x86 and x64 COFF objects as input, jump targets compared by place, `values/biased-pointer`
  (a loop pointer with another base), after the Mount & Blade decomp's report on ten 13.10.3052 rows.
- 2026-12-21: `c2force speed .. ncolor=on|off` (VS2012 x86): size or speed for NColor alone; requested by
  MSVC-2012-Decomp for LgoEvaluateZero, where it shows that the original's NColor counted for speed (c2force.md "Speed
  for NColor alone").
- 2026-12-21: split functions, after the MSVC-2012-Decomp project's report on LgoEvaluateZero (17.00 x86): tsweep's reader
  of an original (bdiff, rdiff, regmap, icount, c2force, judge ..) leaves out a jump table's own bytes and keeps the cold
  part behind it (it dropped everything from the first table on), on x64 as well, where tables were read as code and
  jump targets were not compared; /FAsc listings and objects are read with their cold part; `neartriage --by-case`.
- 2026-12-22: `symkeys sites / levers --asm-vs` read sums of three and more terms against the original (x87 on 13.10 and
  before, integers and addresses on every x86 build and x64), count what was not compared in the first and last line, and
  keep the orders read as right by default (`--asm-no-keep`, `--only`, `--keep-rest`); orders this compiler's code does not
  show are `either`, not `same`; `move:` in the Rust engine. After the Mount & Blade decomp's report on
  `rgl::world::light_mesh` (13.10.3052), whose hand findings are the check (symkeys.md 13).
- 2026-12-23: c2force on 13.10.3052: `dest` (which source a commutative two-address instruction overwrites; c2force.md
  "The two-address destination"; Mount & Blade 0x4b6070 and 0x524420). The default derive finds it.
  Not on 13.10.3077 or any other build yet.
- 2026-12-23: c2force on 17.00 x86: `frame FUNC align pad+callee` / `pad-callee` and `conv CALLEE align` (what a whole-program
  link does around a padded callee; pull request #32 by MatiasIsGood). Refused on every other build.
- 2026-12-24: c2force on 17.00 x86: `conv FUNC params` (the stack parameter order of a padded function) and `frame FUNC align
  pad+untrained` (the pad below the locals). On every build: function names up to 4096 characters (1023 before) and
  `conv CALLEE dead=K` up to 30 (9 before). prove_layout: jump tables with holes, copied jump blocks, `--with lines:PATH`.
- 2026-12-24: `regback` (docs/c2/regback.md): new, on every x86 build that colours with Color (its probe passes on 12.00, 13.00.9044,
  13.00.9466, 13.10.3077, 13.10.3052, 14.00 and 15.00). The machine-code proofs behind it (tools/regsm) are for 15.00.30729.1 only.
- 2026-12-24: partial `Hostx86/x64` ports for Visual Studio 2017 15.9 (`19.16.27054-x64`, `--c2 19.16`) and Visual Studio
  2019 16.11 (`19.29.30159-x64`, `--c2 19.29`): public PDB function tables (314 functions each), `%` and `%+` IL dumps,
  `icount` (`PIPE_X64_MODERN`), `loadcse`, `c2ltcg`, `calleesum`, `tsweep`, and fail-closed guards for unported tools
  (`port-1916.md`, `port-1929.md`).
- 2026-12-24: `19.16.27054-x64` and `19.29.30159-x64`: `neartriage` (✅, AVX2 `ymm`/VEX + partial-x64 next-step hints,
  `.asm`/`.obj`/`--by-case` verified), `inlinefind` (✅, Python engine on `/O2` vs `/Ob0` PE32+ DLLs), `lift2il64` +
  `x64check` + `x64metrics` (◐, `--c2` auto-fallback to `msvc.py`, `roundtrip` x64 guard), and `xdata` + `ehinfo64`
  (FH3 on `19.16` and full `__CxxFrameHandler4` FH4 `FuncInfo4` decoding on `19.29`).
- 2026-12-24: `19.16.27054-x64` and `19.29.30159-x64`: `regs + rasim` moved to ◐ via black-box IL-boundary `ncolsim.py ilbench`
  (`tools/ncolil.py`, `@NColor@4` raw `R`/`S` pre-RA IL -> `ncolsim` -> `@dop2_CodegenUpdate@4` post-RA ground truth) and
  AVX-512 `regname(n, build=...)` support: `1,181/1,437` (`82.2%`) on `19.16` and `1,161/1,451` (`80.0%`) on `19.29` across
  16 synthetic TUs / 86 functions (`1,183/1,389` `85.2%` baseline on `17.00`); `c2ncol` remains guarded (`NCol*` internal).
- 2026-12-24: `19.16.27054-x64` and `19.29.30159-x64` parity push: `ncolsim.py ilbench` (`tools/ncolil.py`) raised to
  `1,428/1,494` (`95.6%`) on `19.16`, `1,459/1,521` (`95.9%`) on `19.29`, and `1,386/1,476` (`93.9%`) on `17.00` via
  17.00-canonical `REGNAMES`/op-mask guard, `ymmNh` preservation, post-`ftc` locality, and `NColCanon` 2-address disjoint-web
  splitting; `c2sched` moved to ◐ (`c2sched17.py diff` + dynamic `_OpSchedInfoK8`); `lift2il64.py` raised to `7/7` (`17.00`),
  `6/7` (`19.16`), and `7/7` (`19.29`) clean `MATCH` plus scalar/128-bit AVX2/FMA3 VEX lifting (`2/6` `19.16`, `4/6` `19.29`
  `MATCH`); `tools/c2rs` (`c2core` 19.16/19.29 aliases, `ncolsim` `C2_BUILD` `regnames`, `inlinefind` + `codeflow.py` AVX2 VEX)
  and 18-TU `Hostx86/x64` vs `Hostx64/x64` byte-equivalence verified.
- 2026-12-25: `c2sched --verify` replays every P6 build from the DAG alone (12.00.8966 /G6, 13.00.9466, 13.10, 14.00, 15.00): no miss
  in tests/data (about 7,000 picks a build) and 227,678 of lifted game code; 15.00's scheduler cost table corrected (510335f0); the pick proved
  against 15.00's machine code (`tools/regsm/schedpick.py`).
- 2026-12-25: `schedwant` replays with the state machine `c2sched --verify` checks (P6 builds; before, 105 of 4,952 regions
  started from an order or priority that was not the traced one); tested on 12.00.8966, 13.00.9044 and 13.00.9466 too.
