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

| Tool (what it answers) | VC6 SP5 12.00.8966 | VC6 13.00.9044 | VS2002 13.00.9466 | VS2003 13.10 (3052, 3077) | VS2005 14.00.50727.762 | VS2008 15.00.30729.1 | VS2012 x86 17.00.61030 | VS2012 x64 17.00.61030 | VS2017 x64 19.16.27054 | VS2019 x64 19.29.30159 | VS2022 x64 19.38.33145 | Xbox 360 14.00.6251 (XDK 6274) | Xbox 360 15.00.8153 (XDK 9328) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **`neartriage`**: which kind of difference a near miss is, from two listings (no compile) | ✅ (x86 rules) | ✅ (x86 rules) | ✅ | ✅ (M&B bench read) | ✅ | ✅ (Spore 110 / 110 c2force rows) | ✅ (registers point at `c2ncol`) | ✅ (FO4 43 / 43 c2force rows) | ✅ (`.asm` + `.obj`, `--by-case`, AVX2 `ymm`/VEX aware, partial-x64 hints) | ✅ (`.asm` + `.obj`, `--by-case`, AVX2 `ymm`/VEX aware, partial-x64 hints) | ✅ (checked on a 19.38 DLL + draft: values class, `--c2 19.38` hint) | — (LSC4's `nearcause.py` for PowerPC) | — |
| **`inlinefind`**: which known functions are inlined in the original's function (no compile but the project's own /Ob0) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs, Mount & Blade) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs) | ✅ (generated programs) | ✅ (Python engine, `/O2` vs `/Ob0` PE32+ verified) | ✅ (Python engine, `/O2` vs `/Ob0` PE32+ verified) | ✅ (drafts.cpp compiled by 19.38: inlined/called/written-out/lacking all correct) | — (x86 / x64 only) | — |
| **`c2force`**: force one compiler choice; "only the choices differ" proofs | ✅ reg, prio, spill, unspill, slot, corder, cwidth, csplit, cjoin, scratch, order, hold, swap, fpreg; no inline, flow, riscify, frame | — | ✅ | ✅ (+ `riscify`; 3052: `dest`) | ✅ | ✅ (+ `frame`) | ✅ (`layout`, `counts`, `frame`, `shrinkwrap`, `speed` (also for NColor alone), `inline`, `reg`; registers derived by `derive17.py`) | ✅ | — (fails cleanly) | — (fails cleanly) | ◐ (`reg` int+XMM, `prio`, `spill`, `order`/`hold`, `swap`, `speed`, `onethread` live-verified; `slot`, `flow`, `inline`, `layout`, `counts`, `conv` not yet ported) | — | — |
| **`regs` + `rasim`**: which register each value gets, why, and the edit that changes it | ✅ (`rasim check --predict` reproduces every column of the suite's functions; no `--pieces`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ as `c2ncol` / `ncolsim` (this compiler runs NColor, not Color): 97.0% of zlib's choices replayed, 98.6% simulated; Python only | ✅ as `c2ncol` / `ncolsim` (NColor, a different allocator; Python & Rust): on 22 files it was not tuned on, `sim` `1491/1491` and `prio` `1581/1582`; on 300 generated functions `sim` `6140/6140` after their misses were fixed, and `1241/1241` on 60 more made afterwards | ◐ (`ncolsim.py ilbench` IL-boundary model: `46/49` `93.9%` on `01_leaf_parity`, `1,428/1,494` `95.6%` across 16 synthetic TUs / 86 funcs; deep `NCol*` internal hooks remain static so `c2ncol` fails cleanly) | ✅ as `c2ncol` / `ncolsim` (Python & Rust: `156/156` diff cases agree; 23 fixtures at `/O2`: `prio` `2,307/2,325`, `replay` `2,229/2,233`, `sim` `2,212/2,233`, `ilfull sim` `2,137/2,233`; by-name regs incl. `ixmm`, `FUNC` flag translation, `--why` `GIVEBACK`/frame-pointer `rbp`) | ✅ as `c2ncol` / `ncolsim` (Python & Rust): on 17 files it was not tuned on, `prio` `1190/1190` and `sim` `1126/1126`; on 300 generated functions `prio` `6974/6974`, `sim` `6513/6513` after their misses were fixed, and `1263/1263` on 60 more made afterwards (ncolor.md 12.8); on the 15 `tests/data/ncol` sources it was tuned on (198 funcs) `prio` `1816/1816`, `replay` `1639/1639` int + `90/90` xmm, `sim` `1729/1729`; `ilfull` `1639/1639` int + `90/90` xmm replay, `1729/1729` sim; binary-derived fixes: priority-time `prio_input` probe (`NColPrioritizeCandidates` `1035e897` / probe `1035e993`), one appearance cursor, 19.38 `swcase` label-word guard and per-switch liveness grouping, scalar `movsd` and alias-width preferences, `NColIsLousyCoverage` / `NColTryToImproveAllocation` `improve` path, pre-subsumption `_il_pre_union_1938` ranges, 19.38 float gate and `e8regs` disable; fixtures `tests/data/ncol/1938/`; `--why`, `--export`, `why`, `whatif`, `ilbench` | ✅ every integer pick (zlib 1,424 / 1,424) and float pick (GTA IV 2,766 / 2,766, a class view) predicted; `check --predict` 0 misses (zlib /O2 and /O1, 243 GTA IV integer passes); `--why`, `need`, `want`, `--class 1`; `realize_ppc.py` against the game's words; vector registers (vr0 .. vr127, `--class 5`, the 128-bit build `rasim128`): GTA IV 2,186 / 2,186 picks, every decision | ✅ same (zlib 1,304 / 1,304; `--predict` 0 misses on zlib, 1 split-round miss in 2,409 GTA IV pops; float 1,829 / 1,829; vector 2,528 / 2,528 with 8153's second vector order; some vector values are not Color webs here) |
| **`icount`**: why an instruction is extra or missing (pass attribution, verdict) | ◐ counts and verdicts; no pass attribution (GlobalOptimize's sub-passes are not hooked) | ✅ (30 passes from `icount_passes`) | ✅ | ✅ | ✅ | ✅ | ✅ (x64's pipeline: Schedule, Encode, NColor) | ✅ | ✅ (`PIPE_X64_MODERN`, pass attribution verified) | ✅ (`PIPE_X64_MODERN`, pass attribution verified) | ✅ (self-compare 24/24, 0 extra/missing; `regs`/`scratch` events not ported) | ✅ PowerPC listings, `--image` for the game's words; GTA IV 147 near misses: 142 equal counts, 5 explained | ✅ same (37 passes from `icount_passes`) |
| **IL dump** (`c2trace il`, `il --diff`): the compiler's internal code at each pass | ✅ (conditions, targets, callees, constants) | ✅ (the extended dump since 2026-12-21) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ (`%` and `%+`, `loadcse`, `c2ltcg`) | ✅ (`%` and `%+`, `loadcse`, `c2ltcg`; FH4 `ehinfo` differs post-lowering) | ✅ (plain `%` and extended `%+` verified incl. constants, switch cases and EH notes; plain CODEADDR labels print `L<tuple>` and callee names resolve at `ssrn`; `labsym` +0x28 and OPQUESTION `qcc` +0xb fixed; `c2il` defaults to extended `%+` via `il_xspec`; line field is the compiler's relative offset, Allman `{` +1 convention vs `/FAsc`) | ✅ (16 passes) | ✅ (16 passes) |
| **`c2sched`**: why the instructions are in this order | ✅ (/G5 and /G6 models) | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ as `c2sched_x64` | ◐ (`c2sched_x64.py diff`: `@Schedule@8 -> @Encode@4` order diff + dynamic `_OpSchedInfoK8`; internal probes guarded) | ✅ `c2sched_x64.py` `--il`/`--predict`/`--check`/`--ready`/`diff` on 19.29's Atom model with the macro-fusion hold, the 25-instruction prologue limit and the `/O1` speed flag; issue order from the IL 20,408 of 20,408 regions of `tests/data` at `/O2`, `/O1` and `/O2 /arch:AVX /fp:fast`, and 35,400 of 35,400 under `/LTCG` at five settings (`c2ltcg sched`, `c2ltcg schedwant`; port-1929.md 5.4) | ✅ works: `c2sched_x64.py` `--il`/`--predict`/`--check`/`diff` on 19.38's default Atom model; every 19.38 opcode mapped incl. AVX-512/FP16/mask; prologue limit 23, `/O1` speed flag, fusion switch, inlined membership answers and `SchmdBreakDep` scheduling edges modeled; DAG, edge types/latencies and issue order exact on c1/sum/xmm/avx512/fold/vm/lz/sortx (712/712 edges, DAG 96/96, order 96/96) and x87stack `/O2` (873/873, 29/29) and `/O1` (623/623, 24/24); `diff` now also reports operand changes and added/removed tuples (still pass-level, verbose annotation K8-based; IL-only alias-fact mode is less exact on x87stack) | ✅ edges (rule 5) and a Xenon issue model: 109,417 / 109,417 issue slots on 332 GTA IV functions | ✅ edges: every node height; issue model 299,626 / 299,662 slots on 40 vector-heavy GTA IV sources (x360_ops.cpp 1,139 / 1,140); the load-hit-store window is read from the trace, not predicted |
| **`schedwant`**: the source edit that gives the original's order | ✅ | ? | ? | ✅ | ✅ | ✅ | — | ✅ (over `c2sched_x64`) | — | ✅ (over `c2sched_x64`): live `schedwant17b.c` finds `move:2>6`; Python and Rust agree (`sched17_1929_tests`) | ✅ works on 19.38's default Atom model including its macro-fusion behaviour: live `schedwant17b.c` finds `move:2>6` (2/2 test); predicted DAG and issue order match on c1/sum/xmm/avx512/fold/vm/lz/sortx; Python and Rust agree (`sched17_1938_tests`). Limitation: falls back to the traced DAG when the predicted order differs from the trace | ✅ `--want-lex`, `--dagdiff`, `--asm-vs` / `--image` (alliebyte's PowerPC aligner: 1,783 / 1,787 GTA IV regions placed, 0 wrong), Xbox perturbations `dep:`, `barrier@`, `slot@`, `noslot:` | ◐ same (aligner: 827 / 837 regions placed on own compiles, 0 wrong), trust the replay only in regions without the store-to-load wait |
| **`symkeys`**: operand order and the edits that flip it | ✅ (every key replayed; inlinees named) | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — (fails cleanly) | — (fails cleanly) | ✅ (100% key replay across 42/42 functions in 6 `symkeys*.cpp` fixtures; `keys`/`sites`/`whatif`/`levers`, Python & Rust) | ✅ (27,226 / 27,226 keys) | ✅ (27,233 / 27,233 keys) |
| **`sumorder`**: the C++ edit that turns a wrong sort round | ? | ? | ? | ✅ 3052 (three Mount & Blade functions and the saved test, sumorder.md 4); 3077 ? | ✅ saved test | ? | ? | ? | ? | ? | ? | ? | ? |
| **`addrwhy`**: which decision fixes base and index of an address (the allocator or the folded add's sort) | ✅ | ✅ (no c2force there: no oracle line) | ✅ | ✅ (3077 traced) | ✅ | ✅ | — | ✅ | — | — | ✅ (NColor + folded OPADD sort; no c2force oracle line) | ✅ (X-form rA / rB; no c2force: levers lines) | ✅ (same) |
| **`slots` / `slotwant`**: stack-slot layout | ✅ (no /GS) | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ (incl. `c2ltcg slots`) | — (fails cleanly) | ✅ as `c2slots` (19 hooks, SBV `next=0`, `std::sort`, `>0x80` 2x rule; incl. `c2ltcg slots`, `--obj`/`--nongl`/`--snap`) | ✅ (`c2trace slots`, `c2slots what`, `slotwant`; `/GS`, `QSortColors`, pushed regs, `_alloca` verified) | — | — |
| **`regback`**: the condition each of the original's registers needs, and which draft variables it did not have | ✅ (int) | ✅ (int) | ✅ (int) | ✅ (int + XMM class 6) | ✅ (int + XMM class 6) | ✅ (int + XMM class 6) | — | n/a | n/a | n/a | n/a | n/a | n/a |
| **`scratch`**: scratch-register picks (eax / ecx / edx, and x87 GF on 14.00/15.00) | ✅ | ✅ | ✅ | ✅ | ✅ (int + x87 GF class 5) | ✅ (int + x87 GF class 5) | — | n/a | n/a | n/a | n/a | n/a | n/a |
| **`scratch --cases`**: a big switch: which cases differ in themselves, which inherit a cursor or frame shift | ? | ? | ? | ✅ (tested on 3052) | ✅ | ? | — | n/a | n/a | n/a | n/a | n/a | n/a |
| **Lifter x86** (`il2c_lift.py`, `lift2il.py`) — [detailed matrix](lift2il-matrix.md) | ? | — | — | ✅ (Havok) | ✅ | ✅ | — | — | — | — | — | — | — |
| **Lifter x64** (`lift2il64.py`, `x64check.py`) — [detailed matrix](lift2il64-matrix.md) | — | — | — | — | — | — | — | ✅ (`lift2il64`) | ◐ `6/7` clean fixture; scalar/128-bit `2/6`, 256-bit `2/6` `MATCH` (`port-1916.md`) | ◐ `7/7` clean fixture; 128-bit `4/6`, 256-bit `4/6` `MATCH` (`port-1929.md`) | ✅ 19.38 `/O2` 27/27, `/arch:AVX2` 7/7 (128/256-bit VEX/FMA), TLS 2/2, `/O1` 6/6 `MATCH`; `tests/data/lift1938/`, `lift1938_x64_tests` | — | — |
| **`judge`**: is a non-matching draft still equivalent? | ? | ? | ? | ? | ✅ | ✅ | ? | — (x86 only) | — (x86 only) | — (x86 only) | — (x86 only, refuses cleanly) | — | — |
| **Profile and block-order forcing** (`prove_layout.py`, `counts`, `c2count.py`, `shrinkwrap`) | n/a | n/a | n/a | n/a | `frame` pad only | `frame` pad only | ✅ | ◐ (`counts`, `layout`) | — | — | — | — | — |
| **`x360check` / `x360img`**: compare with an Xbox 360 game image | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | ✅ (Grand Theft Auto IV TU8) | ✅ (Left 4 Dead 2) |

## In progress (2026-12-20)

- The lifter's copy rules (worktree-agent-ac2c4b2a3931cd3ef).

## Biggest gaps not yet started

1. `c2force` on the Xbox 360 builds.
2. `slots` / `slotwant` on the Xbox 360 builds and VS2012 x86.
3. A PowerPC lifter.
4. `judge` on x64 and PowerPC.

## Change log

- 2027-01-02: partial port of the x86 compiler of Visual Studio 2017 15.9 (`19.16.27054-x86`, `--c2 19.16-x86`): `c2trace` raw / il, `c2ncol --why` / `--export`, `ncolsim` replay / sim / why / whatif, `c2ltcg regs` (docs/c2/port-1916-x86.md). No column in the table yet.
- 2027-01-01: new `scratch --cases` (13.10.3052, 14.00): the cases of a big switch, own / inherited / unclear; `rasim scratch` takes `cur:N:REG`, `c2slots.py what` takes `del:NAME`.
- 2027-01-01: new `sumorder` (13.10.3052, 14.00): the C++ edit that turns a wrong commutative sort round.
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
  splitting; `c2sched` moved to ◐ (`c2sched_x64.py diff` + dynamic `_OpSchedInfoK8`); `lift2il64.py` raised to `7/7` (`17.00`),
  `6/7` (`19.16`), and `7/7` (`19.29`) clean `MATCH` plus scalar/128-bit AVX2/FMA3 VEX lifting (`2/6` `19.16`, `4/6` `19.29`
  `MATCH`); `tools/c2rs` (`c2core` 19.16/19.29 aliases, `ncolsim` `C2_BUILD` `regnames`, `inlinefind` + `codeflow.py` AVX2 VEX)
  and 18-TU `Hostx86/x64` vs `Hostx64/x64` byte-equivalence verified.
- 2026-12-25: `c2sched --verify` replays every P6 build from the DAG alone (12.00.8966 /G6, 13.00.9466, 13.10, 14.00, 15.00): no miss
  in tests/data (about 7,000 picks a build) and 227,678 of lifted game code; 15.00's scheduler cost table corrected (510335f0); the pick proved
  against 15.00's machine code (`tools/regsm/schedpick.py`).
- 2026-12-25: `schedwant` replays with the state machine `c2sched --verify` checks (P6 builds; before, 105 of 4,952 regions
  started from an order or priority that was not the traced one); tested on 12.00.8966, 13.00.9044 and 13.00.9466 too.
- 2026-12-26: `ncolsteps` (17.00 x86 only): NColor step by step, who lost which register to whom, the flow graph; `c2force` on 17.00
  ends with a summary of the lines that did nothing.
- 2026-12-27: `rwsweep --families mix` (13.10, 14.00, 15.00 checked): a value tested and read again, every mix of a local and the member (loadcse.md 10).
  `wrap`, `alias` and effectmine's `wrapx` no longer copy an object whose member is then written.
- 2026-12-29: partial `Hostx86/x64` port for Visual Studio 2022 17.8 (`19.38.33145-x64`, `--c2 19.38`):
  public PDB table (279 functions), tuples/leaves without the leading vtable word, ICONST
  value at its first payload word; IL (plain and extended), icount, loadcse, neartriage,
  inlinefind, `ncolsim ilbench` and `c2sched_x64 diff` live-verified; IL line numbers and
  plain-dump branch targets unresolved (port-1938.md). Tested by tests/test_msvc_1916_1929.py.
- 2026-12-29 (follow-up): 19.38 View IL finished (switch case nodes at +0xc/+0, EH pseudo-opcodes
  809/80b/80e/810 pinned, line-number convention documented); PDB confirmed on Microsoft's
  symbol server for both hosts; 35 internal NCol* helpers added to the 19.38 table from the
  PDB module streams (named entry hooks fire), c2ncol's mid-function hooks mapped but not
  ported (port-1938.md "regs + rasim").
- 2026-12-29: 19.38 `regs + rasim` (`c2ncol` + `ncolsim`) ported to ✅: `NCOLLIFETIME` (0x88),
  `blockInfo` (0x7c), `SparseBitVector` (`{next, base, lo, hi}`), TLS `-0x7f0` (`eeXX`), static
  anti-pref globals via `# c2trace base`, and `ncol` / `ncol_state` / `ncol_fn` / `ncol_pref` hooks
  in `19.38.33145-x64.json`; `replay` 566/566 int + 227/227 xmm (100%), `sim` 785/793 (99.0%),
  `prio` 824/831 (99.2%) across 13 fixtures / 98 functions in both Python and Rust `c2scope ncolsim`.

- 2026-12-29: 19.38 `schedwant` / `c2sched_x64` probes ported (Atom default, `SchSelectInstrs`/`DagBuildGraph`/`Itf*` hooks, DAGNODE/TUPLE/leaf/SYM mappings, 19.38→17.00 opcode remap); fixed 19.38 `ilpas_off` to +0x24 (memory-leaf PAS).
- 2026-12-29 (19.38 scheduler model): macro-fusion hold kept on 19.38's Atom model (`SchmdShouldDelayForMacroFusion`
  `MOD+0x1000 & 0x2000`), 19.38→17.00 opcode remap by `OpSchedInfoAtom` row (duplicate/renamed `movsd`/`movss`/`movd`...),
  19.38 register-set kill translation to the 17.00 model families, and partial-vector destination anti-edge root
  widening (`DagBuildGraph` per-opcode table bit `0x100000`); Python + Rust (`fusion` flag). Live 19.38 `--predict`
  now exact on c1 11/11, sum 13/13, xmm 33/33 (553/553 edges, 293 nodes), fold 22/22, vm 55/55, lz 66/66, sortx
  96/96 order (710/712 edges); offline fixtures `tests/data/sched17/1938/` and `sched17_1938_tests` (port-1938.md).
- 2026-12-29: clarified the 19.38 `c2sched` and `schedwant` matrix cells into what works, what is still missing, and the one known limitation; implementation details remain in port-1938.md.
- 2026-12-29: 19.38 opcode mapping completed: 19.38-only instructions get synthetic model opcodes with their own 19.38 `OpSchedInfoAtom`/`OpSchedInfoK8` rows (stored in export `oprows`), `bnd` control aliases and AVX-512/mask/bounds register names handled; AVX-512 probe fixture `tests/data/sched17/1938/avx512.json.gz` exact 13/13.
- 2026-12-29: port-1938.md: corrected the unmapped-opcode example (raw 2201 is the label pseudo-opcode, not a new instruction) and named actual 19.38-only instructions with no 17.00 model row.
- 2026-12-29: renamed `tools/c2sched17.py` to `tools/c2sched_x64.py` (the x64 scheduler tool for both 17.00 and 19.38); imports, CLI hints, tests, probes and docs updated.
- 2026-12-29: 19.29 `c2slots` (19 hooks, `redo` absent, SBV `next=0`, `std::sort`, `>0x80` 2x size rule in Python, `slotwant`, and Rust `c2rs/crates/slots`: `186/186` exact model=trace, `1,116/1,116` Py==Rust), `c2ncol` / `ncolsim` (per-build JSON config, by-name regs incl. `ixmm`, `FUNC` flag translation `0x2000->0x80` / clear `0x1000`, `--why` `GIVEBACK` and frame-pointer `rbp`; 23 fixtures `/O2`: `prio` `2,307/2,325`, `replay` `2,229/2,233`, `sim` `2,212/2,233`, `ilfull sim` `2,137/2,233`, `156/156` Py==Rust), `c2ltcg` (`slots`, `--obj`/`.obj`/`.lib`, `--nongl` stubs, `--snap`, equals-form flags), `x64check` TLS dir fallback + `--names`, and `lift2il64` unknown-flag refusal / BMI1 flags / `movaps` double / scalar `sqrtss`/`rsqrtss`/`rcpss` upper lanes / `/GA` TLS & guard stripping.
- 2026-12-29: merged PR #39 (19.29 `c2slots`/`c2ncol`/`c2ltcg`/`lift2il64`/`x64check`): fixed the macOS `--snap` path assertion, the 19.38 `neartriage` issue-order hint, `lift2il64` TLS guard-strip jump safety, `x64check.load_names` file close, and empty `--flag=` value refusal in `c2ltcg`; 40/40 `test_msvc_1916_1929.py`, 33/33 scheduler, 72/72 Rust/Python diff, `cargo test`/release build pass.
- 2026-12-30: 19.38 `slots` / `slotwant` ported to ✅ (`ColorStackElements` / `colorElemental` + `MdmInsertEntryExit` / `EncEmitFunc` probes in `19.38.33145-x64.json`, `{next, base, lo, hi}` SBV unpacking, `symsize = 96`, `pushed_scale = 8`); exact replay, listing final offsets, `c2slots what` (Python & Rust), and `slotwant` live-verified.
- 2026-12-30: 19.38 `c2merges` (`c2trace.py merges`) ported (`FgDoCommonTailMerge` walk `0x101c1948` and size `0x101c1b9d`, `FgMdInstrsMatch` call-target names `+0x2c>+0x20>+0xc$`); live-verified on `/O2` and `/O1` switches.
- 2026-12-30: merged PR #40/#41/#42: 19.38 `symkeys`/`addrwhy`, `slots`/`slotwant`, and `c2merges` ported (see cells and port-1938.md); corrected 19.38 `ncolsim.trace_hooks`/`NRun` to use the build config's PRE/REGSET/PERFUNC probes and 31-dword `blockInfo` (addrwhy on 19.38).
- 2026-12-30: 19.38 `c2ncol`/`ncolsim` binary-derived fixes: `NColPrioritizeCandidates` priority-time inputs (`prio_hook` `1035e993` -> `prio_input`) and exact appearance cursor (`prio` 1816/1816); 19.38 switch-label word 9 is an offset so `swcase` falls back to branch-unnamed labels (`replay` 100%, `sim` 1727/1729); 19.38 `movsd` copy opcode and alias-width preferences (`ilfull` xmm 90/90, replay 1637/1639 int, sim 1710/1729); fixtures `tests/data/ncol/1938/{sum,flags,vm}.json.gz`.
- 2026-12-30 (19.38 closure): implemented partial BestCoverage path (`NColIsLousyCoverage` / `NColSearchForRegionWithGap` / `NColAdjustWindow` / `NColTryToImproveAllocation`, `improve` in `WALK_FULL`), pre-subsumption range reconstruction (`_il_pre_union_1938`), 19.38 float gate (`FUNC+0xfc & 0x2000`) and `e8regs` disable, per-switch liveness label grouping; Python & Rust 19.38 corpus `prio` 1816/1816, `replay` 1639/1639 + 90/90, `sim` 1729/1729, `ilfull` replay 1639/1639 + 90/90 and sim 1729/1729; Rust parity quick 132/132, split fixtures pre-change 630/596 and post 635/635; `tests/test_msvc_1916_1929.py` 44/44 and NColor offline suites 50/50.
- 2026-12-30: 19.29 `c2sched_x64` and `schedwant`: mid-function scheduler probes, per-build model words (`_MODERN`), the prologue limit (Python + Rust `prolog`), the `/O1` speed flag, membership answers from `ItfPartialInterf`; the 17.00 c2.dll is also found through `C2_TOOLCHAIN_DIR`; fixtures `tests/data/sched17/1929/`, `sched17_1929_tests` (port-1929.md 5.4). 17.00 and 19.38 hooks unchanged.
- 2026-12-30: 19.38 IL dump: plain `%` CODEADDR leaves resolve branch targets as `L<tuple>` and callee names at `ssrn` (`fename`), extended `%+` LABEL SSR pointer fixed to `labsym +0x28` and OPQUESTION cc to `qcc +0xb`; `il_xspec` added so `c2trace.py il --c2 19.38` defaults to the extended dump (`--plain` forces plain), while `il_spec` stays plain for parsers. Allman `{` line-offset convention remains the compiler's own value.
- 2026-12-30: 19.38 `c2sched_x64`: `SchmdBreakDep` removed edges and `DagMakeForwardControlDep` forward control edges are now applied to the predicted DAG (sortx 712/712, DAG 96/96, order 96/96); 19.38 prologue limit 23 (`SchmdCheckPrologConstraint` `0x102e1cf4`, counters `TLS+0x118d4/d8/dc`), `/O1` speed flag `TLS+0xd42c`, fusion switch `MOD+0x1000 & 0x2000`, inlined membership probe `0x10190eb0` with 19.38 leaf offsets; `c2sched_x64.py diff` reports operand changes and added/removed tuples; x87stack `/O2` 873/873 and `/O1` 623/623 live-verified; fixtures `tests/data/sched17/1938/{sortx,prolog,size_o1}.json.gz`.
- 2026-12-30: `regback` XMM (Color class 6) support: class-aware `ChoosePhysReg` orders/register-number maps (66..73 on 13.00/13.10, 84..91 on 14.00/15.00), XMM regmap votes, `--reg a=xmm0`, integer-only hidden-scratch replay; `tests/data/regback_xmm.c`; `probes/regback` 8/8 on 14.00, 13.10 and 15.00; x87/MMX documented as not covered.
- 2026-12-30: `scratch` class-5 (x87 GF) picks on 14.00/15.00: GF0..GF7 first fit over `_RegMap`/`_BvConflicts`, call-result rule, GF cursor `_NextGFXPos`, Python trace/why/export + Rust `rasim scratch` replay/what-if/want; `tests/data/scratch_gf.cpp` (`scratch_gf_tests` 6/6 on 14.00 and 15.00, skipped on 13.10); integer summary unchanged; MMX/XMM and class-5 step-4/`RegFixConflict` moves remain documented gaps.
- 2026-12-30: 19.38 x64 lifter: `lift2il64`/`x64check` fixes (`cdq`/`cqo` dividend web, scalar min/max as ternary, `bsf`/`bsr` zero default, `__mulh` argument order, TLS `tlsdef` variant, VEX scalar-on-vector `_mm_*_ss`, `/GS` symbol names; `check` tries variants), fixtures `tests/data/lift1938/` and `lift1938_x64_tests` (11/11 offline+live), 19.38 `/O2` 27/27, `/arch:AVX2` 7/7, TLS 2/2, `/O1` 6/6 `MATCH`, `test_msvc_1916_1929` 45/45.
- 2026-12-30: split the Lifter row into x86/x64 rows and added dedicated matrices `docs/c2/lift2il-matrix.md` and `docs/c2/lift2il64-matrix.md` (build cross product, constructs, companion tools, verified fixtures and known limits).
- 2026-12-30: `c2ncol` / `ncolsim` measured on code the model was not tuned on, 17.00 and 19.38 (ncolor.md 12.8), and the misses fixed in Python and Rust: a load folds into a register copy, no improvement step for values c2 can make again, regions of a cut lifetime without `--cov`, the export's 80-range cap (now 400, with a warning).
- 2026-12-30: x64 lifter: a jcc at a label reads the flags of the jumps that reach it; two different compares that meet at one jcc are refused (before, the last one in the listing was taken: a wrong lift); `bsr_select` moves a scan only when nothing between changes its argument; `<intrin.h>` beside `<immintrin.h>` when an interlocked intrinsic is used. `lift64_flags_tests`.
- 2026-12-30: precompiled headers with a compile server up: the header is built here unless `C2TRACE_PCH_REMOTE=1`, and a compile whose header the server refuses (C1023, C1083, ..) runs here. Under Wine, `msvc.py`'s server keeper ends by itself after 15 minutes without a compile (`WINE_KEEP=SECONDS`), and a server that lost its socket is ended and replaced. A one-function trace that an older `c2trace.dll` answered with a full log is no longer cached under the one-function key.
- 2026-12-30: 19.29 `c2ltcg sched` / `schedwant`: the scheduler tools on `/GL` + `/LTCG` builds. Scheduler model: parts of registers in a call's register set by name, the register set of a call with more than eight destinations, variables on the stack slot of an address-taken one (probe `1034bb39`), pseudo-opcodes `0x7cf` / `0x7e8` / `0x7f7`; the last regions of ordinary builds are exact too. Fixture `tests/data/sched17/1929/ltcg.json.gz`, `sched17_1929_ltcg_tests` (port-1929.md 5.4). 17.00 and 19.38 hooks unchanged.
- 2026-12-30: `C2_NO_LOCAL=1`: nothing compiles under Wine (a compile no server takes fails with status 97); a `/Yu` compile the server refuses or its client declines is sent there again as the whole unit. x86 lifter: a float call result is not written past a write of what its arguments read (`f(p[i]); i++;`, wrong C++ on 13.10); `liftx87.py --cpp` links the cases' constants and recompiles without `/arch:SSE2` (323 of 323 on 13.10, 13.10.3052, 14.00, 15.00).
- 2026-12-30: the 19.38 suite's 16 red checks sorted: none was a tool fault. `loadcse`, `ltcgstub`, `addrwhy` and `effectmine` report what cl 19.38 does (no RMW in drain1, a vectorised callee's kill set, rdx as index, a reference alias compiled away) and the checks now hold 19.38's values; R1280 x64 is skipped (its probe needs C runtime headers the toolchain copy lacks) and c2force's inline probe is skipped (not ported).
- 2026-12-30: 19.38 `c2force` core ported to ◐ (`reg` int+XMM, `prio`, `spill`, `order`/`hold`, `swap`, `speed`, `onethread`); `c2trace.dll` parameterized for 19.38 NColor/SBV/sched/swap layouts and live-verified on all 7 directive kinds.
- 2026-12-30: `ncolsim` (Python and Rust): the generated functions' 49 misses closed from the decompiled allocator: the improvement step's bounds, gap search and window; the second fold test after the region's loads (`regfold`); single-tuple regions (`single`); remainders improved too. 17.00 and 19.38 x64 `replay` and `sim` 6140/6140 and 6513/6513; on 60 functions generated afterwards 1241/1241 and 1263/1263 (before: 1234 and 1257). On 17.00 x86 the three rules are off by default (its traces contradict them: open); zlib x86 replay 2101/2132.
- 2026-12-30: x86 lifter: an integer the caller loaded for a float parameter of a callee written into the unit is passed as its bits (`*(float*)` of the same address, or `il2c_fbits`), not converted by value (wrong C++ on 13.10 with `/arch:SSE2`); a shift count that arrives in ecx is cast (C2297); no `__restrict` for cl before 14.00. `liftcalls.py run --cpp`: 13.10 1971 right, 2 wrong (64-bit shift helpers, open); 15.00 0 wrong.
- 2026-12-30: new `calleevis.py` (x86 builds; checked on 13.10, 14.00, 15.00): which direct callees have no body in the unit, and whether a clean stand-in body for each changes the function against the original.
- 2026-12-30: c2force on 17.00 (x86 and x64 code): `numbers:` / `prove_layout.py --numbers` lists what lines name by number (blocks,
  profile counters with owner, copy and L key, scheduling regions with their issue order, flow sites) in a fixed form, beside
  `names:`; `names` and `numbers` add a `# note:` per given line that was refused or not reached and for a dropped profile
  (c2force.md "names", "numbers"). No DLL change.
- 2026-12-31: c2ncol, c2force on 17.00 with given lines (c2force17), prove_layout and derive17 are Rust (`tools/c2rs/crates/ncol`, `force17`); same command lines, files and exit codes, checked against saved answers of the Python (derive17 too, 9 of 9, since 2027-01-01); the register search inside c2force's x64 derive has unit tests only. `ncolsim`'s part in derive17 (`# why`) is still Python.
- 2026-12-31: traced compiles run in the Rust engine (`tools/c2rs/crates/toolchain`: hooks, trace configs, caches, Wine, composed units), on every build as before; `c2trace.py install` and `c2build.py setup` stay in Python (tracer.md "Rust: the traced-compile runner").
- 2026-12-31: `slots` / `slotwant` are one Rust crate (`tools/c2rs/crates/slots`); the Python files start it. Its answers equal the Python's on 1,323 saved questions (logs of 12.00.8966, 13.00.9466, 13.10, 14.00, 15.00 and 17.00 x64) and on 98 traced functions under work/; 19.29 and 19.38 toolchains were not re-run.
