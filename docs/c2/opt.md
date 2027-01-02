# c2 machine-independent optimizer: what the IL looks like when register allocation starts

This spec covers the passes of cl 14.00.50727.762's back end (`Bin/c2.dll`) that run between the front end's IL
and register allocation: the expression optimizer (`OptFuncExpr`, optimize.obj), `GlobalOptimize` (globopt.obj,
globdf.obj, hash.obj), the loop optimizer (globlopt.obj), loop unrolling (lur.obj) and the small passes after
them (`Mul2Shift`, `AddrModes`). It is written so that you can predict, from the source of a function, which
values exist at `Color` entry: which copies are gone, which expressions share a temporary, what a loop's
induction variables are.

**Tags.** **[C]** = CONFIRMED: shown by a probe compile (the probe is named) or read in the code (the address
is given). **[M]** = MEASURED on all four builds (14.00, 15.00, 13.10.3077, 13.10.3052) by a probe in
`tests/data/rules/RO_*.cpp`, checked by `tests/probes/opt.py`. **[I]** = INFERRED. Addresses are c2.dll VAs. All probes are in `work/scratch/opt/` and were compiled
`/TP /O2` unless a rule says otherwise; `NAME.il` holds the IL of every function of `NAME.cpp` at `@MscRVO@4`
(c1xx's output), `@GrgIdentifyCandidates@4` (after GlobalOptimize) and `@Color@4`.

**Verification pass.** The rules were re-tested by a second agent with new probes in `work/scratch/opt/verify/`,
compiled as C++ with the Fallout 3 flags (`/O2 /TP /MT /GS /EHsc /Gy`), each in up to four contexts: a free
function, a member function (`this` as the base), a function with a C++ EH frame and other code in front, and
inlined into such a function. A probe reference followed by "(re-verified, C++ game flags: `name`)" means the
rule held in every context tried; `name` is a function in `verify/v_*.cpp`. Rules that failed or hold only under
a condition are corrected in place and listed in §13. "(not re-verified)" marks rules the pass did not test.

Read docs/c2/il_pipeline.md §5.3 to §5.4 (pass order), docs/c2/il_tuple.md (opcodes) and docs/c2/frontend.md
(what c1xx emits) first. Register allocation itself is docs/c2/regalloc.md.

---

## 0. Summary for decompilers

1. **A copy of a non-address-taken scalar disappears** when it has one definition: `int t = a;` leaves no `t`,
   every use reads `a` (§3 rule 1). A variable with two definitions (`t = a; if (c) t = b;`), or one whose address
   escapes, survives as a variable and is a register candidate. **[C]** This also holds inside C++ EH regions.
2. **A named local initialised from a memory load survives when its single use is a call argument**
   (`int t = p->m; h(t)` keeps `t`), and disappears when its single use is arithmetic or a compare
   (`return t + 1`, `if (t)`) (§3 rule 4). **[C]** **Not in EH functions:** a single-use named local defined
   inside a C++ EH state region, or on a path that still enters one, stays a variable whatever its use
   (§3 rule 4a). **[C]**
3. **Two equal expressions become one temporary** when the expression is available on every path (global
   available expressions, no partial redundancy), is not "too cheap", and nothing in between kills it (§4). The
   temporary is an optimizer temp with more than one use, so it is a `Color` candidate like a variable: across
   a call it takes a callee-saved register. **[C]**
4. **A sum inside a sum is not shared.** `h(a + b) + (a + b)` computes `a + b` twice, because `OptFuncExpr`
   flattens `h + (a + b)` to `(h + a) + b` before CSE runs. `a * b`, `a / b`, `a & b`, a compare result and a
   load are shared. Writing `int t = a + b;` makes one variable (§2 rule 2, §4 rule 3). **[C]**
5. **A memory load is reloaded after anything that might write it**: any call (also `__declspec(noalias)`
   callees), a store through any pointer that is not provably elsewhere, a store to any global when the load is
   through a pointer. It is **not** reloaded after a store through the same base at another offset, a store
   through a `__restrict` pointer, a store to a different global, or (for a `static` whose address is never
   taken) a store through a pointer (§5). There is no type-based disambiguation: a `float*` store kills an `int`
   load. **[C]** "Another offset" means two constant offsets: `p->arr[i] = ..` (variable index) does kill `p->m`, and
   `p->m = ..` kills `p->arr[i]`. **[C]**
   **A pointer that is null-tested and then dereferenced is often loaded twice** (`cmp [mem],0; je; mov reg,[mem]`)
   although nothing kills it: the test and the dereference read it with different IL types (§4 rule 8). **[C]**
   14.00 and 15.00 only; 13.10 ends with one load (`MdmSuperHack`, §4 rule 8). **[M]**
6. **`p->next->m = 1; p->next->n = 2;` loads `p->next` twice; with `P* q = p->next;` it is loaded once** (§5
   rule 6). Reading it twice without a store in between gives one load in both spellings. **[C]**
7. **Dead stores**: a scalar's dead definition is removed across the whole function; a store through a pointer
   is removed only when a later store to the same address follows in the same block with no possible read in
   between (calls and loads through other pointers are reads; stores through other pointers are not). A store to
   an address-taken local is dead after the last call and live before any call (§6). **[C]**
8. **Loops are rotated** before the optimizer sees them: guard test at the top, test at the bottom
   (il_fg.md rule 8). The whole first test block is duplicated, calls included. **[C]**
9. **Induction variables** (§8.4): every `i*c + base` first becomes its own pointer. Then
   - one array (or several accesses off one base) with element size 1, 2, 4 or 8 and an `int` index compared
     against the bound, **and an access at displacement 0 from a base variable** (`a[i]`; a global array also
     qualifies): the pointer is folded back, the code is `[base+i*size]` with `i` counting up;
   - a member array `p->arr[i]` at a non-zero offset, or `a[i + 1]` alone: a moving pointer started at
     `base + offset` and a down-counter;
   - element size not 1/2/4/8, or two or more different bases, or a `short`/`char` index, or an offset index
     such as `a[i-1]` with `i` from 1: a moving pointer; other bases are reached as `[ptr + (b - a)]` with the
     difference computed in the preheader;
   - if `i` is then used for nothing but the exit test, it is replaced by a **down-counter** initialised with
     the trip count (`sub reg,1; jne`). **[C]**
10. **Invariant code** is hoisted into the preheader (after the guard) when it is pure, its block runs on every
    iteration, and no store or call in the loop can change it. A load from memory is hoisted only if the loop
    has no call and no store that may alias it; with a call only the address `p+off` is hoisted in the IL, and
    it is folded back into the `[p+off]` operand, so the final code shows nothing hoisted (§8.2). **[C]**
11. **`a[i] = v` loops become `rep stosd`/`memset`, `a[i] = b[i]` loops become `rep movsd` only when the two
    arrays cannot overlap** (globals, `__restrict`) (§8.6). **[C]**
12. **Unrolling exists only at /O2** and only for innermost counted `for`/`while` loops with step 1 and no
    call: complete for a constant trip count of 10 or less, by the largest factor from 6 (or 5, 4, 3, 2) that divides a
    constant trip count otherwise, and by 4 with a remainder loop for float loops of unknown trip count. A float
    loop whose constant trip count has no divisor is unrolled by 8 with a remainder loop. Integer loops with
    unknown trip count, or with a constant trip count above 10 that has no divisor from 6 to 2, are not unrolled
    (§8.7). **[C]** **15.00 differs**: an integer reduction of unknown trip count (`s += a[i]`) is unrolled by 2
    with two accumulators (port-1500.md; **[M]** tests/data/rules/RO_amode.cpp `am_load`, `am_two`).
13. **/O1 and /O2 produce the same IL here except for unrolling** (§10). **[C]** (131 probe functions compared.)
14. **The same constant used twice in instructions that also carry a displacement goes into a register**
    (`xor ecx,ecx; mov [eax+4],ecx; mov [eax+8],ecx`); `mov [eax], imm`, `push imm` and `op reg, imm` never
    cause it; across a call it takes four uses (§7 rule 5). **[C]** Decided by `Color` (benefit = uses with a
    displacement - 1) and `CmdPostspill` (a callee-saved register is given back below benefit 3), the same on all
    four builds. **[C trace][M]**

---

## 1. Where it runs and in what order

All of this is phase 2 and 3 of il_pipeline.md §5.3 and runs only when `_Globopt_flag` is set (`/Og`, so /O1,
/O2, /Ox).

| # | pass | address | what it does here | facts it needs |
|---|---|---|---|---|
| 1 | `FgDFOReorderLoopRecog` → `LgBuildLoopGraph` | 10b26ca0 → 10b85e90 | finds loops, **rotates them** (`LgZtripTest1` 10b871a0), makes the preheader ("landing pad", `LgMakeLandingPad1` 10b87bd0) and exit pads | dominators |
| 2 | `OptFuncExpr` | 10baf600 | per-expression tree rewrites: constant folding, reassociation, distribution (§2) | none (one expression tree at a time) |
| 3 | `GlobalOptimize` | 10b49300 | the sub-passes below | alias sets from `ItfBuildInterference` (10b73430, run in phase 2) |
| 3a | `GoptSimpleConstantFoldFunc`, `GoptCanonicalize` | 10b530a0, 10b4a920 | local folding; canonical forms (§3.11) | none |
| 3b | `GoptReverseCopyProp` | 10b4d050 | `t = expr; x = t` → `x = expr` (§3 rule 3) | local def/use |
| 3c | `GdfRemoveDeadStores` | 10b36920 | dead definitions and dead stores (§6); runs 5 to 6 times in all | live/dead sets (`GdfInitFlowGraph` 10b34050) |
| 3d | `GoptSingleUseCopyProp` | 10b4e110 | substitutes a single-use definition into its use (§3 rule 4) | single-def-single-use ("SDSU") info |
| 3e | `LurUnroll` | 10b8d670 | loop unrolling, only if `LurWorthIt` (10b8db00) and fewer than 10000 blocks; then 3c and 3d again | SSA (`SsaOptimize` runs just before) |
| 3f | `GoptConstantFoldCompareBlk` per block | 10b55460 | folds branches whose outcome is known | |
| 3g | `HshBuildTable` | 10b5eb30 | value numbering: every expression gets a hash temp, equal expressions the same one; builds the kill lists | |
| 3h | `GdfInsertArtificialAssigns`, `GdfInsertAssertions` | 10b349b0, 10b35240 | records `x == K` facts on branch arms | |
| 3i | sweep 1: `GoptOptimizeBlock` per block | 10b4fea0 | copy and constant propagation, constant folding, branch folding, redundant compare removal. **CSE is off** (`_GoptDoCSE = 0`, `_GoptDoRCE = 1` at 10b49300) | availability, computed block by block |
| 3j | `GoptRemoveAssumes`, 3c | 10b4ccd0 | | |
| 3k | loop phase: `GoptOptimizeLoop` per loop, inner loops first | 10b501b0 | invariant code motion, then `LoptOptimizeLoop` (§8) | `GdfCalcAvail` 10b394c0, loop tree at FUNC+0x0c, region constants |
| 3l | sweep 2: `GoptOptimizeBlock` per block, `GoptLimitCsesFromLoop` at loop ends | 10b4fea0, 10b51910 | the same as sweep 1 **plus CSE** (`_GoptDoCSE = 1`) | `GdfCalcAvail` |
| 3m | 3c, `GoptRebuildSdsu`, `GoptLocalCopyPropagation`, `GoptCleanUp` | 10b4fab0, 10b4fd70, 10b54570 | hash temps with one def and one use go back to expression temporaries; the rest stay | |
| 4 | `OptFuncExpr` again | 10baf600 | re-canonicalises the rewritten expressions | |
| 5 | `Mul2Shift` | 10baa730 | `x*K`, `x/K`, `x%K` into shifts, `lea` shapes, magic multiplies (§7 rule 6) | |
| 6 | `AddrModes` | 10c09cf0 | folds address arithmetic into `[base+index*scale+disp]` operands and `lea` | |

Order and gating are **[C]**: read in `GlobalOptimize` (10b49300, decompile `work/decomp/c2.dll/c/10b40000.c`
line 7465) and `dop2_PreLowerGlobalOpts` (il_pipeline.md), and seen in per-sub-pass IL dumps
(`work/scratch/opt/gstage.sh FILE FUNC` dumps one function at 33 pass entries and prints only the stages that
changed it). The "what it does" column is **[C]** where a rule below cites a dump, otherwise **[I]** from the
function names.

Consequences of the order:
- CSE runs **after** the loop optimizer, so a loop's strength-reduced pointers and hoisted temporaries are what
  CSE sees, and an expression hoisted out of a loop is available to the code after the loop. **[C]** (order)
- Copy propagation runs before and after the loop phase; unrolling runs before everything except the first
  copy/dead-store round, so each unrolled copy is optimized like hand-written code. **[C]** (order)

**How to see it.** `uv run tools/c2trace.py il FILE --func NAME --at @GoptSingleUseCopyProp@4,@HshBuildTable@4,...
-- /TP /O2`. Useful hook points, all entered once or more per function: `@GoptReverseCopyProp@4`,
`@GdfRemoveDeadStores@8`, `@GoptSingleUseCopyProp@4`, `@LurUnroll@4`, `@HshBuildTable@4`,
`@GdfInsertArtificialAssigns@4` (entered before sweep 1 and again before the loop phase), `@GoptRemoveAssumes@4`
(after sweep 1), `@LoptInitFunc@4`/`@LoptTermFunc@4` (around the loop phase), `@GoptLocalCopyPropagation@4` (after
sweep 2), `@Mul2Shift@4`, `@AddrModes@4`. Inside the loop phase (`work/scratch/opt/lstage.sh`):
`@LoptStrengthReduce@12`, `@LoptOptimizeLandingPadPhase1@8`, `@LoptBlockMoveInit@8`,
`@LoptLinearFunctionTestReplace@8`, `@LoptBuildAddressModes@4`, `@LoptCountedLoop@8`, `@LoptHoistFinalValues@8`,
`@LoptCleanUpLoop@8`.

**Reading the dumps.** `_x` is a user variable, `t<n>` a temporary. After `HshBuildTable` every expression
result is a hash temp (numbers from 128 up); `GoptCleanUp` turns those with one def and one use back into plain
expression temporaries. What matters for allocation is not the number but the use count: a temporary used once
is a scratch temporary (regalloc.md §6), one used more than once (or defined more than once) is a `Color`
candidate, shown by `c2trace.py regs` as kind `temp`. **[C]** (c1 `cs01`: `t128`, 3 references, coloured esi.)

---

## 2. Expression rewrites (`OptFuncExpr` 10baf600)

`OptFuncExpr` rebuilds each expression tree (`OptBuildTree` 10bb0140, `OptTree` 10bb0f10, `OptRebuildTuples`
10bb59c0). It runs before GlobalOptimize and again after it. Probe dumps taken at `@GlobalOptimize@4` already
show its result.

1. **Constants fold and reassociate**: `(a + 3) + 5` → `a + 8`; `(a * 3) * 5` → `a * 15`; `x = 3; y = x * 4;
   a + y` → `a + 12`. **[C]** (k1 `k25`, `k26`, `k15`; code `OptConstFold` 10bb51b0.) (re-verified, C++ game flags: `kf1`, `kf4`)
2. **Add chains are flattened and left-weighted.** `h(..) + (a + b)` becomes `(h(..) + a) + b`; `t + (a +
   h(1))` with `t == a` becomes `h(1) + a*2`. This is why a repeated sum is not a common subexpression (§4 rule
   3). A product, quotient or load inside the chain stays one operand. **[C]** (c3 `ce21`: at `@MscRVO@4` the
   second `a + b` is one tuple, at `@GlobalOptimize@4` it is `t64 + a` then `+ b`; c1 `cs01`; c2 `cq02`; (re-verified, C++ game flags: `cs2`). Code:
   `OptLeftWeightTree` 10bb64b0 **[I]** that this is the function: traced, it is entered once or twice per sum in
   each OptFuncExpr and returns its argument, so a trace of its calls cannot show the reordering.)
   **[M]** `h(a + b) + (a + b)` is `lea; call; add eax, a; add eax, b` and `h(a * b) + (a * b)` has one `imul`
   on all four builds (tests/data/rules/RO_flatten.cpp `sum_twice`, `mul_twice`).
3. **Common factors are pulled out**: `a*3 + a*5` → `a*8`; `a*4 + b*4` → `(a + b)*4`; `x + x` → `x*2`
   (also for loads: `p->m + p->m` → `[p]*2`, one load); `(a & b) + ((a & b) << 3)` → `(a & b)*9`;
   `a[i]*k + k*3` → `(a[i] + 3)*k`. **[C]** (k1 `k24`, `k27`; c1 `cs03`; c3 `ce27`, `ce24`; l1 `lp04`. Code:
   `OptDistrib` 10bb0bf0, factor.obj `Factoring` 10b251b0.) (re-verified, C++ game flags: `kf2`, `kf3`, `xx1`, `xx2`.)
   **Which function: Factoring. [C trace]** With `--exit` on both (14.00, RO_flatten.cpp), in the first
   OptFuncExpr `Factoring` returns a different tree than it was given for `a*3 + a*5`, `a*4 + b*4`, `p[1] + p[1]`
   and `(a & b) + ((a & b) << 3)`, and returns its argument for sums without a common factor (`sum_twice`).
   `OptDistrib` returns 0 in all of them except once in `fac_and` (first pass) and once in `fac_common` (second
   OptFuncExpr, after GlobalOptimize); what it changes there is not decided **[I]**. **[M]** The four results
   (`a*8`, `(a + b)*4`, one load of `p[1]`, `lea [x+x*8]`) on all four builds; 13.10 writes the powers of two as
   `shl` (§7 rule 6).
4. `x << n` is rewritten as `x * 2^n` (`OptShlToMul` 10bb4950); the shift comes back in `Mul2Shift`. **[C]**
   (c3 `ce22`: `OPSHL` and `OPMUL _a 4` in the same function.) (not re-verified)
5. Because of 3, **`x + x` of a memory value reads memory once** even though a load is otherwise re-read
   after a kill: `x = p->m; ... return x + p->m` with nothing in between becomes `[p]*2`. **[C]** (c3 `ce01`,
   `ce06`.) (re-verified, C++ game flags: `xx1`, also with `this` as the base; in an EH region the local `x` stays a variable and the
   load is still single.)

---

## 3. Copies and aliases

Mechanisms: `GoptReverseCopyProp` 10b4d050, `GoptSingleUseCopyProp` 10b4e110 (legality:
`GoptSingleUseCopyPropLegal` 10b4f6e0), `GoptCopyPropagation` 10b51e10 with `GoptFindCopyValue` 10b526e0 (in
both sweeps), `GoptLocalCopyPropagation` 10b4fd70, and `GdfRemoveDeadStores` to delete the copy once nothing
reads it.

1. **`T t = a;` with `a` a parameter or local that is not redefined while `t` is live: `t` disappears.** Uses
   of `t` read `a`. This holds for chains (`b = a; c = b; d = c`), for pointers (`P* q = p`), across calls and
   into loops. **[C]** (c1 `cp01`: the copy is propagated in sweep 1, seen between `@GdfInsertArtificialAssigns@4`
   and `@GoptRemoveAssumes@4`, and the dead `t = a` is removed by the next `GdfRemoveDeadStores`; c2 `cq01`,
   `cq03`, `cq04`; frontend.md "Aliases of a pointer are free".) (re-verified, C++ game flags: `cp1`, `cp2`, `cp5`; also inside an
   EH region: `cp1_e`, `ehc1`.)
2. **Both arms assign the same value**: `if (c) t = a; else t = a;` → `t` disappears. A swap through a
   temporary (`t = a; a = b; b = t`) disappears completely. **[C]** (c2 `cq11`, `cq14`.) (re-verified, C++ game flags: `cp4`; the swap not
   re-verified.)
3. **`{ int t = expr; x = t; }` leaves only `x = expr`** (reverse copy propagation). **[C]** (c2 `cq09`: gone
   at `@GoptSingleUseCopyProp@4` entry, so removed by `GoptReverseCopyProp` or the dead-store pass after it.)
   (re-verified, C++ game flags, and it still works in an EH region: `ehc2`, `ehc8`; with `int t = a + b; int u = t; return h(u) + u;`
   only `u` survives: `ehc5`.)
4. **Single-use locals** (`GoptSingleUseCopyProp`):

   | definition | single use | result | probe |
   |---|---|---|---|
   | `t = a + b`, `t = a * b` (no memory) | call argument | substituted, `t` gone; the computation moves to the argument's position | c2 `cq05`, c6 `su11`, `su12` |
   | `t = p->m` or `t = g` (a load) | arithmetic, compare, return value | substituted, `t` gone | c6 `su02`, `su15` |
   | `t = p->m` or `t = g` (a load) | **call argument** | **`t` stays a variable**, even with nothing between the load and the call | c6 `su01`, `su03`, `su04`, `su07`, `su09`; c2 `cq08` |
   | `r = h(..)` (a call result) | return, arithmetic | substituted | c6 `su05`, `su06` |
   | `q = p->next` | base of one load that is a call argument (`h(q->m)`) | `q` stays a variable; `h(p->next->m)` has a temporary instead | c6 `su13`, `su14` |

   All rows **[C]**. This is the IL difference behind frontend.md's "named local vs expression": the variable
   is a `Color` candidate, the temporary a scratch pick.
   (re-verified, C++ game flags, outside EH regions, also with `this` as the base: `su1` to `su8`.)

   **Correction from the game IL (§14.2 rule 4) [M]:** the third row, a load used as a call argument, holds when
   the call's result is used (55 kept, 13 substituted on the fitted set). When the call has no result the load is
   substituted (81 substituted, 5 kept).

   **4a. In a function with a C++ EH frame the "substituted" rows do not apply ahead of or inside an EH
   region. [C]** With a destructible local alive (`D d;` under `/EHsc`) or inside a `try` block, every
   single-use named local stays a variable at `Color`: `int t = p->m; return t + 1;` keeps `_t` (verify `su2_e`),
   so do `t = a * b; h(t)` (`su3_e`), `r = h(a); return r + 1` (`su4_e`), `int t = p->m; if (t) ..` (`su8_e`,
   `er4`), `x = a + b; y = a + b; x * y` (both `_x` and `_y` stay, the sum is computed once: `cs5_e`), a
   reference local `int& r = p->m` (`ehc9`), and the same bodies inlined from a `__forceinline` helper (`*_i`).
   What decides is where the definition is, not the function: the local also stays when it is defined and used
   *before* the region begins (`er2`, `z2`, `z4`), between two regions (`er3`) or in a `catch` block (`er8`);
   it is substituted as usual when no EH region can be entered after it (after the last destructor scope has
   closed: `ehs1`, `z1`, `z7`; after a `try`/`catch`: `eht1`; in an arm that does not lead to a region: `z3`,
   `z5`, `z6`). The control without an EH frame but with the same calls in front substitutes (`ehn1` to `ehn3`).
   Unaffected by EH: copies of a variable (rule 1), reverse copy propagation (rule 3), constant propagation
   (`ehc6`), CSE of expressions and loads (`cs1_e`, `ehc7`: one load, two variables), dead code (`ehd1`), all
   of §5, §6 and §8. The final instructions are usually the same; what changes is that the value is a `Color`
   candidate (frontend.md describes the consequences for registers). **[M]** on all four builds
   (tests/data/rules/RO_ehsu.cpp, `/EHsc`: `_t` is in the IL at `@Color@4` in `su_eh`, gone in `su_ctl` and in
   `su_after`, where the destructor scope closes before the definition). **Mechanism, corrected [C trace]**: the
   earlier guess (`SsaDeriveEHWriteThroughScalars` marks the definitions write-through and
   `GoptSingleUseCopyPropLegal` refuses them) is wrong. Under `/EHsc` `SsaDeriveEHWriteThroughScalars` is not
   entered at all (14.00), and `GoptSingleUseCopyPropLegal` is never called for `t` in `su_eh`, while it is called
   once (and returns 1) in `su_ctl` and `su_after`; the same counts on 15.00 (5109db30), 13.10.3077 (107aa742) and
   13.10.3052 (107b326a). So `t` drops out earlier, in `GoptSingleUseCopyProp`'s own candidate walk (before the
   legality test); which test there removes it is **[I]**.
5. **A local used twice stays a variable**, initialised from the expression: `int t = a + b; return h(t) + t;`
   keeps `_t` (and, unlike the spelled-twice form, computes the sum once). **[C]** (c2 `cq06`, `cq10`; c3
   `ce15`.) (re-verified, C++ game flags: `tw1`, `cs10`)
6. **Two definitions**: the variable survives; each use reads the variable. **[C]** (c1 `cp02`, k1 `k14`: no
   constant is merged across the join either, the code is `mov eax,5; je; mov eax,7; add eax,eax`.) (re-verified, C++ game flags:
   `cp3`, `kj1`)
7. **A copy whose source changes later** keeps the old value in a variable only if it is still needed: `t = a;
   t++; return h(t) + t + a` keeps `_t = a + 1`. **[C]** (c2 `cq13`.) (not re-verified)
8. **Address-taken locals** (the address escapes to a call):
   - the variable lives in memory and every definition before a call is a real store; **[C]** (c1 `cp03`)
   - a copy **from** it (`u = t`) survives as a variable when a call follows, because the call may change `t`;
     uses before the next call read `t` itself; **[C]** (c2 `cq12`: `h(u) + u` pushes `t` and keeps `u` for the
     use after the call; c4 `at02`; (re-verified, C++ game flags: `at1`, `atc`)
   - between two calls it behaves like a normal variable: `t + t` is one read, and a store through an
     **incoming pointer parameter does not kill it**; **[C]** (c4 `at01`, `at03`, `at07`; (re-verified, C++ game flags: `atq`)
   - in a function of more than 10,000 instruction tuples (after inlining) even `int* p = &t;` with `p` unused counts as
     escaping, for every call in the function; `setge [t]` or `setge cl; mov [t], cl` before a call shows which. **[C]**
     (sched.md "The 10,000-instruction limit")
   - if the address is only used locally (`int* p = &t; *p += 1;`), the indirection is resolved and `t` is an
     ordinary variable; local arrays and structs whose address never escapes are tracked element by element
     (`arr[0] = 1; arr[1] = 2; return arr[0];` → `return 1`). **[C]** (c4 `at05`; d1 `ds08`, `ds09`, `ds12`; k1
     `k22`; (re-verified, C++ game flags: `at2`, `kb12`)
9. **Copies of memory values**: `x = p->m` cannot be replaced by `p->m` past a kill, so `x` survives across a
   call or an aliasing store (§5), and is substituted when nothing kills in between (rule 4). `t = a; g = t;
   h(t) + g` reads `a` for `t` but re-reads `g` after the call. **[C]** (c1 `cs04`..`cs10`; c2 `cq17`.) (re-verified, C++ game flags:
   `kcall`, `gcall`)

---

### 3.9 When `t = E; ... use(t)` becomes `use(E)`: GoptSingleUseCopyProp (read from c2, 2026-12-15)

This decides whether a temporary in the source leaves a copy in the code. Sources: GoptSingleUseCpropDef 10b4dbc0,
GoptSingleUseCpropUse 10b4d9a0 (proven equivalent), GoptSingleUseCopyPropLegal 10b4f6e0, GoptSummarizeExpression
10b4dd50, ItfMovableInRange 10b72320 (proven), GoptQuickInstrDominates 10b4cf00. The substitution happens only when all of
these hold; otherwise the copy stays unless a later pass (the per-block sweep, LocalCopyProp) removes it.

| # | condition | what breaks it in C |
|---|---|---|
| 1 | exactly one definition and one use of `t` reach each other, also at every join | a second assignment or a second read of `t` |
| 2 | definition and use name the same bytes of `t` (same offset, full overlap) | reading part of a wider `t` |
| 3 | neither type is a block type; types are equal, or both integer with the defined size >= the used size | a struct copy; a float read as int |
| 4 | a float type on either side: only while `fenv_access` is off (pragstat bit 7). `/fp:precise` does not stop it, but wraps the value in an `OPPAREN` (`fstp tv; fld tv`) [corrected 2026-12-17] | `#pragma fenv_access(on)`, `/fp:strict` |
| 5 | reading `t` is free of side effects | `volatile` |
| 6 | the definition dominates the use and both are in the same loop | definition outside the loop, use inside |
| 7 | the use is not a `?:` node (a `c ? t : 7` written in C is arms by then and does not stop it) | |
| 8 | E's whole tree has no side effect; a call in it is allowed only when definition and use are in the same block (then only its arguments are checked) | a call in E and a branch before the use |
| 9 | nothing between the definition and the use, nor the rest of the use's own tree, writes what E reads or touches what E writes | a store or a call between them when E loads memory |
| 10 | profile-guided builds only: not when the use is the call through `t` and E is a function's address | |

"Between" in 9 is layout order, not the path taken: a store or call in an early-exit arm that lies between them counts.
An EH state change after the definition also keeps `t` when E is an expression: that is the mechanism of rule 4a (§3).
All of this holds in 15.00.30729.1 (docs/c2/crit1500-copies.md, with the rules turned round for the lifter; merged
values, instruction order and addresses: crit1500-values.md, crit1500-order.md, crit1500-addresses.md).

For the lifter: a temporary that must disappear has to be written right before its use, with no store, call or block
boundary in between (8, 9); one that must stay needs one of these conditions broken, and 9 (its place among the stores)
is the one a source order controls. GoptCopyPropagation 10b51e10 is the other remover (replace a leaf by the value it
copies, in the per-block sweep); it folds an address temp into a memory operand and turns a load into a copy when its
source becomes a plain variable.

### 3.10 Which value may replace a read: GoptFindCopyValue 10b526e0 (proven equivalent, 2026-12-15)

The per-block sweep asks this for every variable or memory read: after `x = v`, may `use(x)` become `use(v)`? `v` is
the source of an assignment still available at the read, whose destination covers all the bytes read. The answer is no
when any of these holds:

| # | no replacement when | in C |
|---|---|---|
| 1 | the read or `v` has a side effect, or the read is flagged volatile | `volatile` |
| 2 | `v` is a variable whose bytes overlap the destination's | `u.a = u.b` |
| 3 | `v` is narrower than the read (low 12 bits of the type: the size), or the classes don't fit: an integer value goes into an integer or block read, a float only into the same type | `int x = c8; use(x)` after a narrowing |
| 4 | `v` is a memory operand, unless both sides are block types of the same size | a pointer load is **not** re-done at the use: `x = p->f; use(x)` keeps x |
| 5 | `v` is a global variable and `x` is a local with a name (a compiler-made automatic without one is fine) | `x = g; use(x)` keeps the copy in x |
| 6 | the read is a base or index of an address, and `v` is a constant or a function's address | `x = (T*)0x1000; *x` |
| 7 | `v` is a constant and the read is a block type, or an integer constant wider than 4 bytes read as float | |
| 8 | the instruction is a compare marked 2 (gmark) that already has a constant operand, and `v` is a constant | `x = 3; if (x == 5)` |
| 9 | `v` is an induction variable and `x` is live where propagating it would keep both alive (LoptCantCopyProp) | `j = i; ... i++; use(j)` |
| 10 | `v` is a compiler temporary, except: into another temporary; into a typed memory operand (TyAttrTab); when `x` holds the value number of a **load**; a temporary with gflags 0x83 that is not in `x`'s kill vector; into a compare that already has `v` as an operand, or whose outcome the known facts decide | this is why most named variables keep their own register |

Rule 10 is the one that leaves "extra copies": a variable set from an expression is not replaced by the expression's
temporary. Such a copy goes away through 3.9 (single definition, single use) or the register allocator, not here.

For the lifter: after `x = y` (two locals) reads of x become reads of y, so the original cannot show both unless y
changes in between; after `x = *p` or `x = global` reads stay on x, so a second load of the same place in the original
means the source read it twice.

### 3.11 Canonical forms before copy propagation: GoptCanonicalize 10b4a920 (read from c2, 2026-12-16)

Read instruction by instruction from the 14.00 code (all 2,144 instructions); our C is src/c2/globopt.c. The
before/after examples are 15.00 traces of small probes (`[T]`), taken at the entry of GoptCanonicalize and of
GoptReverseCopyProp, the next pass.

**What it is.** One walk over the function's tuples, first to last, right after GoptSimpleConstantFoldFunc. It
has no add/sub/shift/compare rewrites and does not reorder operands. It only: rewrites two arithmetic forms,
gives every memory read and every read of a several-times-assigned temporary a temporary of its own, settles
which volatile and block assignments stay, and records three sets the copy passes use. `OPLOAD` tuples and
non-instructions are skipped (10b4aa39, 10b4aa47).

Terms: a **single-def temp** is a compiler temporary with one defining tuple (SYM kind 3, +0x14 set; `t64`). A
**multi-def temp** is a temporary assigned in several places (kind 3, +0x14 = 0): the result of `?:`, `&&`/`||`
as a value, a switch selector. A **variable** is anything else with a symbol: parameter, local, global.

**Rules, in the order they are tested for one instruction `t`.** A rule that says "revisit" sets the walk's next
tuple to the first tuple it inserted, so the new tuples and then `t` itself go through all the rules again.

| # | shape on entry | becomes | condition | evidence |
|---|---|---|---|---|
| 1 | float `r = x / y` | `k = 1.0 / y; r = x * k` (revisit from `k`) | all of: x is not the constant 1.0; x and y are not both single-def temps; y is a constant or not volatile; not constant / constant; and either y is a power-of-two constant and pragstat bit 7 is clear, or pragstat bit 12 is clear (clear under `/fp:fast`: every y qualifies; set by default: nothing is rewritten here, and `x / 4.0f` is already `x * 0.25` on entry) | 10b4aaaa to 10b4abe5; [T] `x / y`, `x / gf` at `/fp:fast` |
| 2 | a memory operand without `OPBASED` (constant address) as source or destination | `b = address` (`OPLOAD` of an `OPICONST`, type 0x2004) before `t`; the operand becomes `[b + 0]` | always; rare, since on entry such an address is normally already a temp set from the constant [T] | 10b4ac16 to 10b4adb7, 10b4ae86 to 10b4b019 |
| 3 | integer `r = x % c` | `q = x / c; m = q * c; r = x - m` (revisit from `q`) | all of: type class 1 to 4; x is not a single-def temp; c is a constant and the last source operand; \|c\| is not a power of two (0 and the most negative value do pass); `MsIntConsiderDiv` accepts `x / c`: `/Ot`, x not a constant, c fits 32 bits, size not 8 | 10b4b0a0 to 10b4b31d; [T] |
| 4 | `OPMBASSIGN` (block copy from the front end) | `OPASSIGN`, or `OPVOLATILEASSIGN` when volatile; sizes 1, 2 and 4 are retyped to an unsigned scalar (`GoptCanonMbAssign` 10b4c5f0) | always | 10b4b395 |
| 5 | `OPVOLATILEASSIGN` with a volatile source and no volatile destination | `OPLOAD` | | 10b4b3a5 to 10b4b460; [T] `int a = gv` |
| 5b | `OPVOLATILEASSIGN` with both sides volatile | `v = source` as a volatile `OPLOAD` (`TupVolatilize`) before `t`; `t` stays `OPVOLATILEASSIGN` and reads `v` | | 10b4b614 to 10b4b6ea |
| 6 | an operation (not `OPASSIGN`) whose first destination is a multi-def temp `m`, not a block type | `n = operation; m = n` with n new (the copy is marked iflags 0x40) | | 10b4b754 to 10b4b817 |
| 7 | a source operand that is a multi-def temp `m`, not a block type | `n = m` before `t` (marked 0x40), `t` reads `n` (revisit from the first such copy) | `t` is not an `OPASSIGN`, or the operand is the base or index register of a memory operand (leaf flag 0x20); a volatile register operand is left | 10b4b81b to 10b4ba5f; [T] `(a > b ? a : b) + 1`, switch selector |
| 8 | `s = [mem]`, s a single-def temp, the read not volatile | the same tuple as `OPLOAD` | `t` is an `OPASSIGN` | 10b4ba65 to 10b4baa3 |
| 9 | any other instruction with a memory-reference source operand (kind 6) that is not volatile and whose base register is not volatile | `n = [mem]` as `OPLOAD` before `t` (source flag 0x80 copied); `t` reads `n` | every such operand, also in an `OPASSIGN` to a variable or to memory | 10b4baa8 to 10b4bcce; [T] `*p = *q`, `x = *p`, `return q[i]` |
| 10 | a call with no side effect (`TupQueryCallSideEffect`) whose callee has SSR +0x37 bit 0x4000 and is not the function itself | no result: the call is deleted (`SduRemoveNoEffect`, warning 0x2ce when the callee asks for it, EH pop-states of its arguments deleted). With a result (a single-def temp without side effect): it becomes intrinsic 0x6eb | only with `BottomOpt` (a call graph and `/Og`) and `PogoFlag` not 1 | 10b4bcd4 to 10b4be81 |
| 11 | `OPASSUME` with an expression list | the expression's tree is moved in front of the `OPASSUME`, its tuples marked 0x12 (kept out of CSE), and the result becomes the `OPASSUME`'s operand (revisit from the moved tree). The `OPASSUME` is deleted instead when the expression reads a multi-def temp or has a side effect | | 10b4bea8 to 10b4c128; [T] `__assume(a + gi > 3)` |
| 12 | `OPSIDEEFFECT` whose operand is defined by an `OPCMP` | that `OPCMP` becomes `OPSUB` | | 10b4c26f |
| 13 | intrinsic 0xd8 whose argument is the constant 0 | `result = 0`, the intrinsic deleted; any other 0xd8 keeps FUNC +0xac bit 0x200, which is cleared otherwise | | 10b4c399, 10b4c4ea |
| 14 | intrinsic 0xa7 (`strlen`) or 0x34f (`wcslen`) of the address of a data symbol | the constant length when the initializer is known (`GoptFoldConstantStrlen` / `Wcslen`) | | 10b4c36b, 10b4c456 |
| 15 | intrinsic 0xac or 0xad | an extra constant operand 0x2001 (type 0x1004, leaf flag2 8) | | 10b4c2eb |
| 16 | `OPQUESTION` not directly after the compare that feeds it | the compare is moved to just before it | | 10b4c12c |
| 17 | `t0: s = E` (block type) directly followed by `V = s`, V a variable, s a temporary | `V = E`; and when s is multi-def also `s = V` after it | V not volatile; `t0`'s type equals V's type; s is exactly `t0`'s destination | 10b4c173 to 10b4c4a0; [T] `gs = mk(i)` |

Rules 6 to 10 are skipped for block-typed instructions (type class 6 or 7, 10b4b467).

**What it records** (nothing in the IL changes):
- **Block-local temps.** A multi-def temp gets SYM +7 bit 0x04 when it is assigned or read in more than one block
  (10b4adce for reads, 10b4b020 for assignments). Not counted: reads by the copies of rules 6 and 7 (iflags
  0x40), the read by an `OPSWITCH`, and an assignment of a constant. `m2 = m1` hands the bit on (10b4b4cc). The
  two block fields are cleared at the end (10b4c4b7).
- **GoptReverseCopyProp's queue.** For an `OPASSIGN` with a variable on either side, a multi-def temp on the
  left is queued with the tuple on its definition list, one on the right on its use list, and with both the
  left one is added to the right one's copy list (10b4b4d8 to 10b4b74f). Rule 7's copies add to the use list too.
  Single-def temps and user variables are never queued (14.18).
- **GoptSingleUseCopyProp's candidates.** Every variable that is the destination of an `OPASSIGN` (any source)
  and whose base symbol has an SSR record (10b4b322).
- **Too cheap for CSE.** Every non-block instruction, and each load made by rules 5b and 9, goes through
  `GoptCheckTooCheapCse` 10b4a6d0, which marks it 3: opcode 0x294, widening float converts, some float loads,
  interior-pointer adds.
- Constructors only: globals whose initializer is read (`GoptGlobalRefs`). Loops containing an intrinsic with
  attribute 0x2200000 get loop flag 0x10.

**Which spellings become the same, and which do not.** [T] is a 15.00 trace of the pair at `/O2` (`/fp:fast`
where float), compared at GoptReverseCopyProp's entry and in the final code.

| spellings | result |
|---|---|
| `x % 10` and `x - (x / 10) * 10`, x a parameter, local or global; signed, unsigned, in a compare | the same IL after this pass, the same code [T] |
| `x % -10` and `x - x / -10 * -10` | the same code, but not the same IL until Codegen: the rewrite keeps `-10` twice, the written form has had its signs folded to `10` [T] |
| `(a + b) % 10` and `int s = a + b; s % 10` | **different**: the expression keeps `OPREM` and ends as `cdq; idiv`; the variable is rewritten and ends as the magic-number multiply, `lea`/`add`, `sub` [T] |
| `ext(x) % 10` and `int r = ext(x); r % 10` | different in the same way [T] |
| `*p % 10` and `int v = *p; v % 10` | different in the same way: the memory operand's base register follows the constant in the operand list, so the rule's "last operand" test fails [T] |
| `short % 10`, `__int64 % 10`, `x % 8` | not rewritten here: the `short` is promoted through an `OPCONVERT` temp (so it is the expression case above), 8 bytes go to `__allrem`, a power of two is left for later [T] |
| `x / y` and `x * (1.0f / y)` at `/fp:fast` | the same two tuples after this pass except for the `OPPAREN` the written form carries, and that decides: the plain division ends as `fld x; fdiv y` again, the written reciprocal as `fld1; fdiv y; fmul x` [T]. What joins the single reciprocal back was not read |
| `a / d + b / d` at `/fp:fast` | two `1.0 / d`, which CSE joins: `fld1; fdiv d; fld a; fadd b; fmulp` [T]. `float r = 1.0f / d; a * r + b * r` is not the same code |
| `(x + z) / (y + z)` at `/fp:fast`; any float division by default | unchanged: both operands are single-def temps; by default float operands are converts to double, so always temps |
| `(a > b ? a : b) + 1` and `int t = a > b ? a : b; t + 1` | the same IL from GoptReverseCopyProp on: rule 7's copy plays the variable's part [T]. The `if`/`else` spelling assigns the variable in both arms and is the same from GoptSingleUseCopyProp on |
| `*p = *q` and `int t = *q; *p = t` | rule 9 gives both a loaded temp; the same from GoptSingleUseCopyProp on [T] |
| `p[1] + gi` and `int t = p[1]; t + gi` | the same only from GoptTermFunc on [T] |
| `gi % 10 + a` and `int g = gi; g % 10 + a` | the same final code, different IL until after Codegen [T] |

**For the lifter.**
1. **`idiv` by a constant that is not a power of two, in `/O2` code, says the dividend was not a plain variable**
   when this pass ran: it was an expression, a call result, a memory read (`*p % c`, `a->f % c`) or a promoted
   `short`/`char`. Write `%` directly on that expression; a local for the dividend (`int t = E; t % c`) turns it
   into the magic-number multiply and cannot match. The other way round, multiply, multiply back and subtract is
   `v % c` on a parameter, local or global, or the written-out `v - v / c * c`; the two are one IL, so only one
   needs trying. At `/O1` (`/Os`) `MsIntConsiderDiv` refuses, so the rewrite is never made here (what `/O1`
   then emits was not traced).
2. **`/fp:fast` (43% of the corpus rows): `fld1; fdiv d` followed by multiplies** is two or more divisions by the
   same `d`, where `d` is a variable, a global or a memory read, and at most one side of each division is an
   expression. One such division leaves `fdiv` as written. The written `1.0f / d` in a local is different code
   (its paren stays, and `a / d + b / d` becomes `(a + b) * (1 / d)`), so try the divisions first.
3. **A `?:`, `&&` or `||` value used inside an expression and the same value put in a local first are one IL** from
   GoptReverseCopyProp on (rule 7's copy is the local). Trying both spellings buys nothing; the `if`/`else`
   spelling joins them one pass later.
4. **A load into a named local against the load written in place** is not settled here: rule 9 gives both a
   temp. §3.9 and §3.10 rule 4 decide it.
5. **The roadmap's count for this pass is a measuring effect.** In the 55 misses where the difference between
   the real and the lifted source grows across this pass, 74% of the added lines are `OPLOAD` and 17% `OPASSIGN`
   (work/passwalk/miss.jsonl), and none is `OPREM`, `OPDIV` or `OPMUL`: rule 9 turns each memory read that
   already differed inside one tuple into a tuple of its own, and rules 6 and 7 do the same for `?:` values and
   argument slots. The pass takes no decision there; the cause is the memory read or the several-times-assigned
   value that one source has and the other has not. passwalk would count this pass at zero if it compared with
   the loads folded back.
6. A struct returned by value and assigned (`V = f()`) loses its temporary here only when the copy directly
   follows the call's result and the types are equal (rule 17).
7. An `__assume(e)` keeps `e`'s tuples in front of it, marked so that CSE never joins them with the same
   expression in real code (rule 11).

## 4. Common subexpressions

Mechanism: `HshBuildTable` 10b5eb30 gives equal expressions the same hash temp ("lexical" value numbering: the
operator, the type and the operands' value numbers; commutative operands are ordered). `GdfCalcAvail` 10b394c0
computes, per block, which hash temps are available on exit. In sweep 2 `GoptOptimizeBlock` 10b4fea0 starts each
block with the **intersection of its predecessors' available sets** (the `SbvCopy`/`SbvAnd` loop at its top) and
`GoptCommonSubExpression` 10b515e0 deletes a computation whose temp is available (`GoptIsSymAvail` 10b54440),
unless `GoptCantCse` 10b518f0 objects (side effects) or the tuple is marked too cheap. **[C]** (code)

1. **Scope is the whole function, all paths.** An expression computed in both arms of an `if` is available
   after the join (the temp then has two definitions); an expression computed before a branch is available in
   and after the arms. **[C]** (c1 `cs12`; c3 `ce18`, `ce26`; c5 `sg11`.) (re-verified, C++ game flags: `cs6`, `cs12`)
2. **No partial redundancy elimination.** Computed in one arm only, it is computed again after the join;
   nothing is hoisted above the branch. **[C]** (c1 `cs13`; c3 `ce25`.) (re-verified, C++ game flags: `cs7`)
3. **What qualifies** (each row **[C]** by the probe):

   | expression | shared? | probe |
   |---|---|---|
   | `a * b`, `a / b`, `a & b`, a compare result `(a < b)` | yes, also across a call (the temp is then a callee-saved candidate) | c1 `cs01`; c3 `ce12`, `ce13`, `ce27`; (re-verified, C++ game flags: `cs1`, `cs3`, `cs4`, `cs11`) |
   | `a + b`, `a << 2`, `p->m + 1` as an operand of a larger sum | no: flattened by §2 rule 2 before CSE | c3 `ce21`, `ce22`, `ce23`; k1 `k11`; (re-verified, C++ game flags: `cs2`) |
   | `a + b` assigned to two locals (`x = a + b; y = a + b; x * y`) | yes | c1 `cs02`; (re-verified, C++ game flags: `cs5`; in an EH region both locals stay variables, the sum is still computed once: `cs5_e`) |
   | a memory load `p->m`, `a[i]`, `g` | yes, until killed (§5); two locals loaded from the same place share one temp. **Exception: a pointer read for a null test, rule 8** | c3 `ce10`, `ce28`; c5 `sg13`; (re-verified, C++ game flags: `cs9`, `xx2`, `ehc7`, `q1` to `q14`) |
   | the address `p + off` of a member | "too cheap": computed once in the IL as a temp when the member is used on both sides of a kill, but folded back into each `[p+off]` operand before allocation; `p` is the candidate | c5 `sg09` (`regs`: one globreg, `p`); frontend.md |
   | a pointer loaded from memory (`p->next` in `p->next->m + p->next->n`) | yes, one temp | c4 `ch01`; (re-verified, C++ game flags: `cs8`) |
   | float arithmetic | yes under /fp:precise and /fp:fast, no under /fp:strict (§9) | f1 `cf02` |

4. **Too cheap** (`GoptCheckTooCheapCse` 10b4a6d0 sets tuple+0x1d = 3; `GoptCommonSubExpression` then only
   flags the tuple instead of deleting it, and invariant code motion copies it instead of moving it): `OPPAREN`;
   a float-to-wider-float `OPCONVERT`; a float `OPLOAD` unless /arch:SSE2 (or /arch:SSE for 4-byte floats);
   conversions of symbols with flag 0x1000000. **[C]** (code) The member-address case of the table is observed
   (**[C]** c5 `sg09`); which code marks plain `OPADD ptr, const` is **[I]** (not in this function; not traced:
   the mark is a tuple byte that no source spelling isolates).
5. **A compare repeated on a path where its outcome is known is removed** together with its branch
   (`GoptRemoveRedundantCmp` 10b517a0; compares are handled in sweep 1 too, through `_GoptDoRCE`). **[C]**
   (code; no probe isolates it from branch folding.) (not re-verified)
6. **Loops.** `GoptLimitCsesFromLoop` 10b51910 runs at each loop's last block in sweep 2 and removes from the
   available set expressions that the loop altered and that are not available on every exit. **[C]** (code;
   not probed separately.) (not re-verified)
7. **Source spelling.** Reading `p->m` twice and reading it once into a local give the same single load when
   nothing kills between the reads (the local is then substituted or becomes the CSE temp). They differ when
   (a) there is a kill between the reads: the spelled-twice form reloads, the local keeps the old value (§5); (b)
   the read is a call argument: the local stays a variable (§3 rule 4). **[C]** (c3 `ce14` vs `ce15`; c4 `mb01`
   to `mb03` show inline getters behave like the direct spelling.) (re-verified, C++ game flags: `cs9`, `cs10`, `su1`, `su2`; getters not
   re-verified.)
8. **A pointer that is null-tested and then dereferenced is not always one load. [C]** c1xx types the null test
   as an unsigned compare of the memory operand (`OPCMP [addr]:2004, 0`) and the dereference as a load of pointer
   type (`[addr]:1004`); the two get different hash temps, so CSE does not join them (IL of verify `g18` at
   `@GoptRemoveAssumes@4`: `t130:2004` for the test, `t133` for both dereferences). The address is shared. Seen:

   | source (no named local for the pointer) | code | probe (verify/v_g.cpp, v_q.cpp) |
   |---|---|---|
   | `if (one) return one->b + one->a;` (dereferenced twice in the block after the test) | `cmp [ecx+144],0; je; mov ecx,[ecx+144]` | `g18`, `g15` |
   | `if (items[i]) return items[i]->b;` with `items` a member (the element is reached through a loaded pointer), also `items[2]` | `cmp [eax+ecx*4],0; lea eax,[eax+ecx*4]; je; mov edx,[eax]` | `g1`, `g17`, `g21`, `g22` |
   | `if (one) return one->b;`, `if (p->next) return p->next->m;`, `if (it[i]) return it[i]->b;` with `it` a parameter (dereferenced once) | one load: `mov eax,[..]; test eax,eax` | `g9`, `q6`, `g8`, `g13`, `g16` |
   | `if (p->next && p->next->m) return p->next->n;` (the two dereferences are in different blocks) | one load | `q15` |
   | `E* e = items[i]; if (e) return e->b;` (a named local, or the base copied to a local) | one load | `g19`, `g20`, `q7`, `q16` |
   | an `int` member tested and used (`if (p->m) return p->m + 1;`): same type both times | one load | `q1` to `q5`, `g7` |

   Why the single-dereference cases are joined after all is **[I]** (in `g9` both loads carry the same hash temp
   after sweep 1; the zero arm then has an assertion `t130 <- 0`); the table is what was observed. **Where it is
   decided [C trace]**: in `HshBuildTable` itself. At `@GdfInsertArtificialAssigns@4` (just after it) the
   dereference in tests/data/rules/RO_nulltest.cpp `nt_once` already has the test's number (`t130:2004` and
   `t130:1004`), while in `nt_twice` both dereferences are `t133`; why the numbering differs stays **[I]**.
   **Per build [M]** (RO_nulltest.cpp, loads of `c->one`: twice / once / named local / two blocks): 14.00 and
   15.00 `2 1 1 1`; **13.10.3077 and 13.10.3052 `1 1 1 1`**. 13.10's IL is the same (two loads through `Color`), but
   its compare is emitted as `mov ecx, [eax+144]; test ecx, ecx` and `MdmSuperHack` deletes the reload into the same
   register (IL at `@MscClean@4` against `@MdmSuperHack@4`) **[C trace]**. So on 13.10 a `cmp [mem],0` / reload pair
   does not come from this shape. For a
   decompiler: `cmp [mem],0` followed by a reload of the same pointer does not prove a store, a call or a
   `volatile` in between, and a named local for the pointer always gives one load. Fallout 3 0x00ad1250 and
   0x0044ec70 show the two-load form (§13).

---

**Which reads have the same value number** (alias variables, dereferences of loaded pointers, the PAS index in the
hash compare) and when `x op= y` becomes one instruction: docs/c2/loadcse.md, with `tools/loadcse.py`.

**An `__assume` between two reads can keep them apart** although it computes nothing: it stops GoptSingleUseCopyProp
from folding the variables before it (rule 11's `OPASSUME`; loadcse.md 9). **[C trace, patch]**

## 5. What kills a memory value

The kill rules come from the alias ("points-at") sets built by interf.obj (`ItfBuildInterference` 10b73430) and
are applied through the hash table's kill lists (`HshUpdateKillVectors` 10b60210, `GoptUpdateAvail` 10b53f60).
The table is **[C]** by probe; the mechanism is **[I]** (from the function names; the kill lists were not traced,
and the §12 `cq16` trace shows the points-at index also decides which operands are one value).

| between two reads of ... | ... there is | reload? | probe |
|---|---|---|---|
| `p->m` | a call (any, including `__declspec(noalias)`, also with `extern "C"`) | yes | c1 `cs04`; c3 `ce04`; c4 `na01`, `na04`; (re-verified, C++ game flags: `kcall`; `noalias` not re-verified) |
| `p->m` | `p->n = ..` (same base, other **constant** offset; also a `short` or `char` member) | no | c3 `ce01`; (re-verified, C++ game flags: `ksame`, `kb3`, `kb10`, `sf4`) |
| `p->m` | `p->arr[i] = ..` (same base, **variable index**) | **yes** | verify `karr`, `kb1`; in a loop `ic6` |
| `p->arr[i]` | `p->m = ..` (variable-index read, constant-offset store, same base) | **yes** | verify `kb2` |
| `p->arr[i]` | `p->arr[i + 1] = ..` | no | verify `kb8` |
| `a[i]` | `a[i + 1] = ..` | no | c3 `ce11`; (re-verified, C++ game flags: `aidx1`) |
| `a[i]` | `a[j] = ..` | yes | verify `aidxj` |
| `p->m` | `q->n = ..`, `q->m = ..` (other pointer, any offset, any pointee type; also `p->next->m = ..`) | yes | c1 `cs07`, `cs08`; c4 `sf06`; (re-verified, C++ game flags: `kqn`, `kqm`, `kb9`, `kb4`) |
| `p->m` (int) | `*q = ..` with `q` an `int*`, `char*` or **`float*`** | yes (no type-based rule) | c1 `cs05`, `cs06`; c3 `ce02`; (re-verified, C++ game flags: `kint`, `kchar`, `kflt`) |
| `p->m` | `*q = ..` with `p` and/or `q` declared `__restrict` (one is enough) | no | c3 `ce03`; c4 `rs01`, `rs02`; (re-verified, C++ game flags: `krs2`, `krs1`) |
| `p->m` | `g = ..` (a global) | yes | c1 `cs09`; (re-verified, C++ game flags: `kg`, `kloc`) |
| `p->m` | `sg = ..` (a `static` whose address is never taken) | no | verify `kb11` |
| `p->m` | a store to an address-taken local (`hv(&loc); x = p->m; loc = 5; y = p->m;`) | no | verify `kb14` |
| `g` | a call | yes | c1 `cs10`; c4 `na02`; (re-verified, C++ game flags: `gcall`) |
| `g` | `*q = ..` with `q` a pointer parameter | yes | verify `gptr` |
| `g` | `ga[i] = ..` (another global, variable index) | no | verify `kb5` |
| `g` | `g2 = ..` (another global) | no | c3 `ce29`; c4 `gl04`; (re-verified, C++ game flags: `gg2`) |
| `ga[i]` (global array) | `g = ..`; `ga[i + 1] = ..`; `gb[i] = ..` | no | c4 `gl02`, `gl03`; (re-verified, C++ game flags: `gaidx`, `gaidx1`, `kb7`) |
| `ga[i]` | `ga[j] = ..` | yes | verify `kb6` |
| `g` | `*p = ..` with `p` returned by a `__declspec(restrict)` function | no | c4 `rs03` (not re-verified) |
| `sg` (a `static` whose address is never taken) | `*q = ..` | no | c3 `ce19`; (re-verified, C++ game flags: `sgptr`) |
| `sg` | a call | yes (the call might re-enter this file) | c3 `ce20`; (re-verified, C++ game flags: `sgcall`) |
| address-taken local `t` | `*q = ..` with `q` a pointer parameter | no | c4 `at03`; (re-verified, C++ game flags: `atq`) |
| address-taken local `t` | a call | yes | c4 `at02`; (re-verified, C++ game flags: `atc`) |
| `p->m` | an assignment to a non-address-taken local, or to a local array whose address does not escape | no | c3 `ce06`; (re-verified, C++ game flags: `kloc2`, `kb12`) |

Further rules:

1. **Store-to-load forwarding**: `p->m = v; return p->m;` returns `v` without a load; likewise constants,
   computed values, call results, globals, `a[i]`, and across a store to another offset of the same base. A
   store through another pointer in between forces the reload. **[C]** (c3 `ce07`; c4 `sf01` to `sf06`; c5
   `sg01` to `sg06`.) (re-verified, C++ game flags: `sf1`, `sf2`, `sf4`, `sf5`)
2. One shape is not forwarded: `int* q = &p->n; *q = 1; return p->n;` stores and reloads (`mov [eax+4],1; mov
   eax,[eax+4]`). `*q` on both sides, or `p->n` on both sides, is forwarded. **[C]** (c2 `cq16`; c5 `sg03`,
   `sg01`.) Why: §12 `cq16`. (re-verified, C++ game flags, all four contexts: `sf3`) **[M]** on all four builds,
   with more spellings (tests/data/rules/RO_fwd.cpp): reloaded also for `int& r = p->n; r = 1; return p->n;` and
   `int* q = (int*)((char*)p + 4)`; forwarded for `P* r = p; r->n = 1; return p->n;` and `q = &p->m` (offset 0).
3. **A store that writes the value already there is removed**: `p->m = v; p->m = v;` keeps one store; `p->m =
   p->m;` and `g = g;` disappear. Across a call the second store stays. **[C]** (c3 `ce08`, `ce09`; d1 `ds25`,
   `ds26`. Code: `GoptIsRedundantStore` 10b513a0, called from `GoptCommonSubExpression` for `OPASSIGN`.) (re-verified, C++ game flags:
   `rs1`, `rs2`, `rs3`)
4. **Partial kills**: killed on one path means reloaded after the join. **[C]** (c3 `ce17`; c5 `sg12`.) (re-verified, C++ game flags: `pk1`)
5. `__declspec(noalias)` on the callee changes nothing in these probes. **[C]** (c3 `ce04`, `ce05`; c4 `na01`
   to `na04`: the IL is the same as for a plain callee and the call's alias operand is the same set.) (not re-verified;
   see the addendum)
6. **Pointer chains.** `p->next` is a load like any other: a store through it (`p->next->m = 1`) may alias `p->next`
   itself, so the next `p->next` is loaded again, and the address `p + 8` becomes a shared temporary.
   With `P* q = p->next;` there is one load and `q` is a variable. Without a store in between, both spellings
   load once (a temp in one, the variable `q` in the other). **[C]** (c4 `ch01` to `ch06`; c1 `cs11`.) (re-verified, C++ game flags:
   `ch1`, `ch2`, `ch3`, `cs8`)

---

## 6. Dead code and dead stores

Mechanism: `GdfRemoveDeadStores` 10b36920 walks blocks backwards with live/dead sets (`GdfInstrLiveDead`
10b36da0); stores through pointers are tracked in a per-block list (`GdfUpdateDeadIndirList` 10b38190,
`GdfMarkNonDeadIndirs` 10b38140). It runs after every phase that can create dead code (table in §1). Rules are
**[C]** by probe; that the indirect-store list is per block is **[C]** by probe 6 and **[M]** on all four builds
by tests/data/rules/RO_deadst.cpp `ds_blk`: `p->m = 1; if (c) q->n = 5; p->m = 2;` keeps both stores to `p->m`,
while the same three stores in one block (`ds_other`) keep one; the store through `q` is not a read in either
case, so only the block boundary keeps the first store. `ds_same`, `ds_read`, `ds_arms` reproduce rules 4 and 6
on all four builds.

1. **Scalars: a definition never read is removed, across branches and loops.** `x = a*3; x = a*5` keeps the
   second; a definition overwritten on all paths goes even with a call in one arm (the call stays). **[C]** (d1
   `ds01`, `ds23`.) (re-verified, C++ game flags: `ds13`, `ehd1`, `ehd2`)
2. **Unused computations go, including ones that could trap**: an unused division, an unused load. An unused
   call result keeps the call. **[C]** (d1 `ds13`, `ds14`, `ds15`.) (re-verified, C++ game flags: `ds10`, `ds13`)
3. **A loop with no effect is removed entirely** (`LoptRemoveEmptyLoop` 10b461b0). **[C]** (d1 `ds24`.) (re-verified, C++ game flags:
   `ds11`)
4. **Store through a pointer followed by a store to the same address in the same block**: the first is removed
   when nothing between them may read it. A store through another pointer or to another offset is not a read; a
   load through another pointer, or a call, is. **[C]** (d1 `ds02`, `ds19` removed; `ds04` removed with `q->m =
   3` in between; `ds05` kept because of `t = q->m`; `ds03` kept because of the call.) (re-verified, C++ game flags: `ds1` to `ds4`)
5. The same for globals: `g = 1; g = 2` keeps one store; with a call in between both stay. **[C]** (d1 `ds10`,
   `ds11`.) (re-verified, C++ game flags: `ds6`, `ds7`)
6. **Not across blocks**: `p->m = 1; if (c) p->m = 2; else p->m = 3;` keeps all three stores in the IL. **[C]** (d1
   `ds20`.) In the final code this particular shape has two: a later pass turns the two arms into one
   conditional value (`neg ecx; sbb ecx,ecx; add ecx,3`), giving `mov [eax+36],1; mov [eax+36],ecx`; the first
   store is still not removed. **[C]** (d1 `ds20` listing; verify `ds5`, all contexts.)
7. **Address-taken locals**:
   - a store after the last call that could read the variable is dead (the variable dies at return): `hv(&x);
     x = 5; return a;` has no store of 5; **[C]** (d1 `ds06`, `ds21`; (re-verified, C++ game flags: `ds8`). Implicit destructor calls
     count as calls: with a destructible local still alive the store stays (verify `ds8_e`: `mov [x],5555`
     before `call D::~D`); **[C]**
   - a store before a later call is live even if this function never reads it again: `hv(&x); x = 7; h(1);`
     keeps the store; with two stores and a call between them the first stays and the second goes; **[C]** (d1
     `ds07`, `ds16`, `ds22`; (re-verified, C++ game flags: `ds9`)
   - two stores with no call between them: the first goes (`x = a; x = a + 1`); **[C]** (d1 `ds18`; (re-verified, C++ game flags: `ds14`)
   - the same for struct locals passed by address: fields stored after the last call are dead. **[C]** (d1
     `ds17`) (not re-verified)
8. `t = p->m; h(1); p->m = t;` keeps load and store (the call may have changed `p->m`). **[C]** (d1 `ds27`.) (re-verified, C++ game flags:
   `ds12`)

---

## 7. Constants

1. **Constant propagation is through single definitions and through branch facts.** `x = 3; y = x*4` folds.
   On the true arm of `if (a == 5)`, `a` is 5 (`return a*2` → 10). `if (a == b) return a - b` is **not** folded
   to 0: only facts against constants are used. **[C]** (k1 `k15`, `k16`, `k17`, `k23`. Code:
   `GdfInsertAssertions` 10b35240 inserts the facts, `GoptCopyPropagation`/`GoptConstantFold` 10b53290 use them. (re-verified, C++ game flags:
   `kf4`, `ke5`, `keb`.)
   **The fact also works backwards for a zero: the arm reuses the variable's register for the literal.** On
   the true arm of `x == 0`, a `0` the arm produces is taken from `x`'s register (no `xor r, r`): `if (n == 0)
   return 0;` with n in eax is `test eax, eax; jne ..; ret` (the 0 is n), and `p = (obj == 0) ? 0 : obj + K` keeps
   obj's register as p on the zero arm. Written so that the zero arm is *not* the true arm of an equality, the
   literal stays: `if (n <= 0) return 0;` (unsigned, same meaning) gives `test eax, eax; ja ..; xor eax, eax; ret`,
   and `(obj != 0) ? obj + K : 0` gives `je ..; add esi, K; jmp ..; xor esi, esi`. **[M]** (cl 15.00, Spore:
   0x00e4cfc0 `CellFactory_GetSupportedTypes` and 0x00ec08d0 matched only in the second spelling; which pass makes
   the substitution, GdfInsertAssertions' fact through copy propagation or LateGlobalOptimize's known-zero
   register (isel.md 11.2), is not traced.)
2. **No value-range reasoning in these probes**: `if (a > 10) { if (a > 5) ...` keeps the inner compare.
   **[C]** (k1 `k18`; (re-verified, C++ game flags: `krg`.) **[M]** on all four builds, identical listings
   (tests/data/rules/RO_range.cpp: `if (a > 10) { if (a > 5) ..` and `if (a > 10) return a > 5;` keep both compares;
   `a == 5` folds `a*2` to 10; `a == b` leaves `a - b`). `GoptRangeCmpFold` 10b53b40 is the range-check fold (§12).
3. **No merge of constants at a join**: `x = 5; if (c) x = 7; return x*2;` keeps `x` as a variable. **[C]**
   (k1 `k14`; (re-verified, C++ game flags: `kj1`.)
4. **Branches on known conditions are deleted** with their dead arm (`GoptConstantFoldCompareBlk` 10b55460,
   `GoptRedirectConstantCompareJump` 10b55b20). **[C]** (code; l1 `lp12`: the guard `0 < 4` is gone; (re-verified, C++ game flags: every `ut*` probe.)
5. **A constant in a register** is not decided here but in `Globregs`/`Color` (immediate candidates,
   `CmdIdentifyImmedCandidates`, regalloc.md and regalloc_cost.md). What the optimizer contributes is which
   constants remain as operands. **Corrected by the verification pass**: the first version of this table gave
   "2 stores: immediates, 3 or more: a register"; that held only because its probes stored to `[eax]` and
   `[eax+4]`. What counts is the number of instructions that carry **both the constant and a displacement**
   (`[reg+disp]`, `[reg+reg*s+disp]` or an absolute address). Observed, **[C]** (probes in verify/v_i.cpp, v_x.cpp,
   v_y.cpp, v_w.cpp, v_h.cpp; l4 and k1 for the older rows):

   | uses of the same constant | result | probe |
   |---|---|---|
   | 2 or more stores with a displacement: `p->b = K; p->c = K;` (offsets 4, 8), two globals, K = 0x12345, 5, 0 or -1; also byte and mixed-size stores | one `mov reg, K` (`xor reg,reg` for 0, `or reg,-1` for -1, `mov cl,1` for bytes), then `mov [mem], reg` | `imBK`, `imBZ`, `imBF`, `imEK`, `imLK`, `imb2`, `imz2`, `ims2`, `imm2`, `imJ`, `imx3`, `img3`, `imM`; l4 `im02`, `im03`, `im05`, `im06`; k1 `k12`, `k13` |
   | 2 stores of which only one has a displacement: `p->a = K; p->b = K;` (offsets 0, 4), `p->a = K; p->e[5] = K;`, `g = K; p->a = K;` | `mov [mem], imm` twice | `imAK`, `imAZ`, `imAF`, `imDK`, `imFK`; l4 `im01`, `im04` |
   | stores without displacement only, any count: `*a = K; *b = K; *c = K;` | immediates | `nd3`, `nd4` |
   | 3 stores at offsets 0, 4, 8 (two with a displacement) | register | `imTK`, `nd5` |
   | `add`/`and`/`or`/`cmp` **to memory** with a displacement, twice (`p->b += K; p->c += K;`, `if (p->b == K) .. if (p->c == K)`) | register: `mov ecx,K; add [eax+4],ecx; add [eax+8],ecx` | `imR`, `imS`, `nd7` |
   | `and`/`add` immediate with a **register** destination, any count | stays an immediate | l4 `im07`, `im08`; k1 `k11`; verify `ima`, `imQ`, `nd6` |
   | pushed as an argument, any count | `push imm` | k1 `k19`, `k20`; verify `imp` |
   | two different constants | counted separately (`K, K2, K`: K in a register, K2 immediate) | `nd8` |
   | one store inside a loop | stays immediate | l4 `im09`; verify `iml` |
   | a call inside the constant's range (the register would have to be callee-saved), 2 or 3 uses | stay immediates | l4 `im10`; verify `imc3`, `imG`, `imH`, `imI`, `wd2`, `wd3` |
   | the same with 4 or more uses | a callee-saved register (`xor esi,esi` / `mov edi,K` in the prologue area) | `imc4`, `imz4c`, `wd4`, `wd6`, `wd8` |

   The range is that of the constant in the whole function, and every use of the value counts as part of it, so
   an earlier `cmp [mem], 0` puts a later run of zero stores "across a call" if a call lies between: `void
   clr3(int c) { if (c) { fr(data); data = 0; cap = 0; n = 0; } }` keeps three `mov [esi+N], 0`, while the same
   three stores right after a call with no earlier use of 0 use `xor eax,eax` (verify v_h.cpp `clr3` against `clr`,
   `clr4`). **[C]** The member-function variants behave like the plain ones.
   **Where the thresholds come from [C trace; M on all four builds]** (tests/data/rules/RO_imm.cpp; `regs` and a
   hook in `CmdPostspill`). Two steps, neither in the optimizer:
   - `Color`: the candidate's benefit is the number of its uses that carry a displacement, minus 1 (the load).
     `regs`: `im_ab` (offsets 0, 4) benefit 0, `im_nd` (no displacement, 3 uses) -1, both spill/defer; `im_bc`
     (offsets 4, 8) 1, coloured ecx. Benefit <= 0 is not coloured (regalloc.md 3.6).
   - `CmdPostspill` (14.00 10c25a90, called at the end of `RegSimpleAssignBody`): for each register of
     `_IntRegOrder` it spills the register (`SpillReg`, the constant goes back into every instruction) when the
     word at its register record +0x38 is <= 2. Traced (hook at 10c25abf; 15.00 511fb331, 13.10.3077 1078535d,
     13.10.3052 10786e7d, same values on all four): eax, ecx, edx and a register holding a variable show 0x1000000;
     edi holding the constant shows 2 in `im_call3` (3 uses, benefit 2: spilled, listing has three immediates
     although `Color` gave it edi) and 3 in `im_call4` (4 uses, benefit 3: kept, `mov edi, K`). That the word is
     the benefit of what the register holds is **[I]** (equal in both probes). So a callee-saved register is kept
     for a constant only at benefit 3, i.e. four uses with a displacement; a scratch register needs benefit 1.
   - All rows of RO_imm.cpp (`bc`, `ab`, no displacement, `abc`, memory `add`, `push`, 3 and 4 uses across a call)
     give the same register/immediate choice on all four builds. **13.10 differs in one detail:** of two
     memory-destination adds it emits the first as `mov edx, [eax+4]; add edx, ecx; mov [eax+4], edx`.
   **EH state stores count as uses. [C]** In a function with an EH frame the state updates `mov [__$EHRec+8], N`
   (N = 0, 1, 2, ... and -1) are stores of a constant with a displacement and belong to the same candidate as
   the user's own stores of that value: with two stores of -1 before the final state update the listing is `or
   ecx,-1; mov [eax+36],ecx; mov [eax+40],ecx; mov [__$EHRec+8],ecx` (verify `imm2_e`); with three stores of 0
   after calls the state-0 update at the top is the fourth use and everything goes through a callee-saved
   register, `xor esi,esi; mov [__$EHRec+8],esi; call ..; mov [eax+36],esi; ..` (`imz3_e`); with two stores of 0
   it is the third use across a call and all three stay immediates (`imz2_e`). So an EH state stored from a
   register means the function uses that same small constant elsewhere in a displacement instruction.

6. **`x * K`, `x / K`, `x % K` are expanded in `Mul2Shift` 10baa730** (`MsGenMulShift` 10ba9550,
   `MsSignedDivide` 10ba9ba0, `MsUnsignedDivide` 10baa0d0), after GlobalOptimize and before `AddrModes`: at
   `@GrgIdentifyCandidates@4` the IL still has `OPMUL _a 7`, at `@AddrModes@4` it has `t*8` and `OPSUB`. **[C]**
   (k1 `k02`, `k09` dumps; not re-verified.) So CSE, strength reduction and factoring all see the multiplication, never the
   shifts. The /O2 shapes (`work/scratch/opt/m1.cpp`, **[C]**; (re-verified, C++ game flags, free function and EH function: `mu2` to
   `mu1000`, `mun1`, `mun3`, `mun5`, 39 multipliers, all rows below reproduced):

   | K | /O2 code |
   |---|---|
   | 2, 4, 8 | `add eax,eax` once, twice, three times (13.10.3077 and 13.10.3052: `shl eax,1/2/3` **[M]** RO_flatten.cpp) |
   | 3, 5, 9 | `lea eax,[eax+eax*2/4/8]` |
   | 6, 10, 18, 12, 20, 36, 24, 40, 72 | the `lea`, then 1 to 3 `add eax,eax` |
   | 7, 14, 28 | `lea eax,[ecx*8]; sub eax,ecx`, then 0 to 2 `add eax,eax` |
   | 15, 31 / 17, 33 | `mov eax,ecx; shl eax,4/5; sub/add eax,ecx` |
   | 30, 60, 34 | the previous shape, then `add eax,eax` |
   | 16, 32, 64, ... (2^n, n ≥ 4) | `shl eax,n` |
   | 48, 80, 96 | `lea`, then `shl eax,4/5` |
   | 11, 13, 19, 21..23, 25..27, 29, 35, 37..39, 41, 50, 81, 100, 255, 257, 1000 | `imul eax,K` |
   | -1 / -3 / -5 | `neg eax` / `lea eax,[ecx*4]; sub eax,ecx; neg eax` / `mov eax,ecx; neg eax; add eax,eax; add eax,eax; sub eax,ecx` |

   At /O1 only powers of two are expanded (`add eax,eax` for 2, `shl` otherwise); everything else is `imul`.
   **[C]** (/O1 not re-verified) Division: `/4` → `cdq; and edx,3; add; sar`, `/3` → magic `imul` + sign fix, unsigned `/10` → `mul`
   + `shr`, `%8` → `and 80000007h; jns; dec; or; inc`. **[C]** (k1 `k07` to `k10`; (re-verified, C++ game flags: `dv4`, `dv3`, `dvu`, `md8`.)
7. **A null test after a dereference is deleted, and only a memory operand counts as one** (f3decomp R1050).
   **[C code and IL; M on 14.00, 15.00, 13.10.3077, 13.10.3052]** `GdfInsertAssertions` 10b35240 walks every tuple's
   destination and source operands; for each memory operand `[sym+K]` (leaf kind 6 whose base is a symbol, kind 2)
   it enters the assertion `sym != 0` (HshEnterAssertion 0x2b8) after the tuple, unless the tuple also redefines the
   base. Sweep 1 then folds a later `if (sym)` / `if (!sym)`. A value passed as an argument is not a dereference.
   So it matters what a copy looks like **when GdfInsertAssertions runs**, not in the final code
   (`tests/data/rules/R1050_nonnull_copy.cpp`, `R* c = (R*)Alloc(8); <copy>; if (c) Add(c);`, the same on all four
   builds):

   | copy form | IL at GdfInsertAssertions | `if (c)` |
   |---|---|---|
   | `*c = *src;`, `memcpy(c, src, sizeof(R))` or `memcpy(c, src, 4)` at the site, inline `Copy(d, s) { *d = *s; }`, inline helper with the constant size inside, `src->f = c->f;`, `c->r = 1;` | block assignment `[_c+0]:6008 <- [_src+0]:6008` (OPMBASSIGN already at the first IL dump, FgCoalesceLabels) or a field load / store | deleted |
   | `MemCopy(c, src, sizeof(R))` with `inline` or `__forceinline` `MemCopy(void* d, const void* s, unsigned n) { memcpy(d, s, n); }` | OPINTRINSIC 172 (memcpy), `_c` only as an OPARG value; expanded to moves later | **kept** |
   | `memset(c, 0, sizeof(R))`, also `memset(c, 0, 4)`, also through an inline helper | OPINTRINSIC 173 (memset) | **kept** |
   | `memcpy(c, src, n)` with a variable n | OPINTRINSIC 172, a call to `_memcpy` in the end | **kept** |

   The kept forms of a constant size are inline moves in the final code too (`mov [eax], ecx; mov [eax+4], ecx`),
   with `test eax, eax` scheduled among the stores and the `je` after them. A constant-size `memcpy` written at the
   site is a block assignment before c2's first pass (front end or reader [I]: `RdrMemcpy` 10bd7bf0 is not entered
   for `memcpy(c, src, sizeof(R))`, `memcpy(c, src, n)` or `*c = *src`, traced unfiltered on
   tests/data/rules/RO_memcpy.cpp, which points at the front end; c1xx's IL was not read); inside an inline helper the size is a parameter when the
   helper is read, so the intrinsic survives inlining and is only expanded after the assertions. In an original,
   a null test that survives stores through the same pointer means one of the kept forms (icount `folded:nonnull`).
   Applied: F3 0x00422420 (icount.md section 4).

---

## 8. Loops

### 8.1 Shape on entry: rotation (`LgZtripTest1` 10b871a0)

c1xx emits `while`/`for` with the test at the top and a `goto` at the bottom (l1 `lp10` at `@MscRVO@4`).
`LgBuildLoopGraph` duplicates the test: at `@OptFuncExpr@8` the loop is `test; branch-over; L: body; test;
branch L`. **[C]** (`gstage.sh l1 lp10`.) See il_fg.md §5.1 and rule 8 there.

1. `for`, `while`, `for(;;) { if (..) break; ..}` with the test first, and a `goto`-built loop with the test
   first all give the same rotated loop. `do { } while` and `for(;;) { ..; if (..) break; }` have no guard.
   **[C]** (l1 `lp01`, `lp10`, `lp11`; l4 `in04`, `in05`, `in06`; (re-verified, C++ game flags: `iv1`, `rt3`, `rt4`.) "No guard" for the
   `for(;;)` form needs the `break` to be the last thing in the iteration (`if (++i >= n) break;`). With the
   step after it (`for (i = 0;; i++) { s += a[i]; if (i >= n) break; }`) the test is in the middle: everything
   up to the test is the "first test block" and is duplicated in front of the loop (`mov eax,[edx]; test
   esi,esi; jle` and then a loop over `[edx+ecx*4+4]`). **[C]** (verify `rt5`.)
2. **Only the first test block is duplicated.** With `i < n && a[i] != m` the guard is `n <= 0`, the bottom test
   is `i < n`, and `a[i] != m` stays at the top of the body. A call in the test is duplicated (two call sites).
   **[C]** (l4 `in01`, `in02`, `in03`; (re-verified, C++ game flags: `rt1`, `rt2`.)
3. Not duplicated: a test block containing inline assembly or one particular intrinsic call (`LgDontDupLoopTest`
   10b87f10: tuple kind 0x13 with id 0xde, or opcode `OPASM`). **[C]** (code; not probed; not re-verified.)
4. The guard is then simplified like any compare: `i = 0; i < n` becomes `0 < n` (`test reg,reg; jle`), and
   with a constant bound it disappears. **[C]** (every l1 probe; (re-verified, C++ game flags: every `iv*` and `ut*` probe.)
5. **A pointer loop's guard tests the head** (f3decomp R1276). `for (Node* p = h; p; p = p->next)`: copy
   propagation in GlobalOptimize rewrites the guard `p != 0` to `h != 0` (IL at `@dop2_PreLowerGlobalOpts@4`:
   `OPCMP _p 0`; at `@ItfFuncInterf2@4`: `OPCMP _h 0`). It is visible only when h keeps its own register (it is
   used after the loop): `mov edi, eax; test edi, edi; mov esi, edi; je` tests the head, not the loop variable.
   Lever: make the loop variable the definition and the kept head its copy (`Node* p = first(); Node* h = p;
   for (; p; ...)`: `test esi, esi; mov edi, esi`). Same instruction count (icount: +0, no class; it is a
   register difference for regmap). All four builds. **[C IL + probe tests/data/rules/R1276_guard_copyprop.cpp]**
6. **The zero path of an inlined `return 0` is threaded past the loop test only without a copy** (f3decomp
   R1280). `Node* cursor = (Node*)m->First(); while (cursor)`: GlobalOptimize decides the guard on the path where
   the inlined `First()` set `cursor = 0` and that path jumps straight to the exit (at `@FgDoEarlyLateFlowOptsOnce@4`
   it is already `jmp exit`). With a second variable in between (`void* start = m->First(); Node* cursor =
   (Node*)start;`, also with equal types), the join block holds `cursor = start` before the compare, the guard
   tests `start` (rule 5) and the path is not threaded: `xor eax, eax; test eax, eax; mov esi, eax; je`, one
   instruction more (and esi saved on the early return). `cursor = ...` on its own line or one variable used as
   the cursor thread like the direct form. All four builds. icount (`copy_ours --vs-func direct_orig`) reports
   +1 as `structure` / `structure:inline` / `regalloc:callee-saved`: read such a kept `xor; test; je` join as
   this construct. **[C IL + probe tests/data/rules/R1280_jump_thread.cpp]**

   **cl 17.00 x64** (port-1700.md 15). The same threading of a null-checked child pointer, `Obj* o = c ? c->obj : 0;
   if (o)`: GlobalOptimize's `GoptConstantFoldCompareBlk` (0x101119f0, called from `GoptQuickConstantFoldCompare` and
   at the top of each `GoptOptimizeBlock`) takes a block whose compare is its first instruction, walks each
   predecessor's tail back to the assignment of the compared variable (here `o = c`, before `if (c)`), builds the
   compare on the assigned value, copy-propagates it and, when its leaves are the predecessor's own compare (`c` vs
   0), evaluates the outcome on each out-arc (`GoptIntCmpEval`) and moves that arc past the join
   (`GoptRedirectConstantCompareJump` 0x10162520): the first `je` lands on the exit, not on the second test. The arc is
   already moved at `@FgDoEarlyLateFlowOptsOnce@4`, and no later pass threads a zero (`je`) arc the fold left (the
   forms below keep it to the end). A later flow pass does thread a `jne` into a join that tests the same register:
   in `Obj* o = p ? p : m->Get();` the known-non-null arc is moved in `@dop2_FinalFlowOpts@4` once `p` and `o` share
   a register, with no redirect call **[C trace]**. These spellings are threaded
   (`if (c) o = c->obj;`, `?:` with 0 or with `c`, a second variable either way round, `else o =
   c`, a goto, a do/while(0) break, a re-read of the member, `__assume`, a bool, `__int64` arithmetic, and the x86
   lever, a copy in the join: copy propagation in the same pass removes it first). **What keeps the join:** anything
   that is still the join's first instruction when the block is folded. Plain source does it two ways; in both the
   join keeps a copy ahead of its compare at every `GoptConstantFoldCompareBlk` call of both GlobalOptimize passes,
   and `GoptRedirectConstantCompareJump` is never called **[C trace + probe]**:
   - *An inline accessor as an arm of the `?:`*: `Obj* o = c ? c->GetObj() : 0;` with `Obj* GetObj() const { return
     obj; }` (also `!c ? 0 : c->GetObj()`, or an inline getter whose body is that `?:`). The inlined call leaves a
     second definition of the `?:` temp in its arm (`t <- s5`, the call's result, before `t <- [c+16]`; dead), and
     the temp is not merged into `o` as a plain arm's is: the join starts `o = t; cmp o, 0`. The code is the barrier
     form's, byte for byte. The `if (c) o = c->GetObj();` form, an accessor that returns a local
     (`T* r = obj; return r;`), an inline wrapper around an out-of-line call, and an accessor that only feeds the
     condition (`GetChild() ? GetChild()->obj : 0`) are threaded. That the dead definition is what blocks the merge
     is **[I]**.
   - *A copy that stays live*: the tested variable is a copy of the value the first test checked, and it has a
     second definition that reaches a later use, so copy propagation cannot remove the copy. The idiomatic case is
     a ref-counting smart pointer built from `new` (`explicit Ref(T* x) : p(x) { if (p) p->IncRef(); }`) and
     swapped into place only when it differs (`T* old = *out; if (old != t.p) { *out = t.p; t.p = old; }`, the
     destructor releasing whatever `t` holds): `call new; test rax, rax; je J; <constructor stores>; J: test rax,
     rax; je; lock inc`. One variable for both (`T* n = new T; if (n) n->IncRef(); ... n = old;`), an unconditional
     swap, and a copy with no later conditional reassignment or no later use are threaded. The same applies to
     the child-pointer shape (`Obj* j = o; if (j) ...; if (x) j = other; Use(j);`). **[M probe]**

   Also a compiler barrier
   (`_ReadWriteBarrier()`, `_ReadBarrier()`, `_WriteBarrier()`, an OPINTRINSIC until encode) right before the second
   test keeps the join: same instructions, the first `je` lands on the test. A barrier before the first test
   does not block it. The
   barrier can move the register choices (NColor priorities change by a few points, ncolor.md): in one retail
   function it gave the join and swapped two callee-saved registers. On retail code the plain forms are the ones to
   try first: the retail function that matched with the barrier matches with the accessor form too; the one whose
   registers the barrier swapped keeps the non-null arc of a null parameter replaced by an out-of-line lookup
   (`T* p = arg; if (!arg) { ...; p = Find(x); } if (p)`, with `arg` and `p` in different registers), which neither
   plain form fits (open). **Under PGO-optimize** (TLS+0x1073c == 2) the
   fold also needs `PogoBranchStatusIsLive` (status 0 or 1) for the join's branch and for the predecessor's
   (0x102a1b53, 0x102a1bb1): a profile in which one of them is not live keeps every such join with no source change
   at all **[C code, I which status means
   what]**. Pred-count cap 8 (TLS+0xdc50) **[C trace]**. **[C trace + probe tests/data/rules/R1280_x64_join.cpp]**

### 8.2 Invariant code motion (`GoptCodeMotionBlock` 10b504c0, `GoptInvariantCodeMotion` 10b51a60)

Per loop, inner loops first (`GoptOptimizeLoopHelper` 10b50360), before strength reduction. An instruction is
moved to the end of the preheader when, as read in 10b51a60:
- its result is a hash temp (an expression, or an assignment to a temp that is dead outside), and the
  expression is "available" in the loop-invariant sense (all operands unchanged in the loop: the bit vectors
  from `GdfCalcLoopAvail` 10b396f0);
- **and** its block dominates all loop exits (`LoptBlockDominatesAllExits` 10b436e0), or the expression is
  already available at the end of the preheader or of the exit pad;
- **and** it has no side effect (`TupQuerySideEffectHelper`).
A too-cheap instruction (§4 rule 4) is copied to the preheader and left in the loop as well. **[C]** (code)

Probes, all **[C]**:

| in the loop | hoisted? | probe |
|---|---|---|
| `x * y`, `x + 5`, `x * 5` executed every iteration (also as a call argument) | yes, one temp in the preheader | l1 `lp31`; l3 `ic02`, `ic09`, `ic10`; (re-verified, C++ game flags: `ic1`) |
| `x * y` or `x / y` under an `if` in the body | no | l3 `ic01`; l1 `lp32`; (re-verified, C++ game flags: `ic2`) |
| `p->m` every iteration, loop has no store and no call | yes, the load moves out | l1 `lp05`; l3 `ic04`; (re-verified, C++ game flags: `ic3`, also `this->m`) |
| `p->m` under an `if` | no | l3 `ic03` (not re-verified) |
| `p->m`, loop stores through another pointer (`q[i] = ..`, `a[i] = p->m`) | no, reloaded every iteration | l1 `lp07`; l3 `ic05`, `ic06`; (re-verified, C++ game flags: `ic4`) |
| `p->m`, loop stores through the **same base with a variable index** (`p->arr[i & 7] += p->m`) | no, reloaded every iteration (§5) | verify `ic6`, also with `this` |
| `p->m` or `p->n`, loop has a call | the load stays; only the address `p + off` is hoisted in the IL (nothing for offset 0), and it is folded back before allocation: the final loop has `add edi,[ebp+40]` with `p` in the register and no `lea` in the preheader | l1 `lp06`; l3 `ic08`; frontend.md f07; (re-verified, C++ game flags: `ic5`) |
| `p->next->m` every iteration, no store | both loads hoisted | l3 `ic16`; (re-verified, C++ game flags: `ic11`) |
| a global `g` read in the loop | not by this pass (a global is an operand, not an expression); `Globregs` loads it into a register before the loop when no call intervenes | l3 `ic12` (IL keeps `g` in the loop, code has `mov edi, g` before it), `ic11`; (re-verified, C++ game flags: `ic8`) |
| the loop bound | never recomputed if it is a parameter or local; a global bound is re-read every iteration when the loop stores through a pointer; so is a **member** bound (`for (i = 0; i < p->n; i++) p->arr[i] = ..`: `cmp eax,[edx+40]` at the bottom), while with no store in the loop the member bound is loaded once | l1 `lp24`; (re-verified, C++ game flags: `ic10`, `iv14`, `bm9`, `iv13`) |
| a loop-invariant branch (`if (k > 3)` in the body) | no unswitching | l1 `lp30`; (re-verified, C++ game flags: `ic9`) |

### 8.3 Scalar replacement (`LoptScalarReplace` 10b449d0)

`for (..) p->n += i;` with no other memory access in the loop: the member is loaded into a temp in the
preheader, updated in the loop, and stored once after the loop. With a load of other memory in the loop
(`g += a[i]`, `*out += a[i]`) this pass does not apply; `Globregs` still keeps the global in a register but
writes it back on every iteration. **[C]** (l3 `ic07`; `ic13`, `ic14`; (re-verified, C++ game flags: `ic7`, also `this->n`; the `g +=` cases not re-verified.)

### 8.4 Induction variables

Order inside `LoptOptimizeLoop` 10b39c50 (**[C]**, read there; it runs only for loops of at most
`_GoptLoopOptimizeThreshold` blocks, default 100 at 10d0d390, `/d2Loop#`): `LoptFindInductionVariables`
10b3bd20, `LoptCalcLoopCount` 10b3fe50, `LoptCombineInductionVariables` 10b46c00, `LoptScalarReplace`,
**`LoptStrengthReduce` 10b3e000**, `LoptEliminateInductionVariables` 10b40c00, `LoptBlockMoveInit` 10b43e60,
`LoptCombineInductionVariables` again, `LoptLinearFunctionTestReplace` 10b40960, **`LoptBuildAddressModes`
10b47a90**, **`LoptCountedLoop` 10b404f0**, `LoptHoistFinalValues` 10b44660, `LoptRemoveEmptyLoop` 10b461b0,
then a block sweep without CSE and `LoptCleanUpLoop` 10b48e20.

What the stages do to `s += a[i]` and to `a[i] = b[i]` (**[C]**, `lstage.sh l1 lp01`, `lstage.sh l1 lp03`):
1. Strength reduction makes a pointer for **every** address: `t154 = a + i*4` initialised in the preheader and
   incremented by a step temp at the bottom. `i` and its test are still there.
2. Combine: pointers with the same step and different bases are merged. One is kept (`t155` from `a`), the
   other becomes `t155 + (b - a)`, with `b - a` computed in the preheader.
3. Build address modes: a pointer derived from a basic induction variable with multiplier 1, 2, 4 or 8 is
   turned back into `[base + i*scale]` **if every use of it can absorb that** (a memory operand, or an add of a
   constant which becomes a displacement). If one use cannot (for example the add of the variable `b - a`), the
   pointer stays (`LoptUndoOplea` 10b48a10 path). **[C]** for the multiplier test and the all-uses loop (read at
   10b47b74..10b47f09); the exact use rules are **[I]** (§12). Observed per use **[M]** on all four builds
   (tests/data/rules/RO_amode.cpp, one array, pointer `(i*4) + a`): a load (`s += a[i]`) and a store
   (`a[i] = i`) fold to `[a+i*4]`; the address used as a value (`out[i] = &a[i]`) or compared with a variable
   (`&a[i] == e`) keeps a moving pointer and a down-counter (`cmp ecx, esi` on the pointer; for `out[i] = &a[i]`
   the `out` pointer moves and `a` is `lea [diff+ptr]`). Observed **[C]**: the fold happens only when one access is at
   displacement 0 from a base variable, i.e. the pointer's start value is the plain base (`a[i]`, `a[i] + a[i+1]`,
   `p->pad[i] + p->arr[i]` with `pad` at offset 0, a global array). When every access has a non-zero
   displacement the start value is `base + d`, the pointer stays and `i` becomes a down-counter (verify `iv13b`,
   `iv13c`, `iv13e`, `zi1` to `zi4`). This is also why `a[i - 1]` keeps a pointer (the old open question).
4. Counted loop: if the basic variable `i` now has no use other than its increment and the exit test, and the
   trip count is computable (single exit at the bottom, bound invariant), `i` is deleted and a down-counter
   initialised with the trip count takes over the test.

Resulting rules, **[C]** by the probes named:

| loop body (index `i` from 0 to `n`, step 1, unless noted) | result | probe |
|---|---|---|
| one array, element size 1, 2, 4, 8 (`char`, `short`, `int`, `double`); also `a[i] + a[i+1]`, `a[i] += 1`, bounds `<`, `<=`, `!=`, start `lo` | `[a+i*size]`, `i` counts up, `cmp i,n`. **Condition: one access has displacement 0 from the base variable** (`a[i]`; a global array `ga[i]` qualifies too) | l1 `lp01`, `lp20`; l2 `iv01`, `iv02`, `iv04`, `iv05`, `iv20`, `iv21`, `iv29`; (re-verified, C++ game flags: `iv1`, `iv6`, `iv13d`, `zi1`) |
| **a member array `p->arr[i]` or `this->arr[i]` at a non-zero offset; `a[i + 1]` or `a[i + 3]` alone; `a[i+1] + a[i+2]`; `p->arr[i] += 1`** | pointer started with `add reg, offset` (or `lea`) in the preheader, `+= 4`, `i` replaced by a down-counter (`sub reg,1; jne`) | verify `iv13b`, `iv13c`, `iv13e`, `zi2`, `zi3`, `zi4`, `iv13` |
| the same member array with a call taking `i`, or with `i` stored (`p->arr[i] = i`) | pointer for the array and `i` kept counting up | verify `zi5`, `iv14` |
| one array, element size 12 or 16 (struct), one or two fields | pointer `+= size` (starting at the first used field's address or base), `i` replaced by a down-counter | l1 `lp09`; l2 `iv03`, `iv08`, `iv30`; (re-verified, C++ game flags: `iv2`, `zi6`) |
| two arrays `a[i]`, `b[i]` (any element size) | one pointer; the other array is `[ptr + (b-a)]` with `sub` in the preheader; down-counter | l1 `lp03`, `lp16`, `lp29`; l2 `iv24`; (re-verified, C++ game flags: `iv3`, `bm3`) |
| three arrays | one pointer and two differences | l2 `iv07` (not re-verified) |
| two arrays and `i` used as a value (`a[i] = b[i] + i`) | pointer and difference, **and** `i` kept counting up for the value and the test | l2 `iv06` |
| one array and `i` used as a value (`s += a[i] + i`, `h(i)`) | `[a+i*4]`, `i` kept | l1 `lp25`, `lp15`, `lp26`; (re-verified, C++ game flags: `iv6`) |
| struct array and a call taking `i` | pointer for the array, `i` kept in its own register | l2 `iv13`; (re-verified, C++ game flags: `iv12`) |
| `short` or `unsigned char` index | pointer and down-counter (the index variable is gone) | l2 `iv22`, `iv23`; (re-verified, C++ game flags: `iv4`) |
| `a[i - 1]` with `i` from 1; `a[n - i - 1]` | pointer (ascending / descending) and down-counter | l2 `iv12`, `iv18`; (re-verified, C++ game flags: `iv5`) |
| `i` running down (`for (i = n-1; i >= 0; i--) s += a[i]`), step 2 (`i += 2`) | `[a+i*4]`, `i` kept | l1 `lp17`, `lp18`; (re-verified, C++ game flags: `iv11`, `ust2`) |
| nested `a[i*m + j]` | inner pointer `+= 4` restarted from an outer pointer `+= m*4`; two down-counters | l1 `lp21` |
| `i * 12`, `i * 5`, `i * k` (k invariant) as a value | a second variable `+= 12` / `+= 5` / `+= k`; `i` replaced by a down-counter | l1 `lp08`; l2 `iv16`, `iv17`; (re-verified, C++ game flags: `iv7`) |
| `i * 4` as a value | not reduced: `lea eax,[eax+ecx*4]`, `i` kept | l2 `iv15`; (re-verified, C++ game flags: `iv8`) |
| `i * 3` stored with `a[i]` | `[a+i*4]` with `i` kept, plus a second variable `+= 3` | l2 `iv28` |
| `i + 123456` as a call argument | computed from `i` each iteration (`lea`), no second variable | k1 `k21` |
| written with a pointer: `for (p = a; p < a + n; p++)` | stays a pointer compared (unsigned) against an end pointer computed once before the loop; no down-counter | l2 `iv10`; (re-verified, C++ game flags: `iv9`) |
| `while (n--) s += *a++;` | stays as written: pointer `+= 4`, `n` counted down with a separate `test` | l2 `iv11`; (re-verified, C++ game flags: `iv10`) |
| exit test on loaded data (`for (i = 0; q[i].a; i++) s += q[i].b`) | no strength reduction: `q + i*12` recomputed each iteration with two `lea` | l2 `iv19` (cause open, §12) |

**Down-counter rules** (`LoptCountedLoop`), **[C]**:
- The count is `n` for `i < n` from 0, `n + 1` for `i <= n`, `n - m` for `i` from `m`, and for step 3 it is
  `(n - 1) / 3 + 1` computed with a magic multiply in the preheader. (l5 `cl03` to `cl06`, `cl02`; (re-verified, C++ game flags: `cl1`,
  `cl3`, `iv5`; step 3 not re-verified.)
- The loop then ends in `sub reg,1; jne`. The counter is unsigned in the IL (type 0x2004).
- No down-counter when the loop has a second exit (`break`): the count is not computed and `i` is kept (l5
  `cl01`; l1 `lp22`, `lp23`; (re-verified, C++ game flags: `cl2`, `rt2`). `LoptCalcLoopCount` 10b3fe50 requires the tail block to be the only exit and
  the header to have exactly two predecessors. **[C]** (code)
- A loop already counting down against 0 with a signed test is left alone (`sub esi,1; test esi,esi; jg`).
  (l2 `iv26`.)
- If `i` is read after the loop and was eliminated, the code after the loop uses its final value directly
  (`n` for `i < n` from 0: `add eax,esi` with `n` in esi), set by `LoptHoistFinalValues` 10b44660; the
  down-counter is then a copy of `n` so that `n` survives. With one int array `i` simply stays. (l6 `fv01`,
  `fv02`; l2 `iv09`; (re-verified, C++ game flags: `fv1`.)

### 8.5 Values read by the loop test

After rotation the test's operands are evaluated in the guard and again at the bottom: `while (*s++)` and
`for (; p; p = p->next)` compare memory directly in both places, with no temporary. A value the test and the
body both need is one temporary: in `if (a[i] < 0) break; s += a[i];` the element is loaded once per iteration.
**[C]** (l1 `lp14`, `lp27`, `lp23`; (re-verified, C++ game flags: `lt1`, `lt2`, `rt2`.)

### 8.6 Block fill and copy (`LoptBlockMoveInit` 10b43e60)

| loop | result | probe |
|---|---|---|
| `a[i] = 0` or `a[i] = v`, `int` elements, `for` shape | `rep stosd` (an `OPINTRINSIC` in the IL), guarded by `n > 0` | l1 `lp02`, `lp28`; (re-verified, C++ game flags: `bm1`, `bm11`) |
| a member array filled up to a parameter bound (`for (i = 0; i < n; i++) p->arr[i] = 0`, also `this->arr`) | `rep stosd` | verify `bm7` |
| the same with a **member** bound (`i < p->n`) | no: the bound is re-read every iteration (§8.2), pointer loop with `mov [ecx],0` | verify `bm9` |
| the same with `short` elements | `rep stosd` with the value replicated, then `rep stosw` | l5 `bm04`; (re-verified, C++ game flags: `bm10`) |
| the same with `char` elements | `call _memset` | l5 `bm03`; (re-verified, C++ game flags: `bm2`) |
| constant trip count 16, zero fill | 16 inline stores from one zeroed register | l5 `bm05`; (re-verified, C++ game flags with trip count 8: `bm8`) |
| `a[i] = b[i]` with pointer parameters | **not** a block move (may overlap): pointer + difference loop | l1 `lp03`, `lp29`; (re-verified, C++ game flags: `bm3`) |
| `ga[i] = gb[i]` (two global arrays); `a[i] = b[i]` with both `__restrict` | `rep movsd` | l5 `bm01`, `bm02`; (re-verified, C++ game flags: `bm4`, `bm5`) |
| three fields of a struct array set to 0 | no: pointer loop with three stores | l5 `bm06` (not re-verified) |
| fill with a call in the loop; `do { a[i] = 0; } while (++i < n)`; descending fill | no | l5 `bm07`, `bm08`, `bm09`; (re-verified, C++ game flags for the `do`-`while` form: `bm6`) |

All **[C]**. The fill is recognised at /O1 too (l1_O1 `lp02`).

### 8.7 Unrolling (lur.obj, /O2 only)

`LurWorthIt` 10b8db00: unrolling runs only if `_Speed` is set (/O2, not /O1), `/d2NoLUR` is not given, the
function is not being PGO-instrumented and it has loops. It also sets the mode flags: complete unrolling on,
fixed-amount on, modulo (remainder-loop) unrolling on, peeling off, `do`-`while` and `while` class unrolling off,
reduction unrolling off. **[C]** (code) Only innermost loops are considered (`LurUnrollLoop` 10b90e40 requires
no child loop) and the step must be +1 or -1 (`LurUnrollDoLoop` 10b95bf0). **[C]** (code; l3 `ur16` step 2
not unrolled, `ur15` only the inner loop; (re-verified, C++ game flags: `ust2`, `unest`.) Unrolling behaves the same in a member
function, in an EH function and in inlined code (every `ut*_e`, `u*_i` variant matches its plain function).

The amount (`LurDetermineDoUnrollAmount` 10b91160, counts from `LurCountTuples` 10b8e090), **[C]** (code):
1. A loop containing a call or another inadmissible tuple is never unrolled.
2. **Complete unrolling** (`LurCompletelyUnroll` 10b91590): constant trip count ≤ 10, at most 4 blocks, fewer
   than 45 tuples. (re-verified, C++ game flags at trip count 7, which no later rule can unroll: a body with one `if` is unrolled, with
   two it is not (`pb1`, `pb2`); 7 statements `s ^= a[i] >> k` are unrolled, 8 are not (`ps7`, `ps8`).) A loop that
   fails these limits is not thereby left alone: rules 4 and 5 still apply, and when the trip count itself is
   one of their factors (2 to 6) the loop is unrolled by its whole trip count and ends up as straight-line
   code all the same (trip 4 with 12 `if`s or 20 statements: verify `zb12`, `us20`). **[C]**
3. Otherwise none if: more than 128 tuples (re-verified, C++ game flags: `pq30`, `zb14`); or the loop stores to memory but loads
   nothing; or it has no float operation and its number of loads equals its number of stores (a copy loop, and
   also a loop that touches no memory: l6 `fv03`, trip 12, is not unrolled).
4. Integer loop with more than 50 tuples and a constant trip count: 5, 4, 3 or 2, the first that divides it.
   (re-verified, C++ game flags: trip 12 is unrolled by 6 with a small body and by 4 once the body has 12 or more statements: `pq4`,
   `pq8`, `pq12` to `pq24`.)
   **Then** none if the loop has more than 15 blocks (`0xf < blocks` at 10b91160 comes after rule 4, not before
   it as the first version said; an integer loop with that many blocks has more than 50 tuples, so for a
   constant trip count rule 4 decides first: 25 blocks, trip 4, unrolled by 4: `zb12`). **[C]** (code, probe)
5. Otherwise, with a constant trip count: the largest factor from 6 down to 2 that divides it (from 10 down
   for float loops without float compares). No divisor means no unrolling by this rule.
   (re-verified, C++ game flags: integer 12→6, 14→2, 15→5, 16→4, 18→6, 20→5, 21→3, 22→2, 25→5, 64→4, 100→5, and 11, 13, 49 not
   unrolled: `ut*`; float 14→7, 16→8, 20→10, 27→9: `uf*`.)
6. Unknown trip count: 4 (8 for a float loop with no loads or stores and fewer than 85 tuples), carried out
   only when the loop qualifies for modulo unrolling. **A constant trip count that rule 5 could not divide
   gets 8** (the function's final `return 8`; 4 is returned only when the count is unknown), again only
   for loops that qualify for modulo unrolling, which in the probes means float loops: `float` sums of 11 or
   13 elements become 8 straight-line additions and a remainder loop from `i = 8`, of 17, 19 or 23 elements a
   main loop of two rounds of 8 and a remainder loop (verify `uf11`, `uf13`, `uf17`, `uf19`, `uf23`); the
   integer loops of 11, 13 and 49 are left alone. **[C]** (code for the 8, probes for the rest)

Probes, **[C]**:

| loop | result | probe |
|---|---|---|
| `s += a[i]`, trip 2, 4, 10 | straight-line code, no loop | l3 `ur01`, `ur02`; l1 `lp12`; (re-verified, C++ game flags: `ut2`, `ut4`, `ut9`, `ut10`, `umem`) |
| trip 11, 13 (integer) | not unrolled (prime, above 10) | l3 `ur03`, `ur05`; (re-verified, C++ game flags: `ut11`, `ut13`, `ut49`) |
| trip 11, 13, 17, 19, 23, `float` sum | by 8 with a remainder loop (rule 6) | verify `uf11` to `uf23` |
| trip 12 / 64 / 100 | by 6 (2 iterations) / by 4 (16) / by 5 (20); pointer `+= 4*factor` with displacements around it, down-counter | l3 `ur04`, `ur06`; l1 `lp13`; (re-verified, C++ game flags: `ut12`, `ut64`, `ut100`) |
| trip 14, 22 | by 2, and the index form is kept: `mov esi,[edx+ecx*4+4]; add esi,[edx+ecx*4]; add ecx,2; cmp ecx,14` (no pointer, no down-counter) | verify `ut14`, `ut22` |
| `a[i] = i`, `a[i] = b[i]`, trip 4 | complete | l3 `ur07`, `ur08`; (re-verified, C++ game flags: `uc4`) |
| `a[i] = b[i]` or `a[i] = b[i] + 1`, trip 16 | not unrolled (loads == stores) | l3 `ur09`, `ur10`; (re-verified, C++ game flags: `uc16`) |
| call in the body, trip 4 | not unrolled | l3 `ur11`; (re-verified, C++ game flags: `ucall`, `pc1`) |
| 3×3 nest | inner unrolled completely, outer loop stays | l3 `ur15`; (re-verified, C++ game flags: `unest`) |
| `do { } while (i < 4)` | **not unrolled**; the same loop written `while`/`for` is | l3 `ur17`, `ur18`; (re-verified, C++ game flags: `udo`, `uwh`) |
| `int` loops, unknown `n` | not unrolled (15.00: a reduction `s += a[i]` is unrolled by 2, two accumulators, **[M]** RO_amode.cpp) | l1 `lp01`; l3 `ur14`; (re-verified, C++ game flags: `uin`, `iv1`) |
| `float` sum or `a[i] = b[i]*2.0f`, unknown `n` | by 4: guard `n < 4`, main loop with count `((n-4)>>2)+1`, then a remainder loop | l3 `ur12`, `ur13`; (re-verified, C++ game flags: `ufn`) |
| `r[i] = d[i] * k`, trip 3 (`float`, `double`, global / parameter / member scale, `this->v[i]`), also `for (n = 3; n > 0; --n) *r++ = *d++ * k` | complete, on 13.10.3077, 13.10.3052, 14.00, 15.00 alike | tests/data/rules/R1100_unroll3.cpp |
| the same loop with exit test `i != 3`, or a pointer end test `r < e` with no integer counter | **not unrolled** (all four builds) | R1100_unroll3.cpp `u_ne`, `u_end` |

**The exit test must be a relational compare.** `LurClassifyLoop` 10b90650 takes the canonical (countable) path only
if `LurCanonicalBottomTested` 10b97a20 accepts the bottom branch: its condition code (tuple +0x0a & 0xf) must be 3..6
(`<`, `<=`, `>`, `>=`; an `unsigned` counter is unrolled too); 1 and 2 (`==`, `!=`) are refused. So `for (i = 0; i != n; ++i)` is never unrolled,
while `<` with the same trip count is. **[C code; M probes on all four builds]** (rules_xref.md R1100: an f3decomp
note that "a constant-count loop over 3 floats is not unrolled" came from such a loop or from a call in the body.)

---

## 9. Floating point (x87, default /arch)

1. /fp:precise (the default): float arithmetic is done in double temps (`OPCONVERT` to type 0x5008). A shared
   product is a double temp; across a call it is stored as an 8-byte stack temp (`fst QWORD PTR tv`) and read back
   with `fadd QWORD PTR`. **[C]** (f1 `cf02`, `cf05`; (re-verified, C++ game flags: `fl3`, `fl6`.)
2. A float **load** is not shared under x87: `x = p->f; ...; x + p->f` reads memory twice even with no kill;
   `p->f * p->f` reads once only because both operands are the same converted value. With /arch:SSE2 loads are
   shared like integers. **[C]** (c3 `cf03`, `cf01`; f1 `cf06` default vs f1archSSE2 `cf06`; code: the `OPLOAD`
   branch of `GoptCheckTooCheapCse` 10b4a6d0; (re-verified, C++ game flags: `fl1`, `fl2`, `fl4`, also `this->f`; /arch:SSE2 not
   re-verified.)
3. **/fp:strict: no float CSE at all.** `GoptCommonSubExpression` 10b515e0 returns at once for float-typed
   tuples when bit 7 of the function's option word (FUNC+0x1c) is set; under /fp:strict `(a*b) + hf(a*b)`
   multiplies twice. **[C]** (code and f1fpstrict `cf02`, `cf08`.) **Bit 7 is /fp:strict [C trace]**: hook
   `@GoptCommonSubExpression@12=g10d123ac>0>0x1c` (`_CurFunc`+0x1c) on tests/data/rules/RO_fpstrict.cpp (`CCACHE=0`)
   reads 0xa01804 under /fp:precise, 0xa11880 under /fp:strict, 0xa00804 under /fp:fast; only /fp:strict sets
   0x80. **[M]** `(a*b) + hf(a*b)`: one `fmul` and a double temp (`fst QWORD PTR tv`) under /fp:precise, two `fmul`
   under /fp:strict, one `fmul` and a float temp under /fp:fast, on 14.00 and 15.00. **13.10 has no `/fp:` switch**
   (D4002, ignored): one `fmul` and a float temp in all three compiles (13.10 computes floats as floats).
4. /fp:fast: no promotion to double in the IL; the shared product is a float temp (`fst DWORD PTR tv`).
   **[C]** (f1fpfast `cf02`, compiled with `CCACHE=0`, see §12.) (not re-verified)
5. A double across a call is reloaded like any memory value. **[C]** (c3 `cf04`; (re-verified, C++ game flags: `fl5`.)

---

## 10. /O1 against /O2

At `@GrgIdentifyCandidates@4` the IL of 131 probe functions (l1, l2, l3, c3) is identical at /O1 and /O2 except
for the 12 functions that /O2 unrolls and one loop-bound temp that unrolling's preprocessing turns into a
variable (l2 `iv10`). So rotation, CSE, copy rules, dead stores, strength reduction, down-counters and block
fills are the same; what differs is unrolling (§8.7), `Mul2Shift`'s choices (§7 rule 6) and everything from
`Color` on. **[C]** (comparison script in the session; inputs `*_O1.il`.) (not re-verified)

---

## 11. Probes

`work/scratch/opt/run.sh NAME [flags]` writes `NAME.il` and `keep_NAME/NAME.asm`; `show.py NAME [stage]
[func]` and `asm.py NAME [func]` print them compactly; `gstage.sh` and `lstage.sh` dump one function at every
sub-pass.

| file | contents |
|---|---|
| c1.cpp, c2.cpp, c6.cpp | copies, single-use locals, first CSE cases |
| c3.cpp, c4.cpp, c5.cpp | CSE, kills, store forwarding, `__restrict`, `noalias`, address-taken locals, pointer chains |
| d1.cpp | dead code and dead stores |
| k1.cpp, m1.cpp, l4.cpp (`im*`) | constants, multiply shapes, immediates in registers |
| l1.cpp, l2.cpp, l5.cpp, l6.cpp | loops: hoisting, induction variables, down-counters, final values, block fills |
| l3.cpp | unrolling (`ur*`) and invariant code motion (`ic*`) |
| l4.cpp (`in*`) | rotation shapes |
| f1.cpp (+ f1fpstrict, f1fpfast, f1archSSE2) | floats |
| l1_O1, l2_O1, l3_O1, c3_O1 | the same sources at /O1 |
| verify/gen.py → verify/v_c, v_k, v_i, v_l, v_u, v_f, v_x, v_y, v_z, v_q, v_w .cpp; verify/v_g.cpp, v_h.cpp | the verification pass (§13): `vrun.sh NAME` compiles with the game flags, `tab.py GROUP [regex] [cols]` counts features per function, `tab.py GROUP -a FN..` prints listings, `cmpv.py GROUP` lists variants that differ from the plain function |

---

## 12. Open questions and things not verified

- **`LoptBuildAddressModes` use rules: settled.** The test is not on the start value but on the *expression* of
  the strength-reduced pointer, in `LoptGetCanonIV` 10b48940 (called at 10b47b8c for each candidate, i.e. each
  pointer's initialisation in the preheader). It returns 1 only if the pointer's hash expression (`sym+0x18`)
  is `X + base` or `X - base` (hash opcodes 0x2b2/0x2b3) where `X` is an induction-variable temp whose own
  expression is a multiply (0x2b4) whose first operand is a symbol with **no** expression, i.e. the basic
  induction variable itself: `(i * k) ± base`. `LoptBuildAddressModes` then requires `k` ∈ {1, 2, 4, 8}
  (10b47bdd..10b47bf2) and a base that is a constant, an address, a plain variable, or a temp defined as
  `variable + constant` (10b47c05..10b47c6a). **[C code + trace]**
  - `a[i]`: pointer = `(i*4) + a` → canonical → folded back to `[a+i*4]`.
  - `a[i + 1]`, `a[i - 1]` (also with `i` starting at 1, where the pointer's start value is exactly `a`), a
    member array at a non-zero offset: pointer = `((i*4) ± c) + base`. The first operand's expression is an add
    of `i*4` and a constant, not the multiply, so `LoptGetCanonIV` returns 0 (10b4899c) and the pointer stays.
    Traced on `work/scratch/openq/am.cpp` (probes at 10b48947, 10b48990, 10b4899c): `am0` and `am01` reach the
    0x2b4 test with an operand that has no expression; `am1` (`a[i+1]`) and `amm` (`a[i-1]`, `i` from 1) show
    the first operand's opcode 0x2b2 with an inner 0x2b4 and return 0.
  - `a[i] + a[i + 1]`: one canonical pointer `(i*4) + a`; `a[i+1]` is that pointer `+ 4` (an add of a constant,
    which a use may absorb as a displacement), so both fold: `[a+i*4]` and `[a+i*4+4]`.
  - Per use (after the candidate is accepted): `LoptFoldIntoAddressMode` 10b477a0 is called once per use in
    test mode and once to rewrite; a use that is an `OPCMP` against a region constant goes through
    `LoptCompareFoldable` 10b48a50, an add of the pointer and a 4-byte value through `LoptFoldToEa` 10b48c40.
    One failing use undoes the candidate (`LoptUndoOplea`). The conditions inside those three helpers were
    not read. **[C calls, I details]** What they decide, seen from source (**[M]** RO_amode.cpp, §8.4 step 3): a
    memory operand absorbs the pointer; a use of the address itself (stored, or compared with a non-constant)
    does not.
- **l2 `iv19`: settled.** `LoptFindCandidates` 10b3c730 (mode 1, the strength-reduction search) rejects a
  multiply `t = i * c` when `i` or the destination temp `t` is in `_GoptLoopHoisted` (10d0d7ac; the two
  `SbvTestBit` calls at 10b3c996 and 10b3c9ae, both must be 0 before `LoptAddCandidate`). `_GoptLoopHoisted`
  is the set of temps that invariant code motion (`GoptInvariantCodeMotion` 10b51a60, §8.2) has given a
  definition in this loop's preheader. **[C code + trace]**
  - In `for (i = 0; q[i].a; i++) s += q[i].b` the rotated loop computes `q + i*12` at the bottom (for the
    test, after `i++`) and again at the top of the next iteration (for `q[i].b`). Both are the same hash temp
    (`t128 = i*12`, `t129 = t128 + q`), so the top computation is redundant along the back edge and is moved
    to the preheader (IL at `@LoptStrengthReduce@12`: the top `OPMUL`/`OPADD` carry line 0; after the loop phase
    the preheader has `t128 <- 0`). That puts `t128` in `_GoptLoopHoisted`, and the remaining bottom multiply
    is refused: second test = 1 at 10b3c9b3 for `sr1`, `sr3`, `sr4`, `sr5` (`work/scratch/openq/sr.cpp`), 0 for
    every loop that is reduced.
  - What you see: `add ecx,1; lea edx,[ecx+ecx*2]; cmp [esi+edx*4],0; lea edx,[esi+edx*4]; jne` with the body
    reading `[edx+4]`. With element size 1, 2, 4 or 8 the same thing is `mov ecx,[esi+edx*4]` at the bottom
    (`sr3`), which looks like an ordinary folded address mode.
  - The condition is "the bottom test and the next iteration's body address the same element". It is the same
    for `do { .. i++; } while (q[i].a)` (`sr4`) and `for (;;) { if (!q[i].a) break; .. }` (`sr5`). It is **not**
    met, and the loop gets a pointer `+= 12`, when the body does not use the element the test loads (`sr9`:
    `add edx,12; cmp [edx],0`), or when the data test sits at the top of the body behind a counted bottom
    test (`i < n && q[i].a`, `if (!q[i].a) break;` under `i < n`: `sr2`, `sr6`). **[C compiles]**
  - Why the top computation counts as hoistable (which clause of §8.2) was not traced. **[I]** (needs a trace
    inside `GoptInvariantCodeMotion`; no source spelling separates the clauses.)
- **Integer loops of unknown trip count: settled.** The rejecting test is in `LurUnrollDoLoop` 10b95bf0:
  modulo (remainder-loop) unrolling is entered only if `_LurUnrollModuloDoLoops` (10d11384) is set, the cached
  amount is non-zero (`cmp [ebp+0x10],0` at 10b95d4f) **and the loop's count of floating-point operations is
  non-zero** (`cmp [ebp+0xc],0` at 10b95d59); otherwise the loop's record gets reason code 0x11 and nothing
  is unrolled. The record is the one `LurCacheUnrollInfo` 10b900b0 fills from `LurClassifyDo` 10b8f4f0:
  `+0xc` is the third count `LurCountTuples` returns (the one `LurDetermineDoUnrollAmount` tests for "has a
  float operation"), `+0x10` the amount. **[C code + trace]** Trace (`work/scratch/openq/lur.cpp`, probe
  `-H '10b95d59=ebp#5'`, record = class, level, 0, float ops, amount): `int` sum, unknown `n`: `[1 1 0 0 4]`,
  no unrolling; `float` sum: `[1 1 0 7 4]` → `LurUnrollModuloDoLoop`; `int` sum of 11 elements: `[1 1 0 0 8]`,
  no unrolling. **One float statement is enough**: `for (..) { s += a[i]; b[i] = b[i] * 2.0f; }` with `int s`
  gives `[1 1 0 5 4]` and is unrolled by 4 with a remainder loop. So §8.7 rule 6 reads: unknown or
  non-divisible trip count → by 4 (8) **iff the loop body has a floating-point operation**.
- **`__declspec(noalias)`** has no visible effect on kills. Whether c2 reads the attribute anywhere is not
  checked.
- **c2 `cq16`: settled.** Two memory operands are the same value for GlobalOptimize only if their
  points-at-set indices are equal as well: `GoptInitFunc` 10b49cb0 sets `_FTupCmpIndirPasIndex = 1` (cleared
  in `GoptTermFunc` 10b4a1e0), and `TupCmpMemRefFields` 10bf6f70 then compares the INDIR leaf's `+0x1c` (PAS
  index, il_tuple.md) in addition to displacement, scale and base. The index is given to each dereference by
  `ComputePointsAtSets` (in `ItfBuildInterference`, before GlobalOptimize) from the pointer it goes through
  *as written*. In `int* q = &p->n; *q = 1; return p->n;` the store goes through `q` (PAS 0x24 in the trace)
  and the load through `p` (PAS 6). Copy propagation later replaces `q`, and from `HshBuildTable` on both
  operands print as `[t128+0]` with the same address temp, but the leaves keep their indices, so the load is
  not the stored value; the store still kills it, hence store + reload. With `p->n` on both sides both
  leaves have PAS 0x1f and the load becomes the constant in sweep 1. **[C code; trace
  `-H '@HshBuildTable@4=..,gd1b0fc>0x2c#14,gd1b0c8>0x28#14'` on `work/scratch/openq/fwd.cpp` f1/f2, word 7 of
  each leaf]**
  - Same result the other way round (`q = &p->n; p->n = 1; return *q;`, f6) and for a plain pointer
    (`q = p + 1; *q = 1; return p[1];`, f5). Forwarded: `*q` on both sides (f3), and `q = &p->m` with `m` at
    offset 0 (f4: c1xx emits `q = p`, a plain copy, and `q` is replaced by `p` before the sets are computed).
  - For matching: `mov [reg+d], x` directly followed by a reload of `[reg+d]` means the source reached the
    location through two different pointer spellings (a named alias or reference for one, the member
    expression for the other). Which spellings get a set of their own, **[M]** on all four builds
    (tests/data/rules/RO_fwd.cpp): a pointer or reference initialised with the base **plus a non-zero offset**
    (`&p->n`, `int& r = p->n`, `(int*)((char*)p + 4)`) is reloaded against `p->n`; a plain copy (`P* r = p`,
    `&p->m` at offset 0) is propagated before the sets are computed and forwards. Why `ComputePointsAtSets` gives
    such a variable its own set is **[I]** (not traced).
- **`GoptRangeCmpFold` 10b53b40: settled; it is the range-check fold** `lo <= x && x <= hi` →
  `(unsigned)(x - lo) <= hi - lo`. It is called from `GoptOptimizeInstr` 10b4ffb0 for every `OPCMP` in sweep 1
  only (`_GoptDoCSE == 0` and not inside the loop phase), after constant folding. Conditions, all read in
  the code **[C]**:
  - the compare has one constant operand and its flags feed a conditional branch to a label L;
  - the next instruction (labels and assertion tuples skipped) is another `OPCMP` of the same type, of **the
    same leaf** (`TupCmpLeafs`) against a constant, feeding a branch to **the same label L**, and the leaf is
    not killed in between (`ItfKilledInRange`);
  - the two conditions are one of `<`/`<=` and one of `>`/`>=` (either order; `<=`/`>=` adjust the constant by
    one), and lo ≤ hi;
  - not under PGO instrumentation.

  It then inserts `t = x - lo`, turns the first compare into an unsigned compare of `t` with `hi - lo`
  (branch condition "above"), and deletes the second compare and branch. Code: `add eax,-lo; cmp eax,hi-lo; ja`.
  Probes (`work/scratch/openq/rng.cpp`, `rng2.cpp`; return value of the function traced) **[C]**:

  | source | folded? |
  |---|---|
  | `c >= 'a' && c <= 'z'`, `c < 10 \|\| c > 20`, `c > 10 && c < 20`, `unsigned`, `char` (`sub al,97; cmp`) | yes |
  | `if (c >= 10) { if (c <= 20) return *p; } return 0;`, `if (c >= 10) if (c <= 20) ..` (both exits the same) | yes |
  | `c >= 0 && c <= 20` | yes; lo = 0 leaves a single unsigned compare with no `add` |
  | `int v = *p;` / `int v = h(c);` then `v >= 10 && v <= 20` | yes |
  | **`*p >= 10 && *p <= 20`, `m >= 10 && m <= 20` on a member, an `unsigned char` member, `h(c)` twice** | **no**: `cmp eax,10; jl; cmp eax,20; jg` on one loaded value. The two reads are different temps in sweep 1 (CSE runs in sweep 2, after this fold) |
  | `if (c < 10) return 0; if (c > 20) return 0;` (two `return` statements = two labels), `if (c >= 10) { if (c <= 20) return 1; return 2; }` | no (different targets) |
  | `c >= d && c <= 20` (variable bound), `c >= 20 && c <= 10` (empty), `c == 5 \|\| c == 6` | no |

  For matching: `add reg,-lo; cmp reg,span; ja` means the tested value was a named local, a parameter or a
  call result kept in a local; two signed compares of one loaded value mean the member (or `*p`) was spelled
  in both halves of the condition.
- **`WpaRangeGlobopt` 10c03330** (between `SsaOptimize` and sweep 1): for each `OPCMP` against a constant whose
  other operand has an SSA definition it records a value range (`WpaGenRangeFromAssume`, `WpaSetRange`). What
  uses the ranges without LTCG was not read; it changed nothing in k1 `k18` or in the probes above. **[I]**
  **[M]** Nothing range-based is folded on any of the four builds (tests/data/rules/RO_range.cpp, §7 rule 2).
- **`GoptCleanUp` 10b54570** is described from dumps only. (`GoptCanonicalize` 10b4a920 has been read in full: §3.11.)
- **hash.obj kill lists**: `HshCleanupTypedKillVectors` 10b60120 and `HshCleanupFPKillVectors` 10b5fe50 suggest
  typed kills exist in some mode; the probes show none for int/float in native code.
- **EH functions.** For SEH functions and C++ EH functions without `-EHs` semantics, GlobalOptimize first runs an
  SSA pass that marks "write-through" scalars (`SsaDeriveEHWriteThroughScalars`). The verification pass probed
  `/EHsc` functions: §3 rule 4a is the one rule that changes. **This pass is not the cause [C trace]**: it is not
  entered for the `/EHsc` probe of rule 4a (RO_ehsu.cpp), and the local is dropped before
  `GoptSingleUseCopyPropLegal` is asked (§3 rule 4a). SEH (`__try`) and `/EHa` are not probed.
- **Inlined code**: the verification pass ran every rule through a `__forceinline` helper inlined into an EH
  function (`*_i` variants); all behaved like the same body written in place (`*_e`). inline.md covers what the
  inliner leaves.
- **Null test and dereference (§4 rule 8)**: decided in `HshBuildTable`'s numbering (traced); why it numbers the
  single-dereference case like the test is not read. 13.10 joins the loads later (`MdmSuperHack`).
- **Immediate candidates (§7 rule 5)**: settled: `Color`'s benefit (uses with a displacement minus 1) and
  `CmdPostspill`'s limit (a register with value <= 2 is spilled) give the 2-use and the 4-use thresholds (traced).
- **Loops larger than 100 blocks**, functions with 10000 or more blocks (several sub-passes are skipped), LTCG
  and PGO are not probed.
- **Tool issue found**: `tools/ccache.py` treats `/fp:...` as an output option (`/Fp`, compared without case),
  so `/fp:strict`, `/fp:fast` and `/fp:precise` traces of the same source share one cache entry. Use
  `CCACHE=0` for `c2trace.py` runs that differ only in `/fp:`. The f1 results above were taken that way.

## Addendum: `noalias` and callee bodies (from the 0x00a89680 match)

The open question "does c2 read `noalias` anywhere" has a partial answer from a real function: a call to a
`__declspec(noalias)` *declaration* is treated as possibly writing through every pointer argument, while a callee
whose body is in the unit is summarised per pointer parameter (written or only read), and that changes which
address-taken locals of the caller are reloaded after the call. See frontend.md, "Applied to 0x00a89680". **[C
for that function]** The pass is `ItfSummarizeFuncInterf` 10b7f5d0, called from the callee's
`ItfBuildInterference`; it stores a written-through and a read-through parameter set on the callee's call-graph
node, and the caller's `ItfBuildCallInterf` 10b83030 turns them into the call's def and use points-at sets
(docs/c2/callee.md; checked independently, frontend.md "Which pass records the summary", probes `work/scratch/openq/callee*.cpp`). **[C code + trace]**

---

## 13. Verification (second pass, C++ with the game flags)

Done by a second agent that did not write §0 to §12. Every probe is new, in `work/scratch/opt/verify/`, compiled
with cl 14.00.50727.762 as `/O2 /TP /MT /GS /EHsc /Gy` (`vrun.sh`). `gen.py` writes each rule in up to four
contexts: plain function `NAME`, member function `NAME_m` (`p` replaced by `this`), `NAME_e` (the body after
`D d; if (h(7) > 3) hv(&d.v);` with `D` having a destructor, so there is an EH frame and other code in front),
and `NAME_i` (the body as a `__forceinline` helper inlined into such a function). 13 source files, about 1200
functions. `tab.py` counts, per function, loads and stores at the probe struct's distinctive offsets, `imul`,
`idiv`, immediate stores, `rep`, down-counter steps and so on, and lists the user variables still present in the
IL at `@Color@4`; `cmpv.py` lists every variant whose counts differ from its plain function.

**Numbers.** 122 rule statements and table rows were re-tested. 111 held in every context tried and now carry
"(re-verified, C++ game flags: ...)". 11 were wrong or hold only under a condition and are corrected in place
(list below). 20 statements carry "(not re-verified)". Outside the corrections, the member-function, EH and inlined
variants differed from their plain functions in one way only: immediate stores of 0 and -1 in EH functions, which
is the EH-state rule now in §7 rule 5.

**Corrections.**

| # | where | first version | what the probes show | probes |
|---|---|---|---|---|
| 1 | §0 item 2, §3 rule 4 → new rule 4a | a single-use local is substituted when its use is arithmetic, a compare or a return | not ahead of or inside a C++ EH state region: there every single-use named local stays a variable | `su2_e`, `su3_e`, `su4_e`, `su8_e`, `cs5_e`, `ehc*`, `er*`, `z1` to `z7`; controls `ehn1` to `ehn3` |
| 2 | §0 item 5, §5 table | no reload after a store "through the same base at another offset" | only for two constant offsets; `p->arr[i] = ..` kills `p->m` and `p->m = ..` kills `p->arr[i]` | `karr`, `kb1`, `kb2`, `ic6`; holds: `ksame`, `kb3`, `kb8`, `kb10` |
| 3 | §4 rule 3 (loads are shared until killed) → new rule 8 | one load | a pointer that is null-tested and then dereferenced is loaded twice in several common shapes (different IL types for the test and the dereference) | v_g.cpp `g1`, `g15`, `g17`, `g18`, `g21`, `g22` against `g8`, `g9`, `g19`; v_q.cpp |
| 4 | §7 rule 5 | "2 stores: immediates; 3 or more: a register; `and`/`add` any count: immediate; 3 stores with a call between: immediate" | 2 uses that carry a displacement are enough; uses without a displacement never count; memory-destination `add`/`and`/`or`/`cmp` count; across a call it takes 4 uses | `imA*` to `imT*`, `imR`, `imS`, `nd3` to `nd8`, `imc3`, `imc4`, `wd3`, `wd4`, v_h.cpp |
| 5 | §0 item 9, §8.4 table row 1 | one array with element size 1/2/4/8 gives `[a+i*size]` | only with an access at displacement 0 from a base variable; member arrays at a non-zero offset and `a[i + k]` alone give a moving pointer and a down-counter | `iv13b`, `iv13c`, `iv13e`, `zi1` to `zi5` |
| 6 | §0 item 12, §8.7 rule 6 and table | a prime trip count above 10 is not unrolled | true for integer loops; a float loop with such a count is unrolled by 8 with a remainder loop | `uf11`, `uf13`, `uf17`, `uf19`, `uf23`; `ut11`, `ut13`, `ut49` |
| 7 | §8.7 rule 3 | "more than 15 blocks: none" listed before the 5/4/3/2 rule | in the code it comes after it, so a constant-trip integer loop of 25 blocks is still unrolled by 4 | `zb12`; 10b91160 |
| 8 | §8.7 rule 2 | (implied) a loop over the complete-unroll limits keeps its loop | it is unrolled by rules 4/5, and by its whole trip count when that is 2 to 6 | `ub8`, `us20`, `zb12`; limits themselves confirmed with `pb1`/`pb2`, `ps7`/`ps8` |
| 9 | §6 rule 6 | "keeps all three stores" | true in the IL; the listing has two (the arms are merged into one conditional store) and the first store is still there | `ds5`; d1 `ds20` listing |
| 10 | §8.1 rule 1 | `for(;;) { ..; if (..) break; }` has no guard | only when the `break` ends the iteration; with the step after it the part before the test is duplicated in front of the loop | `rt5` |
| 11 | §0 item 10, §8.2 table | "with a call only the address `p + off` is hoisted" | IL only; it is folded back, the listing has `[reg+off]` in the loop and nothing in the preheader | `ic5` |

**Additions** (new rows, not corrections): `g` is reloaded after `*q = ..` (`gptr`); `p->m` is not reloaded after a
store to a never-address-taken `static` (`kb11`) or to an address-taken local (`kb14`); `ga[i]` against `ga[j]` and
`gb[i]` (`kb6`, `kb7`); a member loop bound is re-read every iteration when the loop stores through a pointer
(`iv14`, `bm9`), which also blocks `rep stosd`; unrolling by 2 keeps the `[a+i*4]` form (`ut14`, `ut22`); implicit
destructor calls keep stores to address-taken locals alive (`ds8_e`).

**Cross-check against Fallout 3** (`Fallout3_1703.exe`, read-only; `verify/f3dis.py VA` disassembles,
`verify/f3scan.py` finds small functions with a given shape). **[C]** for what the listing shows; the sources are
unknown, so "predicted" means the rule names a source shape that gives these instructions.

| function | what is there | rule | verdict |
|---|---|---|---|
| 0x00a89680 | `mov eax,66666667h; imul ecx; sar edx,3; mov eax,edx; shr eax,31; add eax,edx` for a pointer difference / 20; `lea edx,[ecx+ecx*4]; lea edx,[eax+edx*4]` for `base + n*20` | §7 rule 6 (magic divide; `lea` multiply folded on by `AddrModes`) | predicted |
| 0x00a89680 | `mov [esi+8],eax` … `mov [eax+4],ecx` … `sub ebx,[esi+8]`: reload after a store through another pointer; `[esp+20h]` re-read after the call in the loop | §5 (other pointer kills; address-taken local against a call) | predicted |
| 0x00ad1250 | `cmp dword ptr [edx+eax*4],0; lea edx,[edx+eax*4]; jne` and later `mov ecx,[edx]` | §4 rule 8 (the first version predicted one load); verify `g1` has the same shape | predicted after correction 3 |
| 0x00ad1250 | `[ecx+8Ch]` (a member pointer) loaded at 0x00ad126e and again at 0x00ad128b with no store or call between | none. In verify `g2` the IL at `@GrgIdentifyCandidates@4` also has the member load twice, but the listing ends up with `mov ecx,edx` | **not explained** |
| 0x0044ec70 | 38 iterations over two arrays with a call: `sub edi,ecx` before the loop, `[edi+esi]`, `add esi,4`, `mov ebx,26h` … `sub ebx,1; jne` | §8.4 (two arrays: pointer, difference, down-counter); §8.7 rule 1 (call: no unrolling) | predicted |
| 0x0044ec70 | `cmp dword ptr [esi],0; je` … `mov ecx,[esi]` in the body | §4 rule 8 | predicted after correction 3 |
| 0x004654e0 | loop over 16-byte elements with a virtual call: `add esi,10h; sub ebx,1; jne`, guard `test ebx,ebx; jbe` | §8.4 (struct array: pointer and down-counter) | predicted |
| 0x004654e0 | after the last call `mov [edi+4],0; mov [edi+0Ch],0; mov [edi+8],0` | §7 rule 5: three uses, range across calls. The first version predicted a register; verify v_h.cpp `Arr::~Arr` reproduces these three instructions | predicted after correction 4 |
| 0x004282f0 | after a call `xor eax,eax` and four `mov [esi+2Ch..38h],eax`; the vtable store `mov [esi],imm` stays immediate | §7 rule 5 | predicted |
| 0x004b3410 | `xor eax,eax` and four stores to `[ecx+74h..80h]` | §7 rule 5 | predicted |
| 0x00aef570 | `mov [edx],200h; mov [eax],200h` (same constant, no displacement, several places) | §7 rule 5 (no displacement: never a register) | predicted |
| 0x0050c300 | zero fill as `test ebp,ebp; jbe; mov ecx,ebp; xor eax,eax; mov edi,esi; rep stosd`; then a loop whose bound `[1071A3Ch]` is compared from memory every iteration and whose global `[1071A40h]` is loaded again after `mov [esi+eax*4],edi` | §8.6; §8.2 (global bound with a store in the loop); §5 (`g` against `*q`) | predicted |
| 0x0040e880 | a fill with a null check per element (`test eax,eax; je; fst [eax]`): no `rep stos`, pointer `add eax,4`, `sub ecx,1; jne` | §8.6 (only a plain store body is a block fill); §8.4 | predicted |

Nine functions, thirteen constructs: twelve predicted (three of them only by the corrected rules), one not
explained.

**Not done.** `/O1`, `/fp:strict`, `/fp:fast` and `/arch:SSE2` were not re-run. `__declspec(noalias)`,
`__declspec(restrict)`, three-array loops, nested loops, the step-3 trip count, `iv19`, struct locals passed by
address, the too-cheap list and the code-only rules of §4 (rules 4 to 6) and §8.1 rule 3 were not re-tested. Rule
4a's mechanism was not traced in c2; its boundary ("an EH region can still be entered after the definition") is
fitted to 20 probes. SEH (`__try`), `/EHa`, LTCG and PGO were not probed. `tests/run_tests.py` was not run by this
pass (no tool or test file was touched).

## 14. Measured at scale (`tools/optsim.py`, 15.00)

The rules of §2 to §7 come from probes. This section checks them on real game functions. The data is the per-pass
IL dumps of 80 functions: `work/c2model/layall40` (40, fitted) and `work/c2model/layallh40` (40, unseen). Each
section is the IL at its pass's entry. `tools/optsim.py` reads one section, applies written rules and predicts the
next. No rule was written or tuned after looking at an unseen function; the unseen set is only scored.

Two intervals (il_pipeline.md §5.3):

- **A**: from the first `@FgCoalesceLabels@4` (the reader's IL) to `@dop2_PreLowerGlobalOpts@4`. Flow-graph
  clean-up, ItfBuildInterference, FgDFOReorderLoopRecog and the first OptFuncExpr. Most edits in A are not
  optimisation. The counts once quoted for "GlobalOptimize" belong to A, not B: +36 instructions, -2,223 and 383
  opcode changes.
- **B**: from `@dop2_PreLowerGlobalOpts@4` to `@dop2_Codegen@4`. MscAvoidStoreForwardStalls, GlobalOptimize
  (§5.4 of il_pipeline.md), OptFuncExpr, Opeq, Mul2Shift, AddrModes and MscBuildQuestion. Over the 80 functions,
  by tuple address: -8,561 instructions, +303 new tuples, 2,665 opcode changes and 11,355 operand changes.

**How it is scored.** Tuple addresses are not stable. OptFuncExpr and Lower free tuples and reuse their addresses,
and a substituted expression is rebuilt on its use's line. So the score does not follow tuples:

- **Fate** is counted per (source line, opcode). The number deleted is the before count minus the after count.
- **Instructions after the pass** are a multiset of (line, opcode, operands, trailer attributes). Every temporary is
  renamed by its defining expression, two levels deep; a temporary with several definitions becomes `T?`.
- **Exact** means the predicted and real multisets are equal.
- **Null** is the score of predicting that nothing changes.

| interval | set | fate right | instructions after the pass right | null (instructions) | exact functions |
|---|---|---|---|---|---|
| A | fitted | 19,493 of 19,795 | 17,678 of 18,211 | 15,651 | 3 of 40 |
| A | unseen | 11,483 of 11,623 | 10,706 of 11,020 | 9,598 | 10 of 40 |
| B | fitted | 16,316 of 18,211 | 9,358 of 13,167 | 4,965 | 0 of 40 |
| B | unseen | 9,732 of 11,020 | 5,184 of 7,806 | 2,374 | 0 of 40 |

In interval B, fate for deletions is 6,420 of 7,481 right on the fitted set and 4,096 of 4,966 on the unseen set.
Ignoring the line, interval B's instructions are 9,770 of 13,167 (fitted) and 5,714 of 7,806 (unseen) right, so
wrong lines cost about 400 fitted and 530 unseen; the rest is content. The first version of this section (commit
2cafb5d) had B at 8,597 / 4,760 and A at 17,472 / 10,681; §14.4 lists what was added since.

### 14.1 Interval A rules

1. **Calls get their scope's points-at set** (`pasN:8000`, as both a destination and a source; sched.md set table).
   `ComputeAddressTaken` counts the scopes that hold an address-taken symbol, three sets each from 6, and a call
   carries the first set of its innermost such scope (sched.md, "Points-at sets") **[C]**. In the IL: parameters
   (`_self`, `_aN`) are in the function's scope, set 6; a local whose address is taken (`_v_l*`, `_fr*`, an unnamed
   `s<n>`, with `s<i>=&` on a source) is in the body's scope, so the calls carry set 9. Taking a parameter's or a
   global's address does not count. **[M]** Right for 38 of 38 fitted and 36 of 37 unseen functions with calls.
   The one miss carries 12 (a third scope). Caveat: the survey that found the rule (address-taken kinds against
   the set) listed both sets. The first version (any local, parameters included, `s<n>` excluded) was right for
   30 of 38 and 34 of 37.
   EH functions also use higher numbers (pas51, pas215, ...), which are not modelled.
   An indirect call's target base and index move to after the pas operand. **[M]**
2. **Jump clean-up** (FgBuildFlowGraph), repeated until nothing changes. **[M]** With these rules the fitted fate
   score goes from 18,145 to 19,493.
   - A jump to a label whose next instruction is `goto M` jumps to M. Switch cases are threaded too.
   - `branch L1; goto L2; L1:` becomes `branch(inverted) L2`.
   - Code after a goto or a switch, up to the next label that something jumps to, is deleted.
   - A goto to the label that follows it is deleted.

   Not modelled: the block reordering (FgDFOReorderLoopRecog) that later puts some of the gotos back. The fitted
   set has 64 such gotos.
3. **OptFuncExpr operand order.** A commutative tuple (add, mul, and, or, xor) puts its higher-ranked operand
   first. Ties keep their order. **[M]** On the fitted set this is right for 2,881 of 2,885 tuples whose order can
   be checked; the 76 ties all stay as they were. The ranks, lowest first:
   1. a constant;
   2. a variable, ranked by where the function first names it (later is higher; probably the symbol number);
   3. an expression or memory read, ranked by its highest operand.

   For example `_t1003 + _t158` becomes `_t158 + _t1003`, and `v + (i*4)` becomes `(i*4) + v`.
4. **Paren removal.** The reader's `OPPAREN` around a float memory read, or around another paren, goes, and its
   reader reads the operand itself. **[M]** (+255 instructions right.)
5. **Narrowing compares.** `OPCMP (cvt x) (cvt y)` of 1- or 2-byte values, or such a value against a constant,
   compares the small values, and the converts go. **[M]** (+546 instructions right.) Not modelled: narrowing of
   `or`/`add` on a 2-byte memory operand when the result is stored back as 2 bytes (`[m]:2002 = [m] | 2`).
   About 100 converts.

### 14.2 Interval B rules, in the order the model applies them

1. **Reverse copy propagation (§3 rule 3).** `t = e; v = t` becomes `v = e` when nothing in between writes e's
   sources. **[M]** The check matters: `_self$GSCopy <- _self` is never merged, because `OPSIDEEFFECT` redefines
   `_self` between them.
2. **Copy and constant propagation (§3 rule 1, §7).** Copies are available over the CFG. The source may be a
   register variable, a constant, an address (`&x`) or a float constant. A copy of a temporary into a variable is
   not forwarded. **[M]**
3. **Folding.** `x+0` and similar are folded, and `cvt(fconst)` becomes a constant of the new type. **[M]**
4. **Single-use substitution (§3 rule 4).** The model implements the table as written, with one change. **A load
   into a single-use local used as a call argument is substituted when the call has no result.** Among the OPARG
   uses on the fitted set:
   - calls with no result: 81 substituted, 5 kept;
   - calls whose result is used: 55 kept, 13 substituted.

   The probes behind the §3 table all used a call with a result. **[M]** This contradicts the table row "call
   argument → `t` stays a variable" for void calls.
5. **Dead stores and dead code (§6)**, by liveness over the CFG. Rules 2 to 5 repeat until nothing changes.
   Exception: 18 of 96 single-definition variables set from a call result or an `OPCONVERT` stay although
   nothing reads them. **[M]** No rule found.
6. **CSE of addresses over joins (§4).** An address `b+K` that is available on every path is computed once into a
   temporary. Where it is computed on several paths, that temporary has several definitions (`T?` in the score),
   not one hoisted definition. **[M]** A variant that shared every lexically equal address (one temporary for all
   occurrences) scored 8,040 against 8,255 and was dropped. CSE of loads with kills (loadcse.md §2) is
   implemented (`OPT_LOADCSE=1`) but scores slightly worse (8,575 against 8,597). c2 reloads in some places
   where the model sees the value as available. The kill set of §5 is not yet precise enough at scale. **[I]**
7. **Two-address add.** `t = v + K; v = t` becomes one tuple `add v <- v K` (`sub` for OPSUB). **[M]**
8. **Opeq (loadcse.md §3)**: read-modify-write of one memory operand. **[M]**
9. **AddrModes.** Each case is **[M]**; the three rules together raised the fitted score from 4,849 to 7,713.
   - An address `t = b + K` that is read once, as a memory base, is folded into it (`[b+K+d]`).
   - Otherwise, when `b` is a single-use temporary, the tuple becomes `add`/`sub`.
   - Otherwise it becomes `lea t <- [b+K]` (`s0=&`).
   - `t = [m] + K` used as a base splits into `mov t <- [m]` plus `[t+K+d]`.
10. **Float rounding parens (OptFuncExpr, §9).** A 5004 value made by a narrowing `OPCONVERT`, or returned by a
    call, that feeds a widening `OPCONVERT` to 5008 goes through an `OPPAREN`. **[M]** On the fitted set this is
    +342 (8,255 to 8,597). An earlier version that also stripped existing 5008 parens scored worse, so stripping
    is not done.
11. **Lines.** A substituted expression's root tuple takes the line of its use. **[M]** The other variants score
    worse or no better (fitted): no relabel 8,589; every tuple of the tree 8,192; every single-use pure chain to
    its statement's root 8,250.

### 14.3 What is left

Largest gaps on the fitted set in interval B in the first version, by missing and extra instructions. §14.4 says
which of these the second pass closed, partly or fully:

- **Float convert/paren chains** (about 1,200 `OPCONVERT` and 350 `OPPAREN`). Where c2 keeps
  `cvt(paren(cvt(x)))` and where it drops it is not settled.
- **Branches and compares** (about 400 each):
  - constant propagation from a branch fact (`if (x == 1)` makes x 1 on that arm);
  - `s<n>` symbols that c2 treats as constants (an undefined static `s14:2001` reads as 0), which the IL cannot
    show;
  - MscBuildQuestion, which turns a branch diamond assigning one variable into `OPQUESTION`.
- **Mul2Shift**: division by a constant into the magic multiply (§7 rule 6), and `x*5` into `lea [x+x*4]`. Index
  addressing `[b+i*s+d]` is not folded either.
- **Loads into temporaries before shifts and compares.** c2 puts some memory reads in their own `OPASSIGN`
  temporary, as in `OPSHR (OPSUB [a] [b]) 2` reading `T(OPASSIGN [m])`. That looks like
  MscAvoidStoreForwardStalls or AddrModes, and is not modelled.
- **Loop strength reduction and invariant motion** (§8), and the effects of EH regions (§3 rule 4a, not applied
  at scale).

No function is exact in interval B. The closest fitted ones are `00d2f630` (66 instructions, 19 wrong) and
`006ed440` (62, 23 wrong). The first is held back by unused call results and an `s<n>` constant. The second is
held back by MscBuildQuestion and loads into temporaries.

### 14.4 Second pass: what was added, and what each rule is worth

Each row is the fitted interval-B score with that rule switched off (environment switch in brackets), against
9,358 with everything on. Rules marked [C] restate code-read rules from isel.md and sched.md; the rest are fitted
on layall40. Nothing was tuned on layallh40.

| rule | off | |
|---|---|---|
| A substituted expression's `OPCONVERT`s take the line of their statement's root (the tuple a single-use chain of pure tuples ends in: an assignment to a variable or memory, a call, a branch). Other tuples keep their lines; the paren that rule 10 inserts goes in the widening convert's block (a missing block number had kept it out of the chain). **[M]** (`OPT_CONV_LINES`) | 8,892 | +466 |
| A call's result is not substituted into another call's argument: `r = f(); g(r)` keeps `r` (`OPT_CALLRES=none`). Making it "any use" instead of "an argument" is 9,361 but predicts 134 more instructions. **[M]** | 9,216 | +142 |
| A double's rounding `OPPAREN` that is read only by a call's or intrinsic's argument goes (17 of 17 fitted). **[M]** (`OPT_ARGPAREN`) | 9,326 | +32 |
| `and`, `shr`, `shl` with a variable or a memory read as first operand (and no memory destination, so not Opeq) read it through a temp of their own, `t = x`, on the same line: `and` 25 of 25, `shr` 20 of 23, `shl` 2 of 3 in the fitted Codegen IL. `or`, `sub` and `mul` read variables directly. The pass that does it was not found. **[M]** (`OPT_OPCOPY`) | 9,323 | +35 |
| Mul2Shift division (isel.md 3.2 D1-D4 **[C]**). `x / c` (4-byte integer x, constant c not 0 and not ± a power of two) becomes, on the division's line, signed: `t1 = x; t2 = mulhi t1 M; t3 = shr t2 s; t4 = t3; t5:2004 = shr t4 31; q = add t4 t5`, or unsigned: `t2 = mulhi x M; t3 = shr t2 s`. M and s are Hacker's Delight `magic`/`magicu` (checked against the dumps for 3, 10, 12, 20, 24 and 36). The add/sub-corrected signed forms and unsigned forms with the add indicator are left as division. (`OPT_MUL2SHIFT`) | 9,332 | +26 |
| AddrModes index form (isel.md 2): `m = i*s` (s 1, 2, 4, 8, read once) added to a base b is `[b+i*s]`. An index `i = j + K` read only by the multiply moves `K*s` into the displacement (`(_a4+24)*4 + b` is `[b+_a4*4+96]`). The result is folded into a memory operand read once, else it becomes `lea`. **[M]** (`OPT_INDEX`) | 9,335 | +23 |
| CSE of index computations (`i*s`, `b + t`) as well as `b + K`, two rounds. **[M]** (`OPT_CSE_EXPR`) | 9,352 | +6 |
| OptFuncExpr's operand order (§14.1 rule 3) applied again at the end of B. **[M]** (`OPT_B_COMMUTE`) | 9,343 | +15 |
| Narrowing compares (§14.1 rule 5) applied again in B, after substitution. **[M]** (`OPT_B_NARROW`) | 9,351 | +7 |
| A constant from a branch: in a block whose only predecessor ends `cmp v K; branch`, entered on the edge where v == K, reads of the register variable v read K until v is written. **[M]** (`OPT_BRANCH_FACTS`) | 9,342 | +16 |
| MscBuildQuestion (isel.md 5.1-5.3 **[C]**): `cmp; branch cc L1; v = A; goto L2; L1: v = B; L2:` with integers of at most 4 bytes, both arms constants or one arm 0 and the other a variable, becomes `q = OPQUESTION(flags, A, B) ; cc=!cc` plus `v = q` on the compare's line. It fires once on the fitted set. Most `OPQUESTION`s are already in the IL at PreLower (made before interval B), and their misses come from the operands around them. (`OPT_QUESTION`) | 9,356 | +2 |

Tried and left off. One hash temp shared by every computation of an expression that was CSE'd somewhere
(`OPT_CSE_SHARE=1`) scores 9,309: the real IL has such shared `T?` temps, but not where the model puts them. Load
CSE (`OPT_LOADCSE=1`) scores 9,330.

**Still open in B, by instruction:**
- `OPASSIGN` (about 1,000 each way) is spread over several shapes:
  - shared address temps (`T?`);
  - loads that c2 substitutes across blocks;
  - store-to-load forwarding (`[self+132] = v; ...; cvt([self+132])` reads v), which the model does not do;
  - `s<n>` statics.
- Float chains, about 600 `OPCONVERT` and 160 `OPPAREN` (from about 1,150 and 350). What is left:
  - paren pairs that c2 drops around a CSE'd value;
  - `cvt(var)` where c2 folds the variable's load into the convert;
  - float constants propagated into multiplies.
- Compares and branches, about 400 each.

### 14.5 Interval B split at its sub-passes (third pass)

**Data.** The 40 fitted and 40 unseen functions were traced again under 15.00 into `work/c2model/optsub40` and
`work/c2model/optsubh40` (the earlier directories were not touched). Each function was dumped at 25 pass entries,
from the first `@FgCoalesceLabels@4` through every sub-pass boundary of `dop2_PreLowerGlobalOpts` to
`@dop2_Codegen@4`. The script is `work/c2model/optsub.sh LIST OUTDIR 2`; it is `layall.sh` with this `--at` list:
`@FgCoalesceLabels@4,@dop2_PreLowerGlobalOpts@4,@GlobalOptimize@4,@GoptReverseCopyProp@4,@GoptSingleUseCopyProp@4,
@HshBuildTable@4,@GdfInsertArtificialAssigns@4,@GoptRemoveAssumes@4,@LoptInitFunc@4,@LoptTermFunc@4,
@GoptLocalCopyPropagation@4,@GoptCleanUp@4,@GoptTermFunc@4,@OptFuncExpr@8,@SymGarbageCollection@4,@ItfFuncInterf2@4,
@GrgIdentifyCandidates@4,@Opeq@4,@SizeOpt@4,@Mul2Shift@4,@MscConvertVolatileOps@4,@AddrModes@4,
@FgDoEarlyLateFlowOptsOnce@4,@MscBuildQuestion@4,@dop2_Codegen@4`. All the names resolve on 15.00. Two compiles
ran at a time; the 80 functions took a few minutes. The new dumps at PreLower and at Codegen give the same interval-B
score as `layall40`.

**What each step changes** (fitted, by instructions present after the step, temps named by expression, null
model) [M]:

| step (from the entry of … to the entry of …) | instructions after | changed |
|---|---|---|
| GlobalOptimize → GoptReverseCopyProp (MscAvoidStoreForwardStalls, GoptInitFunc, SimpleConstantFold, Canonicalize) | 20,340 | 4,965 |
| GoptReverseCopyProp → GoptSingleUseCopyProp (reverse copy propagation, dead stores) | 19,714 | 284 |
| GoptSingleUseCopyProp → its second entry (single-use substitution, the unroll gate) | 18,057 | 5,076 |
| HshBuildTable → GdfInsertArtificialAssigns (hashing) | 18,002 | 6,189 |
| GdfInsertArtificialAssigns → GoptRemoveAssumes (sweep 1) | 21,050 | 6,709 |
| LoptInitFunc → LoptTermFunc (loop phase) | 17,466 | 272 |
| LoptTermFunc → GoptLocalCopyPropagation (sweep 2 with CSE) | 16,311 | 5,296 |
| GoptLocalCopyPropagation → GoptCleanUp | 14,422 | 2,927 |
| OptFuncExpr (second call) | 14,032 | 2,357 |
| Opeq, SizeOpt, Mul2Shift | 14,101 | about 600 |
| AddrModes | 13,214 | 3,531 |
| FgDoEarlyLateFlowOptsOnce, MscBuildQuestion | 13,167 | 10 |

Two facts change how the IL inside GlobalOptimize looks:
- **Loads are explicit while GlobalOptimize runs [M].** `GoptInitFunc` splits every memory read into
  `OPLOAD t <- [m]` (0 before; 2,111 at GoptReverseCopyProp). `GoptLocalCopyPropagation` folds them back (0 at
  GoptCleanUp). At that step, an OPLOAD read once as a plain operand is folded into its reader. It stays a temporary
  (`OPASSIGN t <- [m]`) when:
  - its reader is a store (28);
  - it is a memory base (32);
  - it is read twice or more, or not at all (30);
  - it is the first of two memory operands of one tuple: in `sub [a] [b]` the first stays (20).

  This is the source of round 2's "memory reads in their own temp" for compares and subtractions.
- **Single-use substitution of a float [C+M].** When `GoptSingleUseCopyProp` (14.00 10b4e110) moves the value of
  a float variable into its use, it builds an OPASSIGN and then `TupMakeUnary(OPPAREN 0x294, type)` before the use
  (10b4f230). The gate is a type class of 5 (`and 0xf000; cmp 0x5000` at 10b4f0d0: both float sizes). It is skipped
  when the use is an `OPARG` (0x28a). When the use is an `OPASSIGN` the paren is built only if the destination is a
  register or local leaf whose symbol has a single defining tuple (`sym+0x14`); a store to memory never gets one
  (corrected in round 4, §14.6: this sentence first said the opposite). The paren takes
  the use's line. A paren around a plain variable (from a copy `v = w`) goes again in the second OptFuncExpr.
  Converts rebuilt by the substitution get line 0 until that OptFuncExpr gives them the statement's line (the
  round-2 convert-line rule).

  In the model the paren replaces round 2's paren rule (`OPT_SDSU_PAREN`; insert-at-convert stays as the fallback
  when it is off). It is +89 on fitted B (9,347 with it off). Leaving out the paren before a store scored better
  (9,436 against 9,403). That is not a pass dropping it: the code never builds it (§14.6).

**Scores per sub-stage.** Each sub-stage starts from the real dump at its entry. Single-use OPLOADs are folded in
both the input and the real output before scoring (`fold_loads`), so B1 and B2 are compared in the folded form the
model uses. The model groups are G1 to G5 in `sim_B`. "Null" means the next dump is predicted to equal this one.

| sub-stage | dumps | fitted model / null (of) | unseen model / null (of) | exact fitted / unseen |
|---|---|---|---|---|
| B1 GoptInitFunc … GoptSingleUseCopyProp | PreLower → HshBuildTable | 11,017 / 10,661 (16,073) | 6,055 / 5,548 (9,329) | 0 / 0 |
| B2 hashing, sweeps, loops, CSE, clean-up | HshBuildTable → GoptTermFunc | 11,921 / 10,401 (14,422) | 7,079 / 5,934 (8,539) | 0 / 3 |
| B3 OptFuncExpr | GoptTermFunc → ItfFuncInterf2 | 12,873 / 11,675 (14,032) | 7,536 / 6,745 (8,293) | 3 / 10 |
| B4 Opeq, SizeOpt, Mul2Shift | ItfFuncInterf2 → AddrModes | 13,644 / 13,494 (14,101) | 7,973 / 7,819 (8,391) | 12 / 12 |
| B5 AddrModes, flow, MscBuildQuestion | AddrModes → Codegen | 12,394 / 9,627 (13,167) | 7,188 / 5,662 (7,806) | 3 / 4 |

B1 loses the most: before this pass the model scored 10,621 against a null of 10,661, so it gained nothing over
null. The SDSU paren rule raised it to 11,017. What B1 still misses, fitted:
- **Floats (about 1,500 `OPCONVERT`).** Substituted converts keep line 0 inside GlobalOptimize; the model gives
  them their final line.
- **`OPADD`/`OPSUB` (about 700).** GoptCanonicalize forms are not modelled.
- **Unused call results.** The result operand is dropped when the variable copy is a dead store and the variable is
  read elsewhere (22 dropped against 69 kept). A rule for that (`OPT_DROPRES`) did not score better and is off.

Whole interval B after this pass: **9,436 of 13,167 fitted, 5,289 of 7,806 unseen** (round 2: 9,358 / 5,184); fate
16,324 of 18,211 and 9,754 of 11,020; 0 functions exact. Splitting `sim_B` into groups changed the order of the
first rounds; on its own that cost 11 fitted instructions, which is included in these numbers.


### 14.6 Round 4: B1 in c2's own form, B2 split, the store paren

All numbers are instructions after the pass (line, opcode, operands); "fitted" is optsub40 / layall40 and
"unseen" is optsubh40 / layallh40. No rule below was fitted on the unseen set: every rule was chosen on fitted
numbers and the unseen numbers were run once at the end. Switches are listed in the optsim.py header.

**B1 is now scored on c2's intermediate form.** Three things made the model's output inside GlobalOptimize look
like the IL at HshBuildTable. Before this round the model gave it the final form.

1. **A moved tree keeps its lines inside GlobalOptimize [M].** When GoptSingleUseCopyProp substitutes a value, the
   moved tuples keep their own source line. The use's line arrives only in the second OptFuncExpr. The model now
   relabels in G3 only (`OPT_DEFER_RELABEL`, for both the temp branch and the load branch of `sdsu`).
   - This is where round 3's "about 700 `OPADD`/`OPSUB` misses" came from: they were address sums with the use's
     line instead of their own.
   - Fitted B1 goes from 12,507 with the old relabel to 13,083; B2 from 12,274 to 12,374. Whole B is unchanged
     because G3 still relabels.
2. **Rebuilt converts get line 0 [M].** The substitution rebuilds the `OPCONVERT`s of the whole expression it
   moves; their tuple addresses change and their line becomes 0. "Whole" includes intrinsic arguments and every
   operator, not only the pure single-use tuples of `tree_of`. The converts of the use itself are rebuilt too
   (`OPT_CONV0=tua`; `expr_tree`).
   - Example (00b119f0): substituting `_t7 = intrin(...)` into line 363 resets both converts of line 362, though
     nothing was substituted into 362 itself.
   - B1 fitted: 12,024 without the rule, 13,083 with it. Missing `OPCONVERT` drops from 1,652 to 580.
3. **The float paren also wraps loads and variables [C+M].** The paren of 10b4f230 is built whatever the
   substituted value is. In c2 a load is an `OPLOAD` temp at that point, so `paren(t)` becomes `paren([m])` when
   the load folds. The model now builds it in the load/variable branch too (`OPT_SDSU_PAREN_ALL`): B1 fitted goes
   from 12,351 to 13,083.
   - The paren of a variable or of a load does not survive. The second OptFuncExpr removes it: 150 of 154 variable
     parens and 119 of 123 load parens go between the GoptTermFunc and ItfFuncInterf2 dumps (fitted).
   - The model removes them in G3 (`leaf_parens`). Without that step whole B falls to 9,240; B3 fitted goes from
     12,873 to 13,419 with it.

**GoptCanonicalize (14.00 10b4a920) has no add/sub rewrite [C].** Read from its opcode tests and calls (the full
reading is §3.11, which corrects the first and fourth points below: the reciprocal also covers a variable divisor,
and a volatile read becomes `OPLOAD`, not `OPVOLATILEASSIGN`):
- a float `OPDIV` by a constant becomes `OPMUL` by the reciprocal when the constant is a power of two
  (`FPMIsPowTwo`) or a flag allows it (0x2ad → 0x2a7 with a new `OPFCONST`);
- `OPREM` goes through `MsIntConsiderDiv`;
- `OPMBASSIGN` goes to `GoptCanonMbAssign`;
- every memory read becomes `OPLOAD` into a new temp register (`TupMakeUnary(0x28f)`, then `TupReplaceSrcMemOpt`),
  with volatile reads made `OPVOLATILEASSIGN`. So the OPLOAD split of §14.5 is GoptCanonicalize's work, not
  GoptInitFunc's;
- calls with no side effect are removed (`SduRemoveNoEffect`, with a warning).

The few integer multiply forms left in B1 are not from it. They are `(x<<2)+x` → `x*5` and `(x*5)<<2` → `x*20`
(line 0, about 76 missing `OPMUL`); they appear between the two GoptSingleUseCopyProp entries and are not
modelled.

**What is left in B1 (fitted 13,083 of 16,053; null 10,672):**
- `OPASSIGN` (880 extra, 785 missing): variable copies that c2 keeps and the model substitutes, or the reverse;
- `OPCONVERT` (580 / 407);
- call arguments (294 / 294) and calls (250 / 250): mostly call results substituted or kept differently;
- `OPPAREN` (172 missing).

**The paren before a store is never built, so no pass drops it [C].** At 10b4f0e2, when the use is an `OPASSIGN`
the code tests the destination leaf. It must be a register or local (`1 << kind & 6`) and its symbol must have a
single defining tuple (`sym+0x14`, the SyDef of il_sym.md). Otherwise it jumps past the paren (10b4f279). A store
to memory therefore never gets one, and neither does a user variable without a SyDef. §14.5 first said the
opposite.
- Measured: only 13 parens feed a store at HshBuildTable (fitted), and 11 of them come from earlier passes.
- Model: `OPT_SDSU_PAREN_STORE=tmp1` gives the paren only for a single-definition compiler temp. It scores the same
  as no paren for any `OPASSIGN` (13,083) and better than a paren for every variable destination (12,233).

**GoptLocalCopyPropagation (14.00 10b4fd70) [C].** It walks every tuple once:
- an `OPLOAD` becomes `OPASSIGN`, or `OPVOLATILEASSIGN` when a source is volatile;
- an `OPPAREN` whose destination is a single-definition register and whose operand is a register or local
  becomes `OPASSIGN`;
- every `OPASSIGN` then tries `GoptLocalForwardCopyPropagation` (10b4fc30), then
  `GoptLocalReverseCopyPropagation` (10b4fb50).

Forward requires all of these:
- the destination is a register or local with a single definition;
- its only use (`TupFindUseSym`) is the **next tuple of the block** (`TupFindNextInstrBB`);
- the types are compatible and the use is not op 0x2d9.

The use then reads the source and the copy goes. Reverse handles `v = t` where t's definition is the previous
tuple (`TupFindPrevInstrBB`): that tuple writes v (`TupReplaceDst`).

Measured check: folding each `OPLOAD` into the next tuple only (`OPT_FOLD_NEXT`) predicts the GoptCleanUp dump
from the GoptLocalCopyPropagation dump for 14,329 of 14,422 instructions (fitted). The round-3 rule ("read once,
as the only memory operand") gets 14,248. `fold_loads` now uses the code's rule. This moves the sub-stage totals
slightly: B1's real output has 16,053 instructions (it was 16,073).

**B2 split.** The dumps inside B2 are the IL in the value-numbering form, which the model never produces:
- sweep 1 adds 3,611 artificial copies `h = v` after assignments (fitted);
- B2a grows from 16,073 to 20,379 instructions;
- sweep 2 and the clean-up fold everything back.

So sub-stages B2a to B2d (`OPT` stages `B2a`..`B2d`) are scored null only. To find the sub-pass that loses most,
each B2 miss is assigned to the dump window in which the real instruction reaches its final count:

| window (the pass between the two dumps) | B2 misses, fitted (shared temps) | unseen |
|---|---|---|
| HshBuildTable → GdfInsertArtificialAssigns (hashing) | 171 (71) | 117 (45) |
| → GoptRemoveAssumes (sweep 1: copy and constant propagation, branch folding) | 370 (27) | 214 (18) |
| → LoptTermFunc (loop phase) | 159 (76) | 88 (11) |
| LoptTermFunc → GoptLocalCopyPropagation (**sweep 2 with CSE**) | **926 (233)** | **522 (100)** |
| → GoptCleanUp (local copy propagation, the load fold) | 93 (6) | 40 (2) |
| → GoptTermFunc | 7 | 1 |
| already right at HshBuildTable, broken by the model | 322 | 239 |

The null scores of the four dump windows show how much each one changes (fitted):

| window | null score |
|---|---|
| B2a HshBuildTable → GoptRemoveAssumes | 8,691 of 20,379 |
| B2b GoptRemoveAssumes → LoptTermFunc | 15,332 of 16,526 |
| B2c LoptTermFunc → GoptLocalCopyPropagation | 10,233 of 14,440 |
| B2d GoptLocalCopyPropagation → GoptTermFunc | 14,322 of 14,422 |

Sweep 2 loses most. Its shared temps (`T?`) are the hash temps that keep several definitions after CSE (opt.md §4
rule 1).
- At GoptTermFunc most repeated leaf expressions still have distinct temps (fitted: `OPADD` 141 groups distinct
  and 13 shared; `OPCMP` 66 distinct; `OPCONVERT` 129 distinct).
- A temp is shared only where a use is reached by more than one computation. That is what `cse_addr` already
  models.
- The load CSE (`OPT_LOADCSE=1`) still scores lower on B2 (12,325 against 12,374) and whole B (9,540 against
  9,568). Its join of loads across paths does not match c2's availability; this was not read further this round.

Two rules from reading sweep 2's output were added:
1. **Copy propagation forwards a copy of an address-taken local [M].** In `_t1028 = _v_l100` (where `&_v_l100`
   is taken elsewhere), every later read of `_t1028` reads `_v_l100` until a store, a call or an intrinsic may
   change memory (`OPT_CP_ADDR`). Fitted B2 goes from 12,175 to 12,374 and whole B from 9,431 to 9,568.
2. **In the sweeps a call result kept in a variable stays there [M].** `v = call(); ... v` is not substituted,
   even into a memory base (`OPT_CALLRES_G2=all`, G2 only). Fitted B2 goes from 12,213 to 12,374. Whole B is
   unchanged: G1 has already substituted those cases.

**Scores after round 4:**

| sub-stage | fitted model / null (of) | unseen model / null (of) | exact fitted / unseen |
|---|---|---|---|
| B1 GoptCanonicalize … GoptSingleUseCopyProp | 13,083 / 10,672 (16,053) | 7,381 / 5,551 (9,308) | 0 / 0 |
| B2 hashing, sweeps, loops, CSE, clean-up | 12,374 / 10,437 (14,422) | 7,318 / 5,980 (8,539) | 0 / 3 |
| B3 OptFuncExpr | 13,419 / 11,675 (14,032) | 7,845 / 6,745 (8,293) | 3 / 10 |
| B4 Opeq, SizeOpt, Mul2Shift | 13,644 / 13,494 (14,101) | 7,973 / 7,819 (8,391) | 12 / 12 |
| B5 AddrModes, flow, MscBuildQuestion | 12,394 / 9,627 (13,167) | 7,188 / 5,662 (7,806) | 3 / 4 |

Whole interval B: **9,568 of 13,167 fitted, 5,415 of 7,806 unseen** (round 3: 9,436 / 5,289); fate 16,335 of
18,211 and 9,785 of 11,020; 0 functions exact. Without the line: 9,995 and 5,895. Interval A is unchanged
(17,678 and 10,706).

Ablations, fitted (B1 / B2 / B3 / whole B with the switch off; all on: 13,083 / 12,374 / 13,419 / 9,568):

| switch off | B1 | B2 | B3 | B |
|---|---|---|---|---|
| `OPT_CONV0=` | 12,024 | 12,374 | 13,419 | 9,568 |
| `OPT_DEFER_RELABEL=0` | 12,507 | 12,274 | 13,419 | 9,568 |
| `OPT_SDSU_PAREN_ALL=0` | 12,351 | 12,374 | 13,419 | 9,573 |
| `OPT_LEAF_PARENS=0` | 13,083 | 12,374 | 12,873 | 9,240 |
| `OPT_CP_ADDR=0` | 13,083 | 12,175 | 13,419 | 9,431 |
| `OPT_CALLRES_G2=arg` | 13,083 | 12,213 | 13,419 | 9,568 |
| `OPT_FOLD_NEXT=0` | 13,063 | 12,374 | 13,419 | 9,568 |

`OPT_SDSU_PAREN_ALL` costs 5 on whole B because of parens of float constants. G2's copy propagation forwards a
constant into a variable's paren, and c2 has no such paren. It is kept on because it is the code's behaviour and
B1 gains 732.

### 14.7 Round 5: B2 in value-numbering form

From HshBuildTable on, c2's dumps are in hash (value-numbering) form. Every computation of one lexical expression
writes the same hash temp: same opcode and same operand names, with variables counted by name, not by value
**[M]**. Round 4 scored B2 against those dumps with a model that never produced that form, so it could not say which
sweep lost what. In round 5, G2 builds the form itself (`OPT_HASH_B2=1`, `b2_hash` in `tools/optsim.py`), and the
B2 windows can now be scored directly.

**What G2 does now, in order:**
1. `unfold_loads`: a memory read becomes its own `OPLOAD t <- [m]` again, as GoptCanonicalize leaves it
   (§14.6) **[C]**. The model input for B2 is the raw dump, not the folded form (folded input: 12,079 against
   12,848 at the time).
2. `hash_form`: single-def temps computing the same key get one name. The key is the opcode and the operands; an
   `OPLOAD` is keyed on its memory operand only, without the base/index tail. Temps are numbered in block layout
   order, not in the order the tuples were created. Numbering in creation order gave the PreLower→TermFunc chain
   converts that read a temp defined only later in the function; the fix took whole B from 8,828 to 9,590.
3. Sweep 1: copy and constant propagation plus folding, repeated until nothing changes (`OPT_HASH_ROUNDS=4`;
   1 round: B2 12,864, whole B 9,490). Assertion constants on branch arms are kept from round 4
   (`OPT_BRANCH_FACTS`; off: B2 13,030, whole B 9,641).
4. Sweep 2, `hash_cse`: a computation whose hash temp is available is deleted **[M]**. Available means:
   - computed on every path into the tuple (intersection at joins), with no kill since;
   - a write to an operand variable kills it. So do calls, intrinsics, asm and block moves for loads, and global
     writes. Address sums (`v + K`) survive calls;
   - a store kills a load unless both have the same root, no index and no byte overlap.

   Too-cheap tuples (`OPPAREN`, float-widening `OPCONVERT`) are kept, not deleted **[M]**.
5. `split_webs`: after CSE a shared hash temp is split by reaching definitions into webs. A web with one
   definition and at most one use gets a fresh expression temp. Webs with several definitions keep the shared name
   (the `T?` of the scorer) **[M]**. This is how a shared temp gets a definition on each path: every computation
   that sweep 2 kept still writes the shared temp, and the use after the join reads it.
6. `lcp_fold`: GoptLocalCopyPropagation (§14.6) **[C]**. `OPLOAD` becomes `OPASSIGN`, and the value folds into
   its single use only if that use is the next live tuple.
7. Dead definitions (`OPT_HASH_DCE=noload`): dead temps and variables go, except a variable whose value comes
   from memory, which c2 keeps here **[M]**.

**Eligibility, read from the code [C, I]:**
- GoptCommonSubExpression (10b515e0) asks GoptIsSymAvail (10b54440) for availability and GoptCantCse (10b518f0)
  for eligibility **[C]**.
- GoptCantCse refuses a tuple that TupQuerySideEffectHelper reports as having a side effect, or whose
  `[tuple+0x2c]` list is not empty **[C]**.
- One opcode branch (0x2cb) goes to GoptDetermineCondition and GoptRemoveRedundantCmp, not to availability
  **[C]**. That this branch is `OPCMP` is **[I]**.
- Measured to agree (with `OPT_HASH_DCE=0`): taking `OPCMP` out of the hashed set raises B2c from 14,160 to 14,234 and B2 from 13,036 to
  13,105 (fitted) **[M]**. `OPCMP` is now out of `HASHOPS`.
- Other opcodes taken out one at a time change B2c by at most 6.

**Scores (fitted / unseen; model / null). The null is the window's input unchanged:**

| window | fitted (of) | unseen (of) | exact fitted / unseen |
|---|---|---|---|
| B2c LoptTermFunc → GoptLocalCopyPropagation (sweep 2 alone) | 14,168 / 10,233 (14,440) | 8,460 / 6,324 (8,544) | 14 / 15 |
| B2x HshBuildTable → GoptLocalCopyPropagation | 13,135 / 10,502 (14,440) | 7,884 / 6,012 (8,544) | 1 / 5 |
| B2 HshBuildTable → GoptTermFunc | **13,044** / 10,437 (14,422) | **7,848** / 5,980 (8,539) | 1 / 5 |
| B12 PreLowerGlobalOpts → GoptTermFunc (G1 + G2) | 10,854 / 6,350 (14,422) | 6,490 / 3,241 (8,539) | 0 / 1 |

- Round 4 scored B2 at 12,374 fitted and 7,318 unseen. Round 4's G2 (`OPT_HASH_B2=0`) scores B2c 9,959 and B12
  10,743.
- B1, B3, B4 and B5 are unchanged (table in §14.6).
- Whole interval B: **9,657 of 13,167 fitted, 5,436 of 7,806 unseen** (round 4: 9,568 / 5,415). Fate is 16,380
  of 18,211 and 9,802 of 11,020. No function is exact. Without the line: 10,068 and 5,946.

**Where B2's misses are now, by the dump at which the real instruction reaches its final form:**

| dump (pass before it) | fitted round 4 | fitted now | unseen now |
|---|---|---|---|
| GoptLocalCopyPropagation (sweep 2 + CSE) | 926 | 638 (82 shared temps) | 269 |
| GoptRemoveAssumes (sweep 1) | 370 | 326 | 180 |
| LoptTermFunc (loop phase) | 159 | 158 | 84 |
| GdfInsertArtificialAssigns | | 108 | 88 |
| GoptCleanUp | | 93 | 40 |
| already right at HshBuildTable | | 48 | 29 |

The fitted rows sum to 1,378 misses (round 4: 2,048), and the unseen rows to 691.

**Tried, measured worse or flat, left off (fitted, B2 / whole B):**
- `OPT_HASH_DCE=0` (no dead definitions): 13,105 / 9,664. That is 7 more on whole B, but it predicts 763 more
  instructions than real and fate drops from 16,380 to 15,740. `=1` (all dead definitions, memory-fed included):
  12,917 / 9,657.
- `OPT_HASH_DEADCOPY=var` (dead var-to-var copies removed after sweep 1): 13,044 / 9,657, no gain. `=all`: 12,967.
- `OPT_HASH_LICM=1` (hoist a loop-invariant `v + K` to the landing pad on line 0): 13,031 / 9,648.
  - c2 does hoist it **[M]**: `_self + 152` appears on line 0 at LoptTermFunc.
  - But c2 keeps the copies inside the loop, and they share the temp. The model's sweep 2 then deletes copies that
    c2 keeps.
- `OPT_HASH_BRANCH=1` (compares of two constants decide their branch): no case in the fitted set.
- `OPT_HASH_PRE_SDSU=1` (SDSU form before hashing): B12 9,912, worse.

**Still open:**
- Sweep 1 replaces some never-defined locals by a constant. For example, `s14:2001` (18 reads in 00587270)
  becomes `0` in compares. Where that value comes from was not found.
- Sweep 2 still deletes some loads that c2 keeps across joins, and the reverse.
- The loop phase is not modelled.

**Blind discipline:** the unseen set was scored twice. The first run was before `OPCMP` came out of `HASHOPS` and
before the dead-definition choice (B2c 8,439, B2x 7,876). The second is the table above. Every rule and switch
default was chosen on fitted numbers only.

### 14.8 Round 6: chaining loss, B1's copies and folds, the never-defined locals

**Chaining loss.** New sub-stages in `tools/optsim.py` run the model across several stages:
- `C3`, `C4`, `C5` start at PreLower and stop at the end of B3, B4 and B5. `C5` is whole B.
- `D2`, `D3`, `D4`, `D23`, `D34` start from the real dump at the entry of a later stage.

Each stage's mistakes are measured by what they cost at the end of B, against starting one stage later from the
real dump. Scores are instructions right at the Codegen dump, out of 13,167 fitted and 7,806 unseen.

| model starts from the real dump at | fitted | unseen | cost of the stage's mistakes (fitted / unseen) |
|---|---|---|---|
| AddrModes (B5 alone) | 12,394 | 7,188 | |
| ItfFuncInterf2 (`D4`: B4 + B5) | 12,428 | 7,203 | G4: -34 / -15 (its mistakes offset some of G5's) |
| GoptTermFunc (`D3`: B3 to B5) | 12,162 | 7,014 | G3: 266 / 189 |
| HshBuildTable (`D2`: B2 to B5) | 11,333 | 6,677 | G2: 829 / 337 |
| PreLowerGlobalOpts (`C5`: whole B) | **9,820** | **5,504** | G1: 1,513 / 1,173 (before round 6: 1,676 / 1,262) |

**G1's mistakes hurt later stages most [M].** Its own window loses 2,082 (fitted, B1: 13,971 of 16,053). Most of
that loss carries through to the end of B: 1,513 of 13,167.

Isolated and chained scores at the end of each stage:

| end of | isolated (real entry) | from HshBuildTable | from PreLower |
|---|---|---|---|
| B2 GoptTermFunc (of 14,422) | 13,044 | 13,044 | 11,247 (`B12`) |
| B3 ItfFuncInterf2 (of 14,032) | 13,419 | 12,708 (`D23`) | 10,888 (`C3`) |
| B4 AddrModes (of 14,101) | 13,644 | 13,137 (`D34`, from GoptTermFunc) | 10,602 (`C4`) |
| B5 Codegen (of 13,167) | 12,394 | 11,333 (`D2`) | 9,820 (`C5`) |

The same in unseen: B12 6,707; C3 6,207; C4 5,963; C5 5,504; D23 7,536; D34 7,607.

**B1: what was added** (fitted B1 / whole B with the rule off; all on: 13,971 / 9,820):

1. **Single-use substitution of an address [M]** (`OPT_SDSU_ADDR`).
   - Change: `t = &v` with one use becomes `&v` in the use (`OPARG &_v_l152`).
   - Before: GoptSingleUseCopyProp refused every operand with an attribute.
   - Off: 13,597 / 9,796.
2. **The whole rebuilt statement's converts get line 0 [M]** (`OPT_CONV0=tuas`, letter `s`).
   - Change: after a substitution, GoptSingleUseCopyProp rebuilds the statement that received it, from its root
     down. Every `OPCONVERT` in it gets line 0; the other opcodes keep their lines.
   - Example: in 005b4340 line 255, `_t1036 = (float)(s135 + _t1035)`. Once `_t1035`'s load is substituted, both
     converts are on line 0 and the add stays on 255.
   - Off (`tua`): 13,793 / 9,820. Whole B is unchanged because OptFuncExpr gives the lines back.
3. **G1 works in GoptCanonicalize's form [C: §14.6]** (`OPT_G1_CANON`). Three changes:
   - Every memory read is an `OPLOAD` before reverse copy propagation and single-use substitution.
   - A variable that copies an `OPLOAD` temp is substituted under the same conditions a load had (same block, no
     store or call between, not into the argument of a call that returns a value).
   - The output is folded back the way `fold_loads` folds the real dump.

   Then:
   - **A substituted load is rebuilt just before its use [M]** (`OPT_G1_MOVE_ARG=all`). The use must have no
     memory operand and no other operand coming from a load. The load then folds into the use.
     - Matches: `OPARG [m]`, `OPADD [m], 40`, `s16 = [m]`.
     - Does not move: in `OPSUB t1355, t1354` (two loads) and `[m2] <- t379` (a store), the load stays on its own
       line (005b4340 line 523, 0064b6b0 line 231).
   - **A float load substituted into a rounding paren makes the paren read the memory [M]**:
     `OPPAREN t <- [m]`.

   Results:
   - Canonical form off: 13,813 / 9,783.
   - Moving loads off: 13,840 / 9,697.
   - Moving loads into arguments only: 13,946 / 9,800.
4. **A call result used as an address is not substituted [M]** (`OPT_CALLRES=argbase`).
   - Change: in `p = f(); ... p->x`, `p` stays: c2 does not substitute a call result into an address. Neither
     does it substitute one into another call's argument. Into a copy or a compare it does.
   - Counts in the fitted dumps, for single-def single-use variables holding a call result:

     | the use | kept | substituted |
     |---|---|---|
     | is a memory base or computes one | 45 | 0 |
     | is an `OPARG` | 22 | 0 |
     | is an `OPASSIGN` to a variable | 10 | 100 |
     | is an `OPCMP` | 3 | 52 |

   - `arg`: 13,847 / 9,713.
5. **A constant reaches its single `OPRET` use [M]** (`OPT_SDSU_CONST=OPRET`). `t = 0; return t` becomes
   `return 0`. Off: 13,918 / 9,820. Whole B is unchanged because G2 does it anyway.
6. **The rebuilt tree folds shifts into multiplies [M]** (`OPT_SDSU_MULFOLD`).
   - Example: 00587270 has `_t157 = x << 2; _t1226 = _t157 + x; _t158 = _t1226 << 2`. GoptSingleUseCopyProp#2
     shows `OPMUL 0 | t489 <- x 20`, with the sum's adds on line 0.
   - The rules:
     - `y << K` becomes `y * 2^K` when y is itself a rebuilt sum or product;
     - `x*a + x` becomes `x*(a+1)`;
     - `(x*a)*b` becomes `x*(a*b)`;
     - the result is on line 0.
   - Rare: 8 line-0 `OPMUL`s in the fitted HshBuildTable dumps. Off: 13,962 / 9,820.

B1 went from 13,083 to **13,971 of 16,053** fitted and from 7,381 to **7,946 of 9,308** unseen.

What is left in B1 (fitted, 2,082 instructions):
- **Copies kept or removed differently**, about 650 `OPASSIGN` each way.
- **Converts that differ beyond the line**: 400 missing, 227 extra.
- **Line-only differences**: without the line B1 scores 14,122 of 16,053, so 151 instructions differ only in
  their line (325 before the line-0 rule).
- **00b29820** has a whole statement deleted that c2 keeps (line 404).

**The never-defined locals that sweep 1 turns into constants [C, M].**
- **`s14` is a byte view of a local [M].** In 00587270, `s14:2001` is read 18 times and never written in the IL.
  The source line is `if ((unsigned char)(a8) != (unsigned char)(t1008))`: `s13` is the low byte of parameter
  `a8`, and `s14` the low byte of local `t1008`. That local is `_t1008 = 0` at line 173. So `s14` is an
  overlapping symbol: no tuple writes it, and its value is the value of `_t1008`.
- **How the value gets there [C].** GoptCopyPropagation's value lookup, GoptFindCopyValue (10b526e0), does this.
  It calls ItfPartialInterf (10b71f80) to relate a symbol to a partly overlapping one. For a constant value, the code
  at 10b52dfa takes the difference of the two symbols' offsets (`sym+0x24`). If it is not zero, it shifts the
  64-bit constant at `tuple+0x18` right by 8 times that difference. The shift is signed (`__allshr`) when the
  symbol's type class (`sym+0x10 & 0xf000`) is 0x1000, and unsigned (`__aullshr`) otherwise. If the offsets are
  equal, the constant is used as it is. So `s14` (offset 0 of `_t1008 = 0`) reads `0`.
- **Not modelled.** The dumps do not say which symbol overlaps which, so `optsim` has nothing to go on.
  `c2trace.py` would need to print the symbol's parent and offset.

**Blind discipline:** every rule above was found on fitted functions. Unseen was scored once, at the end.

### 14.9 Round 7: G1's copies (per-definition SDSU, EH rule 4a, byte-view parents), G2's flag threading

Every rule below was found on fitted functions only. Each was measured with the rule switched off: fitted B1, B2
and whole B (all on: 14,399 / 13,071 / 10,138).

1. **GoptSingleUseCopyProp works on definitions, not names [M]** (`OPT_SDSU_WEB`).
   - A variable defined more than once is substituted at a definition when all of these hold: the definition's
     value has exactly one use, the use is in the same block before the next definition, and the variable is dead
     at the end of the block.
   - Example: 00670370 has `_t1036 = s134; cmp _t1036, 0` twice. Both compares read `s134` at HshBuildTable.
   - Off: B1 14,273, whole B 10,060.
2. **EH rule 4a, now in the model [C: §3 rule 4a; M]** (`OPT_SDSU_EH`).
   - In a function with C++ EH states (`OPNEWSTATE` / `OPPUSHSTATE`), a definition is left alone when it lies
     inside a region (a state of 0 or more on some path) or when a region can be entered after it.
   - Copies of a variable, an address or a constant are still substituted, as §3 says. Without that exception the
     rule over-blocked: 21 wrong in each of 007a3260 and 00a445a0.
   - Off: B1 14,276, whole B 10,020.
3. **Variables read through a narrower overlapping symbol are not dead [M, a guess until the symbol table]**
   (`OPT_VIEW_KEEP`).
   - 008c44d0 has `t1015 = (int)*(unsigned char*)p` and later `(unsigned char)t1015`. The IL reads the second as
     a never-written `s178:2001`, so `_t1015` looks dead. c2 keeps it: 37 of 39 such definitions with a
     narrow-integer convert as their source.
   - Without parent/offset in the dump, the model keeps a variable when four things hold: it is never read by name,
     one of its definitions is a narrow integer converted up, and the function reads a never-written narrow symbol.
   - Off: B1 14,220, whole B 10,039.
   - The same overlap explains 008c44d0 line 246: c2 narrows `_t1028 = _t1039 - [m]` to a 16-bit subtraction
     of the views (`t774:2002 <- s620:2002 t891:2002`). That is not modelled.
4. **Sweep 1 threads a branch on a flag variable [M]** (`OPT_HASH_THREAD`, G2).
   - The join block `cmp f, K; branch` is threaded through each predecessor where `f` is a known constant on every
     path, found through the predecessors' predecessors.
   - That predecessor goes straight to the decided successor, with a `jmp` on the compare's line if it fell
     through. When every predecessor is threaded, the compare and branch go and `f` is dead.
   - Example: 005ed750 `_il2c_f1`, HshBuildTable → GoptRemoveAssumes.
   - Off: B2 13,044, whole B 10,115.

**Scores (fitted / unseen):**

| sub-stage | fitted (of) | unseen (of) |
|---|---|---|
| B1 | **14,399** (16,053) | **8,166** (9,308) |
| B2 | 13,071 (14,422) | 7,857 (8,539) |
| B3 / B4 / B5 | 13,419 / 13,644 / 12,394 | 7,845 / 7,973 / 7,188 |
| B12 from PreLower | 11,611 | 6,860 |
| C3 / C4 | 11,292 / 10,989 | 6,401 / 6,153 |
| D2 / D23 | 11,355 / 12,735 | 6,677 / 7,545 |
| whole B (C5) | **10,138** (13,167) | **5,678** (7,806) |

- B1 was 13,971 / 7,946 in round 6.
- For whole B, fate is 16,738 of 18,211 and 9,960 of 11,020; without the line it scores 10,491 and 6,142.

Chaining loss at Codegen:
- G1's mistakes now cost 1,217 fitted and 999 unseen (round 6: 1,513 / 1,173).
- G2's cost 807 fitted (round 6: 829) and 337 unseen (no change).
- G3 and G4 are unchanged (§14.8).

What is left:
- **B1 (fitted):** 392 `OPASSIGN` missing and 325 extra; 331 `OPCONVERT` missing and 203 extra.
- **Float single-use variables:** these mostly agree now (§14.8 table). The rest are kept by c2 in scattered
  functions, partly overlap views.
- **G2's chained extra compares:** they spread over many shapes. The largest are compares of a variable with a
  constant (67) and of memory with a constant or a never-written symbol (48).
- **The symbol table should settle the overlap cases.** Once the parent/offset dumps exist (`work/c2model/sym40`,
  `symh40`), the `OPT_VIEW_KEEP` guess and GoptFindCopyValue's shifted constant (§14.8) can be read from them.
  The dumps did not exist yet this round.

### 14.10 Round 8: the symbol table (`sym40`, `symh40`)

The dumps in `work/c2model/sym40` and `symh40` carry c2trace's `--symtab` lines (tracer.md, commit e97e6b3). The
instructions are the same as before. `optsim` reads the `S` lines into a per-function table. Without them (the
old directories) every round-8 rule is off and scores are unchanged (whole B 10,138 / 5,678).

Every rule below was found on fitted functions only. Each was measured with the rule switched off: fitted B1, B2
and whole B (all on: 15,038 / 13,166 / 10,623).

1. **Reading a view reads its base [symtab]** (`OPT_VIEW_SYM`, `OPT_VIEW_FACTS`).
   - `S s14 … base=_t1008 boff=0 size=1` says `s14` is the low byte of `_t1008`.
   - Liveness, dead-store removal and the use lists now count a read of `s14` as a read of `_t1008`.
   - This replaces round 7's `OPT_VIEW_KEEP` guess. Off: B1 14,347, whole B 10,197.
2. **GoptFindCopyValue's constant through an overlapping symbol [C §14.8, symtab]** (`OPT_VIEW_CONST`, sweep 1).
   - A read of a view `s` that nothing writes becomes a constant when its base `v` holds a constant `c` on every
     path. The value is `c >> 8*boff` cut to the view's size, and signed for a signed view type. Loop back edges
     are ignored when collecting the predecessors' values.
   - Fixes 00587270's `s14` → `0`.
   - Off: B2 13,122, whole B 10,581.
3. **Single-use substitution through a view, and the narrowing [M, symtab]** (`OPT_SDSU_VIEW=narrow`).
   - The pattern: `v = t` where `v` is read exactly once, through a view at offset 0.
   - c2 substitutes it: the use reads the same view of `t`, a temp view with no defining tuple (scored `T?`), and
     `v` goes.
   - Example: 0074b760 has `_t1025 = call(); cmp s29, 0`. At HshBuildTable it reads `cmp t588:2001, 0`, where
     `t588` is the byte view of the call's result `t87`.
   - When `t` is a full-width add, sub, and, or or xor, the operation itself is narrowed to the view's type.
     008c44d0: `OPSUB t774:2002 <- s620:2002 t891:2002`, with each operand a 16-bit view.
   - The model narrows the destination and the constants. For variable operands it uses unnamed temp views,
     because c2 creates new `s` symbols there (17 in the fitted set) whose names can't be predicted.
   - Off: B1 14,915, whole B 10,509. Without the narrowing (`view`): 15,035 / 10,620.
4. **`w14` (single defining tuple) cannot decide SDSU eligibility [symtab].** It is set only for temps (kind 3) in
   every dump. For locals (kind 4) it is 0 at every pass, GoptSingleUseCopyProp's included, so it says nothing
   about which locals have one definition. Eligibility still comes from the IL.
5. **Tried and left off: unnamed locals as variables** (`OPT_SYM_LOCALS`).
   - `s<n>` with kind 4 can be treated as a variable (not a load) when its `f` byte has 0x8 (`reg`), as the
     `_t` variables do. A frame-struct field such as `s250` (`f=2.2.0`, base `_fr0`) stays memory.
   - In G1 only: whole B 10,614, against 10,623 off.
   - In G1 and G2 (`all`): whole B 10,667, but B2 falls to 13,100. The gain is mistakes cancelling, so it stays
     off.

**Scores on the symbol dumps (fitted sym40 / unseen symh40; null in brackets):**

| sub-stage | fitted | unseen |
|---|---|---|
| B1 | **15,038** of 16,053 (10,672) | **8,382** of 9,308 (5,551) |
| B2 | 13,166 of 14,422 (10,437) | 7,885 of 8,539 (5,980) |
| B3 / B4 / B5 | 13,419 / 13,644 / 12,394 | 7,845 / 7,973 / 7,188 |
| B12 / C3 / C4 | 12,267 / 11,824 / 11,512 | 7,068 / 6,539 / 6,287 |
| D2 / D23 / D34 / D3 / D4 | 11,447 / 12,829 / 13,137 / 12,162 / 12,428 | 6,700 / 7,574 / 7,607 / 7,014 / 7,203 |
| whole B (C5) | **10,623** of 13,167 | **5,796** of 7,806 |

- Round 7 on the old directories: B1 14,399 / 8,166, B2 13,071 / 7,857, whole B 10,138 / 5,678.
- For whole B, fate is 16,934 of 18,211 and 9,979 of 11,020; without the line it scores 11,069 and 6,338.
- Interval A is unchanged (17,678).

Chaining loss at Codegen:

| stage | fitted (round 7 → now) | unseen (round 7 → now) |
|---|---|---|
| G1 | 1,217 → 824 | 999 → 904 |
| G2 | 807 → 715 | 337 → 314 |
| G3 | 266 | 189 |

Left in B1 (fitted, 1,015 instructions):
- `OPASSIGN`: 376 extra and 308 missing. The model now mostly keeps copies that c2 removes. One reason is a copy
  of a frame-struct field (`_t1073 = s250`, 005b4340), which c2's second GoptSingleUseCopyProp substitutes across
  calls.
- `OPCONVERT`: 206 extra and 159 missing (was 331 missing).

### 14.11 Round 9: frame-struct fields, SDSU's OptExpr, OptFuncExpr (B3) and AddrModes (B5)

Scored on the symbol dumps as in 14.10 (fitted `sym40`, unseen `symh40`). The unseen set was run only for the
tables, with one exception, disclosed in item 11.

**Correction to 14.10.** `_t1073 = s250` (005b4340, line 307) is not substituted across calls. No call lies
between the copy and its use on line 312. The substitution is made by the first GoptSingleUseCopyProp, not the
second: `s324 <- s250` is already in the dump at the second one's entry. The model refused it because it treated
every `s<n>` as a load, and the writes to the sibling fields `s252` and `s320` in between counted as stores.

1. **Frame-struct fields interfere by offset [C].**
   - GoptSingleUseCopyPropLegal tests whether a value can move with ItfMovableInRange (10b72320). That function
     walks the tuples between the definition and the use and tests each operand with ItfPartialInterf (10b71f80).
   - Two symbol leaves interfere only when they have the same equivalence base (+8) and their
     [+0x24, +0x24 + size) ranges overlap (10b71fc1).
   - A leaf and an alias set interfere when the base's key is a member of the set (SbvTestBit).
   - In the model, an unnamed local (`S` line kind 4 or 5) whose symbol and base are not address-taken is
     killed only by a write to an overlapping symbol, or to its base (`frame_field`, `field_kills_between`).
   - A call or an indirect store also kills it when its `+5` flag byte lacks 0x8, the case of the `_frN`
     fields with `f=2`. That an alias set holds exactly those fields is [I]: the dumps do not print alias-set
     members.
   - The "a call that returns a value keeps a load out of its argument" rule [M] no longer applies to such a
     field. 00d05d90 substitutes `s14`, a view of parameter `_a4`, into an OPARG of a call that returns a value.
   - B1 gains 26 (`OPT_SDSU_FIELD`). The alias-set kill measures 0 (`OPT_SDSU_FIELD_PAS`).
2. **An intrinsic kills loads only through its alias-set operands [C].** The intrinsics that touch memory
   (`intrin=845`) carry `pasN` operands. `sqrt` and `fabs` (17, 93, ...) carry none. 005b4340 moves `s351`
   across `intrin=17`. B1 gains 5 (`OPT_INTRIN_PAS`).
3. **Fields as SDSU variables: tried and left off [C, M].**
   - A field whose value is read once could be substituted like a `_t` variable (`OPT_SDSU_FIELD_VAR`). The
     model lets a pending definition through only within one block, and only when no alias-set tuple or
     overlapping write comes before the use.
   - GoptSingleUseCpropAliasRefIndex (10b4dcd0) marks the pending definitions of an alias set's members as
     blocked (0x0b at +0x1d). It does this only for symbols with flag 0x8 at +0x36, a byte the `S` lines do not
     print.
   - Without that flag, B1 falls from 15,155 to 15,112, so this stays off.
4. **SDSU hands the rebuilt tree to OptExpr [C].**
   - After a substitution, GoptSingleUseCopyProp calls GoptSingleUseCopyPropOptimizeExprOk (10b4e0b0) and then
     OptExpr (10baf750, called at 10b4f3a9 and 10b4f52f) on the use's statement tree. OptExpr is the
     expression optimizer that OptFuncExpr runs.
   - The model gives the rebuilt tree OptFuncExpr's operand order (`a_commute`, limited to the tree:
     `sdsu_optexpr`). It also gives it the compare narrowing (`a_narrow`).
   - B1 gains 56 (`OPT_SDSU_OPTEXPR`, 15,099 off) and 17 (`_NARROW`).
   - The round-6 `x*20` fold (`mul_fold`, [M]) is the same OptExpr call.
5. **No float paren under a float-to-int convert [M].**
   - When the use is an OPCONVERT to an integer, a substituted float value goes in without OPPAREN. Among the
     misses, the real dumps show `conv(conv(paren(...):5008):5004):1004` 12 times and never `conv(paren(...)):1004`.
   - The convert to float already rounds. The paren gate in the code (10b4f0e2) tests only OPARG and the
     assignment destination, so the paren probably goes again in OptExpr [I].
   - B1 gains 31 (`OPT_SDSU_PAREN_INTCONV`).
6. **OptFuncExpr writes `x + -c` as `x - c` [M].** All 109 fitted `OPADD x, -c` at GoptTermFunc are `OPSUB x,
   c` at ItfFuncInterf2, and none is left. G2's value form is the add. B3 gains 274 (`OPT_NEG_SUB`).
7. **OptFuncExpr folds a tree temp's load into its reader [M].**
   - `t = [m]` read once, later in the same block, with no call, intrinsic, alias-set tuple or store in
     between, becomes the reader's memory operand.
   - The reader is a store, OPADD, OPSUB or OPCMP: 41 of 55 such fitted loads go (loads read only as an address base not counted). Example: `[d] <- t` becomes
     `[d] <- [s]` in 00b783b0.
   - B3 gains 31 (`OPT_TREE_LOADS`).
8. **The rebuilt operand list is in canonical order [M].** A G2 store `[d] <- [s] d s` comes out `[d] <- [s]
   s d`: sources' memory bases first, then destinations'. B3 gains 52 (`OPT_CANON_ADDR`).
9. **A line-0 tree root takes its operand tree's line [M].**
   - A rebuilt convert that is read twice, such as a CSE value, roots its own statement. It gets the first line
     found in its operand tree, for example 380 for `t3697 = conv(paren(mul))` in 00b119f0.
   - B3 gains 36 (`OPT_ROOT0_LINE`).
   - B3 in total: 13,419 → 13,811 fitted (null 11,675), 7,845 → 8,092 unseen.
10. **AddrModes as isel.md A0/A1 reads it [C].**
    - BuildAddr treats every symbol that is not an expression temp as a variable leaf, whatever its kind:
      parameters, address-taken locals, `s<n>` views, globals (`OPT_AM_ANYBASE`, +247).
    - It follows expression temps through plain assignments (`through_copies`, `OPT_AM_COPIES`, +52).
    - It takes 4-byte unsigned adds too (`OPT_AM_TYPES=1004,2004`, +106 when added).
    - Shape rules (isel.md A1):
      - `v = v + d` with a variable destination is a real `add` (`OPT_AM_VARDST`, +105). A negative constant
        comes out as `sub v, c` [M: 23 of 23].
      - `B + I` of two variables is `lea [B+I*1]`, or folded into the reading memory operand
        (`OPT_AM_TWOVAR`, +79).
      - `I*s` alone of a variable is `lea [I*s]` (`OPT_AM_SCALE`, +6).
      - Temp plus constant whose result is read more than once is an `lea`, not an `add` (`OPT_AM_MULTI_LEA`,
        +22, [M]).
    - B5 in total: 12,394 → 12,890 fitted (null 9,627), 7,188 → 7,488 unseen.
11. **FgDoEarlyLateFlowOptsOnce's threading: left off (`OPT_G5_FLOW=0`).**
    - The model runs `a_flow` after AddrModes and also threads a switch's default through a `goto`, as in
      00587270 line 191.
    - Fitted: it removes the 35 extra gotos, but B5 and C5 do not move (12,890 and 10,810).
    - Disclosed: the default was set to off after the unseen tables were seen. With the switch on, unseen whole B
      is 5,683; off, 5,865. Fitted alone shows no gain, so off is the default the fitted data supports as well.
      The unseen loss points to a fault in chained use, probably block labels that are stale after G2, and has
      not been examined.

**Scores (fitted sym40 / unseen symh40; round 8 in brackets):**

| sub-stage | fitted | unseen |
|---|---|---|
| B1 | **15,155** (15,038) | **8,437** (8,382) |
| B2 | 13,166 (13,166) | 7,885 (7,885) |
| B3 | **13,811** (13,419) | **8,092** (7,845) |
| B4 | 13,644 (13,644) | 7,973 (7,973) |
| B5 | **12,890** (12,394) | **7,488** (7,188) |
| B12 / C3 / C4 | 12,380 / 11,902 / 11,592 | 7,122 / 6,594 / 6,341 |
| D2 / D23 / D34 / D3 / D4 | 11,708 / 12,863 / 13,440 / 12,572 / 12,759 | 6,854 / 7,619 / 7,802 / 7,256 / 7,389 |
| whole B (C5) | **10,810** of 13,167 (10,623) | **5,865** of 7,806 (5,796) |

- Whole-B fate: 17,040 of 18,211 and 10,090 of 11,020.
- Without the line: 11,281 and 6,421.
- Old directories: 10,287 / 5,740.
- Interval A is unchanged (17,678 / 10,706).
- The nulls are unchanged: B3 11,675 / 6,745, B4 13,494 / 7,819, B5 9,627 / 5,662, whole B 4,965 / 2,374.

Chaining loss at Codegen, fitted / unseen:
- G1: 898 / 989 (824 / 904).
- G2: 864 / 402 (715 / 314).
- G3: 187 / 133 (266 / 189).

The isolated gains in B3 and B5 reach the chain only in part, so G1's and G2's losses grow: D2 rises by 261,
while whole B rises by 187.

Fitted ablations on whole B (C5, 10,810):

| switch off | whole B |
|---|---|
| AM_ANYBASE | 10,758 |
| AM_TWOVAR | 10,750 |
| SDSU_FIELD | 10,787 |
| SDSU_PAREN_INTCONV | 10,788 |
| AM_MULTI_LEA | 10,792 |
| SDSU_OPTEXPR | 10,798 |
| TREE_LOADS | 10,804 |
| INTRIN_PAS, AM_SCALE | 10,808 / 10,809 |
| the others | 10,810 |

NEG_SUB, CANON_ADDR and ROOT0_LINE change nothing in the chain. The model's own G2 neither makes `x + -c` nor
reorders store operands.

Left (fitted):
- B1:
  - 343 extra and 296 missing `OPASSIGN`.
  - 204 extra and 157 missing `OPCONVERT`. About 30 of the converts are float trees whose substitution happens
    in c2 and not in the model.
  - The field-as-variable case (item 3) needs the +0x36 flag.
- B5: 48 `OPASSIGN` operand mismatches, `mov` forms (25), switch range checks built from an `lea` (8).

### 14.12 Round 10: where G2's chained loss comes from, G2's copies, B1 float trees, the `b36=` flag

The `sym40` and `symh40` dumps were re-traced with `b36=` (SYM +0x36) and `raw=` (commit 4c6226c). The
instruction lines are unchanged. Every table below was rerun on the re-traced files. The unseen set was run
only for the tables.

1. **G2 does not amplify G1's differences [M].**
   - Comparison: B12 (the model's G1 fed into the model's G2, scored at GoptTermFunc) against B2 (the real
     G1 dump fed into the model's G2).
   - Per miss category, B12's excess over B2 is about B1's own misses carried through. For example, extra
     OPCONVERT is +187 against 182 in B1, and extra OPASSIGN +215 against 317. In total it is 786, below B1's
     898.
   - The G2 chained loss (D3 − D2, 864 after round 9) is likewise G2's own isolated misses carried through G3
     to G5: D2 − D3 per category is about B2's isolated misses per category.
   - The loss grew in round 9 because AddrModes' "any non-temp leaf is a variable" (`AM_ANYBASE`) gains 229 on
     real G2 output and 159 on the model's. So the cause is fixed in G2 itself (items 2 and 3).
2. **G2 forwards copies of unnamed locals, and a symbol write kills only the copies it overlaps [C, M].**
   - Real dumps read the source of `_t1128 = s157` (a frame field) or `_t1130 = _v_l252` (address-taken)
     where the model kept the copy.
   - `copy_source` now forwards an unnamed local (`S` kind 4/5) as a memory-like value (`OPT_CP_FIELD`, +178).
   - In `copy_prop`, a write to a named symbol kills an available memory-like copy only when the two overlap
     (`sym_overlap`: same symbol, base, or overlapping range in the same base; ItfPartialInterf 10b71fc1 [C]).
     `OPT_CP_FIELD_OVERLAP` gives +83 for fields and `OPT_CP_SYM_OVERLAP` +9 for all symbols.
   - Calls and indirect stores still kill. An intrinsic kills only through its `pasN` operands, as in 14.11
     (+6).
3. **G2 writes `x - c` as `x + -c` [M].** The 104 fitted `OPSUB x, c` (4-byte signed) at HshBuildTable are
   all OPADD at GoptTermFunc. OptFuncExpr turns them back (14.11 item 6), so the chain is unchanged.
   `OPT_SUB_ADD`: B2 +208.
   - B2 in total: 13,166 → 13,650 fitted, 7,885 → 8,126 unseen.
   - G2 chained loss: 864 → 612 fitted.
4. **B1 float trees.**
   - A float constant `v = c`, read once by `t = conv(v)` with t read once, is substituted and the convert
     folded: t's reader reads `fconst:5008` (`OPT_SDSU_FCONST`, +10, [M]: 005b4340 line 498).
   - A read through a pointer is no longer stopped by a write to a symbol that is not address-taken, not a
     view of one, and not a global (`OPT_LOAD_SYMW`, +8). Such a symbol is in no alias set [C].
   - The remaining convert misses are mostly floats substituted across statement boundaries, with no single
     shape covering more than about 10.
   - B1: 15,155 → 15,173.
5. **`b36=` (SYM +0x36) [M from the dumps, C for the tests].**
   - The 0x8 bit is set by GlobalOptimize's set-up on most named locals and parameters, and on 38 of 59
     frame fields. It is clear for nearly everything at the first GoptSingleUseCopyProp's entry.
   - At the second GoptSingleUseCopyProp's entry it is set again on most named locals (1,574 `_t`, 101
     `_v_l`), but on 4 of about 230 `s<n>`, and on 11 of 65 parameters.
   - GoptSingleUseCpropAliasRefIndex (10b4dd19) blocks pending definitions only of symbols with the bit.
     `field_aliased` now reads it when present (`OPT_B36`); B1 is unchanged.
   - With the bit as the alias test, fields as SDSU variables (`OPT_SDSU_FIELD_VAR=1`) score 15,101 against
     15,155. Since the first SDSU leaves the bit clear on fields and they never gain it, fields are most
     likely not SDSU variables at all [I]. The rule stays off.
   - Excluding parameters (`OPT_SDSU_NOPARAM`) costs 6 and stays off.
6. **`OPT_G5_FLOW`'s stale-labels hypothesis is not supported (fitted only).**
   - Before `g5_flow` in fitted C5, no live tuple is missing from the blocks, and no jump, switch default or
     case targets a label the blocks lack.
   - The fitted removals are all right, measured by line and opcode against `dop2_Codegen`: 44 gotos, 35
     assignments, 20 args, and so on, with 0 found in the real output.
   - The score does not move because removing extras adds no matches.
   - The unseen loss has another cause, not found without looking at unseen. It stays off.

**Scores (fitted sym40 / unseen symh40; round 9 in brackets):**

| sub-stage | fitted | unseen |
|---|---|---|
| B1 | **15,173** (15,155) | **8,439** (8,437) |
| B2 | **13,650** (13,166) | **8,126** (7,885) |
| B3 / B4 / B5 | 13,811 / 13,644 / 12,890 | 8,092 / 7,973 / 7,488 |
| B12 / C3 / C4 | 12,850 / 12,164 / 11,856 | 7,302 / 6,634 / 6,380 |
| D2 / D23 / D34 / D3 / D4 | 11,960 / 13,136 / 13,440 / 12,572 / 12,759 | 6,949 / 7,719 / 7,802 / 7,256 / 7,389 |
| whole B (C5) | **11,056** of 13,167 (10,810) | **5,901** of 7,806 (5,865) |

- Whole-B fate: 17,085 of 18,211 and 10,113 of 11,020.
- Without the line: 11,534 and 6,470.
- Old directories (no symbols, rules gated off): 10,287 / 5,740, unchanged.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged.

Chaining loss at Codegen, fitted / unseen (round 9 in brackets):
- G1: 904 / 1,048 (898 / 989).
- G2: 612 / 307 (864 / 402).
- G3: 187 / 133.

Fitted whole-B ablations (11,056):

| switch off | whole B |
|---|---|
| CP_FIELD | 10,827 |
| CP_FIELD_OVERLAP | 10,968 |
| CP_SYM_OVERLAP | 11,041 |
| SUB_ADD, SDSU_FCONST | 11,056 |
| LOAD_SYMW | 11,058 (+8 in B1, −2 in the chain; kept, code-based) |

### 14.13 Round 11: B1's misses by the deciding routine; SDSU's convert, views and rebuilt trees

**Attribution method [M].** For each source line where the model's B1 output differs from HshBuildTable
(fitted), the misses were charged to the real passes that changed that line, using the sub-pass dumps:
- canonicalize (PreLower → GlobalOptimize);
- GoptReverseCopyProp;
- the two GoptSingleUseCopyProp calls (SDSU#1, SDSU#2).

They were also split by whether the model changed the line. The scratch script is `lineattr.py`.

Fitted B1 misses (missing plus extra), by deciding pass:

| real pass / model | round 10 | round 11 |
|---|---|---|
| SDSU#1 changed it, model changed it differently | 882 | 708 |
| SDSU#1 changed it, model left it | 310 | 166 |
| no pass changed it, model changed it | 299 | 303 |
| ReverseCopyProp changed it, model differently | 124 | 111 |
| ReverseCopyProp + SDSU#1 | 56 | 86 |
| canonicalize + ReverseCopyProp | 63 | 65 |
| ReverseCopyProp changed it, model left it | 43 | 28 |
| SDSU#2 alone (either way) | 27 | 27 |
| other combinations | 89 | 79 |
| total | 1,893 | 1,573 |

- SDSU#1 decides about two-thirds of B1's misses. SDSU#2 decides almost none.
- Whether a definition is substituted is mostly right. Of about 1,500 single-use `_t = tree` definitions,
  about 80 differ by tuple fate (same op and destination).
- The SDSU#1 misses come from the form of the rebuilt tree: types, lines, reassociation, view reads.
- The model's own over-changes ("no pass changed it", 303) are a long tail. Most are B1-only extras such as
  call-result parens and convert shapes. No group is larger than about 25.

**Read from the code: GoptSingleUseCopyProp's substitution (14.00 10b4e110, decompile lines 680-930) [C].**
After GoptSingleUseCopyPropLegal accepts it:
1. `SduMoveTreeBefore(use, def)` moves the definition's tree to just before the use.
2. The value is copied (`TupCopy`). The use's operand is found (`TupFindSrcSym`). Then up to three wrappers
   are built, each a new temp (`SymAlloc`, kind 3) made by `TupMakeUnary`:
   - When the operand's type (+0xa) differs from the value's type: **OPCONVERT (0x291)** to the operand's
     type.
   - When the operand's +0x14 byte has 0x20 and the value is not a leaf: **OPASSIGN (0x28d)**. This is the
     `T(OPASSIGN ...)` shape in the dumps.
   - The float paren (0x294), as in 14.11.
3. `TupReplaceSrc` puts the result in the use, and the definition is freed.
4. OptExpr then runs on the use's tree (14.11).

Measured rules this round, all fitted:

1. **A tree read with the other signedness is retyped (`OPT_SDSU_RETYPE`) [C for the convert, M for the
   fold].**
   - Case: `v:1004 = t`, read as `v:2004` (an OPARG, or an assignment of the other type).
   - SDSU builds a 1004 → 2004 OPCONVERT, and OptExpr folds it by retyping the tree.
   - Add, sub, mul and the logical ops take the type for their result and their operands (variables,
     constants, loads). A question takes it for its two values.
   - Under any other operation (OPSHR, loads, calls) only the reading operand changes. Example: 00670370 line
     152, `T(OPSHR ..):2004` over a 1004 shift.
   - In SDSU#1: 32 OPADD, 11 OPSUB and 3 OPMUL change 1004 → 2004.
   - B1 +78.
2. **SDSU through a view, per definition (`OPT_SDSU_VIEW_WEB`) [M].**
   - `_t1030 = call()` read only as `s24` (its low byte, `base=_t1030 boff=0`) before the next definition:
     the use reads a byte view of the call's temp. The real dump names it `t849`, with `base=t325`.
   - The 14.9 rule required a single definition. c2 works per definition here as elsewhere (00670370 lines
     78/96/103, 00587270 lines 273/303).
   - Single-definition `_t = tree` with one view read were already handled: 60 of 62 go in the dumps.
   - The per-definition form is new: B1 +12, whole B +66.
   - A constant read through a view becomes the view's bytes of it (`OPT_SDSU_VIEW_CONST`: 0074b760
     `_t1019 = 0` read as `s21:2002` → `0:2002`): 9 of 9. B1 +15, whole B 0.
3. **A float constant into an assignment (`OPT_SDSU_FCONST_ASSIGN`) [M].**
   - `_t = fconst` read once by an OPASSIGN in the same block (a store or a variable): the assignment takes
     the constant and its `s0=` value.
   - 8 of 9. The one kept is in another block.
   - B1 +12, whole B 0 (G2's copy propagation does it later anyway).
4. **The rebuilt tree's reassociation [M].**
   - `(a + b) + c` with a and b not constants and c a constant, in a tree SDSU#1 rebuilt: the outer add has
     line 0, and the inner sum takes the statement's line. 26 of 26 such adds changed by SDSU#1 have line 0;
     the 13 unchanged keep theirs (`OPT_SDSU_REASSOC0`).
   - `mul_fold` now starts at the statement's top, descends through memory operands, and adds two rules
     (`OPT_SDSU_DISTRIB`):
     - `(x + c1) * c2` → `x*c2 + c1*c2`;
     - `(x + c) + b` → `(x + b) + c`, with the outer add at line 0.
   - Example: 00587270 line 529, `((x<<2 + x) + 322) * 4 + base` → `(x*20 + base) + 1288`.
   - B1 +14 and +4. Whole B −2 for REASSOC0: line 0 is OptFuncExpr's to undo, and the moved inner line costs
     2. It is kept for B1.
5. **Tried, off: moving a substituted load before a use that reads another load (`OPT_G1_MOVE_ANY`)
   [C for SduMoveTreeBefore, M].**
   - Example: 006ed440 line 35. The scorer folds the load next to the compare, and real moved line 34's load
     there, keeping line 34.
   - Moving only the load, with or without relabelling, loses 38 to 155 in B1. The tree probably moves as a
     whole, and the scoring's fold choice depends on it. Not pursued.

B5 and B3 residues were not worked on this round.

**Scores (fitted sym40 / unseen symh40; round 10 in brackets):**

| sub-stage | fitted | unseen |
|---|---|---|
| B1 | **15,302** of 16,053 (15,173) | **8,556** of 9,308 (8,439) |
| B2 / B3 / B4 / B5 | 13,650 / 13,811 / 13,644 / 12,890 (same) | 8,126 / 8,092 / 7,973 / 7,488 (same) |
| B12 / C3 / C4 | 12,940 / 12,250 / 11,938 (12,850 / 12,164 / 11,856) | 7,397 / 6,658 / 6,407 (7,302 / 6,634 / 6,380) |
| D2 / D23 / D34 / D3 / D4 | 11,960 / 13,136 / 13,440 / 12,572 / 12,759 (same) | 6,949 / 7,719 / 7,802 / 7,256 / 7,389 (same) |
| whole B (C5) | **11,135** of 13,167 (11,056) | **5,925** of 7,806 (5,901) |

- Whole-B fate: 17,120 of 18,211 and 10,124 of 11,020.
- Without the line: 11,615 and 6,546.
- Old directories: 10,298 / 5,779.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged: B1 10,672 / 5,551, C5 4,965 / 2,374.

Chaining loss at Codegen, fitted / unseen (round 10 in brackets):
- G1: 825 / 1,024 (904 / 1,048).
- G2: 612 / 307.
- G3: 187 / 133.

Fitted ablations (switch off; B1 15,302 / whole B 11,135):

| switch off | B1 | whole B |
|---|---|---|
| SDSU_RETYPE | 15,224 | 11,120 |
| SDSU_VIEW_WEB | 15,290 | 11,069 |
| SDSU_VIEW_CONST | 15,287 | 11,135 |
| SDSU_FCONST_ASSIGN | 15,290 | 11,135 |
| SDSU_REASSOC0 | 15,288 | 11,137 |
| SDSU_DISTRIB | 15,298 | 11,135 |

No rule came from the unseen set. It was run only for the tables.

### 14.14 Round 12: a second fitted set (`sym40b`), which rules hold, fitting on both

`work/c2model/sym40b` holds 40 more Spore functions, traced with the same `symrun.sh`, and its `optsub/` pass set.
The model is now fitted on `sym40` + `sym40b` together. `symh40` stays blind.

**sym40b scored before any change (a second unseen measurement) [M].**
- The run used the round-11 model (91af848) with one parser fix. sym40b has an index without a scale,
  `[_g_0149c008+_t1014:1004+0]`, which made `mem_parts` raise in B5, C5 and whole B. The fix changes nothing on
  the other sets.
- Pre-fit scores (null in brackets):
  - B1: 9,078 of 9,653 (6,715).
  - B2 / B3 / B4 / B5: 7,809 of 8,412 / 7,990 of 8,219 / 7,951 of 8,340 / 7,608 of 7,802 (5,998 / 6,843 /
    7,868 / 6,014).
  - B12 / C3 / C4: 7,210 / 6,922 / 6,754.
  - D2 / D23 / D34 / D3 / D4: 6,956 / 7,556 / 7,762 / 7,326 / 7,505.
  - Whole B (C5): 6,343 of 7,802 (null 3,164). Fate: 10,242 of 11,306. Without the line: 6,608.
  - Chaining loss: G1 613, G2 370, G3 179.
- As a share of the reference, whole B is 81.3% on sym40b, against 84.6% on sym40 and 75.9% on symh40.

**Which fitted-only rules hold on sym40b (switch off; sym40b baselines B1 9,078, B2 7,809, B3 7,990,
B5 7,608, whole B 6,343) [M].**

| rule | sym40 stage / whole B gain | sym40b stage / whole B gain | verdict |
|---|---|---|---|
| AM_ANYBASE | B5 +247 / +130 | +113 / +64 | holds |
| AM_TWOVAR | +79 / +58 | +18 / +14 | holds |
| AM_VARDST | +105 / 0 | +46 / 0 | holds |
| AM_COPIES | +52 / 0 | +32 / 0 | holds |
| AM_SCALE | +6 / +1 | +11 / +2 | holds |
| AM_MULTI_LEA | +22 / +6 | 0 / 0 | no cases |
| AM_NEGSUB | 0 / 0 | 0 / 0 | no effect on either set |
| NEG_SUB | B3 +274 / +22 | +68 / +4 | holds |
| TREE_LOADS | +31 / +6 | +40 / +7 | holds |
| CANON_ADDR | +52 / 0 | +29 / 0 | holds |
| ROOT0_LINE | +36 / 0 | +6 / 0 | holds |
| CP_FIELD | B2 +264 / +231 | +50 / +41 | holds |
| CP_FIELD_OVERLAP | +98 / +88 | +7 / +6 | holds |
| CP_SYM_OVERLAP | +9 / +15 | 0 / 0 | no cases |
| SUB_ADD | +208 / 0 | +67 / 0 | holds |
| SDSU_OPTEXPR | B1 +59 / +12 | +28 / −2 | holds in B1 |
| SDSU_OPTEXPR_NARROW | +18 / 0 | 0 / 0 | no cases |
| SDSU_PAREN_INTCONV | +31 / +22 | +24 / +24 | holds |
| SDSU_RETYPE | +78 / +15 | +23 / +3 | holds |
| SDSU_VIEW_WEB | +12 / +66 | +35 / +35 | holds |
| SDSU_VIEW_CONST | +15 / 0 | 0 / 0 | no cases |
| SDSU_FCONST | +10 / 0 | +13 / 0 | holds |
| SDSU_FCONST_ASSIGN | +12 / 0 | +6 / 0 | holds (3 of 4 cases) |
| SDSU_REASSOC0 | +14 / −2 | +1 / +3 | holds (2 of 2 cases) |
| SDSU_DISTRIB | +4 / 0 | 0 / 0 | no cases |
| SDSU_FIELD | +26 / 0 | −2 / +2 | mixed |
| INTRIN_PAS | +5 / +11 | 0 / −13 | mixed; kept because it is code-based (14.11) |
| LOAD_SYMW | +8 / −2 | −2 / −2 | slightly negative; kept because it is code-based (14.12) |
| B36, SDSU_FIELD_PAS | 0 | 0 | no effect |

- No rule turns clearly negative.
- Several rules simply have no cases in sym40b.
- From the real dumps:
  - REASSOC0's line-0 outer add: 2 of 2 changed adds.
  - FCONST_ASSIGN: 3 of 4.
  - SDSU's signedness retype: 11 OPADD and 1 OPSUB, 1004 → 2004, and none on OPSHR.
  - Substitution through a view: 11 of 18 single-definition trees in sym40b. Five of the seven kept are float
    (5004) views of a 4-byte integer, read by an OPARG.

**Rules added, fitted on both sets [M].** Each row is the gain on B1 and on whole B.

| rule | sym40 B1 / B | sym40b B1 / B |
|---|---|---|
| `OPT_SDSU_VIEW_INT` | +30 / −30 | +30 / +24 |
| `OPT_RCP_TMP` | +28 / +19 | 0 / 0 |
| `OPT_RCP_ADDR` | 0 / +2 | +2 / +4 |

1. **No SDSU through a float view of an integer (`OPT_SDSU_VIEW_INT`).**
   - The substitution of 14.13 item 2 now needs both the view and the variable to be integers.
   - Example: sym40b 00785500, `_t1060:1004` read as a 5004 view in an OPARG, is kept.
   - Whole B on sym40 loses 30, from a chain effect that was not traced. The rule is kept on the B1
     evidence and the combined whole-B total (−6).
2. **ReverseCopyProp into an expression temp (`OPT_RCP_TMP`).**
   - Example: the switch selector GoptCanonicalize builds, `_t1011 = t69; t70:2004 = _t1011:2004`.
   - It becomes `t70:1004 = t69`. The definition keeps its own type and its line. Example: 0090e6a0 line 47.
   - GoptCanonicalize (10b4a920) builds the 0x2004 selector temp and sets the selector leaf's +0x14 bit 0x20
     [C]. That bit is the one that makes SDSU wrap a non-leaf value in OPASSIGN (14.13).
3. **ReverseCopyProp into an address-taken local (`OPT_RCP_ADDR`).**
   - Applies when nothing between the definition and the copy is a call, an intrinsic, or touches memory.
   - Example: sym40b 006c9e30 line 202, `_t1077 = [p]; _v_l68 = _t1077` → `_v_l68 = [p]`.
   - The gain is small. Most such copies are blocked by something in between.

**Looked at, not modelled.** In sym40b 0088be70 line 28, the substituted load stays a separate tuple ahead of
the use's other operand tree, so the scorer does not fold it. In 006ed440 (14.13) it moved. The order seems to
follow OptExpr's operand order after commuting, but the two cases disagree, so it is left open.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 11 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | **15,360** (15,302) | **8,559** (8,556) | **9,110** (9,078) |
| B2 / B3 / B4 / B5 | 13,650 / 13,811 / 13,644 / 12,890 | 8,126 / 8,092 / 7,973 / 7,488 | 7,809 / 7,990 / 7,951 / 7,608 |
| B12 / C3 / C4 | 13,000 / 12,248 / 11,936 | 7,408 / 6,685 / 6,434 | 7,242 / 6,956 / 6,782 |
| D2 / D23 / D34 / D3 / D4 | 11,960 / 13,136 / 13,440 / 12,572 / 12,759 | 6,949 / 7,719 / 7,802 / 7,256 / 7,389 | 6,956 / 7,556 / 7,762 / 7,326 / 7,505 |
| whole B (C5) | **11,126** of 13,167 (11,135) | **5,952** of 7,806 (5,925) | **6,371** of 7,802 (6,343) |

- Whole-B fate: 17,107 / 10,120 / 10,254.
- Without the line: 11,633 / 6,549 / 6,634.
- Old directories: 10,319 / 5,778.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 834 / 997 / 585.
- G2: 612 / 307 / 370.
- G3: 187 / 133 / 179.

No rule came from symh40. It was run only for the tables.

### 14.15 Round 13: VIEW_INT's and INTRIN_PAS's chain effects, SduMoveTreeBefore, G2's isolated misses

Fitted on `sym40` + `sym40b`. `symh40` stays blind: it was run only for the tables below.

**1. OPT_SDSU_VIEW_INT's −30 on whole B (sym40) [M].**
- The whole −30 is one function, 00b78880, lines 853 to 863. Every other function scores the same with the rule
  on and off.
- The source stores a float through an integer view: `_v_l5320:5004 = _t1229; _t1231:1004 = s646;
  [_t1223]:1004 = _t1231`, where s646 is a 4-byte integer view of `_v_l5320`.
- Real SDSU#1 substitutes the float itself and retypes the store: `[_t1223+0]:5004 = _t1229`. The store's type
  follows the value.
- VIEW_INT blocked this case, because the view is an integer and the variable is a float. Before round 12 the
  generic substitution gave the right answer here by accident.
- New rule `OPT_SDSU_VIEW_FSTORE`. A same-size integer view of a float, read only by a plain store, is
  substituted. The store takes the float's type. Gain: sym40 B1 +5, whole B +35; sym40b 0 / 0 (no cases).
  VIEW_INT stays on for every other reader.

**2. OPT_INTRIN_PAS's −13 on whole B (sym40b) [M].**
- The loss is one inlined source pattern, in 00b7e840 (−6) and 00ac1dc0 (−6). Lines 59 to 61:
  `_t1000 = s5; _v_l16 = [_t1000]; t65 = (double)[_t1000]; intrinsic 17`.
- With INTRIN_PAS on, the intrinsics no longer kill the copy `_t1000 = s5`. That part is right: real forwards
  s5 into the later `lea`/add uses at lines 63 to 130, and the model gains those.
- It also forwards s5 into two later float reads, at lines 109 and 139. Real keeps `[_t1000+0]` there.
- Once every read has the same lexical form, the model's G2 CSE merges the two reads at lines 60 and 61, and
  `_t1000 = s5` dies. Real keeps both reads and the copy.
- In real, those two reads have the same hash temp (t385 after HshBuildTable) but are not merged. The model does
  not merge them either while one read still says `[_t1000]`.
- What stops real forwarding into lines 109 and 139 is open. Those reads sit in a block that earlier passes
  rebuilt: a run of `OPPAREN tN <- var` near lines 101 to 110, and the load is out of line order. There is no
  store or call in between.
- Tried and dropped: forwarding a memory-kind copy into another block's memory base. It loses B2 27 / 16 (sym40 /
  sym40b). INTRIN_PAS stays on, as a code-based rule.

**3. SduMoveTreeBefore (10bdf9f0, sdsu.obj) [C].**
- `SduMoveTreeBefore(use, def)` unlinks the def tuple and links it in directly before `use`.
- It then walks def's operand list (+0x28). For each operand of kind 1 or 2 (`1 << kind & 6`) whose symbol has a
  defining tuple (sym+0x14 non-null), it calls itself as `SduMoveTreeBefore(def, operand's def)`.
- So the rebuilt tree is laid out operand by operand. The first operand's tree comes first, then the second's,
  then def, right before the use.
- GoptSingleUseCopyProp calls it before SduWalkTree2 and the substitution (14.13). After the substitution comes
  OptExpr (case 1 of the switch at 10b4f381), and that commuting can change which operand is first.
- This explains both cases:
  - 006ed440 line 35: the tree moved to the use.
  - sym40b 0088be70 line 28: `t71 = t147 + t70`. The load t147 is the first operand and the mul t70 the second,
    so the load is laid out before the mul and is not next to its reader. The scorer then keeps it as its own
    tuple.
- New rule `OPT_SDSU_LOAD_APART`, applied after SDSU's commuting. For a rebuilt tuple where an earlier operand's
  tree is a load and a later operand has a tree, the operand trees are relaid in operand order. Gain: B1 +10 /
  +16 (sym40 / sym40b), whole B 0 / +1.

**4. G2's isolated misses (B2 13,650 of 14,422 and 7,809 of 8,412 at the start) [M].**
- `OPT_CP_ADDR_STORE`: a store through a pointer no longer kills a copy of a named address-taken local. Example:
  sym40 00b119f0, `_t1064 = _a4`, where `&_a4` is taken at lines 545 to 1022. Real forwards `_a4` past the stores
  at lines 943 and 947 into the converts at lines 958 and 975. Calls still kill the copy. Gain: B2 +23 / +1,
  whole B +25 / +2.
- `OPT_THREAD_PREFIX`: sweep 1's branch threading (14.12) also goes through a block whose cmp/branch follows
  constant stores to register variables. Each threaded predecessor gets a copy of those stores. This is applied
  only when every predecessor threads.
  - Example: sym40 008c44d0 line 210, with `_il2c_f21 = 0` at line 209 ahead of `if (_il2c_f20 != 0)`.
  - Threading it lets `_il2c_f19`/`_il2c_f20` die, and real's stores at lines 182, 183, 199 and 206 are gone.
  - Gain: B2 +26 / 0, whole B +26 / 0.
- Tried and dropped: a parenthesis of a value made common goes when the parenthesis is itself available again.
  - Example: sym40b 00785500 lines 605/606, `t1205 = OPASSIGN t5769`, and the line-605 `((a*b))` chain is gone.
  - B2 results for the three variants (sym40 / sym40b):
    - every such parenthesis becomes a copy: −47 / +25;
    - only redundant parentheses: −126 / −14;
    - redundant parentheses of a common value only: −22 / +49.
  - In sym40 005ed750 line 770 and 0098b940 line 32, real keeps the `(a - b)` of a common subtraction.
  - GoptCheckTooCheapCse's OPPAREN rule therefore stands. What makes 00785500 differ is open.
- Left as is: after threading, real renames a retargeted branch's label operand to a new `_tNNNN` symbol
  (008c44d0 lines 184, 185, 219, 235 and others). The model keeps `s0` and loses one key per retargeted branch.
  The new name cannot be predicted.
- The largest remaining B2 group on sym40 is extra `v + const` adds (135 predicted against 40 real). These are
  scattered over 0074b760, 00b783b0, 00af5b40 and 008c44d0 and were not traced.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 12 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | **15,375** (15,360) | **8,557** (8,559) | **9,126** (9,110) |
| B2 / B3 / B4 / B5 | 13,699 / 13,811 / 13,644 / 12,890 | 8,175 / 8,092 / 7,973 / 7,488 | 7,810 / 7,990 / 7,951 / 7,608 |
| B12 / C3 / C4 | 13,053 / 12,332 / 12,020 | 7,448 / 6,699 / 6,446 | 7,251 / 6,957 / 6,785 |
| D2 / D23 / D34 / D3 / D4 | 12,013 / 13,186 / 13,440 / 12,572 / 12,759 | 6,996 / 7,766 / 7,802 / 7,256 / 7,389 | 6,957 / 7,557 / 7,762 / 7,326 / 7,505 |
| whole B (C5) | **11,212** of 13,167 (11,126) | **5,963** of 7,806 (5,952) | **6,374** of 7,802 (6,371) |

- Whole-B fate: 17,185 / 10,141 / 10,254.
- Without the line: 11,688 / 6,585 / 6,636.
- Old directories: 10,352 / 5,801.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged.
- Functions exact: B2 7 / 8 / 7; whole B 0.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 801 / 1,033 / 583.
- G2: 559 / 260 / 369.
- G3: 187 / 133 / 179.

Unseen symh40 moved by B2 +49, whole B +11 and B1 −2. No rule came from symh40.

### 14.16 Round 14: G1's chaining loss, G2's extra adds, the first exact function

Fitted on `sym40` + `sym40b`. `symh40` stays blind: it was run only for the tables below.

**1. G1's chaining loss.**

Method [M]. For each function, I compared its whole-B misses (C5, which starts from the model's own G1) with its
D2 misses (which start from the traced HshBuildTable). The functions that lose most relative to their B1 misses
point at G1 decisions that are scored as right in B1 but feed later groups wrongly, or that are cheap in B1 and
costly later. Measured this way, the symbol table is not the cause. Handing G2 the HshBuildTable symbol table, or
using it from the start, loses 13 to 498.

- **G1 depended on which groups follow it (`OPT_G1_AS_ALONE`) [M].**
  - With G3 in the run, SDSU gave a moved tree its use's line and left converts on their lines. This was an old
    shortcut for what OptFuncExpr would do (`DEFER_RELABEL`, `CONV0`).
  - So G1's output in C5 differed from the output scored in B1. Example: sym40 00b29820 line 294, an OPOR moved to
    line 295.
  - The G3 model already does its own part, as D2 shows. G1 now behaves the same whatever follows.
  - Gain on whole B (C5): +208 / +70 (sym40 / sym40b). B1 is unchanged.
- **SDSU across interference (`OPT_SDSU_TREE_KILL`; ItfMovableInRange) [M, C in part].**
  - A tree substituted into a later tuple of the same block must not:
    - carry a memory read across a call or store that may write it (the same test as for a single load);
    - carry a variable read across a write to that variable;
    - carry a call (or an intrinsic with alias-set operands) across a tuple that reads or writes memory or a
      non-register variable.
  - Examples:
    - sym40 00c31d50 line 84: `_t1028 = _v_l4`. `_v_l4`'s tree reads `[_t1016+8]`, and a call at line 83 sits in
      between. Real keeps `_v_l4`.
    - sym40b 00665d30 line 133: `_t1087 = f(..); _t1090 = [p]; _t1091 = _t1087`. The call does not move.
  - Gain: B1 +97 / +35, whole B +123 / +40.
- **ReverseCopyProp over tuples in between (`OPT_RCP_FLAGS`).**
  - [C] GoptReverseCopyProp (10b4d050) calls GoptReferencedInFlow (10b4cfd0) twice, at 10b4d177 and 10b4d192.
    It checks the copy's destination, then its source, over def.next..copy.prev, through ItfUseOrDefInRange.
    The model only checked plain reads and writes of the target.
  - [M] Over the 407 RCPs the model made on the fitted sets, the target's symbol flags separate cases when
    tuples lie between:
    - flags other than `8.2.0` (8.a.0, 6.2.0, 2.2.0, 6.12.0): real kept 35, merged 7;
    - plain `8.2.0`: 67 kept, 88 merged.
  - The rule: with tuples between, only a plain `8.2.0` target is merged.
  - The `8.2.0` split is still open. Neither the kind of tuple in between nor a memory access separates it.
  - Gain: B1 +11 / +16, whole B +13 / +65.
- **After round 14** (sym40 / sym40b):
  - Whole B: 11,562 / 6,564.
  - G1 chaining loss: 458 / 408, down from 801 / 583.
  - Unseen symh40's G1 loss: 770, down from 1,033.
- **Largest remaining per-function G1 losses:**
  - sym40 00b78880 (100) and 00b119f0 (81);
  - sym40b 00785500 (135) and 00cbea20 (53).
  - sym40b 00665d30 is down from 62 whole-B misses to 18 (its call-result copies: `_t1091` is 8.a.0).

**2. G2's extra `v + const` adds (sym40 B2: 135 predicted, 40 real) [M].**

They are spread over three causes.
- **Copies of a view of a parameter.** Example: sym40 0074b760, `_t1000 = s8`, with s8 a 4-byte view of `_a8`.
  Real forwards `s8` past calls and stores. The model killed the copy as a memory copy.
  - `OPT_CP_VIEW_REG`: a view of a variable whose address is not taken survives calls and stores.
  - Gain: B2 +14 / +6, whole B −1 / +6.
- **Adds real CSEs into one shared temp** (`T?` in real against a single-use tree in the model). Not done.
- **Struct copies through `t = &v; [t]`.**
  - Real G2 makes these `OPMBASSIGN [d] <- v` (sym40 0074b760 lines 171 and 294).
  - For a global, the symbol is a new view, `s43`, which is not in the HshBuildTable symbol table, so its name
    cannot be predicted.
  - Only 6 cases. Not modelled.

**3. The first exact function on whole B.**
- sym40b 01156800 (37 instructions after the pass) is exact from PreLower to Codegen after two small G2/G4 rules:
  - `OPT_CONST_FOLD2`: two integer constants fold. Branch facts leave `0 + 3`.
  - `OPT_OPEQ_REG`: `t = v | 4; v = t` → `v = v | 4`, done by Opeq before SizeOpt.
  - Gain: +5 / +2 on whole B.
- `OPT_COMMUTE_KEY`: OptFuncExpr's rank for a variable is its symbol number (`key=`) when the dump has one, as
  the 14.11 text guessed. Example: sym40 00d3a5a0 line 103, `s171 & s170`. Gain: B3 +7 / +17, whole B +2 / +7.
- The next closest functions:
  - sym40 00d3a5a0 (3 misses): the same commute still differs in C5, and a goto removed by the G5 flow pass (off).
  - sym40b 011f5270 (8 misses).

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 13 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | **15,483** (15,375) | **8,586** (8,557) | **9,177** (9,126) |
| B2 / B3 / B4 / B5 | 13,718 / 13,818 / 13,644 / 12,890 | 8,187 / 8,098 / 7,974 / 7,488 | 7,817 / 8,007 / 7,952 / 7,608 |
| B12 / C3 / C4 | 13,204 / 12,714 / 12,404 | 7,478 / 6,942 / 6,736 | 7,359 / 7,141 / 6,983 |
| D2 / D23 / D34 / D3 / D4 | 12,020 / 13,211 / 13,445 / 12,575 / 12,759 | 7,016 / 7,784 / 7,809 / 7,260 / 7,390 | 6,972 / 7,571 / 7,780 / 7,344 / 7,506 |
| whole B (C5) | **11,562** of 13,167 (11,212) | **6,246** of 7,806 (5,963) | **6,564** of 7,802 (6,374) |

- Functions exact on whole B: 0 / 0 / 1.
- Whole-B fate: 17,411 / 10,262 / 10,305.
- Without the line: 11,770 / 6,621 / 6,741.
- Old directories: 10,673 / 6,048.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 458 / 770 / 408.
- G2: 555 / 244 / 372.
- G3: 184 / 130 / 162.

Unseen symh40 rose by 283 on whole B, mostly from `OPT_G1_AS_ALONE` and `OPT_SDSU_TREE_KILL`. No rule came from
symh40.

### 14.17 Round 15: what ReverseCopyProp counts as a reference, G2's chaining loss, the G5 flow pass

Fitted on `sym40` + `sym40b`. `symh40` stays blind, with one disclosed exception in item 3.

**1. ReverseCopyProp: what GoptReferencedInFlow tests.**

Read from the code [C]:
- GoptReverseCopyProp (10b4d050) calls GoptReferencedInFlow (10b4cfd0) twice for each def of the copy's
  source: at 10b4d177 with the copy's destination operand (`[copy+0x2c]`), at 10b4d192 with its source operand
  (`[copy+0x28]`). Both calls pass the def's next tuple as the start and the copy's previous tuple as the end.
- GoptReferencedInFlow walks each end back through `+0x10` to its block's start tuple (op 0x1a). In one block it
  calls ItfUseOrDefInRange once. Across blocks it calls it for each block on the way, then for the last part.
- ItfUseOrDefInRange (10b723f0) walks `start, start.next, ...` and stops when it reaches `*end`, that is the
  copy itself. So the range is strictly between the def and the copy. Neither the def's own operands nor the
  copy's count.
- Only tuples with bit 0 of byte +9 set are looked at. For those, both operand lists (`+0x28` and `+0x2c`, read
  and written) are tested with ItfPartialInterf against the operand.
- ItfPartialInterf (10b71f80): the same operand; two memory-like operands on the same base symbol whose
  offset ranges overlap; a symbol leaf through ItfPartialInterfSymLeaf; an alias set (a call's `pas`) against a
  symbol through ItfIsMemberOfPas (or ItfStackLocIsMemberOfPas after stack packing). There is no separate test
  for EH or volatile here.

Measured [M]:
- Round 14's "67 kept, 88 merged" was mostly a scoring artifact. 58 of the 67 "kept" copies were tuples whose
  number survived in HshBuildTable with other operands, because a later pass reused the tuple. Only 9 were
  really still the copy.
- Measured at GoptSingleUseCopyProp's entry, right after ReverseCopyProp, with `OPT_RCP_FLAGS` off:
  - When the copy's source holds a call's result and tuples lie between, real keeps the copy in all 33 cases
    (13 with a plain 8.2.0 target, 20 with 8.a.0) and merges none. Adjacent ones are merged (101 of 101).
  - None of these cases has a tuple between that names either symbol, and none of the temps is in a call's
    alias set. So by the code above the range test passes, and the cause lies outside ItfUseOrDefInRange,
    perhaps in GoptQuickInstrPostDominates or in how the call's result tuple is marked. Not found.
  - Other sources over tuples between still split (8.2.0 target: 69 kept, 65 merged). Memory reads as the
    source (21 of 23 kept) gave nothing on the score.
- `OPT_RCP_CALLMEM` (default on): a copy whose source is a call's result is not reverse-propagated when live
  tuples lie between. `OPT_RCP_FLAGS` stays on beside it. Gain: whole B +0 / +9 (with the call-or-memory-only
  version, +0 / +5).

**2. G2's chaining loss (D3 − D2) [M].**
- Per function, the loss is concentrated: sym40 00b119f0 (72), 00b783b0 (65), 00af5b40 (59), 00b78880 (50);
  sym40b 00785500 (151 of 372).
- sym40b 00785500 is float matrix code. Real G2 keeps `convert(mul(convert, convert))` trees. The model makes
  `convert(paren(paren(..)))` and copies through `s150`. This is G2's float CSE and paren handling, not done
  this round.
- sym40 00b783b0: `return v != 0 ? 1 : 0` with `v` a known constant. Real G2 folds the compare and the
  OPQUESTION to `ret 0` / `ret 1`. `OPT_QUESTION_FOLD` (default on) does this in `fold()`. Gain: B2 +8 / +0,
  whole B +8 / +0.
- After the round, G2's loss is 547 / 372 (was 555 / 372). It is still the largest on the fitted sets.

**3. The G5 flow pass (`OPT_G5_FLOW`): stays off, decided on fitted sets.**
- [C] The real compiler runs FgDoEarlyLateFlowOptsOnce in interval B (it removes a goto in sym40 00d3a5a0).
- [M] Fitted, on against off: B5 12,890 / 7,608 both ways; whole B 11,572 / 6,573 off against 11,572 / 6,572 on.
  Fate improves with it on (+135 / +5), and 140 / 8 fewer extra instructions are predicted.
- On the score we fit on, the pass gains nothing and loses one. Its one wrong removal on the fitted sets
  (sym40b 00bb3c70 line 402, a loop's back-edge goto) happens only when it runs on the model's own G1 to G4
  output: on the traced AddrModes input (B5) it removes nothing wrongly. So the pass is right on real input and
  has a fault in chained use. Off is the default the fitted data supports.
- Disclosed: when I turned it on for the final tables before deciding, unseen whole B fell from 6,259 to 6,067
  and unseen fate from 10,272 to 10,127 (183 kept tuples removed). That run is what made me look for a fitted
  case. The decision does not rest on it: the fitted score alone gives no reason to turn the pass on.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 14 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | 15,483 (15,483) | **8,593** (8,586) | **9,182** (9,177) |
| B2 / B3 / B4 / B5 | **13,726** / 13,818 / 13,644 / 12,890 | 8,189 / 8,098 / 7,974 / 7,488 | 7,817 / 8,007 / 7,952 / 7,608 |
| B12 / C3 / C4 | 13,214 / 12,724 / 12,414 | 7,491 / 6,955 / 6,749 | 7,368 / 7,150 / 6,992 |
| D2 / D23 / D34 / D3 / D4 | 12,028 / 13,219 / 13,445 / 12,575 / 12,759 | 7,018 / 7,786 / 7,809 / 7,260 / 7,390 | 6,972 / 7,571 / 7,780 / 7,344 / 7,506 |
| whole B (C5) | **11,572** of 13,167 (11,562) | **6,259** of 7,806 (6,246) | **6,573** of 7,802 (6,564) |

- Functions exact on whole B: 0 / 0 / 1.
- Whole-B fate: 17,427 / 10,272 / 10,310.
- Without the line: 11,780 / 6,634 / 6,750.
- Old directories: 10,688 / 6,061.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 456 / 759 / 399.
- G2: 547 / 242 / 372.
- G3: 184 / 130 / 162.

No rule came from symh40.

### 14.18 Round 16: where `_t` copies really merge, the call result's keep, parens of hash temps

Fitted on `sym40` + `sym40b`. `symh40` was run once, with the final configuration, for the table.

**1. The call-result keep and the 69 / 65 split: the merge is not GoptReverseCopyProp's [C].**
- GoptReverseCopyProp only handles symbols that GoptCanonicalize queued. GoptCanonicalize (10b4b507 for the
  destination, 10b4b594 for the source) queues a symbol only when its SYM kind (+4) is 3 and it has no single
  defining tuple (+0x14 = 0). Every copy in round 15's counts is between `_t` variables, which are kind 4
  (SymPromoteTmpvar; the `S` lines say `k=4` at RCP's entry). So GoptReverseCopyProp never merges them. Its
  GoptReferencedInFlow tests (14.17) only apply to kind-3 temporaries.
- The merges happen in GdfRemoveDeadStores, which GlobalOptimize calls after GoptReverseCopyProp and again
  before the second GoptSingleUseCopyProp. GdfInstrLiveDead (10b36da0) walks each block backwards. When a copy
  `Y = X` follows an assignment `X = e` **directly** (the copy's previous tuple), X is dead after the copy, no
  side effect is involved, and Y has no recorded single definition, it renames that tuple's destination to Y
  (TupReplaceDst) and drops the copy.
- So with tuples between, a merge needs GoptSingleUseCopyProp to take the tuples between out first. Example:
  sym40 00b29820 lines 524 to 526, `_t1312 = call; _t1315 = s29; _t1318 = _t1312`. SUCP#1 forwards
  `_t1315 = s29` into the argument that reads it. The copy is then next to its definition, and the second
  GdfRemoveDeadStores merges it. At line 757 the same shape stays apart because `_t1568 = s29` is not forwarded.
- A call's result: GoptSingleUseCopyPropLegal (10b4f6e0) expands a source defined by a call (tuple kind 0xf) to
  the call. In the same block it checks the call's operands. Otherwise it checks the call itself for side
  effects. So forwarding a call's result is checked against the call's alias set. The tuples between in the kept
  cases all read memory or a variable that can be in that set: `_v_l232`, `_a4`, `_v_l8`, `s29`, `s41`, or a load.
  The ones that merged have only `_t` temporaries or constants between (`_t1017 = _t1004`, `_t1010 = 0`,
  `_t1025 = fconst`). [C for the expansion; M for which names are in the set.]
- `OPT_RCP_CALLPAS` (default on) replaces round 15's "any tuple between" rule with this one: a tuple between
  keeps the copy apart only if it touches memory, a call, or a variable that is not a `_t` or tree temporary.
  The score is the same (whole B +0 / +0). It is kept because it follows the code.
- The 69 / 65 split of other sources has the same cause: whether SUCP#1 removed the tuples between. That depends
  on those tuples' own uses, not on the copy or its symbols. Identical local shapes go both ways (00b29820 lines
  526 and 759). `OPT_RCP_FLAGS` stays as a proxy.
- A direct model, `OPT_RCP_ADJ=1` (merge only adjacent copies, and run the merge again inside G1's rounds), loses
  65 / 164 on B1. The model's G1 does not forward the single-use copies between (`_t1315 = s29`) as SUCP does, so
  the copies never become adjacent. It is left off.

**2. G2's float parens: GoptLocalCopyPropagation [C].**
- GoptLocalCopyPropagation (10b4fd70) turns `t = OPPAREN(h)` into `t = h` (OPASSIGN) when t is a temporary with
  a single defining tuple (SYM +0x14 set) and h is a hash temporary (SYM +0x18 set, as SymMakeHashVar leaves
  it). GoptLocalForwardCopyPropagation then forwards the copy into its use when that use is the next tuple.
  Otherwise the copy stays.
- sym40b 00785500 line 599: HshBuildTable's `paren(paren(mul))` is a second computation of line 600's product.
  After CSE the inner paren reads the hash temp `t5749`, becomes a copy, and is forwarded into the outer paren,
  which then does the same. The convert reads `t5749`. On line 600 the first `paren(t5749)` stays as an
  OPASSIGN, because its use is not the next tuple. The second paren goes into the add that follows it.
- `OPT_LCP_PAREN` (default on) does this in `lcp_fold`, for a paren of a temporary that a hashed operation
  defines and that is read more than once (`OPT_LCP_PAREN_MODE=multi`). Without the "read more than once" part,
  the model turns parens of every hashed temporary into copies, and B2 falls by about 2,400. The model does not
  track which temporaries are still hash temporaries after webs are split, so this restriction is [M].
- Gain: B2 −3 / +84, whole B −8 / +8. Where it is wrong on sym40: sym40 005ed750 lines 770 and 829 keep
  `convert(paren(sub))` under an argument.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 15 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | 15,483 (15,483) | 8,593 (8,593) | 9,182 (9,182) |
| B2 / B3 / B4 / B5 | 13,723 / 13,818 / 13,644 / 12,890 | 8,187 / 8,098 / 7,974 / 7,488 | **7,901** / 8,007 / 7,952 / 7,608 |
| B12 / C3 / C4 | 13,212 / 12,716 / 12,406 | 7,489 / 6,953 / 6,747 | 7,417 / 7,158 / 7,000 |
| D2 / D23 / D34 / D3 / D4 | 12,021 / 13,212 / 13,445 / 12,575 / 12,759 | 7,016 / 7,784 / 7,809 / 7,260 / 7,390 | 6,980 / 7,579 / 7,780 / 7,344 / 7,506 |
| whole B (C5) | 11,564 of 13,167 (11,572) | 6,257 of 7,806 (6,259) | **6,581** of 7,802 (6,573) |

- Functions exact on whole B: 0 / 0 / 1.
- Whole-B fate: 17,430 / 10,272 / 10,373.
- Without the line: 11,774 / 6,632 / 6,762.
- Old directories: 10,686 / 6,059.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 457 / 759 / 399.
- G2: 554 / 244 / 364.
- G3: 184 / 130 / 162.

No rule came from symh40.

### 14.19 Round 17: GlobalOptimize's G1 order, GdfInstrLiveDead from the code, SUCP's pairs

Fitted on `sym40` + `sym40b`. `symh40` was run once, with the final configuration, for the table.

The order inside G1 is now the real one (GlobalOptimize, 10b40000.c around line 7540): GoptReverseCopyProp, then
GdfRemoveDeadStores, then SUCP#1, GdfRemoveDeadStores, SUCP#2. In the model: `reverse_copy_prop` (the real
RCP's kind-3 case: a copy into an expression temp, over tuples) and the adjacent merges, then rounds of fold, SDSU,
dead code and the adjacent merges again.

**1. Why sym40 00b29820 line 758 is not forwarded [data].**
- `_t1568 = s29` (line 758) has four reads: the argument at line 760 and lines 772, 775 and 776. SUCP only
  forwards a value with one use, so it never looks at this copy. At line 525, `_t1315 = s29` has one read (the
  argument at line 527), so SUCP#1 forwards it.
- With `_t1568 = s29` left in place, `_t1569 = _t1564` (line 759) is not next to the call result's copy, and
  GdfInstrLiveDead does not merge it. Nothing else is involved.

**2. Why OPT_RCP_ADJ lost in round 16: a model bug in SDSU [M].**
- `sdsu` finds its (variable, definition, use) pairs once per sweep. In a chain `_t1150 = t706; _v_l12 = _t1150;
  t708 = convert(_v_l12)`, it first forwarded `_v_l12`'s copy into the convert (now reading `_t1150`). Then it
  forwarded `_t1150` into its old use, the copy that was already gone. The convert read a dead definition, and
  dead-code removal deleted the whole line-615 tree. That was most of round 16's −65 on sym40 B1 (00b119f0).
- Round 16's proxy hid this, because ReverseCopyProp had shortened such chains before SDSU ran.
- `OPT_SDSU_FRESH` (default on) skips a pair whose use is dead or no longer reads the variable. On its own:
  whole B +2 / +0. With OPT_RCP_ADJ it is the main gain. Turning it off in the final configuration loses
  75 / 104.

**3. GdfInstrLiveDead (10b36da0), the merge [C].**
- The copy (`param_3`, op 0x28d) is an OPASSIGN. Its previous tuple (+0x10) must also be an OPASSIGN (0x28d).
- The previous tuple's destination and the copy's source must both be symbol leaves (kind 2) of the same
  storage (same equivalence head +8, offset and size contained).
- The copy's destination must not be a symbol, or must be a symbol with no single definition recorded
  (+0x14 = 0). So a store (`[m] = X`) qualifies.
- X must be dead after the copy: GdfIsSymDead, then GdfIsSymLive over the overlapping members of the
  equivalence class.
- Neither tuple may have a side effect (TupQuerySideEffectDst, TupQuerySideEffectHelper).
- If all that holds, TupReplaceDst gives the previous tuple the copy's destination. The previous tuple takes
  the copy's line unless the new destination is a kind-3 symbol (+0x14 line copy at the end), which is round
  12's `OPT_RCP_TMP` line rule.
- X needs no single definition and no single use, only to be dead after the copy.

Rules:
- `OPT_RCP_ADJ` (default on now) [C]: `_t` copies merge only into the tuple right before them, and the merge
  runs again after each SDSU sweep. It replaces the proxies `OPT_RCP_FLAGS`, `OPT_RCP_CALLMEM` and
  `OPT_RCP_CALLPAS`. They stay in the code for OPT_RCP_ADJ=0 but no longer change anything: with all three off,
  the score is the same.
- `OPT_RDS_LIVE` (default on) [C]: X may have other definitions and uses. The model checks that it is dead
  after the copy (to its next write in the block, else not live out). Gain 0 / +15.
- `OPT_RDS_EXT` (default on) [C]: `rds_merge` handles the cases `reverse_copy_prop` does not. The copy may be a
  store, and X or Y may be an unnamed local `s<n>` (kind 4/5, not address-taken, SYM +5 without 0x4, no view
  either way). Example: sym40b 00785500 lines 314 to 319, `s14 = t64; _t1009 = s14; s15 = _t1009; [m] = s15`.
  Walking backwards this becomes `[m] = t64`, and `t64` stays because expression temps are not renamed away.
  Gain 0 / +38, all of it in 00785500.
- `OPT_RDS_ASSIGN` (default on) [C]: the previous tuple must be an OPASSIGN. Gain 0 / 0: the IL always has an
  OPASSIGN at the top of a statement.

**4. ItfMovableInRange (10b72320) and SUCP's summary [C, one part M].**
- GoptSingleUseCopyPropLegal builds a summary tuple from the moved tree's operands. It expands every operand
  that has a single definition into that definition's operands. A call result in the same block expands to the
  call's operands; otherwise the call must have no side effects.
- ItfMovableInRange walks the range. For each tuple with bit 0 of +9 set, it tests the tuple's destinations
  against the summary's sources and destinations, and the tuple's sources against the summary's destinations,
  each with ItfPartialInterf.
- `OPT_SDSU_TREE_OVL` (default on) [C]: a field the tree reads is killed by a write to an overlapping field,
  not only by a write to the same name. Example: sym40 0098b940 line 32 reads `s14` (offset 8, size 4), and
  line 33 writes `s18` (offset 8, size 1). Gain +8 / +6.
- `OPT_LOAD_SYMF` (default on, G1 only) [M]: a read through a pointer survives a write to a named symbol whose
  own SYM +5 flags lack 0x4. The base's flags do not count.
  - sym40 005bc0f0: line 76's tree is moved to line 81 past `s25 = ...`. `s25` (2.2.0) is a field of `_v_l96`
    (6.2.0), whose address goes to a call.
  - sym40b 00665d30: line 214's load is not moved past `_v_l16 = ...`, and `_v_l16` is 6.2.0.
  - The SYM +0x36 0x8 bit as the test instead: +25 / +31 against +18 / +39 (before INTRIN_ARG), and it loses
    00665d30.
  - Gain in the final configuration: +19 / +2.
- `OPT_SDSU_INTRIN_ARG` (default on) [M]: a load moves into the argument of an OPINTRINSIC (sym40b 00785500 line
  318). An intrinsic is not a call that returns a value. Gain +1 / +6.

**5. Checked and left alone [M].**
- `OPT_G1_ROUNDS` (default 8). Real runs two SUCP sweeps; the model with 2 rounds loses 9 on sym40 B1 and is
  equal elsewhere. The model's SDSU chains less within one sweep than SUCP does.
- `OPT_SDSU_FIELD_VAR=1` (fields as SDSU variables, which would forward `s139 = _t1025` into a store in
  00785500): whole B +13 / −48. Stays off.
- `OPT_SYM_LOCALS=reg`: −27 / −105. Stays off.
- Before this round, OPT_RCP_ADJ with OPT_SDSU_FRESH lost 1 on sym40 (005bc0f0, the s25 case above). After
  OPT_LOAD_SYMF and OPT_SDSU_TREE_OVL it gains on both sets.

**6. Parens of hash temps: OPT_LCP_PAREN_MODE=web [C].**
- HshBuildTable gives every hashed computation a hash temp. GoptRebuildSdsu / GdfWvmRestoreSdsu turn a web of
  one definition and one use back into an expression temp. So at GoptLocalCopyPropagation a temp is still a hash
  temp (SYM +0x18) when its web has more than one definition or more than one use.
- Mode `web` (new default) applies round 16's paren-as-copy rule to exactly those temps. The paren's own
  destination must have one definition (SYM +0x14).
- Round 16's `multi` (more than one read) was the one-definition half of this. Gain over `multi`: B2 +0 / +8,
  whole B +0 / +2. The sym40 005ed750 lines 770 / 829 misses remain.

**Ablation (whole B, final configuration with the one rule off; final is 11,585 / 6,675):**
- OPT_RCP_ADJ=0: 11,569 / 6,591.
- OPT_SDSU_FRESH=0: 11,510 / 6,571.
- OPT_LOAD_SYMF=0: 11,566 / 6,673.
- OPT_SDSU_TREE_OVL=0: 11,577 / 6,669.
- OPT_RDS_LIVE=0: 11,585 / 6,660.
- OPT_RDS_EXT=0: 11,585 / 6,637.
- OPT_SDSU_INTRIN_ARG=0: 11,584 / 6,669.
- OPT_RDS_ASSIGN=0: 11,585 / 6,675.
- OPT_LCP_PAREN_MODE=multi: 11,585 / 6,673.

Three rules on by default are code rules with no fitted gain on sym40 (OPT_RDS_LIVE, OPT_RDS_EXT, OPT_RDS_ASSIGN).
They never lose on either set. OPT_RCP_CALLPAS (round 16) was kept on the same grounds.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 16 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | **15,510** (15,483) | **8,713** (8,593) | **9,258** (9,182) |
| B2 / B3 / B4 / B5 | 13,723 / 13,818 / 13,644 / 12,890 | 8,187 / 8,098 / 7,974 / 7,488 | **7,909** / 8,007 / 7,952 / 7,608 |
| B12 / C3 / C4 | 13,235 / 12,736 / 12,427 | 7,631 / 7,118 / 6,911 | 7,510 / 7,260 / 7,102 |
| D2 / D23 / D34 / D3 / D4 | 12,021 / 13,212 / 13,445 / 12,575 / 12,759 | 7,016 / 7,784 / 7,809 / 7,260 / 7,390 | 6,984 / 7,583 / 7,780 / 7,344 / 7,506 |
| whole B (C5) | **11,585** of 13,167 (11,564) | **6,411** of 7,806 (6,257) | **6,675** of 7,802 (6,581) |

- Functions exact on whole B: 0 / 0 / 1.
- Whole-B fate: 17,427 / 10,389 / 10,451.
- Without the line: 11,787 / 6,741 / 6,835.
- Old directories: 10,695 / 6,072.
- Interval A: 17,678 / 10,706.
- Nulls are unchanged.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 436 / 605 / 309 (was 457 / 759 / 399).
- G2: 554 / 244 / 360.
- G3: 184 / 130 / 162.

No rule came from symh40.

### 14.20 Round 18: G2 in GlobalOptimize's order, stale facts in LCP, copies through views and fields

Fitted on `sym40` + `sym40b`. `symh40` was run once, with the final configuration, for the table.

**1. G2's real order (GlobalOptimize, 10b40000.c after HshBuildTable) [C].**
1. HshBuildTable, GdfInsertArtificialAssigns / GdfInsertAssertions, GoptUpdateDataFlow, then GoptOptimizeBlock
   (sweep 1: copy and constant propagation, folding).
2. GdfRemoveArtificialAssigns / GdfRemoveAssertions, GoptRebuildFlowGraph, GoptRemoveAssumes, GdfRemoveDeadStores,
   GoptRebuildSdsu, the region constants, GoptRebuildHashTable.
3. GdfInsertArtificialAssigns, GdfCalcAvail, then LoptInitFunc, GoptOptimizeLoop, LoptTermFunc (the loop phase).
4. GdfInsertAssertions, GdfCalcAvail, GoptOptimizeBlock (sweep 2: CSE), GoptLimitCsesFromLoop.
5. GdfRemoveDeadStores twice (each after GoptRebuildFlowGraph), GoptRebuildSdsu, GoptLocalCopyPropagation,
   GoptCleanUp.

The model's `b2_hash` had: sweep 1, branch folding and threading, CSE, webs, LCP, dead code. What was missing:
- GdfRemoveDeadStores after sweep 1 and after sweep 2. It now runs `reverse_copy_prop` and `rds_merge` at both
  places (`OPT_G2_RDS=12`, default) [C]. Gain +1 / +1.
- GoptRebuildHashTable after sweep 1. Tried (a second `hash_form` before CSE); it changes nothing (−2 / +0 on
  B2), so it was taken out again.
- The loop phase. Still not modelled. It is the `T?` induction temps in sym40 00b783b0 lines 214 to 238.

**2. GoptLocalCopyPropagation worked on stale facts (`OPT_LCP_CHAIN`, default on) [M, a model bug].**
- `lcp_fold` counts a hash temp's readers once, before the walk. In `t1 = paren(h); t2 = paren(t1); convert(t2)`,
  the first paren becomes a copy and is forwarded into the second, which now reads `h`. The second was then
  judged with the old reader count (one), so it stayed a paren.
- Real makes both copies: sym40 00b119f0 line 361 is `_v_l44 = convert(1.0 - _t3)`.
- The fix adds the new reader. Gain in the final configuration: B2 +6 / +32, whole B +3 / +21.

**3. Copy propagation and views [C].**
- `OPT_CP_VIEW_KILL` (default on): a write to a variable kills the copies of its views. sym40 00b783b0:
  `_t1003 = s6` (s6 an int view of the float parameter `_a4`) was forwarded past `_a4 = ...` at line 231 into
  the compares at 213 to 300. Real keeps `_t1003`. Gain: B2 +26 / +36, whole B +26 / +21.
- `OPT_CP_VIEW_KILL2` (default on): a write to a view kills the copies whose source is its base. An address copy
  (`_t1010 = &_v_l44`) is not killed: a field write does not move the address (sym40 0095aa80 lines 120 to 133).
  Gain: whole B +0 / +9.

**4. Copies into memory-like locals [M].**
- `OPT_CP_DST_ADDR` (default on): in G2, a copy `v = w` with v an address-taken named local is forwarded until
  a call, past stores through pointers. Example: sym40 00b119f0 `_v_l44 = _t21`, read as `_t21` at 395 and 401.
  Gain: whole B +16 / +1.
- `OPT_CP_DST_SYM` (default on): the same for an unnamed local whose own symbol and base are not address-taken
  (F.addr, SYM +5 0x4). Writes to overlapping fields kill it. Example: sym40b 00785500 `s219 = _t1040` (a field
  of `_v_l304`), read as `_t1040` at line 420.
  - Gain: whole B +10 / +65.
  - On sym40b B2 alone it loses 18: the extra forwarding exposes float CSE and paren shapes the model's G2 gets
    wrong in 00785500 (line 662).

**5. Operand order of a load forwarded into a store (`OPT_LCP_TAIL`, default on) [M].**
- When GoptLocalForwardCopyPropagation forwards a load into a store, the store keeps its own address operands
  and the load's are appended. So the order is `[d] <- [s] d s`. The model printed `[s] s d`.
- Example: sym40 00b783b0 line 120.
- Gain: B2 +52 / +30. Whole B is unchanged, because later stages rebuild the operand list. It is on because
  the B2 dumps show that order. It is the one rule this round with no whole-B gain.

**6. Left alone.**
- sym40 00af5b40: real keeps one hash temp for `_a12 + 4` over several definitions (a `T?` web), while the
  model splits the definition at line 199 into its own web. The reaching definitions differ, so the model's flow
  graph or CSE availability differs there. Not found.
- sym40 00b78880: the model CSEs `s154 + 8` across lines 609 to 819; real recomputes it each time.
- sym40b 00785500: line 388 against 396, where a CSE'd address is computed first. The rest is float tree shape.

**Ablation (whole B with the one rule off; final 11,641 / 6,810):**
- OPT_CP_VIEW_KILL=0: 11,615 / 6,789.
- OPT_CP_VIEW_KILL2=0: 11,641 / 6,801.
- OPT_LCP_CHAIN=0: 11,638 / 6,789.
- OPT_LCP_TAIL=0: 11,641 / 6,810.
- OPT_CP_DST_ADDR=0: 11,625 / 6,809.
- OPT_CP_DST_SYM=0: 11,631 / 6,745.
- OPT_G2_RDS=0: 11,640 / 6,809.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 17 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | 15,510 | 8,713 | 9,258 |
| B2 | **13,836** (13,723) | **8,250** (8,187) | **8,026** (7,909) |
| B3 / B4 / B5 | 13,818 / 13,644 / 12,890 | 8,098 / 7,974 / 7,488 | 8,007 / 7,952 / 7,608 |
| B12 / C3 / C4 | 13,338 / 12,793 / 12,484 | 7,719 / 7,186 / 6,981 | 7,682 / 7,410 / 7,248 |
| D2 / D23 / D34 / D3 / D4 | 12,079 / 13,271 / 13,445 / 12,575 / 12,759 | 7,041 / 7,819 / 7,809 / 7,260 / 7,390 | 7,078 / 7,692 / 7,780 / 7,344 / 7,506 |
| whole B (C5) | **11,641** of 13,167 (11,585) | **6,471** of 7,806 (6,411) | **6,810** of 7,802 (6,675) |

- Functions exact on whole B: 0 / 0 / 1.
- Whole-B fate: 17,435 / 10,391 / 10,535.
- Without the line: 11,846 / 6,802 / 6,931.
- Old directories: 10,717 / 6,069. The unseen old directory is 3 lower than in round 17.
- Interval A: 17,678 / 10,706.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 438 / 570 / 268.
- G2: 496 / 219 / 266 (was 554 / 244 / 360).
- G3: 184 / 130 / 162.

No rule came from symh40.

### 14.21 Round 19: G2's loop phase, memory-like symbols in CSE

Fitted on `sym40` + `sym40b`. `symh40` was run once, with the final configuration, for the table.

**1. What the loop phase is (10b50000.c, 10b30000.c, 10b40000.c) [C].**
- GlobalOptimize calls LoptInitFunc, then GoptOptimizeLoop (10b501b0) for each outer loop, then LoptTermFunc.
- GoptOptimizeLoop recurses through GoptOptimizeLoopHelper (10b50360), inner loops first. Per loop:
  1. If the loop has at most `_GoptLoopOptimizeThreshold` blocks: LoptSimpleCopyPropagate (`t = v; w = t` with
     the two adjacent becomes `w = v`) and GdfRemoveDeadStores.
  2. GdfCalcLoopAvail (10b396f0): availability inside the loop, the header entered from the back edges only. An
     expression that reaches itself around the loop with nothing killing it is loop-invariant.
  3. Invariant code motion: GoptCodeMotionBlock (10b504c0) on each block of the loop in order, calling
     GoptInvariantCodeMotion (10b51a60) on each tuple.
  4. LoptOptimizeLoop (10b39c50, §8.4) if the loop is under the threshold: induction variables, strength
     reduction, combining, address modes, counted loops, and a block sweep (LoptOptimizeBlocks, which runs
     GoptOptimizeBlock over the loop's blocks).
- The dumps have a section at the entry of LoptInitFunc and one at LoptTermFunc. Stage `B2L` scores that window alone,
  on c2's own input. The loop phase changes 262 of 16,526 instructions on sym40 and 119 of 10,111 on sym40b.
  The null model scores 17,194 / 9,989 there.

**2. GoptInvariantCodeMotion, as read [C].** A tuple moves to the end of the landing pad when:
- its one destination is a hash temp (SYM +0x18), and it is not an OPASSIGN (the OPASSIGN case, a symbol with no
  single definition that is dead in the loop, is not modelled);
- the expression is loop-available (step 2), and its hash-temp operands are available at the end of the pad
  (GoptInvariantCodeMotionOk);
- its block dominates every exit of the loop (LoptBlockDominatesAllExits), or the temp is already available at
  the end of the pad (after an earlier move it is: the moved temp's bit is set there);
- it has no side effect.
The moved tuple gets line 0. A too-cheap tuple (+0x1d = 3) would be copied, but that mark comes from sweep 2.

Rules:
- `OPT_LOOP_ICM` (default on) [C]. Two fitted exceptions [M]: OPPAREN and float OPCONVERTs stay (none moves in
  the dumps). A landing pad is a new block when the block before the header has a second successor (the real
  dumps show the new block). Gain: B2L +35 / +14, B2 +5 / +14, whole B +3 / +2.
  - `OPT_LOOP_ICM_VIEW` (default on) [C]: a write to a view's base, or to an overlapping field, in the loop makes
    the expression variant (sym40b 00a31170 line 287: `(int)s262` with `s262` a byte of `_v_l136`). Whole B
    +0 / +2.
  - `OPT_LOOP_ICM_ALIAS` (default on) [M]: a memory-like symbol (below) is variant in a loop with a call or an
    indirect store. No change in the final configuration (the float-convert rule covers its first case,
    sym40 00c31d50).
  - `OPT_LOOP_ICM=all` also walks the blocks of inner loops: no change.
- Examples: sym40 00587270 (`_self + 152`), 0082d480, 0095aa80, 00bad080 (`_a8 + 4` moved from the block that
  dominates the exit; the same temp in a conditional block then moves too, because it is available at the pad;
  in the outer loop's conditional blocks, lines 174 / 212 / 249, it stays), sym40b 006c9e30 (`_a24 + 4` past a
  call), 00a31170 (`_a4 * 4 + _v_l0` both tuples).

**3. Induction-variable addresses take the loop test's line (`OPT_LOOP_IV`, default on) [M].**
- A basic induction variable v: its one definition in the loop is `v = v + c` (through a temp).
- `v * c`, `(v * c) + w` (w invariant) and `v + c` (other than the increment's own value) are rebuilt on the
  line of the latch's branch. LoptStrengthReduce makes a pointer for each, and LoptBuildAddressModes gives it up
  again (§8.4) while the current line is the bottom test's. `v + w` keeps its line. Inner loops first.
- Examples: sym40 00b29820 lines 404 / 409 to 416; 008b10a0 54 to 56; sym40b 00785500, five loops.
- In the dumps: 56 of 72 such tuples (non-increment) move to the latch line. 34 others are in loops where the
  reduced pointer is kept (next point). One counter-example: sym40b 006c9e30 line 252.
- Gain: B2 +22 / +20, whole B +1 / +3.

**4. Not modelled: the reduced pointer that is kept.** When no access is at displacement 0 from v, or a derived
value is compared (sym40 0098b940: `_t1028 - 20` in the exit test), the pointer stays. A new temp, set in the
pad and stepped at the increment's line, replaces v in every derived address (`t + (c - c0)`), and v is
eliminated when nothing else reads it. Where `c0` comes from is not settled: in sym40 00b783b0 it is
`_t1096 + 4`, written as `_t1097 - 32` after the two pointers were combined. This is most of 00b783b0's and
00b78880's remaining loop-phase misses (59 and 74 on B2L).

**5. The loop's block sweep writes the value form (`OPT_LOOP_SWEEP`, default on) [C placement, M form].**
LoptOptimizeBlocks runs GoptOptimizeBlock over the loop. Inside loops, `x - c` becomes `x + -c` and `c + x`
becomes `x + c`, also where the model's sweep 1 propagated the constant earlier than c2 did (sym40 0087deb0:
`_t1033 = 1` reaches the decrements at 120 to 146 only in the loop phase). Gain: B2 +20 / +0, whole B +3 / +0.
Applied to the whole function instead of loops only it gains 27 / 0 on B2, the same on whole B.

**6. CSE: calls and indirect stores kill expressions of memory-like symbols (`OPT_CSE_ALIAS_KILL=all`,
default) [C mechanism, M test].**
- GdfCalcAvail kills an expression when a tuple may write one of its operands; a call or indirect store writes
  its alias set. The model only killed loads there.
- Memory-like (`sym_memlike`, `OPT_MEMLIKE=addr`): a view of a global, or a symbol whose own SYM +5 or whose
  equivalence base's has 0x4 (address taken). Example: sym40 00b78880, `s154 + 8` (a field of `_v_l5328`, flags
  6.82.0) recomputed at 613 and 821 after the calls at 611 and 819.
- `OPT_MEMLIKE=f2` (also the second flag byte with 0x4 and without 0x8) wrongly kills `_a12 + 4` in sym40
  00af5b40 (flags 8.6.0; c2 shares it across calls): B2 −0 / −2. `=noreg` (no 0x8 in the first byte; measured before the
  base test) lost 36 on sym40b B2 in 00785500 (fields of the unaliased `_v_l304`).
- OPINTRINSIC does not count as a call here (sym40 00d05d90: `s141 + 20` is shared across line 134's intrinsic).
- `=call` (calls only): whole B +12 / 0. `=all`: B2 +20 / 0, whole B +16 / 0.

**7. GoptRebuildHashTable after sweep 1 (`OPT_G2_REHASH`, default on) [C].** Round 18 left it out (−2 / +0 on
B2). Now B2 0 / 0, whole B +4 / 0: expressions that sweep 1's copy propagation made equal share a hash temp again
before the loop phase and CSE.

**8. Left alone.**
- sym40 00af5b40: the model now keeps the same `_a12 + 4` definitions as c2 (120, 181, 199, 301; c2 also drops
  289). The `T?` misses that remain are the webs: c2 keeps the shared name for the 120 and 199 webs, the model
  renames 199's (one definition, one use in the model). Not found.
- LoptSimpleCopyPropagate, LoptEliminateInductionVariables (sym40 00b78880 lines 904 to 956: `_t1270 = _t1204 +
  36` rematerialised at each use), the load copies at the latch line (008b10a0 `t311 = t226`; LCP folds them).

**Ablation (whole B with the one rule off; final 11,666 / 6,815; B2 13,903 / 8,060):**
- OPT_LOOP_ICM=0: 11,663 / 6,813 (B2 13,898 / 8,046).
- OPT_LOOP_IV=0: 11,665 / 6,812 (B2 13,881 / 8,040).
- OPT_LOOP_SWEEP=0: 11,663 / 6,815 (B2 13,883 / 8,060).
- OPT_LOOP_ICM_VIEW=0: 11,666 / 6,813.
- OPT_LOOP_ICM_ALIAS=0: 11,666 / 6,815.
- OPT_CSE_ALIAS_KILL=0: 11,650 / 6,815 (B2 13,881 / 8,060).
- OPT_G2_REHASH=0: 11,662 / 6,815.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 18 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B1 | 15,510 | 8,713 | 9,258 |
| B2 | **13,903** (13,836) | **8,284** (8,250) | **8,060** (8,026) |
| B3 / B4 / B5 | 13,818 / 13,644 / 12,890 | 8,098 / 7,974 / 7,488 | 8,007 / 7,952 / 7,608 |
| B12 / C3 / C4 | 13,403 / 12,837 / 12,518 | 7,752 / 7,217 / 6,999 | 7,716 / 7,444 / 7,263 |
| D2 / D23 / D34 / D3 / D4 | 12,104 / 13,317 / 13,445 / 12,575 / 12,759 | 7,043 / 7,852 / 7,809 / 7,260 / 7,390 | 7,083 / 7,726 / 7,780 / 7,344 / 7,506 |
| whole B (C5) | **11,666** of 13,167 (11,641) | **6,473** of 7,806 (6,471) | **6,815** of 7,802 (6,810) |

- Functions exact on whole B: 0 / 0 / 1.
- Whole-B fate: 17,444 / 10,393 / 10,543.
- Without the line: 11,867 / 6,802 / 6,931.
- Old directories: 10,728 / 6,062. The unseen old directory is 7 lower than in round 18.
- Interval A: 17,678 / 10,706.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 438 / 570 / 268.
- G2: 471 / 217 / 261 (was 496 / 219 / 266).
- G3: 184 / 130 / 162.

No rule came from symh40.

### 14.22 Round 20: LoptOptimizeLoop's strength reduction, the kept pointer

Fitted on `sym40` + `sym40b`. `symh40` was run once, with the final configuration, for the table.

**1. What the code does (10b30000.c, 10b40000.c).**
- LoptOptimizeLoop runs strength reduction only when LoptCalcLoopCount succeeds: the tail block is the only exit and
  the header has two predecessors [C]. Otherwise only the block sweep runs.
- LoptStrengthReduce (10b3e000) takes candidates from LoptFindCandidates. For each one it makes an induction
  variable (LoptMakeIVorRC). It inserts `t = IV` after the candidate (TupMakeUnary, TupInsertAfter) and pushes that
  tuple onto the variable's use list (SYM +0x5c). The landing pad tuples get the line of the loop's first block
  (10b3e031) [C].
- LoptCombineInductionVariables (10b46c00) [C]:
  - It pops a variable A and compares it with each later B that has the same step and type.
  - If B has fewer uses than A, or A is live after the loop, LoptReplaceInductionVariable(A, B) rewrites B's uses
    as A + (B - A), and A keeps the count.
  - Otherwise A is rewritten from B, and B becomes the new A, with the rest of the list in the same order.
  - So on a tie the later variable survives. Once it has absorbed one, it has more uses than any single-use one.
  - LoptReplaceInductionVariable(x, ..., y, diff) empties y's use list into x's: y is the one replaced (10b42f50).
  - The constant difference comes from LoptDiffToConst, or a common base from LoptGetCommonBase /
    LoptFindCommonBase (the hash definitions both expressions derive from).
- Not read: LoptFindCandidates (10b3c730; Ghidra has no body for it), so not the list order. Also not read:
  LoptBuildAddressModes' test for each use.

**2. The model (`loop_sr`, OPT_LOOP_SR=1, before OPT_LOOP_IV in each loop).**
- A candidate is `t = v + d`, where v is a pointer induction variable (one definition in the loop: `v = v + c`, type
  1004) and t is a hash temp. In counted loops only (OPT_LOOP_SR_COUNTED=1, [C]; no change on the fitted sets).
- The survivor (OPT_LOOP_SR_ORDER=fold) [C mechanism, M order]: the distinct `v + d`, in tuple order, each counted
  by its tuples, folded by Combine's rule. With one use each, that is the second candidate.
  - Kept pointers: sym40 0098b940 (`-4, -20` -> `-20`); sym40b 006c9e30 (`4, -8` -> `-8`); 010fd4c0 (`20, -8, -8`
    -> `-8`); 0095aa80 (one candidate).
  - Pairs, taking the replaced variable's candidates first: sym40 00b783b0 (`_t1096 + 4`), 00b78880 (`_t1467 + 8`).
  - Pointers given up (the survivor is the candidate without a copy, point 4): 008535d0, 00b783b0 `_t1119`, 00b78880
    `_t1527`, sym40b 00d5c720.
  - One miss: 00b783b0 `_t1129` (`-8, -4, 4`, each twice). c2 keeps `-8`; the fold gives `-4`.
  - `=min`: whole B −28 / +0. `=first`: −30 / −6.
- When the pointer stays [M, from the dumps; it agrees with §8.4's probes: the fold-back needs an access at
  displacement 0, which here is a use of v itself]:
  - OPT_LOOP_SR_ELIM: v has no use except its candidates and its increment, and it is dead after the loop. v's
    increment is deleted and P's step replaces it. Examples: 006c9e30, 010fd4c0.
  - OPT_LOOP_SR_VALUE: a candidate's value goes into a compare, or is copied into a variable. The copy is then
    deleted and the variable read as P. Examples: 0098b940 (the exit test), 0095aa80 (`_t1117 = _t1116 - 8`).
    - An argument does not count: sym40b 00d5c720 passes `_t1051 - 4` to a call and the pointer is still given up.
    - `=all` (any use that is not an address) loses 6 on sym40b B2.
  - OPT_LOOP_SR_PAIR: two variables with the same step have candidates, and their start values are `X + c1` and
    `X + c2`.
    - The one with fewer uses is rewritten from P. Its step goes, and its other uses (the `[w+0]` loads) read
      `P + (diff - d_P)`.
    - The other keeps its step, and P starts from it: `_t1097 - 32` in 00b783b0.
- What the kept pointer looks like:
  - The pad gets `h = v + d_P; P = h` on the preheader's first line. In the single case h is the candidate's own
    hash temp.
  - The candidate `v + d_P` goes, and its readers read P. Every other candidate becomes `P + (d - d_P)` on its own line.
  - P's step `P = P + c` goes right after the kept variable's increment, on its line.
- OPT_LOOP_SR_ADDRINIT [M]: when v starts as `&X` and is eliminated, the pad has `&X + d` (010fd4c0 `_v_l92 - 8`).
- OPT_LOOP_SR_VALLINE [M]: when P stays for the exit test, the other candidates take the test's line (0098b940
  `P + 16` on line 53). One case.

**3. Copies when the pointer is given up (OPT_LOOP_SR_COPY, OPT_LOOP_SR_FWD) [C mechanism, M form].**
- LoptBuildAddressModes undoes the pointer. The survivor's candidate reads `v + d` again (OPT_LOOP_IV's latch line).
- Every other candidate keeps the copy LoptStrengthReduce inserted after it: `t' = (v + d)` on the candidate's own
  line, and its readers read t'. Example: sym40 00b783b0 lines 297, 305 and 307 (`_t1119 - 4, + 8, + 12`; `+ 4`
  has none).
- Later in G2 these copies are forwarded and gone at GoptTermFunc. The model forwards them at the end of the loop
  phase in the full G2 (FWD).
- Gain: COPY is B2L only (+14 / +3). FWD=0 costs whole B −8 / −2.

**4. Left alone.**
- 010fd4c0's index variable `_t1080 * 2`: an OPMUL candidate kept as a second pointer, started at 0, stepped by 2.
- 00b78880's single-block loops (`_t1204`, `_t1402`): LoptEliminateInductionVariables rematerialises
  `_t1270 = _t1204 + 36` at each use.
- The candidate order (LoptFindCandidates) behind `_t1129`.

**Ablation (with the one rule off; final whole B 11,689 / 6,821, B2 13,952 / 8,068, B2L 17,331 / 10,046):**
- OPT_LOOP_SR=0: whole B 11,666 / 6,815, B2 13,903 / 8,060, B2L 17,257 / 10,029.
- OPT_LOOP_SR_PAIR=0: whole B 11,666 / 6,821, B2 13,915 / 8,068, B2L 17,269 / 10,046.
- OPT_LOOP_SR_VALUE=0: whole B 11,689 / 6,821, B2 13,940 / 8,068, B2L 17,308 / 10,046.
- OPT_LOOP_SR_ELIM=0: whole B 11,689 / 6,815, B2 13,952 / 8,060, B2L 17,331 / 10,030.
- OPT_LOOP_SR_COPY=0: B2L 17,317 / 10,043. Whole B and B2 are unchanged.
- OPT_LOOP_SR_FWD=0: whole B 11,681 / 6,819, B2 13,939 / 8,066.
- OPT_LOOP_SR_ADDRINIT=0: whole B 11,689 / 6,819, B2 13,952 / 8,066, B2L 17,331 / 10,044.
- OPT_LOOP_SR_VALLINE=0: B2 13,951 / 8,068, B2L 17,330 / 10,046.
- OPT_LOOP_SR_COUNTED=0: no change.

**Scores (fitted sym40 / unseen symh40 / fitted sym40b; round 19 in brackets):**

| sub-stage | sym40 | symh40 | sym40b |
|---|---|---|---|
| B2L (the loop phase alone) | **17,331** of 17,466 (17,257) | 9,914 of 10,050 | **10,046** of 10,111 (10,029) |
| B1 | 15,510 | 8,713 | 9,258 |
| B2 | **13,952** (13,903) | 8,284 (8,284) | **8,068** (8,060) |
| B3 / B4 / B5 | 13,818 / 13,644 / 12,890 | 8,098 / 7,974 / 7,488 | 8,007 / 7,952 / 7,608 |
| B12 / C3 / C4 | 13,445 / 12,876 / 12,555 | 7,752 / 7,217 / 6,999 | 7,724 / 7,452 / 7,269 |
| D2 / D23 / D34 / D3 / D4 | 12,131 / 13,363 / 13,445 / 12,575 / 12,759 | 7,043 / 7,852 / 7,809 / 7,260 / 7,390 | 7,089 / 7,734 / 7,780 / 7,344 / 7,506 |
| whole B (C5) | **11,689** of 13,167 (11,666) | 6,473 of 7,806 (6,473) | **6,821** of 7,802 (6,815) |

- Functions exact on whole B: 0 / 0 / 1.
- Whole-B fate: 17,437 / 10,393 / 10,543.
- Without the line: 11,894 / 6,802 / 6,937.
- Old directories: 10,751 / 6,062.
- Interval A: 17,678 / 10,706.
- symh40 is unchanged on whole B and on B2. Its B2L had not been scored before, so there is nothing to compare it with.

Chaining loss at Codegen (sym40 / symh40 / sym40b):
- G1: 442 / 570 / 268 (D2 gains 27 on sym40, whole B 23).
- G2: 444 / 217 / 255 (was 471 / 217 / 261).
- G3: 184 / 130 / 162.

No rule came from symh40.
