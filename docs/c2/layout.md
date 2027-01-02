# Block layout: which C++ shapes come out in which order

Scope: c2.dll 14.00.50727.762, the game flags (`/O2 /TP /MT /GS /EHsc /Gy`). This page settles the layout
questions left open in il_fg.md §12 and il.md §5.2, and adds the placement rules for common game shapes.
It builds on il_fg.md (flow graph, §7 tail merging, §8 code motion) and il.md §5.2 (rule 1, the one global
reorder). **[C]** = shown in code and confirmed by a probe; **[R]** = read in code, not probed; **[I]** =
inferred from probes.

Probes: work/scratch/layout/ (`pd.cpp`, `pz.cpp`, `ps.cpp` for shapes, `tm.c` for tail merging). Helper:

    uv run python work/scratch/layout/order.py work/scratch/layout/pd.cpp '?d8@' /O2

It prints the order of `g(N)` marker calls (N >= 10) in c1xx's IL (at `FgDFOReorderLoopRecog` entry), after the
global reorder (at `SymGarbageCollection` entry, same phase 2), and in the final listing (with the jumps
between them). `|` separates blocks.

## 1. The model in one paragraph

Layout is decided in three steps. (1) c1xx emits the blocks in source order, except where noted in §3.
(2) Phase 2 reorders once: reverse postorder of a DFS (il.md §5.2 rule 1), then loop recognition, which moves
loop exits out of loop bodies (§4) and rotates loops (§5). (3) After register allocation, only local changes:
small join blocks and epilogues are copied into the jumps that reach them (FgCodeMotion, ≤ 20 bytes), tails are
merged (§6), and FgSimpleBranchPredict turns backward jumps into the conditional ones. So to predict the order
of blocks, apply the DFS rule to c1xx's emission order, then §4 and §5. To predict which bytes repeat, apply §6
and il_fg.md §8.

### 1.1 Simulator (`tools/laysim.py`, 2026-12-13)

`tools/laysim.py` applies §2 and §4 to the IL at `FgDFOReorderLoopRecog`'s entry (`work/c2model/layexport.sh`:
`c2trace.py il --at @FgDFOReorderLoopRecog@4,@SymGarbageCollection@4,...`) and compares the block order with the IL
at the next `SymGarbageCollection` (each block placed by its first tuple that survives). On 94 held-out 15.00 /O2
Spore functions: 94 of 94 exact (only 4 change order). On 150 branch-heavy functions from the Spore answer key
(`work/c2model/lay150.txt`, 6 or more branches each; c2 scored against itself, so the lifted sources need not match):
**146 of 150 exact (97%)**; 41 change order, 37 of those exact. Two rules beyond §2 and §4 came from this set:

- Blocks that no path from the entry reaches are freed (`FgThreadDFOAndFreeDeadCode`); their tuple addresses come
  back as new tuples elsewhere, so the comparison leaves them out. **[C code]**
- A `switch` with no range check in front of it (not alone in a block that follows a branch to its default) is
  walked in table order, then the default (its first case comes last in the order); a switch behind a range check (a
  jump table) follows the lexical rule like any branch. Over the three sets, every function whose order depends on
  it fits: 12 of 12 guarded switches need the lexical order, 7 of 7 unguarded ones the table order (FUN_00d05d90
  has one of each). An earlier cut by case count (3 or fewer: table order) gave the same on the fitted sets but
  missed FUN_00e29da0, a guarded 3-case switch. The unguarded switch is presumably the one lowered to compares
  later, so its arcs are added from the case list. **[M: traced orders; the arc order in code not read]**

Left (after the dominator fix): 2 of 150 functions.
Threading arcs through goto-only blocks before the walk (all arcs, fall-through arcs, or branch arcs) makes it worse:
131 / 121 / 140 of 150 (`LAY_THREAD=1`); so the DFS sees goto-only blocks as blocks. **[M]**
Checked afterwards on 100 other branch-heavy functions (`work/c2model/layh100.txt`, nothing fitted): **96 of 100
exact**, 19 of the 21 that change order (the switch limit at 2, 3 or 4 gives 96 there too). With the range-check
rule for switches (found afterwards on the three sets together, so no longer unseen): **97 of 100**; with the
dominators computed over the reachable blocks only (an unreachable predecessor had emptied the dominator sets below
it, so a loop like FUN_007389c0's 34 -> 12 was missed): **100 of 100**, and 148 of 150 on the fitted set.

**After phase 2 the blocks of the original code never move again.** Mapping each instruction of the final IL
(`EncEmitFunc`; identified by address, opcode and line, since freed tuple addresses are reused) to its block at the
first `SymGarbageCollection`, the blocks come out in the same order in **150 of 150** branch-heavy functions
(`work/c2model/laymoves2.py`). What changes later is new code and where it goes: register allocation's edge blocks
(`FgInsertAirlockBlock` 10b28ed0 links each in **just before the block it jumps to** and retargets the branch to its
label, **[C code + trace]**), the epilogues of `MdmInsertEntryExit`, and FgCodeMotion's moves and copies of that code
(simulated: `laysim.py --motion`, 40 of 40 label orders exact on `work/c2model/layall40`, il_fg.md 8). Comparing
label addresses between passes overstates the moves (58 of 150): labels are coalesced and their tuples reused, so a
label "moves" when only its tuple was recycled.

### 1.2 Which step moved a block, on your own source (13.10)

`c2trace.py il SRC --func F --c2 13.10 --at @FgSimpleFoldCmps@4,@LgBuildLoopGraph@8,@SymGarbageCollection@4,@FgCodeMotion@4 -- FLAGS`
prints the IL, blocks in order, at four points. Follow one call or line through the sections: moved between the 1st and the
2nd, it was the DFS order (§2); between `@LgBuildLoopGraph@8` and the `@SymGarbageCollection@4` after it, a loop exit moved
out of its loop (§4). Checked on a probe: an `if (..) { h(1); goto tail; }` inside a loop stays in place in the first two and is
behind the loop's call in the third. 13.10 has no `FgDFOReorderLoopRecog` of its own, so `laysim.py` (which reads
that pass) does not run on it, and none of this reads the order the original's source had.

## 2. The DFS rule, stated so it can be applied by hand

`FgAddAllArcs` 10b28910 walks the blocks in lexical order and, for each label, adds an arc from every block
that branches to it (plus the fall-through arc from the block before). Each arc is **prepended** to its
source's successor list. So a block's successors end up in **reverse lexical order of the targets**, and the
DFS visits the lexically latest target first. In reverse postorder this gives, for a block B with successors
A (lexically earlier) and C (later): **B, then everything reachable from A that C did not reach first, then
C's region**. A join reached by both arms belongs to the region visited first (C's), and topological order
puts it after both arms. **[C]**

Consequence: for every shape in §3 with no loop and no `switch`, the order is the source order.

## 3. Shapes (probe, prediction, result)

All at /O2 with the game flags. "RPO" is the order after the phase-2 reorder.

| probe | source shape | predicted RPO | actual RPO | final layout |
|---|---|---|---|---|
| d1 | `if (x) A;` | source | source | `je` over A |
| d2 | `if (x) A; else B; J` | source | source | J (small) copied into both arms |
| d3 | `if (x) { A; return; } B` | source | source | return arm inline, then B |
| d6 | `if (a && b) A; else B` | source | source | two `je` to B |
| d7 | `if (a \|\| b) A` | source | source | `jne` to A, `je` past it |
| d15 | `if / else if / else` | source | source | join copied into each arm |
| d16 | nested `if` with an early `return` | source | source | |
| d5 | `while` with `break` and `continue` (no statements in the `break` arm) | source | source | test rotated (§5) |
| d8 | `for` with `if (..) { A; return i; }` in the body | source | **A moved after the loop** | A after the loop's bottom test, then the exit code reached by a `jmp` |
| d17 | `while` with `if (..) { A; break; }` | source | A moved after the loop | A placed after the function's last block, the exit copied into it |
| d19 | the same in an inner loop of a nested loop | (after d17) A after the inner loop | as predicted | |
| d20 | two `return` arms in one loop | (after d8) each arm after the loop | both moved, **in source order**, before the exit block | |
| sw1 (il_fg t3) | dense table `switch`, `default` written first | (from the IL) cases in source order, `default` after them | as predicted | |
| s3 | dense table `switch`, `default` in the middle | cases in source order, then `default` | as predicted | |
| d10 | 3-case `switch` (compare chain) | source (DFS rule) | **`default` first, then cases by descending value** | |
| s2 | compare-chain `switch`, values 30, 10, 20 written in that order | value order or source order (deciding test) | `default`, 30, 20, 10: **by value** | |
| s4 | sparse `switch`, 6 values | | c1xx's binary split (§3.2) | |

Every non-loop, non-switch prediction held. The two failures (d8, d10) were the two mechanisms below, and both
were then predicted correctly on fresh probes (d17, d19, d20; s2, s3).

### 3.1 Why a switch's `default` comes last, or first

There are two kinds of switch at phase 2, and they take different paths. **[C]**

- **Table switch** (dense values). c1xx itself emits the bounds check as ordinary IL before the `OPSWITCH`:
  `t = x - min; cmp t, range; OPBRANCH (above) -> default`. So `default` is the *branch target* of the
  bounds-check block, whose fall-through is the switch block. By §2 the DFS visits `default` first from the
  bounds block, and RPO places the bounds block, then the whole switch region (cases in source order, i.e.
  their lexical order), then `default`. This is the "default last, even when written first" result (il_fg t3,
  il.md §5.2 rule 5). It is the ordinary DFS rule, not a special case.
- **Compare-chain switch** (few or sparse values; the switch tuple has `+0x3c` bit 0). `FgSortFlow` 10b28b90
  deletes the switch block's arcs and rebuilds them: the `default` arc first, then `FgCaseArcs` 10b28c70,
  which recurses down the case list *before* adding each arc. The result is a successor list in case-list
  order with `default` last. c1xx's case list is **sorted by value** (s2). So the DFS visits cases in
  ascending value order and `default` last, and RPO places **`default` first, then the cases in descending
  value order** (cases that fall through into another case stay in front of it). FgLowerSwitches later turns
  the switch into the `je` chain in ascending value order, ahead of the bodies.

### 3.2 Sparse switches

For widely spread values (s4: 1, 20, 77, 300, 500, 9000) the IL at `@MscRVO@4` already holds a value split:
`cmp 300` with a branch to the upper part, a second `cmp 300` for the equal case, an `OPSWITCH` for the lower
values, and single compares for 500 and 9000. **The split is not c1xx's: c2's reader makes it** (`SwGenSwitch`
10bed250, called from `RdrGetTuples`, before any pass that can be dumped), and the rule is isel.md §9.2 to §9.4
**[C there]**:
- a switch is split when it has 4 or more compared values and its range R is ≥ 255 and > 4 × that count (/O2);
- the pivot is sorted node `N/2` unless there is a dense cluster of 4 or more values (isel.md §9.4), and the
  code is `cmp x, pivot; jg RIGHT; je pivot_case`;
- each side goes through the method choice again, so a leaf is a compare chain of at most 3 values (a
  compare-chain `OPSWITCH` or bare compares) or a table.

Applied to s4: N = 6, R = 8999, no cluster → pivot = node 3 = 300, left leaf {1, 20, 77}, right leaf {500, 9000},
which is the IL above. `work/scratch/openq/sw.cpp` **[C]**: e5 (10, 200, 3000, 40000, 500000) → pivot 3000; s8
(the s4 values plus 20000, 50000) → pivot 500, and the left side {1, 20, 77, 300} is split again at 77; d2
(1..4, 100..103: R = 102) is one table.

Block order after the phase 2 reorder (`order.py`, same probes) **[C for these three, I as a general rule]**:
left subtree, pivot's case, then (once, after the outermost pivot's case) `default`, then the right subtree;
a leaf chain lists its cases in descending value. s4: 77, 20, 1 | 300 | default | 9000, 500. s8: 20, 1 | 77 | 300 |
500 | default | 50000, 20000, 9000. e5: 200, 10 | 3000 | default | 500000, 40000. In the listing all compares
of a subtree come first (`jg je je je jne` for s4), then its bodies in that order.

### 3.3 A whole case in the middle of another one: a jump that is gone from the code (13.10)

The order is made before constants are propagated, so a branch that is folded later still counts. Probe (cl 13.10.3077 /O2, a
switch in a loop; source order 5, 10, 4, 9; case 5 holds a two-armed solver inlined twice and falls into 10) **[M]**:

| in case 4 | order in the code | instructions |
|---|---|---|
| nothing | 5: solver 1, solver 2; 10; 4; 9 | 145 |
| `if (z) goto arm;`, `int z = 0` or `bool z = false` at the top | 5: solver 1, solver 2's head and both-apply block; **4**; solver 2's arms and join; 10; 9 | 145 |
| the same with `const int z = 0`, or `if (0)` | as with nothing: the front end removes the branch | 145 |
| a test that is always false because of an earlier test of the same local | case 4 in the middle too; the earlier test is code | 151 |
| a real `if (m) goto arm;` | case 4 in the middle too | 149 |

(`arm` is the solver's first arm in its second copy; the jump falls from there through the rest of the solver.) It is the rule
of §2: the walk takes the lexically latest successor first, so the source of the jump is visited before case 5, visits the arms,
and they go behind it. The cases between the jump's source and the walk go in the middle as well: the same jump from case 9 puts
4 **and** 9 there. So a block run in the middle of another case, with no jump between them, says that its source had a path into the
later part that c2 folded; it does not say which statement that was. Paths that did the same on the probe with a source order
of 4, 5, 10, 9 (the jump at the end of solver 2's both-apply block, to the start of case 4): `if (z) goto`; `s->t = 5; if
(s->t == 4) goto` (the store stays); a real `switch` or compare on the type there (stays in the code). A `do` loop or a two-pass
`for` over the solver, a step and `continue`, a type kept in a local, and if/else instead of the switch did not.

`c2trace.py il SRC --func F --folded -- FLAGS` lists such paths of your own source: every conditional branch that is there
when the order is made and folded before Lower, and where it led.

## 4. Loop exits are moved out of the loop (LgRemoveBreakBlocks)

`LgBuildLoopGraph` 10b85e90 (called at the end of FgDFOReorderLoopRecog) runs `LgRemoveBreakBlocks1`
10b86d60 over every loop, innermost first. It walks the blocks from the loop's head to its last block. A run of
blocks that lies inside that span but does **not belong to the loop** (the block's loop chain at +0x16c does
not contain it), and whose DFO numbers do not exceed the first one's, is moved with `FgMoveBlock` to just after
the loop's last block. **[R]** for the details, **[C]** for the effect:

- Blocks that leave the loop and never come back: `if (..) { ...; return; }`, `if (..) { ...; break; }`, a
  `goto` out. An arm that is only the `break`/`return` jump itself is part of the test block and does not move
  (d5).
- Several moved runs keep their source order and sit between the loop and the code after it (d20).
- In a nested loop, a block leaving only the inner loop moves to the end of the inner loop and stays in the
  outer one (d19).

What it means in code: the loop body is contiguous, the exits come after the bottom test, and the code after
the loop is often reached by a `jmp` (or its small blocks are copied into the exits by FgCodeMotion). In a
decompilation, an exit arm whose code comes after the loop's back edge is the normal result of an `if` inside
the loop. It does not mean the source had a `goto`.

## 5. Loop rotation (zero-trip test)

`LgZtripTest1` 10b871a0 rotates a loop whose head ends in a conditional exit. It copies the **head block**
(`TupCopyUniqueList`) above the loop as the zero-trip guard, with its branch inverted, and the loop then ends in
the bottom test. Conditions, from the code and probes:

- needs `_Globopt_flag` (so not /Od), the loop not flagged +0x4c bit 0, and the loop's last block ending in a
  plain `goto` back to the head **[R]**;
- `LgHasZtripTest` 10b878a0: the head's conditional branch must leave the loop (its target is outside the loop,
  in the parent loop or at function level) **[R, not fully decoded]**;
- `LgUsefulZtripTest` 10b879b0: a one-block loop is inverted with `FgJumpInvert` instead of being copied
  **[R]**;
- `LgDontDupLoopTest` 10b87f10 refuses when the head holds inline asm (OPASM 0x2ce) or a kind-0x13 tuple with
  +0x30 == 0xde **[R]**. **There is no size limit**: a test of six calls is copied (z3) **[C]**.

| probe | loop | result |
|---|---|---|
| z1 | `while (h(x)) A` | rotated: `je` guard, A, call, `jne` back |
| z2 | `for (i = 0; i < 10; i++)` | no guard (the trip count is known), bottom test only |
| z3 | `while (h(1)+...+h(6) > 0)` | rotated; all six calls copied |
| z4 | `for (;;) { if (h(x)) break; A; }` | **rotated too**: the head ends in a conditional exit, which is all it needs |
| z6 | `while (volatile)` | rotated |
| z7 | `while (h(a) && h(b)) A` | **only the first block** (`h(a)`) is copied: the guard is `h(a)`; inside the loop, `h(b)` stays at the top as a `je` exit, and the bottom test is `h(a)` again |
| d4, d8 | `for (i = 0; i < n; i++)` | c1xx emits `init; goto test; inc: ...; test: ...; body; goto inc`; after phase 2 it is `init; guard; body; inc; bottom test` |

### 5.1 Header split (LgFindLoops)

`LgFindLoops` 10b86210 finds each header (a block with a predecessor it dominates, at a later DFO number). At
10b86487 it gives the header a fresh pre-header: a new label (tuple 0x2f2) and `FgSplitBlock` of the header's
lexical predecessor, and redirects every **entry** edge (a predecessor not dominated by the header) that
*branches* to the header's label to the new block. It does this when the header's lexical predecessor belongs
to a different loop than the header, or when an entering branch (`OPBRANCH` or a switch case) targets the
header directly; with `param_4` set (a split already happened) it does it for every header. **[R]** Not probed:
the common shapes (d4, d5, d8, z1-z7) need no split.

### 5.2 LgZtripTest1 on cl 17.00 (100496c0), and the profile

Read from the 17.00 disassembly (MSVC-2012-Decomp src/lg/ztrip.cpp, an open first attempt at 91%; the helpers are
not in that project yet) **[D]**. LgZtripTest1(loop, func) returns 1 when it rotated the loop:

1. 0 when there is no loop or `_Globopt_flag` (TLS +0xdcf4) is off.
2. Loop flag +0x4c bit 0 (irreducible): no rotation. With a profile (flag 2) the head's jcc is still
   probed (`PogoProbeZeroTripTest(func, jcc, 0)`).
3. **New in 17.00:** 0 when the head holds an instruction with opcode 0x583.
4. The tail must end in an unconditional jmp with a flow edge to the head (GrFindEdge).
5. `LgHasZtripTest` 1004a810: the head ends in a conditional branch (not flagged 8) whose target is not inside the
   loop. Its target must be in the parent loop or at function level. With a profile, a jcc the profile calls
   unconditional (PogoBranchStatusIsUncond) fails, and one PogoZTripBranchIsDead calls dead passes. On failure with
   a profile the jcc is probed and 0 returned.
6. `LgUsefulZtripTest` 10102a90: worth it when the tail does more than jump. A one-block loop (head->next == tail) is
   inverted with FgJumpInvert instead, and returns 0. It also returns 0 when the blocks between hold only jumps, or
   when the block before the tail ends in a jcc whose taken arc leaves for the parent loop.
7. `LgDontDupLoopTest` 100483b0 refuses: with any profile flag, a head jcc whose probe +0x10 is set; a tuple of kind
   0x12 with +0x48 == 0xde; kind 0x15 opcode 0x555; with any profile flag, a tuple PogoAllowZeroTripTest refuses. No
   size limit, as on 14.00.
8. **New in 17.00:** when code sits between the compare and the jcc and the exit block is in a loop's body
   (LgIsLoopBody), 0. If the exit block is not in a loop body, that code is moved to the exit and its copy goes
   into a block split off at the exit label.
9. **Profile flag 1 (/LTCG:PGI, instrumenting):** PogoPreProbeZeroTripTest(head) and PogoProbeZeroTripTest(func, jcc,
   0), then **0: an instrumented build never rotates.**
10. **Profile flag 2 (/LTCG:PGO):** when the head jcc's probe has no record by callsite (PogoLookupBranchInfoFromData)
    but PogoLookupBranchInfo finds one with +0x14 == 0 whose status is live (PogoBranchStatusIsLive), 0. Otherwise
    the 0x58f probe tuples (kind 0x14) are removed from the head and the loop is rotated.
11. The rotation: the head's test moves to the end of the block before the head; a copy goes before the tail's jmp,
    which is removed, with its target set to the head and its condition inverted (InvertCBranch, then
    `set_wasZeroTripTested(1)`, which shares its address with `set_isGcPtrRef`). The arcs are moved over
    (FgChangeSource/FgChangeSink, LgTransferDest), LgUpdateTails runs, and a goto to the exit label gets its own
    block (FgMakeGoto + FgSplitBlock). With any profile flag, PogoProbeZeroTripTest(func, jcc, copy) links the two
    tests' probes. The loop gets flag +0x4c bit 1.

**What it reads.** No block or arc counts at all. Without a profile (flag 0) the decision is purely structural:
the loop flags, the head's and tail's last tuples, the loop tree, the opcodes in the head, and LgIsLoopBody. With a profile, it reads only the branch records of the head's jcc: their status (live,
unconditional, zero-trip dead) and whether a record exists. A loop's rotation can therefore differ between a
profiled and a plain build, whatever the counts. With a profile it can also be refused because the head's branch
went both ways.

**What a profile holds for it (2026-12-19, traced on 17.00.61030 x86):** the instrumented build's probe makes four
counters of the head test's ID: @ID / @ID+1 for the visits after the first (the bottom test once rotated), @ID+2 /
@ID+3 for the first visit of each entry (the guard), and EXTRA 1 on the test's record; no SUB 1 record. On rotation
PogoProbeZeroTripTest sets the original jcc's PROBEINFO sub to 1 (the original becomes the guard and reads @ID+2/+3;
the copy at the bottom keeps sub 0) and adds a SUB 1 record; PogoFgCheckZeroTripTestsAndCalls (from
PogoLoopRecogDone) marks the guard's record and folds @ID+2/+3 back into @ID/+1 for a marked test that was not
rotated. c2force's `counts ... fill` writes the same (docs/c2/c2force.md "Loops: the zero-trip test"), and `bi@ID.0`
keys with EXTRA 0 or 1 say per loop whether the profile had it rotated.

**Can a c2force line force it?** Under a profile, yes: the `bi@` keys above. Without one c2force has no kind for it. It would fit the flow
kinds' pattern: `ztrip FUNC L<a> off`, the site named by the head jcc's line. `off` is always legal: the loop stays
as written, which is correct code. The point should be the decision, not the entry, so that the refusal keeps the
profile probes the real refusals make. LgDontDupLoopTest returning 1 does that: it is a skippable call, and every
path after it either refuses or rotates. `on` would be legal only past the structural checks (steps 1-5 and 8).
Forcing LgUsefulZtripTest or LgDontDupLoopTest is a heuristic choice; forcing LgHasZtripTest is not, because the
copy is only right when the head's branch leaves the loop. Before adding the kind, check that a rotation
difference is really LgZtripTest1's. In PogoOptShouldSeparateDeadTrace's build the guard vanished because the guard
and the bottom test were identical and a later tail merge joined them: LgZtripTest1 had returned 1 for all four
loops (c2trace). That merge is a `tailmerge` / `ftail` site, which c2force can already force.

## 6. Tail merging of two jumps: the exact size rule (the t5 `t17` anomaly)

il_fg.md §7.2 has the outline. The size check in `FgDoCommonTailMerge` 10b307e0, traced (`c2trace.py -H
10b30b06=esi>4,esi>9,esi -H 10b30b74=ebp,ebx`):

1. The walk back from both jumps finds the matched instructions.
2. The count starts at the **first** matched instruction and goes **forward**, adding each real instruction's
   `decode()` length (tuple +9 bit 0 set; `0x1e3` counts 8), **including the jump itself (5 bytes)**, and it
   stops as soon as the running total is **≥ 20** (2 at /O1).
3. The larger of the two jumps' credits (+0x1c) is added. The tails are merged only if the total is **> 20**
   (unless an earlier exception applies: a whole-block match, or FgTailMergeWithoutCheck).

So the effective rule at /O2, with no credit: **merge if the shared bytes plus 5 exceed 20, but a prefix of the
shared tail that sums to exactly 20 blocks the merge**, however long the tail is. t5 `t17` (10 + 6 + jmp 5 = 21)
merged; t20 (10 + 10, the count stops at 20) did not; a2 in t4 (call 5 + store 10 + jmp 5 = 20) did not; a3
(5 + 10 + 10 = 25) did. The credit was 0 in all of these.

Blind test (tm.c, predictions written before compiling, all 7 held) **[C]**:

| probe | shared tail (bytes, in order) | count | predicted | result |
|---|---|---|---|---|
| m1 | 10, 10, 10 | 20 (stops) | not merged | not merged |
| m2 | 10, 10, 10, 10 | 20 (stops) | not merged | not merged |
| m4 | 7, 7 + jmp 5 | 19 | not merged | not merged |
| m5 | 7, 7, 7 | 21 | merged | merged |
| m6 | 10, 7 + jmp 5 | 22 | merged | merged |
| m7 | 10, 10, 7 | 20 (stops) | not merged | not merged |
| m8 | 7, 10, 10 | 27 | merged | merged |

m7 and m8 are the same 27 bytes in a different order. For matching: if a shared tail is duplicated in the
target but merged in yours (or the reverse), look at the first instructions of the tail. Reordering two
independent stores in all arms flips the result, and so does a store of a different size (an immediate
that fits in a byte, a register source instead of an immediate).

**Where the walk stops, and which copy survives** (il_fg.md §7.5; `c2trace.py merges` prints both per pair):

- The walk back stops at the first instruction pair that differs in any operand, after register allocation:
  a call to another symbol (two functions with identical bodies are two symbols until the linker folds them),
  or a different register (the scratch rotation can give every arm its own `lea REG / push REG` register).
  Only what lies between that point and the jump counts for the 20-byte rule. **[C]** tests/data/tailmerge.c.
- The kept copy is the one at the jump that comes first in the label's reference list; the other jump is
  retargeted into it and its copy deleted. In the three-arm probe that is the **last** arm on 14.00 (the
  earlier arms jump forward into it) and the **first** arm on 13.10.3077 / 3052 (the later arms jump back),
  which is also what M&B found on 13.10 for widget_mgr::set_size ("the earlier jump keeps its copy").
  **[C for that shape; I in general]**

## 6a. Loop-head alignment: when a loop head gets an `npad` (f3decomp R1300)

The pad is decided in the encoder, while offsets are being assigned: `EncSetOffsets` (14.00 10b24480, at +0x1b1)
and again in `EncLengthenBranches` (10b24ee0) call **`AlignmentWins`** (14.00 10b243f0; 15.00 51070960;
13.10.3077 107a448f; 13.10.3052 107b3bae; the same code on all four builds, 13.10 reads the length byte at
tuple +0x16 instead of +0x1c). **[C code on every build; probe tests/data/rules/R1300_loop_pad.cpp, 180 functions,
198 loop heads per build, 0 mismatches against the rule below on all four builds]**

1. **Which labels.** The label's symbol must have flag `+0x43 & 4` (the listing shows these labels as `$LL..`
   or `$LC..` on 14.00/15.00; a `$LN..` back-edge target is never padded), and `_Speed` (/O2; the probe at /O1
   has no `npad` on any build),
   `_Globopt_flag`, `!_Wvm_flag`, `!_FWvmSafe`. On 13.10 every backward-jump target in the probe followed the rule.
   On 14.00/15.00 some x87 loops lose the flag (their head is a `$LN` label): `f[i] = f[i]*2.5f + f[i+1]` is never
   padded there, while 13.10 pads it by the rule. Why: traced, see 6a.1 below (an airlock block takes the flag and
   is deleted with it). **[C trace on all four builds, tests/data/loopheads.cpp `lh_x87`]**
2. **The rule.** Let o = the head's offset mod 16 before padding (need = 16 - o); o = 0 needs nothing.
   - **o >= 9 (need <= 7): pad**, always.
   - **o <= 8 (need >= 8):** walk the instructions from the head, summing encoded lengths (cum), and stop after
     the first CALL / RETURN / BRANCH / SWITCH tuple (kinds 15, 16, 18, 20) or once cum reaches 16. Count
     A = instructions with cum <= 16 (they would fit in the first line if the head were aligned) and F =
     instructions with o + cum <= 16 (they fit in what is left of the current line). **Pad iff F < 3 and F < A.**
   - The pad is `need` bytes: one `npad need` tuple (0xa9) before the label (`lea esp,[esp]`, `lea ecx,[ecx]`,
     `mov edi,edi`, `jmp` over a long pad...).
3. **Why f3decomp saw "<= 7, or 8 for big loops".** Their loops started with short instructions: with three
   instructions in the first 8 bytes, F >= 3 for every need >= 8 and nothing is padded. A need of 8 is padded when
   fewer than 3 instructions fit in 8 bytes (an outer loop starting with a 6-byte compare). **Needs of 9 to 15 are
   padded too** when the head's first instructions are long: in the probe 9, 10, 11, 12, 13, 14 and 15 all occur
   padded. Example (probe f82, o = 2): `mov eax, ecx` (2), `and eax, 63` (3), `add DWORD PTR _g[eax*4], 1234567H`
   (11): F = 2 (the 11-byte add would cross the line), A = 3, so a 14-byte pad. That is how the 14 pad bytes of
   their 0x00715d80 arise.
4. **For matching.** A pad present in one listing and missing in the other comes from the head's offset (code
   before the loop) or from the first one to three instructions of the loop body; nothing else is read.

### 6a.1 Where the flag comes from and where it goes (T36; `c2trace.py loopheads`)

Every write of bit 2 at the label symbol's flag word (+0x43 on 14.00/15.00, +0x3f on 13.10, where the symbol is
4 bytes shorter: the label number is +0x3f on 14.00/15.00 and the key +0x28 on 13.10, which is the listing's
`$L<n>`), found by scanning each c2.dll and traced (`sites` in tools/c2rs/crates/trace/src/loops.rs has the addresses) **[C code + trace,
all four builds]**:

| site | what | 13.10.3052 / 3077 | 14.00 | 15.00 |
|---|---|---|---|---|
| set | `LgFindLoops` (called from `LgBuildLoopGraph` in `dop2_InitialOptsAndSetup`): the loop's head block's label, before it inserts the preheader label (unflagged) | 10754112 / 1074dd0f | +0x319 | 510cdf5d |
| set | `LurUnrollModuloDoLoop` (`dop2_PreLowerGlobalOpts`): the unrolled loop's head (13.10: `or ebp, 4`) | 1080f745 / 1080f775 | +0x9f | 510dda08 |
| copy | `FgCoalesceLabel`, `FgCoalesceLabelGroup`, `FgCoalesceLabelGroupBlks`: two labels at one place become one, the kept one gets the removed one's flag (and bit 0x10) | yes | yes | yes |
| move | `FgInsertAirlockBlock`: an edge into the head is split by a new block; the flag goes from the head's label to the new block's label | none | +0x333 | 51075925 |
| clear | `LoptRemoveEmptyLoop` (13.10: `and ecx, ~4`) | 1072b37d / 1072b375 | +0x2b5 | 51093c15 |
| test | `EncSetOffsets` / `EncLengthenBranches` -> `AlignmentWins(o, label tuple)` (eax = o, stack = the tuple), only for a flagged label with o != 0 | | | |

(Also set: the strlen / strcmp intrinsic expansions' loops, `do_strlen2`, `do_strcmp`; not traced.)

1. **Every natural loop is flagged.** `for`, `while`, guarded `do`-`while`, `for(;;)` with the break at the top or
   at the bottom, and both `goto` forms of the same loop all got the flag from `LgFindLoops` and the same pad (14
   spellings of `lh_call`'s loop on all four builds). The loop's spelling never removes a pad by itself; it can move
   the head (a different first instruction or code before it), which is the offset case.
2. **The flag is lost only by moving or clearing it.** On 14.00/15.00 the x87 constraint pass
   (`InsertConstraintAirLockBlockBetween`, `dop2_CodegenUpdate`) puts an airlock block on the edges into an x87
   loop's head (rolled and unrolled), and `FgInsertAirlockBlock` moves the flag to the airlock's label. When the
   airlock stays empty, `FgDoLateFlowOptsOnce` -> `FgRemoveLabelIfUnused` -> `TupRemoveLabel` deletes it in
   `dop2_PostCodegenFlowOpts`, and the flag goes with it: the head ends as `$LN`/`$LC` without the flag and is
   never padded. 13.10 has no airlock (FPColor), so the same loop keeps the flag and is padded by the rule. An
   empty loop that is removed (`LoptRemoveEmptyLoop`) loses it too, but has no head left.
3. **Against an original** (`loopheads --orig ORIG.s`): for each pad one side has (c2force's `pad_diffs`), the rule
   is applied to the original's head at its own offset (its address mod 16 before its pad, its instruction
   lengths). If the rule would pad it there with the flag, the original's label had no flag (**FLAG**: the history
   of ours says where ours got it; on 14.00/15.00 an x87 loop is the usual reason); if not, the head's offset is
   the cause (**OFFSET**: the code before the loop differs, fix that, not the loop).
4. **M&B 0x40dc50** (`vector<vector4>::_Insert_n`, 13.10.3052, forced with `r1.c2force`): `npad 1` before
   `$L88391` (the `fill_range(where, where + _Count, _Tmp)` loop at line 1559, flag from `LgFindLoops`, o = 15).
   **OFFSET**, not the flag: the original's loop is the same up to the `je` (both at +0x2c4..+0x2cd), then loads
   `_Tmp`'s +8 and +12 into esi / edx *before* the head (6 bytes: `mov edx,[ebp-0x68]; mov esi,[ebp-0x6c]`,
   `jne 0x40df25` goes back past them), so its head is at +0x2d5, o = 5, F = 4: not padded. Ours loads all four
   fields inside the loop. Every loop spelling (14 variants: the helper respelled, a copy of it for this call) keeps
   the pad or changes the code more (bdiff 8 -> 83). The difference is the allocation of `_Tmp`'s fields over the
   loop (two held in registers across it), not the pad.

## 7. Open

- The sparse-switch split: settled in §3.2 (it is c2's reader; isel.md §9.4 has the pivot rule).
- §5.1 header split: not probed. A probe needs a loop entered by a branch to its head (a `goto` into a
  `while`, or a loop right after a `switch` case label).
- **Credit (+0x1c): settled; it exists but left no trace in the final code of any probe.** Trace of
  `size + credit` at 10b30b74 (`ebp`; limit in `ebx`) on `work/scratch/openq/tmc.c`, three arms jumping to one
  join, two of them sharing 10 + 7 + jmp = 22 bytes and the third only the 7-byte store (12 with the jump)
  **[C]**:
  - Credit is per `FgTryCommonTailMerge` call: it is cleared for every jump at the start of the call
    (il_fg.md §7.2), and the pairs are tried from the **lexically last** jump backwards (the label's
    reference list is newest first). So credit only reaches a jump that lies *before* the pair that merged.
    c1 and c6 (short arm written last): the pairs come out 12, 12, 22; the two short pairs are refused before
    the long pair merges, and later calls start from 0 again. c3 and c5 (short arm written first): 22
    (merged), then 12 + 20 = 32 > 20, so the short arm **is** merged into the shared store. c4 (short arm in
    the middle): 12, 22, no credit use.
  - The merge that credit buys is undone. Its shared piece is by construction at most 15 bytes (otherwise it
    would pass without credit), and `FgCodeMotion` copies a join block of ≤ 20 bytes back into the jumps that
    reach it (il_fg.md §8). c3 and c5 end with two copies of `mov BYTE PTR _b1, 21` exactly like c1 and c6,
    with a tail-call join (c3) and with a 40-byte join (c5).
  - For matching: ignore credit. The order of the arms decides which pairs are tried first, but in these
    shapes the bytes do not depend on it. Not tried: /O1 (limit 2, where the size test rarely fails anyway)
    and a join that `FgCodeMotion` refuses to copy for another reason.
- The exact DFO condition that ends a moved run in LgRemoveBreakBlocks1. All probed runs were one block.

## 8. Profile-guided block order (cl 17.00.61030)

Scope: the block order and the hot/cold split a profile gives, which MSVC-2012-Decomp's `layout` and `forced` functions
need (c2.dll is a profile-guided build) and which tools/prove_layout.py today only reads off the original and forces.
Read from c2 itself, MSVC-2012-Decomp's target (the x64-code c2.dll, its VAs below) and the x86-code c2 of the same
build (`--c2 17.00-x86`, base 50d60000, the same functions with other BLOCK offsets). **[S]** = the project's
byte-exact source; **[D]** = read in the disassembly (`tools/task.py VA`); **[T]** = checked on traced profiled links
(§8.4).

### 8.1 Which code orders blocks

- **Not layout.obj or pogolayout.obj.** LayoutCreateGraph 10212df0, LayoutEdgeCompare 10212e40, LayoutNodeCompare
  10213090, LayoutRecordInvocationCounts 102130c0, LogGetComponent 10213460, LogMakeEdge 10213490 and
  LogSubComponentEdge 102134c0 **[S]** build a graph of `tagCALLGRAPHNODE`s weighted by invocation counts: procedure
  placement in the image (Pettis-Hansen style). PogoCreateFinalOrder 102035a0 **[S]** lists the entry symbols for that
  order. PogoLookupBranchInfo 10204cc0 / PogoLookupBranchInfoFromData 10204ce0 **[S]** find a branch probe's record;
  PogoSetBranchProb 10207330 **[S]** sets its probability, taken * 10^8 / (taken + not taken), and
  PogoTupInvertCBranch swaps the two counts when a branch is inverted. None of them orders blocks.
- **pogoopt.obj does**, from `dop2_FinalFlowOpts` 100486d0 **[D]**: `FgDoLateFlowOpts(mode 2)`; if PogoMasterFlag == 2,
  PogoOptAnnotationDirectedCodeMotion 10213730; **if the function's profile flag (TLS +0x1073c) == 2,
  PogoOptCodeMotion 10213fc0**; then FgCodeMotion (pass 1, its block moves, is off when the flag is set; pass 2, the
  tail copies, runs with a profile branch of its own), MdmOptimizeProlog, FgCoalesceLabels,
  FgRemoveAllDeadCodeAfterBranchOrReturn. c2force's `layout` point (docs/c2/c2force.md "cl 17.00") is right after
  the PogoOptCodeMotion call, so a forced order replaces exactly what this pass decides.
- **Without a profile** the flag is 0 and PogoOptCodeMotion never runs: the order is the phase-2 reorder and the loop
  passes of §2 to §5 (17.00 names: FgDFOReorderLoopRecogEx 10107f20 -> FgThreadDFOAndFreeDeadCode 10108620,
  FgChangeNextToDFOEx 10107f80, LgBuildLoopGraph 100b63f0; FgAddAllArcs 101099a0, FgSortFlow 10108b20, FgCaseArcs
  101a6050; LgRemoveBreakBlocks1 1004a6b0, LgZtripTest1 100496c0, LgFindLoops 10072360) and FgCodeMotion 10048d90
  pass 1 (FgCanMoveCode 10049530, FgSafeLocation 10049620). §2 to §5 were established on 14.00; this section did not
  re-check them on 17.00. That order is also the lexical order the profiled pass starts from.

PogoOptCodeMotion 10213fc0 **[D]**: PogoOptTotalTaken; PogoOptPeeps 10215080 (branch peepholes from the counts);
**PogoOptBuildRuns 10213cb0**; then PogoOptTotalTaken and PogoOptBranchPairPeep 102139b0. The peepholes change
branches, not the block order, and are not modelled. 14.00 has the same pass (src/c2/pogoopt.c, a non-matching
draft); its functions read the same, except as noted.

### 8.2 PogoOptBuildRuns, step by step **[D, T]**

Blocks are the minimal flow graph's, numbered in lexical order; block 0 (the entry) and the last block (the exit)
are marked used and never move. Counts: BLOCK +0xd0 (x86-code c2 +0x190), ARC +0x18.

1. **PogoOptPrepTraceFormation 10215480.** Builds the minimal flow graph, PogoOptCanonFlowGraph 10213f60 **[S]** (every
   fall-through becomes an explicit jump, so any order is legal), dominators. Marks used: the entry, the exit, the
   block before the exit when the exit starts right after a label, and every block from the first one holding a
   0x59f tuple (an existing separated-code pragma) to the end. Flags a block **loop-closing** (+0x100000) when it has
   one predecessor P and one successor, P comes later, and the block just before it has a successor in (b, P].
2. **PogoOptFormTracesCoreImpact 10214950** (through g_1001d510). The unused blocks, sorted by PogoQuickSortBlocks
   10216390: **count descending, then block number** (when the range starts at block 1 the first and last entries
   are left out of the sort: `hi = n - skip - 1`; the whole-function call starts at 0). Each unused block in that
   order seeds a trace: grown forwards with FindBestSuccessor until it returns none, then backwards from the seed
   with FindBestPredecessor. Both take minPct = 0x33 (51).
3. **PogoOptFindBestSuccessorFull 10214590** of b (FindBestPredecessorFull 10214310 is its mirror):
   - an arc to s is a **back arc** when s <= b and s is loop-closing or dominates b; seeing one sets `sawBack`;
   - a candidate s is unused, in range, not loop-closing, and both the arc and s have a positive count;
   - s must be **mutual**: no other unused predecessor p of s has a larger arc into s, unless s <= p and s dominates p
     (no loop-closing exemption here). The predecessor search asks the same of p's other successors, and there a
     loop-closing successor is exempt too;
   - the heaviest such arc wins, ties to the first in the successor list (c2 lists the latest target first);
   - it is taken outright when `sawBack` or b does not have exactly two successors; otherwise only when
     arc * 100 / count(b) >= 51. So a two-way branch extends the trace only through an arm of 51% or more.
   - b with count 0: a successor that has count 0 and one predecessor, is unused, in range and not behind a back
     arc. The fall-through block wins at once when it qualifies; otherwise the **last** one in list order.
   - The predecessor search returns at once a qualifying predecessor that is loop-closing.
   - Read from MSVC-2012-Decomp's source (src/pogoopt/best.cpp, 98% each, register allocation only) **[S]**: block
     and arc counts as signed 64-bit values, the used and loop-closing flags, block numbers, the dominator bit vectors.
     tools/pgolayout.py's best_succ / best_pred agree with it on every point above.
4. **PogoOptSplitTraces 102161a0 / PogoOptTraceIsDead 10216310.** A trace is dead when its first block's count is 0
   (with flaky counts or EH flags in FUNC +0xe4 & 0x4a00000: when all its blocks are 0). Both lists keep seed order.
5. **PogoOptReorderTracesImpactAffinityMod 102158d0** (through g_1001d518). First the trace holding the entry's
   successor. Then, repeatedly, among the traces left: one that has a predecessor block 0 is taken at once; else the
   one with the largest weight = sum of the arc counts into its blocks from blocks of placed traces (only from blocks
   with a nonzero count), plus the arc from the last placed block to its first block when that block ends in a jump.
   Ties go to the earlier seed. The x64-code c2 also places, right after the entry trace, the first trace holding an
   0x595 tuple when the entry trace has none; the x86-code c2 (which built c2.dll's x86 code) has no such rule.
6. **Moves.** PogoOptReorderTrace 102158a0 / PogoOptMoveBlock 10214ef0 put the live traces after block 0 in that
   order, dropping a jump to the new next block or inverting a jcc around it.
7. **Dead traces, PogoOptSeparateDeadTraces 10215d00** (MSVC-2012-Decomp src/pogoopt/deadtrace.cpp, 95% and 96%,
   register allocation only **[S]**). It runs **after the moves of step 6**: the code is now the entry, the live
   traces, then every other block in lexical order. The exit's count is set to 0, and so is the block before it
   when the exit starts with a label. PogoOptInitSeparation 10214c00 walks the code with a running byte offset from
   1 (a jcc 6, a jmp 5, a switch 8 per case with a table or 10, else `csize`) and stores it on every label, branch
   and switch. Walking back from the last block, it clears the offsets of the trailing blocks that have no count,
   which here are the dead region, and returns where that region starts (`deadStart`). With flaky counts the labels
   in the dead traces are cleared as well. Each dead trace, in seed order: a one-block trace whose first instruction
   is a jmp or a return, or that has no instruction, **stays**; otherwise PogoOptShouldSeparateDeadTrace 10215e90
   decides:
   - a trace holding a switch is separated;
   - a trace that no numbered (that is, live) branch or table case refers to is separated. Falling into it from
     the block before is not a reference;
   - otherwise the score is the trace's bytes in the cold section: each instruction's `csize`; a branch out of it to
     live code 2 bytes when the target is within 128 bytes of `deadStart`, else 5 for a jmp and 6 for a jcc, and a
     jmp to a live block that ends in a return the size of that block's code instead (it would be copied); a branch
     to a dead block other than the trace's next one 5 / 6; less 3 for each live jmp into the trace and 4 for each
     live jcc, when that branch is within 128 bytes of `deadStart`; less 4 for each case of a live table switch; less
     5 when the block before the trace in the code has a count and does not end in a jmp or a return. That block is
     the last live block for the trace whose first block comes first among the unmoved blocks; for any other trace
     it is a dead block, so the 5 never applies to it. **Separated when the score is over 10.**

   The dead traces then follow the live ones: those that stay, then the separated ones, which PogoOptSeparateDeadCode
   10215c00 moves to the cold section from the first of them. tools/pgolayout.py `separate_dead` / `should_separate`
   implement this with instruction counts times 3 bytes in place of `csize` (a listing has no byte sizes).

On 2,896 dead traces of the test links (§8.4): traces of two or more blocks were separated 99.5% of the time (681
of 684); one-block traces 1,787 of 2,212. The no-reference rule checks out on the same traces: of the 1,577 that no
live branch enters (a fall-through from the block before does not count), 1,565 were separated. All 12 that stayed
were one-block traces with no predecessor at all. The traces live branches do enter need the byte score, and the
pack holds no sizes.

### 8.3 Can the order be predicted?

**Yes, given the counts.** The pass is deterministic in (lexical block order, successor lists, block and arc counts):
no hashing, no addresses, no state from other functions. The order of the live blocks needs only the counts and the
CFG; the cold split needs byte sizes as well (the 10-byte rule), and ties need c2's predecessor-list order (the
order in which jumps to a label were made, which no listing shows; with ascending source order instead, 452 of 453
test functions come out the same).

**Without the counts, no.** With every branch guessed 50/50 the model gets c2's order in 93 of the same 453
functions, mostly small ones. The profile matters at every two-way branch whose arms are near 51%.

**Backwards, partly.** An order fixes relations, not values: each block's successor in a trace was the heaviest
mutual arc and, at a two-way branch without a back arc, at least 51% of the block's count; trace seeds are in
falling count order; the trace placed next had the largest arc weight from the placed ones; a separated block had
count 0. `tools/pgolayout.py search` finds branch odds that satisfy them (§8.5).

### 8.4 Ground truth: traced profiled links (tools/pgolayout_trace.py)

cl 17.00.61030 x86 with VS 2012's pgort110 / pgodb110 builds real PGO images under wine (`/GL`, `/LTCG:PGI`, a run,
`/LTCG:PGO`); the optimizing link runs with c2trace.dll, which logs each block at trace formation (number, count,
flags, successor arcs with counts, predecessor order) and c2's own PogoOptMoveBlock calls. Twenty random programs
(`gen`: if/else nests, loops with break/continue, switches, early returns; 8 functions each, 2,000 to 3,000 calls)
under three profiles each: **453 functions** of 3 to 164 blocks, kept in tests/data/pgolayout/traced453.json
(`check` reads it like a run directory).

| model input | c2's whole order | live part |
|---|---|---|
| traced counts, c2's predecessor order, c2's own cold-split choices (`check --oracle`) | **453 of 453** | 453 |
| traced counts, cold split never taken (`check`; the pack has no byte sizes, so the score cannot run) | 366 | **453** |
| traced counts, ascending predecessor order | 452 | 452 |
| counts guessed (every successor equally likely, `check --guess`) | 93 | 93 |

### 8.5 MSVC-2012-Decomp's forced functions

Input: `tools/pgolayout_trace.py forced ../MSVC-2012-Decomp b12.json` compiles each `forced` marker that carries an
order (its extra lines plus c2force `blocks`) with prove_layout's settings and keeps the listing; `tools/pgolayout.py
search b12.json` maps the listing to a flow graph (listing block k = flow-graph block k + 1; the entry and exit
blocks added), derives counts from branch odds by solving the flow equations, runs the model, and tries odds from
{0, 2, 20, 50, 80, 98, 100%} at each jcc (every combination up to 3,000, else 3,000 random ones). The cold split is
PogoOptShouldSeparateDeadTrace's byte score (§8.2 step 7) with 3 bytes per instruction, since the listing has no
sizes; until 2026-12-18 it was a guess: several blocks, or one block of 3 or more instructions, go cold. 573 forced
functions on 2026-12-18 (listings in tests/data/pgolayout/forced573.json):

| | exact order, cold split included | loose: no cold split, one-instruction blocks dropped |
|---|---|---|
| every branch 50/50 | 104 (18%) | 230 (40%) |
| some odds from the grid give it | **465 (81%)**; 462 with the old guess | **561 (98%)** |

With every branch 50/50 no block has count 0, so there are no dead traces and the cold rule does not change the
first row. In the search, the byte score beats the old guess by 3. With 2 or 4 bytes per instruction it scores
1 to 2 fewer; treating any one-instruction block as a jmp also scores fewer. The rest of the cold-split misses need
real sizes.

"Loose" leaves out what the listing cannot pin down: where c2 puts a block that holds only a jump or a single
instruction (prove_layout's orders place them by convention) and the cold split. Of the 12 functions no odds
reproduce even loosely, most have a loop entered by a jump to its test (`jmp L2; L1: ...; L2: jcc L1`), where the
model puts the test block first and c2 the body. The listing comes from a build without a profile, so its lexical
order and the loop-closing flags derived from it may not be what the profiled build started from; not resolved.
Free counts (any arc count, not only
consistent flow) reproduce 58 of the 100 functions the grid misses with the cold split counted.

So: **the order is a function of the counts; the counts are not in the binary.** For a function to decompile, the
practical use is the reverse: `search` says which branches must be hot or cold for the proven order, and a forced
order that no counts explain flags a listing or marker problem.

### 8.6 What to decompile next

The model above comes from the disassembly; these are the functions it rests on (MSVC-2012-Decomp `data/functions.csv`,
size in bytes, status on 2026-12-18). Order: what decides the live order first, then the cold split, then plumbing.

| # | function | VA | size | status |
|---|---|---|---|---|
| 1 | PogoOptFindBestSuccessorFull | 10214590 | 598 | open 98% (regalloc) |
| 2 | PogoOptFindBestPredecessorFull | 10214310 | 640 | open 98% (regalloc) |
| 3 | PogoOptFormTracesCoreImpact | 10214950 | 409 | open |
| 4 | PogoOptReorderTracesImpactAffinityMod | 102158d0 | 467 | open |
| 5 | PogoOptPrepTraceFormation | 10215480 | 425 | open |
| 6 | PogoQuickSortBlocks | 10216390 | 241 | open |
| 7 | PogoOptShouldSeparateDeadTrace | 10215e90 | 781 | open 96% (regalloc) |
| 8 | PogoOptSeparateDeadTraces | 10215d00 | 400 | open 95% (regalloc, TLS split) |
| 9 | PogoOptInitSeparation | 10214c00 | 412 | open |
| 10 | PogoOptBuildRuns | 10213cb0 | 270 | open |
| 11 | PogoOptMoveBlock | 10214ef0 | 396 | open |
| 12 | PogoOptTraceIsDead / SplitTraces / ReorderTrace | 10216310 / 102161a0 / 102158a0 | 94 / 55 / 45 | open |
| 13 | PogoOptCodeMotion (2 bytes off), PogoOptCanonBlock | 10213fc0 / 10213dc0 | 112 / 409 | open |
| 14 | PogoOptPeeps, PogoOptBranchPairPeep (branch shapes, not order) | 10215080 / 102139b0 | 1013 / 768 | open |
| 15 | PogoOptSeparateDeadCode, PogoOptRelocateSepCode, FormTracesAndMetaBlock, MergeForMetaBlock | 10215c00 / 10215630 / 102148a0 / 10214e00 | 253 / 383 / 168 / 164 | open |

Done: PogoOptFormTraces 10214820 and PogoOptCanonFlowGraph 10213f60 (exact).

Without a profile (§8.1), the order-deciding functions, largest gaps first:

| function | VA | size | status |
|---|---|---|---|
| FgCodeMotion | 10048d90 | 1820 | none |
| LgZtripTest1 | 100496c0 | 1225 | none |
| LgFindLoops | 10072360 | 1000 | none |
| LgBuildLoopGraph | 100b63f0 | 514 | none |
| LgRemoveBreakBlocks1 | 1004a6b0 | 350 | none |
| FgChangeNextToDFOEx | 10107f80 | 279 | none |
| FgSimpleBranchPredict | 1018e9a0 | 256 | none |
| dop2_FinalFlowOpts | 100486d0 | 307 | not started |
| FgAddAllArcs, FgThreadDFOAndFreeDeadCode, FgSortFlow, FgCaseArcs, FgDFOReorderLoopRecogEx | 101099a0 / 10108620 / 10108b20 / 101a6050 / 10107f20 | 602 / 134 / 83 / 71 / 82 | open |
| FgCanMoveCode, FgSafeLocation, FgMoveBlock | 10049530 / 10049620 / 1004b190 | 231 / 60 / 121 | open |

Not modelled: PogoOptPeeps / BranchPairPeep, EH meta-blocks (PogoOptFormTracesAndMetaBlock; the probe programs have no
EH), the x64-code c2's 0x595 rule, and switch arcs in c2force listings (`ends` rows are taken as returns).

### 8.7 Giving a compile the counts (c2force `counts`, 2026-12-18)

The order needs counts, and the counts are not in the binary; c2force's `counts` line (docs/c2/c2force.md "Profile
counts") gives c2 a profile in a compile that has none, so a decompiled function can be built under the counts §8.5's
`search` proposes, with no `.pgd` and no profiled link. Replaying 29 traced functions' real profiles this way gives the
`/LTCG:PGO` build's code for all 29 (`tools/pgolayout_trace.py replay`).

What c2 needs before the counts are used, beyond the profile flag (TLS +0x10700 = 2): the master flag from read time
(the reader turns switches into value probes), the counters in the profile context (+0x1c) with their record words
(+0x20), a branch record per branch (context +0x18; LgZtripTest1 rotates a loop only when its record says the
instrumented build did, or the branch is not live), the value tables, a database header (its total scales hot and
cold), and annotation left to PogoLoopRecogDone when the function has loops. PogoFgAnnotateFlowGraph then copies the
counters onto arcs (ARC +0x18) and blocks (BLOCK +0x190; x64-code c2 +0xd0), propagates, and drops the profile when a
block's in and out counts differ. `counts ... fill` derives a consistent set from a few branch odds.

On three tail-merge functions of the x64-code c2 the profile stays on and the code changes. FgTailMergeWithoutCheck
(0x10197990) with `counts entry=1000 fill L2#4=1/0 L5#4=1/0 L8#4=1/0` (the opcode-range test always true) and
`reg t esi` moves the opcode-range tails out of line as the original's cold pieces do: 226 bytes in the function's
range against the original's 223 (352 without counts); what is left is the constant 0x54d, which the original keeps in
ebx, and the hot part's order. FgTryCommonTailMerge (0x100b4d10) goes from 294 to 283 bytes (original 252) and
FgDoCommonTailMerge (0x100b4e10) does not get closer with `fill` alone; neither has been searched.
