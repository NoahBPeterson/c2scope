# How much of c2 we model (x86, cl 14.00 / 15.00)

Started 2026-12-13 for the goal "a complete model of c2's decisions". Each row is one decision c2 makes, in pipeline
order. **Feed** says where a model's inputs come from:

- **R (replay):** read from a trace of the same compile. A 100% score here is a score against a correct history.
- **W (what-if):** a base trace plus an edit, checked against a real compile of the edited source.
- **P (probes):** written rules, predicted before compiling small probes. End-to-end, but only on probes.
- **E (end-to-end):** predicted with no trace of that compile.

"Complete" means every row has a model, and every model runs on E inputs: c2's IL at the pass's entry, computed
by the model of the pass before. The order of work is the "Plan" section.

## Decisions

| # | Decision (c2 functions) | Docs, tool | Accuracy as measured | Feed | Open |
|---|---|---|---|---|---|
| 1 | Compile order (CgBuildCallGraph, CgBottomUpOrder) | il_pipeline 4.2, inline.md; `c2inline --order` | traces | R/P | 13.10 callers before callees |
| 2 | Inlining (Inline, ICGD, InlBenefit) | inline.md; c2inline.py | probes 5 of 6; M&B 88.7% of 6,072 sites from bytes | P, E | block weights observed, not read; /O1; LTCG/PGO |
| 3 | GlobalOptimize: CSE, copy-prop, dead stores, constants | opt.md 2-7 and 14, loadcse.md, tools/optsim.py | 111 of 122 statements held (opt 13). At scale, optsim B (PreLower→Codegen) on the symbol-table dumps (fitted on sym40 + sym40b, unseen symh40, opt.md 14.22): instructions after the pass 11,689 of 13,167 on sym40 (null 4,965), 6,821 of 7,802 on sym40b (null 3,164; 6,343 before it was fitted on) and 6,473 of 7,806 unseen (null 2,374), functions exact 0 / 1 (sym40b 01156800) / 0 unseen; fate 17,437 of 18,211 and 10,393 of 11,020 (old dumps without symbols: 10,751 / 6,062). Per sub-stage (model / null): B1 GlobalOptimize to HshBuildTable 15,510/10,672 and 8,713/5,551 (sym40b 9,258/6,715); B2 sweeps, loop phase, CSE, clean-up 13,952/10,437 and 8,284/5,980 (sym40b 8,068/5,998); B2L the loop phase alone 17,331 of 17,466 and 9,914 of 10,050 (sym40b 10,046 of 10,111); B3 OptFuncExpr 13,818/11,675 and 8,098/6,745; B4 Opeq, Mul2Shift 13,644/13,494 and 7,974/7,819; B5 AddrModes 12,890/9,627 and 7,488/5,662. Chaining loss at Codegen, fitted/unseen: G1 442/570, G2 444/217, G3 184/130 (G1 was 801/1,033 before G1 stopped depending on the groups after it, opt.md 14.16) (G2 does not amplify G1's differences; its loss is its own misses carried). Read from the code: GoptCanonicalize, the SDSU paren gate, GoptLocalCopyPropagation, GoptCommonSubExpression, GoptFindCopyValue, ItfMovableInRange/ItfPartialInterf (frame-struct fields interfere by offset), SDSU's OptExpr call on the rebuilt tree, SDSU's substitution wrappers (OPCONVERT on a type mismatch, folded by retyping; OPASSIGN; float paren), SduMoveTreeBefore's operand-order layout, GoptReverseCopyProp's GoptReferencedInFlow checks (range strictly between def and copy, both operand lists, ItfPartialInterf; it queues only kind-3 temps, so `_t` copies merge in GdfInstrLiveDead when adjacent, after SUCP clears the tuples between; a call result is checked against its alias set, GoptSingleUseCopyPropLegal; opt.md 14.17-14.18), GoptLocalCopyPropagation's paren of a hash temp as a copy (a hash temp: a web that is not one definition and one use, GoptRebuildSdsu), GlobalOptimize's G1 order (GdfInstrLiveDead merges only an OPASSIGN right before the copy, X dead after; the copy may be a store and X an unnamed local; run after each SUCP; SUCP's pairs re-checked within a sweep; ItfMovableInRange: overlapping field writes, an indirect read survives a write to a symbol without SYM +5 0x4; opt.md 14.19), G2's copy kills through views and copies into address-taken locals and struct fields, LCP's chained parens (opt.md 14.20), G2's loop phase: invariant code motion (GoptInvariantCodeMotion's conditions; float converts and parens stay), induction-variable addresses rebuilt on the loop test's line, the loop block sweep's value form, GoptRebuildHashTable after sweep 1, and calls / indirect stores killing CSEs of address-taken symbols (opt.md 14.21), LoptOptimizeLoop's strength reduction: the kept pointer (only counted loops; one pointer per step, Combine's survivor by use count; kept when the variable is eliminated, the pointer feeds a compare or a variable, or two variables of the same step combine), the IV copies of a pointer given up again (opt.md 14.22), the G5 flow pass left off on fitted evidence, symbol writes kill only overlapping copies in G2, AddrModes' leaf and shape rules (isel.md A0/A1); EH rule 4a, SDSU through a view (per definition, constants too) and the narrowing modelled; B1 misses charged to the deciding pass: SDSU#1 about two-thirds. Interval A (reader→PreLower): 17,678 of 18,211 fitted, 10,706 of 11,020 unseen | P, E | B1: 1,573 misses, 874 decided by SDSU#1 (rebuilt-tree shapes), 303 the model's own over-changes; why real stops forwarding s5 into two float reads (INTRIN_PAS's sym40b loss) open; a parenthesis of a common value kept or not (00785500 vs 005ed750) open; retargeted branches' new label names unpredictable; fields as SDSU variables stay off (SYM +0x36 0x8, now in the dumps, is never set on them by the first SDSU); new view symbols' names (narrowing) unpredictable; B2 sweep 2 + CSE; G5 flow threading off (fitted removals all right, no stale labels on fitted; unseen loss unexplained); loop phase not modelled; F3 0x00ad1250 double load |
| 4 | Loop opts: rotation, invariant motion, strength reduction, unrolling | opt.md 8, loopopt.md | probes on 4 builds | P | LoptFindCandidates modes 2, 3 |
| 5 | Instruction selection and lowering | isel.md 1-10, 15; `iselsim.py` | 84 of 92 rules held; Lower's opcode from the IL at dop2_Codegen (iselsim): 12,465 of 12,486 fitted, 7,228 of 7,232 unseen (most-common-opcode baseline on the IL ops with a choice: 6,134 / 3,695 of 8,061 / 4,692); argument shapes 1,863 of 1,863, 1,100 of 1,100; whole Lower output (`--lower`, operands included): kept tuples 12,267 of 12,360 / 7,124 of 7,199, created instructions 3,778 of 3,912 / 2,033 of 2,186, reused addresses 591 of 628 / 359 of 383 (per-size LIFO free lists from TupAlloc/TupFree, C), functions exact 11 / 15 of 40; with leaf kinds (`c2il --leafkind`, layall40k / layallh40k) 12,267 / 7,125 kept, 3,780 / 2,036 new, 590 / 359 reused | P; P/R from the IL alone (iselsim) | /O1; x87 copy chains around OPCONVERT / OPPAREN (tmp var vs tmp reg is now read, C, and explains only the cross-block copies: 186 of 242 fitted misses involve kind-1 temps only); signed `cdq`/`idiv` (no fitted case); COM `__stdcall` virtual calls |
| 6 | Switch method and tables | isel.md 9, layout.md 3 | consistent on F3 | P | `__int64` switches, PGO |
| 7 | Register candidates (GrgIdentifyCandidates, Enterloads, GrgSpillCheapSyms) | regalloc.md 7, immcand.md | probes | R/P | GrgSpillCheapSyms |
| 8 | Priority, pop order (Spillcosts, OrderGlobregs) | regalloc.md 3.2-3.4 | list head 4,401 of 4,401 | R | P_B and terms read from the trace |
| 9 | Spill, defer, split (SpillOrDefer, InsertSplitPoints) | regalloc.md 3.5-3.6 | 2,054 of 2,054; `--chain` (own IL) b250 1,148 of 3,130; split points by cause (splitsim, traced decisions; sp45 / sp40lay fitted / sph40lay unseen): InsertSplitPoints 871 of 873 / 5,124 of 5,145 / 3,177 of 3,323 (extra 0 / 3 / 3), no register 245 of 247 / 1,454 of 1,458 / 502 of 518, byte 184 of 184 (sp40lay) / 5 of 5, ForceNoAirlocks and ForceSingleBlockLives all; pieces from the predicted points (`splitsim --export`, `rasim pieces`) 602 of 623 on sp40lay (611 of 624 traced; sp40b 286 of 296); split-round start (InsertSplitPoints set non-empty) 57 of 57 / 38 of 38 with traced colours; colorsim functions exact with the traced IL per round 45 of 45 / 39 of 40 / 34 of 40, chained from the model alone (`--chain`, regalloc.md 3.6.12) 43 of 45 / 34 of 40 / 31 of 40; second fitted set sp40b (round 5; before fitting 26 / 19 of 40, splitsim InsertSplitPoints 2,068 of 2,167) 34 / 29 of 40 (round 6: pieces keep their parent's defOrd; round 7: TryToRecalc's lea copies in the chain; round 8: its source / liveness rules from the code, sph40lay chained 24 of 40; round 10: ColMakeSplitPoint's set from the code, InsertSplitPoints' set exact in sp45 61 of 61, sp40lay 86 of 88, sp40b 61 of 62 traced rounds, was 52, 77, 53; round 11: SpillObvious's CmdSubstDef in the chain, 1,702 of 1,704 traced calls, and reused GLOBREG records; sp40lay 88 of 88 isp-set rounds; round 12: CmdCanDirectSubstitute's src cases, TryToRecalc's fl5 0x10 in the chain, the byte-pressure count, lea PREFs from every leaf, all from the code); chain rounds with the opcodes of c2's IL 88 of 95 / 98 of 144 / 51 of 114 (airlock jumps, round 6) | R | which webs a no-register set holds (traced decisions); chained rounds: splitsim's points for multi-def lea webs; the ebp-allocatable flag (CmdSetConstraints; read in round 12, not in the export: 3 fitted functions, COLOR_EBP_ORACLE measures it; splitsim's RESERVE_EBP stand-in); the region walk for a web an InsertSplitPoints pop leaves with no register (00da1fc0 2f; regalloc.md 3.6.12); CmdReduceSplits read and checked, never fires on sp45 / sp40lay (0 predicted, 0 traced), not modelled; later-round PREFs and lea folding fitted (4.6, 3.6.12) |
| 10 | Register pick (ChoosePhysReg) | regalloc.md 4 | 2,338 of 2,338 | R | neighbours, partners, avail, prefs read from the trace |
| 11 | Scratch picks (RegSimpleAssignBody, RegAssign) | regalloc.md 6 | 300 of 300 on 60 Spore functions (this doc) | R, W | float picks; fixed-register temps 354 of 355, held-out 550 of 558 (`fixedtemps.py`, below) |
| 12 | x87 operand order, colouring, stack mapper | x87.md, symkeys.md | mapper 5,095 of 5,095; operand order 35 of 49 | R/W/P | class-1 colouring replayed |
| 13 | Frame slots (StackPacking) | frame.md, slots.md | exact on 1,600 random functions; Spore originals 13 of 290; EBP adjustment computed (TryEbpAdjust, `ebp_adjust`): 420 of 420 probe functions on 14.00 and 420 of 420 on 15.00 (184 adjusted each), final [ebp+N] 2,772 of 2,772 | R | the EbpAdj inputs (entry+0x44, CanonLocal, flags) are read from the trace, not 13.10's; StkCheckIfDummyColorNeeded not modelled |
| 14 | /GS cookie, `$GSCopy$` | frame.md 2-3 | probes | P | |
| 15 | FPO / ebp, callee saves | frame.md, regalloc 2.1 | probes | P | the /O2 FPO choice |
| 16 | Scheduling | sched.md | selection 13,795 of 13,798; DAG from the IL (dagsim) 572 of 572 held-out regions exact (14,608 of 14,608 edge types; 214 of 214 training; both sets used for fitting); on 84 unseen functions 111 of 113 (98%), issue order 113 of 113; issue order from the predicted DAG and latencies 570 of 572 held-out (= replay on c2's DAG), 214 of 214 training | R (alias sets and stack packing from the trace); P/R from the IL alone (`DAG_IL_ALIAS=1`, sched.md "Points-at sets"): DAGs 564 of 572 held-out, 213 of 214 training, 110 of 113 unseen (before the points-at model 447, 172, 89; first pass 559, 211, 110); issue order 569, 213, 112 | value numbers of `this`-adjusted pointers (need each operand's value number: final IL identical in both groups); restrict / tracked parameters (need +5 & 8 and WPA's restrict answer per parameter: no IL feature separates them) |
| 17 | Block order | layout.md 1-5; `tools/laysim.py` | phase-2 order from the IL at FgDFOReorderLoopRecog: 94 of 94 held-out, 148 of 150 branch-heavy (fitted), 100 of 100 branch-heavy held-out (switch order from the range check; rules partly found on it) | R (IL at the pass's entry) | after phase 2 the original blocks keep their order (150 of 150); new code placed by FgInsertAirlockBlock / FgCodeMotion (simulated, 40 of 40); epilogues: one at the exit, copied by FgCodeMotion pass 2 (39 of 40 unseen, row 18); header split |
| 18 | Tail merge, code motion, tail dup | layout.md 6, il_fg.md 7-8 | tm.c 7 of 7; FgCodeMotion passes 1+2 incl. epilogue copies (`laysim.py --tails`): 40 of 40 instruction sequences fitted, 39 of 40 unseen | P/R | FgEarlyTailDup |
| 19 | Peepholes (Peeps, LoFinalLower, LateGlobalOptimize, MscClean) | isel.md 11, 13; `tools/peepsim.py` (11.4) | IL to IL per pass interval, functions exact, fitted / unseen (40 / 40 Spore functions, 15.00): LoFinalLower 40 / 38 (rules partly written after seeing unseen misses); LateGlobalOptimize 33 / 34 (round 16, with `--symtab`: 39 / 36, sym40b 40 of 40 (25 blind); CleanSsa's redundant copies / loads and PpSsaDeadStores on a global value numbering, the tail-call exit goto); PostCodegenFlowOpts 39 / 37; FinalFlowOpts 29 / 34 (round 18: FgTryCommonHeadMerge read and modelled, the tail merge at a label nothing falls into, no size test, B's copy moved in front of the label, replacing round 17's fitted rule; FgDoHeadMerge moves the compare and jcc below the fall copies; instructions 13,523 of 13,559; round 11: FgDoLateFlowOptsOnce's passes from the 14.00 code: head merge, cross jump, compare merge, dead code, label threading, exit gotos not tail-merged, the swap on J2's FgTailMergeWithoutCheck; identity 6 / 20; FgTryTailMerge on the dependence DAG); X87MapGFxToSTx alone (GF form to ST form) 21 of 22 / 12 of 15 (identity 0 / 0; insertions 706 of 708 / 260 of 267); CodegenUpdate end to end (predicted GF numbers, then the x87 mapper) 26 / 19 (identity 0 / 0; instructions 16,843 of 16,856 / 9,744 of 9,789, insertions 1,155 of 1,205 / 655 of 750; GF numbers of x87 temporaries 10,320 of 10,326 / 5,498 of 5,589 operands (sym40 / symh40; round 16: RegAssign's farthest-next-use spill when the stack is full; sym40b 7,853 of 7,900); prologue / epilogue placed in 38 / 36 functions (145 of 151 / 140 of 150 places, sym40 / symh40); with the `--symtab` dumps (sym40 / symh40) 31 / 24, insertions 1,182 / 692 (round 19: the whole gap to 26 / 19 is the missing S lines, three frames and two MdmFlexParams cases; with them, `PEEP_SYMTAB=auto`, layall40 / layallh40 score the same; round 20: with the fields predicted from the IL, `PEEP_SYMTAB=model`, 29 / 24, k right for 12,305 of 12,402 symbols on sym40; round 21: the model also reads the earlier passes of the same export (fields that replace a name in place or read a just-written value as another type; raw word 3 from them; a field whose parent is not found is no frame local), 31 / 23 (sym40b without its S lines 31, as with them), insertions 1,182 / 685; LateGlobalOptimize with the model 38 / 35 (dumped fields 39 / 36; sym40b 40 of 40, as dumped); round 22: `PEEP_SYMTAB=first` takes the first dumped pass's S lines as c2's input (kinds, field parents, based-on lists come from c1) and predicts only c2's own temporaries and fields: update 31 / 24, insertions 1,182 / 692, lgo 39 / 36, sym40b 31 and 40, all as with the dumped fields; `PEEP_SYMTAB` default unchanged); second fitted set sym40b 31 of 40, 776 of 844 (scored blind first with the round-14 model: 25 of 40, 732 of 844; every round-14 [F] rule holds there) (round 16: the GF spill, RegSimpleAssignBody's callee-saved scratch picks; round 15: frame-slot order, a shared save for nested regions with the same restores, exit-block order, the exit jmp remade in a freed tuple; round 14: MdmFlexParams' arriving registers, restores in front of the compare (MscSWRestoreAtEndOfBlock), merge-chain groups, frame slots from the S lines; round 13: no wrapping after a copy of esp (MscSWGatherLiveness), CmdPostspill, x87 temporaries across a call in memory, the mapper on MscShrinkWrap's flow graph, block-start saves after the airlocks, MdmFlexParams' new OPSIDEEFFECT), frames 40 of 40 / 39 of 40 (sym40b 40 of 40); unseen kept blind); Color 6 / 10 (insertions 87 of 414 / 74 of 359, was 0 / 0; enter-load fates 805 of 849 / 475 of 507); with the traced split IL and int colours (`regs --pieces --spilldumps` exports sp40lay / sph40lay, `PEEP_COLOR_TRACE=auto`) 32 / 30 (insertions 410 of 414 / 321 of 359, instructions 17,438 of 17,461 / 10,174 of 10,187; sym40b via sp40b 29 of 40); from the model alone (round 17, `PEEP_COLOR_CHAIN=1`: colorsim `--chain`'s last split round and int pops, rasim's fresh tuples placed by a TupAlloc free-list replay; round 18: seed-independent; round 19: TupAlloc's per-size lists kept across rounds, pushed in FlagSplitAppears' order, the airlock jmp made before its loads as FgInsertAirlockBlock does) 25 / 21, sym40b 20 (insertions 390 of 414 / 283 of 359, sym40b 372 of 392; every tuple new: 23 / 21, sym40b 19; at colorsim e8ad24f, whose chain has 28 / 23 / 23 functions with every pop exact); instructions 14,720 of 14,720 / 8,800 of 8,803 (LoFinalLower) | E for LoFinalLower, LGO and the flow passes (IL at the pass entry); R for Color's copies and enterloads (register sharing read from the later IL); C rules / R input for Color's reloads, exit-saves and airlocks (RewriteSplitGlobregs, GrgAirlockEnterloads applied to the later IL's registers); T for the split IL and colours in the traced mode; C for the shrink-wrap regions (MscShrinkWrap, 14.00 decompile) and the x87 mapper (X87MapGFxToSTx, PerformPreMappingPeepholes, TupAlloc / TupFree reuse; two choices fitted); C walk / M links and register choice for RegSimpleAssignBody (GF numbers); C for MscShrinkWrap's save / restore placement and MscSWEqualize (one restore-at-branch condition fitted) | CleanSsa* (1 deletion of 26 on the fitted sets: a store killed on one path); the final interval's 00981220 (a cascade of merges over five jumps; the first pair depends on the label's reference-list order, not known) and 00d1f650 (36 fitted misses); Color from the model alone 25 / 21 against 32 / 30 traced (the chain's IL: airlock jmps where c2 falls through, piece types; which freed tuple a remade instruction takes: tuples c2 allocates and frees between two dumps sit on top of the lists, so even over c2's own IL a per-size LIFO places 293 of 643), remade enter-loads whose tuple differs between compiles; in dop2_CodegenUpdate 6 GF operands (sym40; sym40b 47, 00785500's ties), RegSimpleAssignBody's integer picks only approximated (about 70% from the IL; exact only with `rasim scratch` on a trace), TupAlloc reuse of freed flex loads, aligned frames (`and esp, -8` from c1's function record, FUNC+0xac / the attribute block, which the trace does not dump: 00c70e20, 00bb1200; no must-align SYM even in c1's IL; StkSetStackAlignment read), a frame in 1 unseen function; MscClean not measured |
| 20 | Loop-head padding (AlignmentWins) | layout.md 6a | 198 heads, 0 wrong, 4 builds | R | |
| 21 | IPRA, callee summaries | callee.md, ipa.md | none | P | effect on the caller |

## Baseline on lifted Spore functions (2026-12-13)

`tools/modelscore.py work/c2model/sample60.txt --jobs 4`: 60 matched functions from the 15.00 /O2 bsmall run.
Allocator decisions 1,807 of 1,807 (100%), frames exact 14 of 14, scratch picks 300 of 300. All replay.

The scratch model leaves 355 temps of those 60 functions to "no modelled phase":
- 338 (95%) get a fixed register before RewriteAsReal: `this` into ecx (169), call results in eax / al (105), the
  others edx for a multiply's high half, eax / ecx for a tail jump. These are tied by the instruction or the
  calling convention (regalloc.md "Other temps with no record").
- 17 get theirs in RewriteAsReal or later.

`tools/fixedtemps.py` predicts all 355 from the IL at Color's entry (2026-12-13): **352 of 355** right. A temp tied
in that IL keeps its register (327 of 327: instruction selection's calling-convention ties); a temp copied into or
from a tied temp takes that register (10 of 10: the copy is coalesced); the result of a two-address instruction takes
its first source's register, or the reverse (7 of 7); a temp copied into or from a coloured variable takes its colour
(8 of 9). Left: two `movzx` loads into eax and one copy that took eax instead of the variable's edi. The rules were
found on these 60 functions. **Held out** (60 other functions, `work/c2model/fixh60`, Color-entry IL from
`work/c2model/h2s`): **549 of 558 (98%)**; training 354 of 355. A fifth rule covers 10 held-out temps: RegAssign
made a pick at that instruction for a tmpreg the temp shares with another IL name (regalloc.md 6), and the
scratch model predicts that pick (it gets all 622 held-out picks of these 60 functions). A sixth rule: the first
source of a two-address instruction in the IL takes its result's register (1 more: 550 of 558). The 8 misses are
temps that do not exist in the IL at Color's entry (reloads from spill slots into ecx, byte views read by `test` /
`cmp`, two SSE subtractions): RewriteAsReal makes them, and its choice is not modelled. Which temps instruction
selection ties is isel's decision (row 5).

## Step 1 results: Color's inputs from the IL (2026-12-13)

`tools/colorin.py work/c2model/pc/*.json` on the 60 (47 allocate registers; the other 13 have no globregs). The
snapshots come from `c2trace.py regs --pieces --spilldumps` (`work/c2model/export.sh`): `--spilldumps` (new) dumps the
IL as GLOBREG numbers at the entry of every Spillcosts pass, and the dump now prints a call's kill set (`K:<regs>`,
the SBV at leaf +0x18; eax ecx edx plus x87 and XMM for an outside call).

| Input (what rasim read from the trace) | From the IL |
|---|---|
| liveness (c2's block live-in / live-out) | 1,102 of 1,102 blocks |
| neighbour sets of each colouring (InsertSplitPoints) | 247 of 247 |
| avail set at queue time | 335 of 335 |
| PREFs at queue time | 335 of 335 |
| block pressure P_B | 572 of 574 |
| per-block reference cost | 1,072 of 1,075 |

Rules found on the way:
- A load `mov X, [Y]` is not a copy: only `mov X, Y` with a register source gets the Chaitin exception.
- Neighbours exclude webs SpillObvious removed and webs already coloured, but not deferred ones.
- Avail of a piece made in a later pass lacks the colours of its coloured neighbours; a byte web (any leaf of type
  0x?001) keeps only eax, ecx, edx, ebx.
- PREFs count only in passes of the int class (an x87 / XMM pass's copies do not count), and start over when a record
  number names a new record.
- `mov al, G` is a preference for eax (byte and word registers map to their 32-bit register).
- Immediate costs, CmdSubCost at /O2 (decompile 10c237c0): 1 when the instruction's operand (first dst; for cmp / test
  the first src) is a memory variable or an addressed memory operand, else 0; a cmp with 0 costs 0.
- A tied (two-address) def costs 0 when its other sources are all registers (`add g, g`), 2 with a constant or memory
  source **[fit: 6 and 4 blocks; CmdCanDirectSubstitute's default case not read]**.

Each web's own numbers at queue time, from the same IL (`webstats`): nrefs 335 of 335, priority 323 of 335, benefit
332 of 335, nEnter 306 of 335 (the misses: a web whose last def is a `lea` has nEnter 1 before Color in 20 of 22
cases; set outside Spillcosts, not read). defOrd is numbered by RewriteAsGlobregs on an earlier IL, so only its order
is scored: 1,198 of 1,230 pairs, and 91 of 92 pairs with equal priority (where it decides the pop). It counts every
tuple of the stream, block by block, each block from its last instruction up; an immediate's enter-load does not
number its web.

Still from the trace: split pieces' avail and PREFs, CmdSubstDef, and part of the split set. Split points by cause
(`tools/splitsim.py`, 45 held-out functions with split rounds, regalloc.md 3.6.5): ForceSingleBlockLives 29 of 29 webs,
ForceNoAirlocks 56 of 56 points, InsertAdditionalSplitsOne (no register) 245 of 247 points, InsertSplitPoints' own
webs 871 of 873 points (its pressure count alone: UpdateAffectedGlobregs never walks InsertSplitPoints' set,
regalloc.md 3.6.5 item 1). Spore exports (sp40lay fitted, sph40lay unseen and scored only): 5,117 of 5,145 (13
extra; was 4,344, 719 extra) and 3,166 of 3,323 (17 extra; was 3,019, 410 extra).

**colorsim with the pressure stop (2026-12-13, `COLOR_ISP`, off = the old loop):** functions exact sp45 40 of 45
(was 38), sp40lay 30 of 40 (was 27), sph40lay 24 of 40 (was 22, unseen); pops in order before the first miss 872 of
940, 1,502 of 1,887, 707 of 1,137. Each round's IL is still the trace's.

**colorsim round 2 (2026-12-13):** byte pressure from byte webs (InsertSplitPoints' local_34) and the later-round
PREF rules (regalloc.md 4.6): with the traced IL per round, functions exact sp45 43 of 45, sp40lay 35 of 40,
sph40lay 27 of 40 (unseen, scored blind); pops 927 of 940, 1,723 of 1,887, 773 of 1,137. **Chained** (`--chain`,
regalloc.md 3.6.12: no traced IL after the first int round; colorsim picks the split set, splitsim the points,
`rasim pieces --step` the pieces): 33 of 45, 16 of 40, 15 of 40 (unseen); pops 762 of 940, 1,378 of 1,887, 640 of
1,137.

**colorsim round 3 (2026-12-13, regalloc.md 3.6.12):** leaf symbols kept, the free list replayed across the x87
rounds, spilled references and unreached uses through scratch reloads, byte webs walked as nbr8, range blocks from
the present sets, lea folding at the pop (BetterToDefer). Traced IL per round: sp45 44 of 45, sp40lay 37 of 40,
sph40lay 26 of 40 (unseen, blind; was 27); pops 929, 1,782, 761. Chained: 39 of 45, 24 of 40, 22 of 40 (unseen;
was 15); pops 795, 1,521, 724. One step of `rasim pieces --step` gives the traced IL in 138 of 244 int rounds (was
43).

## Step 2 results: the first int round run forward (2026-12-13)

`tools/colorsim.py work/c2model/pc/*.json`: Color's loop on the inputs above, with no traced state: SpillObvious, the
list order, SpillOrDefer (pin, defer, spill, cut), ChoosePhysReg's weights, UpdateAffectedGlobregs, copy partners
(4.3) and byte pressure. It stops at the first split round.

**Update, all rounds:** the loop now goes on through every split round, each round's IL taken from c2 (the
`--spilldumps` dump at that round's Spillcosts; the IL of a round is what the piece model, `rasim pieces`,
reproduces exactly per round, regalloc.md 3.6.11). Webs are keyed by record across rounds; a round's new webs are
its `_NewGlobregs[0]` (dump line `N 0`); queued webs keep their priority; PREFs of the use side are added again.
With two more rules (below) **28 of 30 functions are exact over all their rounds, 340 of 360 pops in order**. The two
misses: 0x00baa410 (a web with three defs whose defOrd, 57, is not the number of any of its defs in either IL), and
0x00dd0230 pop 13 (a split immediate's priority, -3 against the model's -1).

- **Airlock webs** (an enterload with operand flag 0x80; c2's `fl6 & 1`) are never pinned or spilled by
  SpillOrDefer: the second pop cuts them (ForceNoAirlocks).
- **P_B counts only webs of the class being coloured** (an XMM value referenced in the block does not count for the
  int pass). Priority 323 -> 332 of 335.
- **defOrd numbered on the IL at Color's entry** (the snapshot's `il`, tuples matched by address): exact for 261 of
  287 webs (72 on the Spillcosts-time IL).

**Held-out check (2026-12-13):** 200 other matched 15.00 /O2 functions from the same bsmall run
(`work/c2model/held200.txt`, 190 exported to `work/c2model/h2s/`; the 60 re-exported to `pc3/`), none used to find the
rules. Exports now carry each operand's symbol (the g leaf's 7th field).

| | held-out 200 | the 60 |
|---|---|---|
| liveness | 4,187 of 4,187 blocks | 1,102 of 1,102 |
| neighbour sets | 1,045 of 1,045 | 247 of 247 |
| avail / PREFs at queue time | 1,461 / 1,456 of 1,462 | 335 / 335 of 335 |
| P_B / reference costs | 2,169 of 2,169 / **4,245 of 4,245** | 574 of 574 / **1,075 of 1,075** |
| priority / benefit | **1,462 / 1,462 of 1,462** | **335 / 335 of 335** |
| benefit updates at spills (CmdUpdateCost) | 306 of 306 spills | 63 of 63 |
| **int allocation exact, all rounds** | **122 of 129 functions (95%)**, 1,476 of 1,558 pops before the first miss | **29 of 30** |
| **XMM allocation exact** | **42 of 42** | **16 of 16** |

Rules found on the held-out misses:
- **Copy partners, def side**: X defined by `mov X, Y` makes Y a partner always (112 -> 115 of 129).
- **Immediate store cost**: `mov [m], imm` costs 1 only when the address has a symbol or displacement.
- **Tied-def cost = CmdCanDirectSubstitute** (15.00 colormd.obj 0x511f9150, its opcode switch and `_Opcode_dope & 0x800`
  read from the disassembly, `colorin.can_direct_substitute`): a read-modify-write def costs 0 when the dst can be
  substituted, else 2. For ALU ops that fails when the second source is memory or when the tied source names another
  symbol than the dst (GrgGetOpeqDst's +0x18 compare: a web that merged two symbols); shifts/rotates (0xc1) never
  substitute their dst. This closed every remaining cost and priority miss.
- **Spills credit immediates** (Spill -> CmdUpdateCost, /O2): each def or use of the spilled web whose operand has flag
  0x80 credits the first other web among (first dst, first src, second src); an immediate's web gains 2^loop depth of
  benefit. SpillObvious goes through Spill too. A deferred immediate can come back with benefit > 0 and get a register.
  The flags are set during Spillcosts, after the dump; the simulator uses a flag-free form instead: every reference of
  the spilled web whose chosen operand is an immediate's web, except a `cmp` (CmdCanDirectSubstitute returns at once
  for a constant operand, so nothing flags it). 369 of 369 spills, but only about 60 instructions involve an immediate.

Open (7 held-out misses): PREF counts on round-2 pieces (inherited from the parent?), defOrd among equal priorities
(2), one immediate piece's priority, BetterToDefer / fold not modelled.

First round only (the numbers below were before those rules):
Of the 60 functions, 30 allocate int registers (15 have only x87 / XMM webs, 12 none). **18 of the 30 come out
exact**: every int pop in c2's order with c2's register, from the IL alone. The other 12 reach a split round (a
neighbour left with no register), and every pop before it matches except one: 0x00baa410 pop 7, the one defOrd tie
above. Pops matched in order before the first miss or split: 224 of 360.

Rules found:
- **Copy partners, use side**: any `mov` that reads X makes its destination X's partner, a load through X as
  base included (`mov t, [self+8]` makes t a partner of `self`, so t prefers self's register). The Chaitin exception
  for interference is narrower: there only a register copy counts.
- **Byte pressure** (InsertSplitPoints 10b147ac..10b148f3): at an instruction where a scratch temp needs a byte
  register (`r?/2001`) and the coloured webs live there hold all byte registers but one, the web being coloured is
  kept to esi / edi / ebp; once an instruction has been looked at, every later web coloured over it is kept there
  too (the tuple's +7 bit 2). **[C structure from the decompile; the counts (local_30 against the byte-register
  count minus one) are I, fitted on 0x00b7f630]**

## Plan

1. **Color's inputs from the IL.** The regs snapshot holds the IL at Color's entry (`il`). Compute from it what
   rasim now reads from the trace: lifetimes (globregs), neighbours, avail sets (call kills, fixed registers),
   copy preferences, and Spillcosts' per-block terms. Score each against the trace on the 60. This is ncolor.md 12
   (x64 NColor) done for x86 Color.
2. **Chain Color's rounds** on the model's own state (the `--chain` gap: b250 1,148 of 3,130).
3. **Scratch picks from the model's Color result**, plus the tied temps.
4. **Frames and scheduling from the model's IL**: LiveOnDef pairs, TryEbpAdjust, the scheduler's DAG.
5. **Upstream passes as simulators** (optimizer, isel, layout, peepholes), so the IL at Color's entry is itself
   predicted. Until then step 1 starts from c2's own IL, which c2feed can supply for lifted IL.
