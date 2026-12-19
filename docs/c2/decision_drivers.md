# c2 decision drivers: what they decide (2026-12-14)

What 24 of c2.dll's decision functions do, as read from their C drafts by Sonnet agents (one per function, workflow
wf_e3378c13-751). None of them is byte-identical yet, so read this as the drafts' logic: a structural difference in a
draft can make a detail here wrong. Bytes off: before -> after this pass (from the per-module build).

## Color (10b0cf40, color.c, 1871 bytes)

Bytes off: 1110 -> 1110 (unchanged, 3 builds).

Color is the graph-coloring register allocator driver for one function. It scans NewGlobregs[0..6] for a non-empty class. If none is non-empty, it frees pools 7, 8 and 0xe, sets NoColoring and runs FPPeeps. Otherwise it resets the free lists and counters, then runs SubsumeGlobregs, FoldTooCheapDefs and CreateBlockBvs. If f->flags has bit 0x20 and the MAPX87 module flag is clear, it picks FPPeeps or FPColor. FPPeeps runs when class 1 is empty and either SingleBlockLoops is false or bit 12 of CurFunc->pragstat is set. FPColor runs otherwise. It then walks classes 6 down to 0. Class 0 first calls MdmDetermineDoubleAlignAndFpo and sets MaxPhysRegs[0]. Each non-empty class runs InitialSplitPoints, Spillcosts, SpillObvious, then OrderGlobregs. It loops over the priority list SortedGlobregs, popping the highest-priority g each time. A g with non-positive benefit is spilled or deferred through SpillOrDefer. The exception is zero benefit in a single block, with a non-pseudo symbol, more than 2 refs, and Speed set. A g that BetterToDefer approves is re-inserted. A g with no available register goes to HandleCurrUncolorable. Otherwise it runs InsertSplitPoints, ChoosePhysReg and UpdateAffectedGlobregs. Split rounds re-cost the new pieces with ColProcessSplitGlobregs, Spillcosts, SpillObvious and InsertNewGlobregs. At the end it runs RewriteAsReal and frees the pools.

Still differs: Original has no frame pointer: sub esp,0x18, f on the stack, ret 4, ebp used as a GPR holding f. Ours builds push ebp / and esp,-8 and spends 540 insns against 511. The original uses a custom stack-arg LTCG convention that C can't express, and that likely drives the whole register allocation. I tried hand-inlining SbvSetBit as two 32-bit ORs. The frame stayed and the bytes got worse (1145), so I reverted it. Cause of the and esp,-8 frame not found. The fixes need changes outside this region (the stand-in caller or the SBV inline helpers).

## SpillOrDefer (10b0d690, color.c, 413 bytes)

Bytes off: 10 -> 10 (unchanged, 1 builds).

SpillOrDefer(g, f, unused) decides what to do with a web that has no register left. (1) If g is not an airlock (fl6&1 clear) and RestrictToReg(g) succeeds, push g on the head of the SortedGlobregs doubly linked list and return 0. (2) Otherwise, if g has not been deferred yet (fl5&0x40 clear) and the list is non-empty, mark it deferred and re-insert it with InsertByBenefit. Return 0. (3) Otherwise, if g is not an airlock and is a single-block life (firstBlk==lastBlk, or nEnter<=0), call Spill(f,g) and CorrectDeadBits(f). Return 0. (4) Otherwise cut it into block-sized pieces. Call ForceNoAirlocks for an airlock web, or ForceSingleBlockLives for any other. Push g on the list, allocate an 8-byte SBV, set g's id bit in it, and set fl5|=2. Then walk the rest of the list. For every web with benefit<=0 that is splittable, was deferred before (fl5&0x40) and has the same x87 kind as g (sym->kind==0xd), do the same: force, set its bit in the SBV, and set fl5|=2. Return the SBV of webs to split.

Still differs: Only two diffs remain, both outside the function body. (1) An extra `xor ecx,ecx` before the InsertByBenefit(0,g) call. The stand-in in regalloc.h declares `__fastcall (int unused, GLOBREG* g)` and reads ecx. The real 10b119f0 ignores arg1, so LTCG omits the zeroing. (2) The SbvGetOrAddNode arguments come out as edx=ebp, ecx=edi. The original has eax=edi, ecx=ebp. This comes from the bitvect.c custom-ABI stand-in used by the shared SbvSetBitCall helper, at two sites. Neither can be changed from this function's region. The body structure is otherwise identical to the original. I did not try new levers, because the earlier notes say the remaining ones repeat failed attempts. Baseline: 10 of 59 module functions MATCH.

## Spillcosts (10b10420, color.c, 4411 bytes)

Bytes off: 3726 -> 3720 (closer, 8 builds).

Spillcosts(f, cls, set) computes the per-globreg priority, benefit and copy-preference data for graph colouring of register class cls. It makes two scratch SBVs, then walks f's blocks. It skips a block whose present-set has nothing in common with `set`. The live globreg list carries over from the previous block if that block falls through into this one and prevB.liveOut equals b.liveIn. Otherwise it rebuilds the list from liveIn AND set via SbvNext and ColGetGlobreg. The block weight w depends on Speed. With no speed optimisation, w is 1. Under PogoFlag==2 it is 1 when PogoMaxCount is 0 or b->count <= 0, and count*10000/PogoMaxCount+1 otherwise. In every other case it is 1<<loopdepth. For each tuple it scans the sources and then the destinations. For globreg operands it adds the cost c (CmdSubCost, CmdLoadCost, or a constant 2 or 6) times w to the benefit, bumps nrefs and blkcost, and tracks first and last block. It updates the died and live lists using the last-use flags. For physical-register operands it clears the register from the avail sets of live globregs, adds a copy preference through AddPref on moves and LEAs, and tracks physLive. At the end of each block it counts P, the number of globregs referenced (BvBitCount of defs, plus died, plus live-and-referenced). It then adds blkcost*P*w to each referenced globreg's prio, and subtracts w or P from live-through ones. Finally it frees both scratch SBVs.

Still differs: Our build has an ebp frame (push ebp; mov ebp,esp; and esp,-8) where the original is FPO with no frame. I could not find what triggers it. It is not the Pogo i64 math, not BvBitCount, and not the SbvNext inline. SbvNextO, the SpillObvious-style bsf inline, is now moved into this function's region and used in the live-set loop. The live-set init order also differs: the original allocates the second SBV after the first, while ours interleaves loads. After that, the block-walk structure and register allocation differ throughout. A third pass over b->count (hoisting it into an i64 local) was worse, so it was reverted.

## OrderGlobregs (10b11770, color.c, 501 bytes)

Bytes off: 362 -> 362 (unchanged, 2 builds).

OrderGlobregs(f, cls, splits) builds the sorted globreg list for one register class. It copies AvailPhysRegs[cls] and ByteAbleRegs into two bit vectors, and clears bit 6 (ebp) from the first if regAvail[6] is 0. If regAvail[4] (ebx) is 0, it clears bit 4 from both. It then walks all 0x400 GlobregHash buckets and their hashNext chains. It skips any globreg whose RegClass[type class of sym] differs from cls. For the others it calls CmdSetConstraints. If the globreg's avail set is empty and fl5 bit 2 is clear, it sets that bit and creates the splits set on demand (8-bit SBV). It sets the globreg's id in splits, then calls InsertAdditionalSplitsOne with byteRegs if fl5 bit 0x80 is set, otherwise regs. Every globreg goes through InsertInList, which keeps the list sorted by priority and then def ordinal. At the end it frees both temp vectors, stores the list in SortedGlobregs and returns splits.

Still differs: The original calls SbvCreateFrom (arg in edi), SbvClrBit (eax, edx), CmdSetConstraints (esi), SbvFreeList (esi), and InsertInList (eax, with other registers kept live) with custom LTCG register conventions. Those callees are other modules' declarations here, so they get plain fastcall. That changes the prologue, argument moves and reloads after calls (148 vs 145 insns, 501 vs 496 bytes). This can't be fixed inside the region. The loop now indexes the hash buckets, so its test is jl like the original (it was jb), but the aligned count dropped from 347 to 341 and the diff stayed at 362.

## InsertSplitPoints (10b13460, color.c, 5890 bytes)

Bytes off: 4753 -> 4753 (unchanged, 1 builds).

Runs before a globreg g is coloured, for register class cls. It walks each block in g's range and skips blocks where g isn't present. In each block it copies liveOut and regsOut, then masks live with `all` and phys with AvailPhysRegs[cls]. It computes register pressure from the phys count plus 1 if g is live, and a separate byte-register pressure. Esi, edi and ebp (bits 6, 7, 8) have no byte form, so each one live lowers the byte pressure. It then walks instructions bottom-up. Defs end live ranges and uses start them, for registers of class cls. It tracks foldable copies from g (ProcessFoldableDefs) and g's coalescable copies, and neighbors gets g's interferences. Where pressure exceeds maxRegs it spills pseudos. Where it reaches maxRegs it makes a split point (ColMakeSplitPoint) for the live globregs that aren't used at that instruction. It returns the set of globregs split.

Still differs: One baseline build; no source changes. Raw 4753 of 5890 bytes off, aligned 3969. Ours is 1662 insns vs the original's 1629. Registers differ throughout, and the frame also differs: ours is an aligned ebp frame with `and esp,-8`, the original uses a plain esp frame. Earlier notes trace the frame to an inlined 8-byte-local helper in a shared header, which can't be changed from this function's region. The baseline is 10 of 59 module functions MATCH.

## ChoosePhysReg (10b14b70, color.c, 1808 bytes)

Bytes off: 766 -> 667 (closer, 12 builds).

ChoosePhysReg(neighbors in eax, g, cls) picks a physical register for globreg g in four steps.

1. It zeroes a 93-entry weight array (0x174 bytes). For each uncoloured neighbour with benefit > 0, it adds its preference counts, for registers still in its avail set, to the weights. If the neighbour has exactly one avail bit left (summed BvBitCount over the avail nodes), it adds benefit*100 to that register's weight. It then subtracts g's own copy-preference counts.
2. It walks the RegOrders[cls] list, which is zero-terminated. For each register in g->avail it keeps the first one, or any with a strictly lower weight, so ties go to the earlier register. It then sets g->color = &RegSym[best] (each RegSym entry is 0x60 bytes), frees g->avail and sets it to null.
3. It walks g's blocks from firstBlk to lastBlk. In each block where g is present, it sets `best` in regsTaken, plus regsIn if g is live in, and regsOut if g is live out. If PhysSumbDefs is non-empty, it processes each def. For a dst that is a physical register whose base key equals best, it calls FlagAsNotReallyLastUseEasy. Otherwise it calls FlagAsNotReallyLastUseHard on g or the source globreg when the matching colour key equals best. It then returns the list to the FreeDefListNodes pool.
4. For every uncoloured globreg in UpdatePrefsBv, it increments the preference count for g's colour, or allocates a new PREF with getmem(7) and count 1. Finally it frees the UpdatePrefsBv set.

Still differs: Aligned diff 766 -> 667; raw differing bytes 1145 -> 1161, so the byte count rose while the aligned count fell. Module MATCH count is still 10 of 59.

The main frame fix was a cast call. The `and esp,-8` / `push ebp; mov ebp,esp` frame came from the `unsigned __int64` parameter of `BvBitCount` (prototype in `src/c2/bitvect.h`, which I can't edit). Calling it as `((int (__stdcall*)(unsigned,unsigned))BvBitCount)(lo, hi)` restores the original's `sub esp,0xc`, with ebp free as a GPR. The unresolved-callee marker for `@BvBitCount@8` is unchanged. The real fix is for `BvBitCount` to take two unsigned values on the stack, in `bitvect.h`.

Two more changes helped:
- I dropped the `w` temp and used `bestw = weights[best]`, as the original does (824).
- I added my own inline `SbvNextP` (nonzero low word gives add=0, else the high word with add=32; result is base+(i+add)). It matches the original's bit-scan shape (667).

What still differs:
- Where `best` and `bestw` live: the original keeps `best` in ebx and `bestw` at `[esp+0x14]`; ours is the other way round. Swapping the declaration order and making `bestw` an int changed nothing.
- The original reloads the `SbvNext` statics from memory each time, while ours caches the low word in a register.
- The order-array index stays in edi in the original (`[ebp+edi*4+4]`); ours walks a pointer.
- The original's `SbvNext` call passes its argument in eax; the stand-in passes it in ecx.
- Instruction count is 567 against the original's 574.
- Later blocks (PhysSumbDefs, the block loop, the copy-partner loop) were not re-examined after the frame change.

## WGWeightFG (10b32760, fgweight.c, 1065 bytes)

Bytes off: 904 -> 891 (closer, 3 builds).

WGWeightFG assigns execution counts to the blocks and arcs of a flow graph. It clears the has_count and count_valid flags, then seeds the entry block and its first out arc with 100000000 (0x5f5e100). It then makes up to 3 passes over the blocks. For each block it sums the counts of the incoming arcs that already have one, and flags any unknown incoming arc. If the block is a loop header (LoopEntryBlock[number]) and its loop has an entry in LoopExits with flags&1 clear, it first spreads the remaining in-count over the exit arcs that have no count yet (unsigned divide by the number of such arcs, clamped at 0). It then multiplies the total by 10, unless total-1 is unsigned >= 0x7fffffffffffff, and adds the already-counted exit arcs. A non-header block with an unknown incoming arc is skipped until the next pass. Otherwise the remaining total (minus the arcs already counted, clamped at 0) is split evenly over the out arcs with no count. A back arc (LoopBackArc) also gives its count to the chain of back arcs that follows it. With zerotrip set and LoopZeroTrip[block] true, the arc that skips the loop gets total*10/100 and the body arc gets the rest. After 3 passes, if some arc is still unknown, every uncounted block and arc gets the entry count.

Still differs: Frame and calling convention: original has no ebp frame (sub esp,0x28; push ebx/ebp/esi/edi), args on the stack (ret 8), and keeps the 64-bit accumulators in registers. Ours uses push ebp/mov ebp,esp/and esp,-8 with f at [ebp+8] and many stack spills. The prototype in modules.h is __fastcall, so __stdcall gives C2373 and can't be changed from this region. The loop-header guard and the unsigned divides now match the original's shape.

## LoptFindCandidates (10b3c730, globlopt.c, 3399 bytes)

Bytes off: 2966 -> 2857 (closer, 2 builds).

LoptFindCandidates(loop, mode) returns 0 if LoptInductionVariable is empty. Otherwise it dispatches through a dense jump table on mode 1..6, with no range check because default is __assume(0). Each mode collects tuples onto LoptCandidateList for a later loop-optimizer phase. Mode 1 is strength reduction. It clears the IV-increment marks (gmark 4), then re-marks `x = y +- z; y = x` pairs from each IV's defs. It then scans the loop's tuples, skipping marked ones, and keeps integer-like OPCONVERT (widening an IV), OPADD/OPSUB and OPMUL whose operands are an IV and a region constant. It commutes the operands so the IV comes first and checks type compatibility and hoisting. Mode 2 takes OPCMP of an IV against a region constant in blocks that have a successor outside the loop. Mode 3 takes stores through an IV address, and the memset-like (0xad) and memcpy-like (0xac) intrinsics. Mode 4 re-materialises hashed values in the pad, then takes the pad's IV inits that have a single marked increment def. Mode 5 takes subsumable pad copies of an IV. Mode 6 takes pad inits of dead derived IVs: add, sub with a constant, or mul by a power of two.

Still differs: Original calls SbvTestBit with LTCG custom registers (eax=v, edx=key); ours uses ecx/edx, which the probe cannot change. The original pushes all four callee-saved registers before the head test, and ours sinks them past the early return. The original keeps the iterator in ebx/ebp/[esp+18h] and does not hoist 0x28d into a register. The case-1 OPCONVERT and OPSUB bodies are laid out differently. Size is now 3403 bytes against the original's 3399.

## GlobalOptimize (10b49300, globopt.c, 2477 bytes)

Bytes off: 1296 -> 1296 (unchanged, 3 builds).

GlobalOptimize(f) is the driver of c2's global optimizer. Setup: it zeroes LineOffset between phases, then runs GoptInitFunc, one GoptSimpleConstantFoldFunc pass and GoptCanonicalize. For functions with __try, or EH without EHs, it plants an OPSIDEEFFECT tuple at the entry and runs the SSA passes (SsaOptimize, SsaPrunePhis, Rgn, GdfInitFlowGraph, SsaDeriveEHWriteThroughScalars, SsaOptimizeEnd). Prep: reverse copy-prop, hash init, then dead-store removal and single-use copy-prop, twice. Between the two rounds, if LurWorthIt and FgBlockCount < 10000 (unsigned), it runs SsaOptimize and LurUnroll. Constant-compare folding: GoptConstantFoldCompareBlk runs over blocks last to first when FgBlockCount < 10000. Then region constants, GCPropogateGCRefs, HshBuildTable, artificial assigns and assertions, and SSA range-opt (WpaRangeGlobopt). Pass 1 (GoptPass=1) calls GoptOptimizeBlock on each block with RCE, branch-fold and constant-compare on and CSE off. Pass 2 (GoptPass=2) calls GoptOptimizeLoop on each loop, with the Sbv bitvectors LoopAltered, LoopLiveOut and LoopHoisted allocated. Pass 3 (GoptPass=3) is CSE with branch-fold, plus GoptLimitCsesFromLoop at each loop tail. It finishes with dead-store cleanup (repeated if assumes were removed or a loop live-in was deleted), then GoptRebuildSdsu, GoptLocalCopyPropagation, GoptCleanUp, GoptTermFunc and GCPropogateGCRefs. 10000 blocks is the cutoff for the expensive passes.

Still differs: Same 645 vs 635 insns. External callees (Gdf*, Ssa*, Wpa*, Hsh*, Rgn*, GC*, LineOffset) get eax/ebx/stack args in the original (LTCG custom conventions fixed in other objects), but ecx/edx here. As a result f sits in edi (original: esi). Loop vars are spilled in the original, and the original uses bl/ebx for constants. This comes from headers and other modules, outside the region. The (unsigned)FgBlockCount casts match the original's jae/setb and cut the aligned diff from 1255 to 1250. The byte-diff count is unchanged. 22 of 111 functions still MATCH.

## GrgSpillCheapSyms (10b5c160, globregs.c, 2649 bytes)

Bytes off: 2017 -> 1948 (closer, 9 builds).

Profile-weighted decision on which constant or global candidates deserve a register. For each block, in function order, it walks the tuples backwards from the block end. An OPENTERLOAD (0x295) tuple takes its key from the dst leaf's canonical sym. If the key is SK_COMPLEX (0xd) or kind 7 or 8, its ImmedNode is looked up or created in ImmedHashTable (64 buckets, hashed by GrgImmedTupleHash). Then enterCost += b->count (64-bit) and nEnters++. For other tuples, source leaves that are GR regs with a kind 7 or 8 key set inSyms, which means the key is never dropped. Each use also clears its bit in the avail sbv. Dst leaves with a complex, 7 or 8 key add the block's count to useCost, doubled when the key is SK_COMPLEX and CmdCanEnregImmed fails, and increment nUses. Then it walks all 64 buckets. A node is doomed when inSyms == 0, enterCost != 0, enterCost >= useCost (signed 64-bit) and the key kind is not 7 or 8. Its sym's vinfo->num bit is set in the doomed sbv. If anything is doomed, each block's liveness sets are subtracted from doomed (SbvMinus on liveout/out/in/livein), so a candidate that is live across blocks is kept. Then it rewrites the tuples. A doomed enterload is unlinked and freed. A doomed complex source reg becomes an immediate through GrgChangeRegToImmed. If CmdCanEnregImmed rejects that immediate, it is loaded into a temp with a 0x28d unary tuple and LoLowerTuple. The three sbvs are freed at the end.

Still differs: Ours is 742 insns vs the original's 799. The frame is sub esp,0x2c in the original and 0x24 in ours, with different stack slots for b, avail, doomed and seen. In the dst-loop hash lookup the original recomputes the inline hash switch (the second computation is not CSE'd) and keeps different registers. The orig has a redundant test eax,eax / jne after the chain-walk loop in the lookup, which ours drops. The final doomed-removal block is also still shorter than the original's. The struct IMMEDNODE in types.h is outside my region, but its layout already matches the original (enterCost at 0x10, useCost at 0x8, nEnters at 0x1c, nUses at 0x18, inSyms at 0x20), so no change is needed there.

## Inline (10b69110, inline.c, 652 bytes)

Bytes off: 377 -> 282 (closer, 6 builds).

Inline(f) is the per-function inliner driver (fastcall, f in ecx). Order of checks: (1) Return immediately if MSILLowered is set. (2) If inlining is disabled (InlEnabled == 0), walk the tuples and unlink and free the first OPINLINE pragma tuple, clear NewSyms and return. (3) Otherwise call freemem(7) and clear assignVars on every non-free symbol in the BESymTab pools. (4) Set FuncSize = EN_IRSIZE(entry) and the budget to 2*FuncSize, clamped to [1000, 35000]. Set InlFuncSize = -1. (5) Set InlineeNOSWITCHFIBER from entry attr bit 20, FromInlining = 1, reset the recursion depth, PGO-disable and warning list state. (6) Call DoInline(f, 1, budget, 0, 100000000), which returns the node count. (7) If InlPGODisableParent was set, call PogoRemoveProbes, emit warning 0x3b7 at level 1 with the undecorated name, and print a Pogo log line. (8) If PogoFlag == 2 and (FPogoNtoskrnl or FPogoKmode), zero the entry's frame size. (9) Call InlEmitAllWarnings, clear FromInlining and call freememInl(7). (10) Set BaseLineNumber = f->baseLine. If nodes > 0 or Globopt_flag is set, clear bit 2 of fl5 on every non-free symbol. (11) Clear LineOffset and NewSyms.

Still differs: In the original, the <=1000 budget case is placed out of line at the end of the function, and the budget lives in edx; ours differs in block layout and register assignment. The original passes f in eax to und_name_aux and PogoRemoveProbes, but c2.h declares both as fastcall, so ours uses ecx (the header is outside my region). InlCreateWarning takes its text argument in ebx in the original, which the current prototype can't express. The tuple-walk loads are in a different order, and the pragma unlink in the OPINLINE-removal path has an extra mov. Fixed this pass: DoInline's depth argument is 1 (it was 0), PogoRemoveProbes(f) (it was a null arg), and und_name_aux(entry,0,1) (it was 1,1). The InlFuncSize store now comes before the budget clamp, and the clamp is a nested ternary.

## InlInvariantArgs (10b6a860, inline.c, 1574 bytes)

Bytes off: 1428 -> 1352 (closer, 3 builds).

InlInvariantArgs(call) decides whether every argument of a call is loop-invariant, so the call can be left for loop-invariant code motion instead of being inlined (docs/c2/inline.md rule 8a). It returns 1 for invariant and 0 otherwise. It first resolves the callee SSR_FUNC from the call's target operand. That is a CODEADDR, or a sym whose base ssr has attr&0x400. It then walks the call's operand list. Each operand that is an arg-tuple symbol is rejected if its source is an INDIR. It is also rejected if it comes from a def'd CALL that has side effects or is itself not invariant (recursive). A DATAADDR operand is rejected unless BottomOpt is set and the callee's call-graph node is its own (e == cg->entry, or the Pogo master case) and the cg parameter bit vector at cg+0x3c or cg+0x40 has the bit idx clear (SbvTestBit). Variable operands (SYM, or DATAADDR passing the same test) must not be globals. They are collected in args[], and 5 or more variable args returns 0. With none, it returns 1. Otherwise it finds the block holding the call, skipping inline start/end pairs, and takes its innermost loop. It then scans every tuple in the loop's blocks for three things. (1) Any instruction that takes the address of one of the args' bases and lets it escape (a CALL use, or a store through it) sets escapes. (2) Any CALL in the loop whose argument is a DATAADDR of an arg base, or any argument at all if escapes is set, makes the result 0, unless the callee is known not to touch that parameter via cg bit vector 0x3c. (3) Any def of one of the args' symbols (same sym or overlapping offset range), or an INDIR def while escapes is set, makes the result 0. If none of these trigger, it returns 1.

Still differs: Frame now matches (sub esp,0x30) and the argument-check section lines up. The original keeps l in edx/eax with a [esp+0x24] spill and has e=esi, idx=edi, pn=ebp. Ours has e=edi and a in ebx/ebp. SbvTestBit's argument lands in ecx in ours and eax in the original. That comes from the callee's LTCG custom convention, so it is probably not fixable in source. The original caches K(a) in bl across the arg checks, and ours reloads it. A `ka` local made it worse (1411 off). The escape/DST loop still differs in spills and instruction spelling. Aligned score got worse (985 to 1927) because instruction counts moved from 498 to 462 against 484 original; bytes off improved.

## InlBenefit (10b6ae90, inline.c, 820 bytes)

Bytes off: 649 -> 651 (unchanged, 4 builds).

InlBenefit(cg, call, f, flag) builds an INLSAVINGS record that scores the benefit of inlining a call.

1. It takes the callee size from EN_CODESIZE(entry), or from cg->inlSize when NoCodeGenPass, the GIL module flag or PogoFlag is set.
2. It allocates the record with getmem(7, inlAA*4+0x20) and initialises argCost to 1 and the other counters to 0.
3. It walks the call's argument tuples. It keeps only symbol-list entries whose definition is an arg opcode (0x28a or 0x29d), up to 0xfe of them.
4. If the callee's parameter i is constant (WpaWpaParamIsConst) or dead (MscParamIsDead), it skips that parameter. With flag set, it advances i until it finds a live, non-constant parameter. Without flag, it stores 0 in args[i] and moves on.
5. It classifies each live argument by its tuple kind. A code address increments nCodeAddr, and increments nPure when the symbol has no side effects. Kinds in the mask 0x380 increment nConst. Kinds in the mask 0x18 increment nDataAddr, and increment it again for certain symbol kinds.
6. It adds IC(20) or IC(21) to argCost depending on the kind. IC(21) is added for the const and address kinds.
7. It records args[i] = the argument when it is an ICONST, and sets hasConst. Otherwise it records 0.
8. If the Function is a constructor (a flag in Function->flags2), it adds (inlAC*size)/0xfffe to argCost.
9. If hasConst is set, it calls InlBenefitForScope over the parameter-compare tables to credit constant-folded compares.
10. If cg->flags has 0x200 and the call's result is only compared against a constant (the OPCMP user found by TupFindUseSym), it adds IC(27) to b0.

Still differs: See above.

## LurUnroll (10b8d670, lur.c, 215 bytes)

Bytes off: 256 -> 140 (closer, 4 builds).

LurUnroll is the top-level loop-unroll driver for one function f. If PogoFlag == 2, it sets LurPogoMinTotalCount to the i64 at PogoModuleInfo+0x48 divided by 3 (via __alldiv) and clamps it to 1,000,000. Otherwise it sets it to 0. It then resets LurLoopLevel to 0 and runs FgFindForwardPostDominators and SsaSetContainingBlocks. LurClassifyNests(f, f->loops) classifies the loop nests. If nothing is unrollable, it calls LurEndUnroll(f, 0), then SsaClearContainingBlocks, and returns. Otherwise it runs LurIntermediateInterfInfo, LurBlockMoveInit and LurNullOutIvInformation over f->loops, then SsaColor(f) and LurClearVisited. When PogoFlag == 2 it also calls PogoLurPrep. It then runs LurUnrollNests(f, f->loops) and LurEndUnroll(f, 1), and finally sets LineOffset to 0.

Still differs: Removing the stray SYM cprop-clear loop made the size equal (215 bytes, 67 vs 69 insns). What still differs is the entry convention and register assignment. The original takes f in eax, which is a custom LTCG convention, while src/c2/c2.h declares LurUnroll as __fastcall with f in ecx. That header is outside my region. Because of it ours keeps f in esi and zero in edi, where the original uses edi for f and esi for zero. The original also has a push ecx prolog, loads [eax+0x48] before [eax+0x4c] in the i64 divide, and calls LurEndUnroll and SsaClearContainingBlocks instead of tail-calling them. It stores LineOffset (0x10d0d6fc) after the pops, and ours stores it before. A local i64 for the divide added a frame, so I reverted it. The module still has 28 of 141 MATCH.

## LurUnrollNests (10b90750, lur.c, 170 bytes)

Bytes off: 121 -> 73 (closer, 3 builds).

It allocates two sentinel TK_BLOCK tuples (opcode OPBLOCK, line 0) as a doubly linked pair. The pair forms the LoptCalcBuffer head and tail, and a second pair forms the LoptScratchBuffer head and tail. Each tail's prev points at its head, and each head's next points at its tail. It then walks the loop list `loop = loop->next`. For each loop it first recurses into loop->child, which makes the order innermost first. Then it calls LurUnrollLoop on that loop and calls LoptScratchClear. It ORs all the results into a changed flag and returns that flag.

Still differs: The original passes TK_BLOCK (0x1a) to TupAlloc in bl, which is a custom LTCG convention. It uses a plain FPO frame (push ecx / pop ecx) and keeps 0x2f3 as an immediate. Ours passes it in cl on every call, hoists 0x2f3 into ebp, and builds a push ebp / and esp,-8 frame. Ours is 172 bytes against the original's 170. The tail call also differs: the original calls the LoptScratchClear symbol, and ours resolves to the TupAlloc-like target. I don't see a source-level lever for these.

## LurUnrollDoWhileLoop (10b908f0, lur.c, 254 bytes)

Bytes off: 152 -> 152 (unchanged, 1 builds).

Gate for do-while loop unrolling. It returns 0 if the loop has no LUR info (loop+0x40). Otherwise, if LurMultiExitSingleTarget(loop) is non-null, it gets the fixed trip count tc (i64) from LurFixedTripCount(loop, lur). With tc non-zero, it first asks LurCompletelyUnroll(loop, tc). If that says yes, it calls LurCompletelyUnrollLoop, increments the global LurCompletelyCnt and returns 1. If not, it takes amt = lur->amount and gives up when amt < 2. It then searches downward from amt+1 for a factor of tc, using the 64-bit remainder tc % amt (__allrem), and gives up if only 1 is left. It calls LurUnrollDoFixedAmount(loop, amt, 0) and returns 1. If the trip count is unknown or zero, it falls back to the while-loop path: it needs a secondary IV (loop+0x44), calls LurUnrollWhileLoop(loop, lur, f) and returns 1, else 0.

Still differs: The original takes loop in ebx under an LTCG-chosen convention and has no ebp frame. It enters with `push ecx`, returns with `ret 4`, and keeps the i64 trip count in ebp:edi. Ours builds an ebp frame with `and esp,-8`, passes loop on the stack and returns with `ret 8`, so source can't change that.

The original also has a walk over loop->prePad->first->u.h.next, testing iflags&1, between the lur==0 check and LurMultiExitSingleTarget. Its result isn't used afterwards. I re-added the walk, which gave 274 bytes (aligned 205), so I reverted it. No other module function lost MATCH (28 of 141 still match). The nonmatching.txt line is unchanged except for tries 2 to 3.

## LurUnrollReduction (10b909f0, lur.c, 98 bytes)

Bytes off: 110 -> 112 (unchanged, 3 builds).

LurUnrollReduction(f, loop) fetches lur = loop's LUR record (loop->+0x40), amount = lur->amount (+0x10), and tc = 64-bit trip count (+0x30/+0x34). It walks the preheader tuple chain to the first tuple with iflags&1 (a dead walk, result unused). If tc is nonzero and tc % amount == 0 (via __allrem), it calls LurUnrollDoFixedAmount(loop, amount, 1) with reductions on and returns. Otherwise it calls LurUnrollModuloDoLoop(f, loop, 1, amount), also with reductions on.

Still differs: see decision_logic/above

## LurUnrollLoop (10b90e40, lur.c, 208 bytes)

Bytes off: 136 -> 129 (closer, 2 builds).

Per-loop driver for loop unrolling. It does nothing, returning 0, if the loop has a child loop or no LUR record (loop->f40). Otherwise it dispatches on lur->cls: 7 means skip, and cls-1 selects one of five cases. Case 0 calls LurUnrollDoLoop. Case 1 calls LurUnrollWhileLoop and returns 1 only if the LurUnrollWhileLoops flag is set. Case 2 calls LurUnrollDoWhileLoop if the LurUnrollDoWhileLoops flag is set. Case 3 calls LurUnrollReduction if the LurUnrollReductions flag is set. Case 5 calls LurTransformDoLoopWithOneIfIteration. After the dispatch it reloads the LUR record and, if it is still non-null, frees every tuple on lur->freeList with TupFree and clears the list. It returns whether the loop was transformed.

Still differs: Ours gets a push ebp/and esp,-8 frame and shifted registers (r in ebx, lp in edi) where the original has no frame and uses ebp/esi/edi. The callees' calling conventions differ in our build: the original passes lur in eax to LurUnrollWhileLoop and lp in ebx to LurUnrollDoWhileLoop, while ours pushes them as stack arguments. That is decided by the callees' bodies, outside this region. The original also has two separate epilogues (early return 0) and a push ecx pad.

## LurUnrollModuloDoLoop (10b94240, lur.c, 968 bytes)

Bytes off: 809 -> 796 (closer, 2 builds).

Compiler-side loop unroller for a do-loop whose trip count isn't a known multiple of `amount`. It first resets the reduction renaming if `reductions` is set. It calls LurGuardAndPeel to peel and guard the loop, then LurGenUpperCheck to build the upper-bound check from the limit, step and amount. It makes a new label after the entry branch and a compare plus branch against the IV, copying the back-edge branch's flag bit, and calls PogoLurGuardAndPeel if PogoFlag==2. It then walks the loop body tuples that have iflags&1. An intrinsic tuple of kind 0x13 with intrin 0 goes through SduRemoveTree. For every INDIR operand, src then dst as one chained list, whose pas index is at least NextPasIndex, it gives the copied memory reference its own pas. Operands whose old PAS has the same valnum share one new PAS. Otherwise it allocates a fresh global value number and calls ItfNewPASAux. When Globopt_flag, !FWvmSafe and InterfIsBuilt are all set, the reused entry is rebuilt with an offset delta. Finally, with amount==2 the back-edge branch is removed (Pogo uncond, dead-code removal, free ccsetters, TupRemove) and the header's f30 is cleared if it has no refs. Otherwise the header label gets flag 0x10.

Still differs: Ours still has the ebp and esp,-8 frame (stand-in caller artifact, not fixable in source) where the original is a plain FPO frame. The original inlines TupMakeLabel/newlabel and ours calls out of line. The original keeps nPas in ebp, which ours doesn't. Ours is 944 bytes against 968, and 295 insns against 293.

## LurUnrollDoFixedAmount (10b94d00, lur.c, 1740 bytes)

Bytes off: 1591 -> 1429 (closer, 3 builds).

It unrolls a do-loop by `amount` copies with no guard, because the trip count is a known multiple. It gets the exit label with LurDeriveExitLabel. If PogoFlag==2 it records the fixed unroll for PGO. If LurPerformIvRenaming is set it calls LurRemoveIvStride. It takes the back-edge branch, the compare before it and the last body tuple. If reductions!=0 it resets reduction renaming. It then loops amount-1 times. Each pass clears the scratch buffer and copies the body with LurPeelBody (or reuses the single tuple when the body is one instruction). When IV renaming is on, it maps the copy to the original and, for a multi-exit loop, emits final-value code on early-exit branches. It renames IVs with copy index i+1, renames reductions if asked, and fixes interference. It then links the copy in before the end tuple. After the loop, with IV renaming on, it emits `iv = iv + amount*step` for the primary IV and for each secondary IV that has dom or postdom set. It then moves the compare and branch back to the end. With reductions it emits the final and initial reduction code. If the loop has more than one exit it appends a GOTO. Last, it renames IVs on the original body and generates final-value code at branches to the exit label. If PogoFlag==2 it updates the loop branch.

Still differs: Frame: ours uses push ebp / and esp,-8 where the original is FPO (sub esp,0x40 plus 4 pushes). The original keeps loop in ebx. TupFixIval shifts are inline in ours but are __allshl/__aullshr/__allshr calls in the original. The call order in the IV-update tail also differs. Size is 1755 vs 1740 bytes. The module still has 28 of 141 functions MATCHing.

## LurUnrollDoLoop (10b95bf0, lur.c, 418 bytes)

Bytes off: 242 -> 242 (unchanged, 3 builds).

Entry check: step is the 64-bit constant lur->step->icon.value. If step is 1 or -1, or the iv symbol has fl7 bit 0x20 set, the loop is handled. Otherwise lur->cls = 9 and it returns 0. If LurCanRemoveEntireLoop(loop) succeeds, lur->cls = 10 and it returns 0. Otherwise it reads keep (f08), amount and the trip count tc. `multiple` is true when tc is nonzero and tc % amount == 0. Then it checks in order: 1) If keep is set and LurUnrollCompletely is on, it calls LurCompletelyUnrollLoop(loop, keep), increments LurCompletelyCnt and returns 1. 2) If LurUnrollFixedAmount is on and multiple is true, it calls LurUnrollDoFixedAmount(loop, amount, 0), increments LurFixedCnt and returns 1. 3) If Wvm_flag is 0: if peel > 0, it calls LurGuardAndPeel (and LurPeelLoop when PogoFlag == 2), increments LurPeelCnt and returns 1. Otherwise, if LurUnrollModuloDoLoops is on and amount != 0: when f0c is set it calls LurUnrollModuloDoLoop, increments LurModuloDoCnt and returns 1; when f0c is clear it sets cls = 0x11. If none of these apply it returns 0.

Still differs: Frame: the original is a plain FPO function with 5 up-front pushes. Ours emits push ebp / mov ebp,esp / and esp,-8, plus a per-exit mov esp,ebp. Because of that, the args are [ebp+8] and [ebp+0xc] instead of [esp+0x18] and [esp+0x1c]. Registers also differ. The original keeps the parameter lur in edi and the loop's lur in ebp, and reads keep and amount from the parameter lur and tc from LOOP_LUR(loop). The `multiple` test is also compiled differently: the original uses two branches and ours uses or/je. I tried not reassigning lur, a separate LUR* local, and removing the i64 step local. The first two made it worse (aligned 243) and the third changed nothing. I restored the best version (aligned 184). 28 of 141 module functions still MATCH.

## LurUnrollWhileLoop (10b963a0, lur.c, 1174 bytes)

Bytes off: 1058 -> 1058 (unchanged, 1 builds).

LurUnrollWhileLoop unrolls a while loop (lur->cls 2). It first bails out if the loop has more than one exit. Then it computes budget = LurUnrollWhileLoopMaxCnt - LurUnrollWhileLoopCnt, increments the counter, and bails if budget <= 0. It also bails if LurLoopWithOneBackEdge fails or LurUndoBackEdge returns null. After that it derives the exit label and, under PogoFlag==2, records the unroll with PogoLurUnrollFixed. It renames the induction variable (LurRenameInstr) if lur->step is non-null. With LurPerformIvRenaming set, it removes the IV stride (LurRemoveIvStride). It then peels amount-1 copies of the body (LurPeelBody) and appends each before the tail branch. With IV renaming on, each copy gets LurMapCopyToOriginal, LurRenameIvs and LurModifyInterf, and LurWhileGenFinalValues is called for each exit branch. After the copies it adds the primary and secondary IV increment assignments of amount*step, using OPADD or OPSUB. Finally it adds a goto back to the loop head and renames the original body's IVs, generating final values for its exit branch.

Still differs: The original has no ebp frame (args in eax/edx plus 2 stack, ret 8). Ours builds an ebp frame with 3 stack args. Several helpers (LurMapCopyToOriginal, LurRenameIvs, LurAddAssign and others) are inlined in ours but called out of line in the original, so ours is 944 bytes against 1174. The inlined helpers are __forceinline and defined outside this function's region, so they can't be changed from here. The shared-state loads and the budget-check ordering also differ a little. I made one build and no source change.

## SchComputeStaticPriority (10c71f00, sched.c, 454 bytes)

Bytes off: 266 -> 266 (unchanged, 2 builds).

Computes the static scheduling priority for every node of the DAG, in four steps. 1) Take entry and exit from dagGraph, then call SchmdFindCBranchDep and SchmdBuildFPTrueDep to add the control and FP-true dependence edges. 2) Walk backward from exit's predecessor to entry. Each node's height is max over its successor edges of (dst height + edge latency), plus 1, stored as a 16-bit value. Exit's height is 0. 3) Set the critical-path flag (bit 0) on entry. Then walk forward from entry to exit. When preSched is 0, call SchmdDepIsBreakable on each successor edge. If the node is not entry and npred equals nctl, call DagMakeBackwardControlDep. If the node is flagged critical, flag each successor where height(n) == height(dst)+1+latency. 4) Compute static priority as a sum of five weighted terms, each (value << or >> SchmdHWT[k]), with the sign of the weight choosing the direction. The terms are flag bit 1 (HWT[0]), height (HWT[1]), nsucc (HWT[2]), flag bit 0 (HWT[3]), flag bit 2 (HWT[5]), and for nodes whose tuple type & 0xf000 == 0x5000, flag bit 3 (HWT[6]). Store the sum in static priority and copy it to the priority field at +0x30.

Still differs: Callee conventions in modules.h (out of region): orig passes arg1 in eax for SchmdFindCBranchDep, SchmdBuildFPTrueDep, SchmdDepIsBreakable and DagMakeBackwardControlDep (custom LTCG), ours uses ecx/edx. The sum accumulator is edx in ours and ebp in the original. The load of the flags byte differs (mov al plus movzx edi, against one movzx edi,byte[esi+0x40]). The sentinel compare is cmp esi,ebx against the original's cmp esi,[ebx+4]. The original has an alignment nop. The sum reassociation sa+(se+sd+sc+sb) was tried this pass and folded to the identical output.

## SchSelectInstrs (10c722c0, sched.c, 453 bytes)

Bytes off: 289 -> 229 (closer, 8 builds).

SchSelectInstrs picks the instructions to issue in the current cycle (SCHED_ccc). It first calls SchmdComputeDynamicPriority(cycle) and SchResortReadyList. Then, for up to (short)SchmdIssueRate slots, it walks the ready list from readyHead, stopping at the dag-exit node. For each candidate it asks SchmdGetFuncUnit(n, issueArray, issued) for a functional unit. It skips the node if the unit is negative, or if Speed is set and SchmdBadForFPSch rejects it. Otherwise it takes the unit's busy count, clamped at 0 if it is not positive, and accepts the node if its ready time is at most busy + cycle. If nothing on the list qualifies, it returns the number issued so far. An accepted node is unlinked from the ready list. It is recorded in issueArray, flagged 0x10 (issued) and given func_unit = unit. If it still has predecessors, SchmdBreakDep is called on each unissued source edge until npred reaches 0. Each successor then has its ready time raised to the edge latency + busy + cycle, and its pred and control counts decremented. A successor whose counts now match goes on the ready list through SchAddToReadyList. The function returns the number issued.

Still differs: Size and insn count now equal the original (453 bytes, 141 insns). Remaining: n lives in esi and unit in edi (original: n=edi, unit=esi; declaration order made no difference). The frame is sub esp,8 where the original has sub esp,0xc, so the original has one extra 4-byte local. In the successor loop the original computes (np==nc) with sete early and keeps nc in ebp, while ours uses lea and cmp in a different order. The original tests the unsigned compare of word [n+0x24] with jbe, where ours uses je. Both are schedule and regalloc details.
