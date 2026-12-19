# c2 register allocation: priority-based colouring (color.obj) and the scratch-register pass (regasg.obj)

This spec covers how cl 14.00.50727.762's back end (`Bin/c2.dll`) chooses registers for integer values. It is
written so that you can work out which register a value gets from the source of a small function.

Every claim cites a VA and function name. **[C]** means CONFIRMED: read in the code, or tested by a compile, or
both. Tests used `tools/msvc.py` listings and `tools/c2trace.py` traces (docs/c2/tracer.md), with probe sources in
`work/scratch/glass_regcolor_p/`. **[M]** means MEASURED: decided by a probe in `tests/data/rules/RA_*` on
13.10.3077, 13.10.3052, 14.00 and 15.00, checked by `tests/probes/regalloc.py`. **[I]** means INFERRED.

Read docs/c2/il.md first. It covers BLOCK, TUPLE and the pipeline. Register allocation is phases 5b and 5c there.

---

## 0. Summary for decompilers

1. **There are two allocators.** `Color` (10b0cf40, color.obj) colours the *globregs*: user variables and
   compiler temporaries that live across instructions. It runs on the **whole function**, and it is a Chow-Hennessy
   style **priority-based** colourer with live-range splitting, not Chaitin simplify/select. After it,
   `RegSimpleAssignBody` (10bda210, regasg.obj) gives the short-lived expression temporaries (*tmpregs*) the
   registers that are still free. **[C]**
2. **Globregs are coloured one at a time, in descending priority.** Equal priorities are ordered by *def
   ordinal*, larger first (section 3.4). Within one block that means the value defined first goes first. Across
   blocks, the value whose def is in the later block goes first. The rule is the same for the int, x87 and XMM
   classes and on c2 13.10, 14.00 and 15.00 (probe `tests/data/tieorder.c`). **[C]**
3. **Priority** (`GLOBREG.prio`, +0x0c) is computed per block (section 3.2):
   `prio = Σ_B [ cost_B(v) · P_B · w_B ]  −  Σ_{B: v live through B, not referenced} P_B · w_B`.
   - `cost_B(v)` is 2 per reference at /O2: every def and every use.
   - `P_B` is the number of distinct globregs referenced in block B.
   - `w_B` is 2^(loop depth) at /O2 and 1 at /O1.

   In one straight-line block this is just 2·refs·P, so the order is by reference count. **[C]**
4. **The register is chosen** by `ChoosePhysReg` (10b14b70). It takes the register with the lowest weight among the
   value's still-available registers, trying them in the order **eax, ecx, edx, esi, edi, ebx, ebp**
   (`_IntRegOrder` 10ce59a0). The comparison is strict, so a tie goes to the earlier register. All weights start at
   0. They are lowered by the value's own copy-preferences and raised by its uncoloured neighbours' needs
   (section 4). Replayed from traces, this rule gives the register of every integer colouring checked (1,500+,
   section 4). **[C]**
5. **A call removes eax, ecx and edx** from the available set of every globreg live across it, so call-crossing
   webs get **esi, edi, ebx, ebp, in priority order**. This is the empirical M&B rule, and it is the code. It breaks
   down only when preferences or neighbour penalties are nonzero, or when the range is split or spilled. **[C]**
6. **Scratch temporaries at /O2 rotate eax → ecx → edx → eax**, using one cursor for the whole function in IL
   order (`_NextIntPos`). At /O1 every temporary takes the first free register, which is usually eax. **[C]**
7. **A value is cut in two when a neighbour takes its last register**, at that neighbour's colouring, not when its
   own turn comes (3.6.4). **A value whose register would save nothing** (benefit <= 0: one use behind a reload, most
   constants) is moved behind everything else; when its turn comes again it is spilled if it lives in one block
   or has no load/store at its range ends, and otherwise cut into block-sized pieces together with the other
   such values (3.6.2). A value with fewer than two references never gets a register (3.6.7). `rasim check
   --predict` makes each of these decisions as c2 does on every traced function so far (3.6.8); what the pieces
   of a cut look like is still taken from the trace. **[C]**
8. **A dword of an address-taken local or a global is read into a register web only when two references share
   one reload** (between its load and the next instruction that may write it). With one reference, the copy
   `int t = (int)params[2];` loads t straight from memory; with a second read in that stretch (the optimizer
   copy-propagates the dword into t's uses before the next call) you get `mov eax,[mem]; mov esi,eax`.
   `CmdSubstDef` plays no part (3.6.10, `rasim fold`). **[C]**

---

## 1. Where it runs

`dop2_GlobalRegAlloc` 0x10c07350 runs: FgEarlyTailDup (/O2), **Globregs** 0x10b563f0, MdmDetermineDoubleAlignAndFpo,
MdmFixEbxIntrinsics, then **Color** 0x10b0cf40. After that, `dop2_CodegenUpdate` 0x10c07400 runs
**RegSimpleAssignBody** 0x10bda210, then frame layout (StkStackAlloc). This order is from docs/c2/il_pipeline.md
5.3. **[C]** Under /Od only RegSimpleAssignBody runs. **[C]**

| Pass | Module | What it does |
|---|---|---|
| `Globregs` 10b563f0 | globregs.obj | picks candidates (`GrgIdentifyCandidates` 10b562e0, `EnumerateSymbols` 10b568f0), reaching defs, enterloads (`Enterloads` 10b588e0: OPENTERLOAD 0x295 / OPEXITSAVE 0x296 at range boundaries; in a function that may get a private convention, SSR+0xb4, `ReachingOccurGenKill` first puts every register-typed parameter's enter-load at the top of the entry block, ltcg.md 2.5), lifetimes (`ComputeLifetimes` 10b59a20), then `CreateGlobregs` 10b5abe0 (one GLOBREG per lifetime) and `RewriteAsGlobregs` 10b5ae50 (operands now point at the GLOBREG) **[C names/calls; per-step detail I]** |
| `Color` 10b0cf40 | color.obj | the colouring loop (section 3); x86 cost hooks are in colormd.obj (`Cmd*`) **[C]** |
| `RegSimpleAssignBody` 10bda210 | regasg.obj | assigns tmpregs one instruction at a time (section 6) **[C]** |
| `FPColor` 10c33550 | fpreg.obj | x87 stack registers, called from Color at 10b0d106 when FUNC+0xac & 0x20, which is not set by default; normal x87 code is class-1 GFx colouring plus X87MapGFxToSTx (x87.md) **[C]** |

**interf.obj is not register interference.** Its functions (`ItfBuildInterference` 10b73430, `ItfPasInterf`
10b72990, `ComputePointsAtSets` 10b79740, ...) build alias/points-at sets (PAS) for memory disambiguation.
Register interference is computed inside color.obj (section 3.3). **[C names and callers; I that no part of it
feeds Color directly]**

---

## 2. Data

### 2.1 Register numbers and tables (all read from the binary) **[C]**

c2 register numbers come from `_RegName` 10cec7b8: 1 eax, 2 ecx, 3 edx, 4 ebx, 5 esp, 6 ebp, 7 esi, 8 edi;
0x1f..0x26 GF0..7 (x87 pseudo), 0x4c..0x53 mm0..7, 0x54..0x5b xmm0..7.

| Global | VA | Contents |
|---|---|---|
| `_IntRegOrder` | 10ce59a0 | {1,2,3,7,8,4,6,0} = eax, ecx, edx, esi, edi, ebx, ebp (Color's try order, class 0) |
| `_MMXRegOrder` / `_XMMXRegOrder` | 10ce59c0 / 10ce59e4 | mm0..mm7 / xmm0..xmm7 |
| `_FPRegOrder` | 10d439b0 | set at run time to 0x2f (ST0) or 0x1f (GF0) by CmdPostspill-area code (10c20000.c:926/936) |
| `_RegOrders[7]` | 10ce5a08 | {Int, FP, 0, 0, 0, MMX, XMM}: indexed by register class |
| `_MaxPhysRegs[7]` | 10d0dd58 | initial {7, 8, 0, 0, 0, 8, 8}; slot 0 is overwritten by `CmdGetNumIntRegs` |
| `_IntPhysRegs` | 10d0cfd0 | {eax, ecx, edx, esi, edi, ebx, ebp, 0}: tmpreg order; RegSimpleAssignBody zeroes slot 5 (ebx) or slot 6 (ebp) when they are unavailable (10bda2c6..10bda2ea) |
| `_regAvail[9]` | 10d0f9f0 | per register number, 1 if usable this function |
| `_AvailPhysRegs[class]` | 10d0fa18 | SBV of usable registers per class; copied into each new globreg |
| `_RegSym[]` | 10d09f70 | 0x60-byte register symbols; `+0x1c` = number, `+8` = self (tracer.md) |
| `_ChoosePhysReg_weights` | 10d14f10 | int[0x5d], cleared per call (memset 0x174 at 10b14b85) |
| `_SortedGlobregs` | 10d1508c | the priority list being coloured |
| `_GlobregHash[0x400]` | 10d15090 | buckets by `id & 0x3ff`, chained through +0x30 |
| `_NewGlobregs[7]` | 10d12278 | per-class SBV of globreg ids still to colour |
| `_UpdatePrefsBv` | 10d15088 | copy partners of the current globreg (section 4.3) |

**Availability** (`CmdAdjustIntRegAvail` 10c23320, `CmdGetNumIntRegs` 10c23380) **[C]**:

- regAvail starts with every register at 1 except esp.
- ebx is cleared when `MdmWillUseEbxConservative` (10c58980) returns nonzero.
- ebp is cleared when FUNC+0xac & 0x20000000, or when FUNC+0xac & 0x40 is clear. 0x40 is the FPO / no-frame-pointer
  bit **[I for the bit; M for the effect: with /Oy- no avail set holds ebp, so of four call-crossing values the
  lowest is left without a register (tests/data/rules/RA_lastreg.cpp /DINTC /Oy-, all four builds)]**.
- `CmdGetNumIntRegs` returns the count and sets or clears the ebx bit (0x10) in `AvailPhysRegs[0]`.
- Color calls it only when class 0 is reached, after `MdmDetermineDoubleAlignAndFpo` (10b0d119; the call is at 10b0d120). So whether
  ebp is a colour is decided just before the integer pass. **[C]**

### 2.2 GLOBREG (one live range; `GrgNewGlobreg` 10b5b7b0)

```c
/* Shares its header with REGSYM (_RegSym entries): +4 kind, +8 self, +0x1c number. */
typedef struct PREF {              /* getmem'd in Spillcosts / ChoosePhysReg */
    struct PREF*  next;            /* 0x00 */
    struct REGSYM* reg;            /* 0x04 physical register (&_RegSym[n]) */
    int           count;           /* 0x08 number of copies with that register */
} PREF;

typedef struct GLOBREG {
    struct SYM*   sym;             /* 0x00 the variable (sym->+0x38 canonical sym if set) [C] */
    u8            kind;            /* 0x04 = 2 (REGSYM has 1); operands test this to tell pseudo from physreg [C] */
    u8            fl5;             /* 0x05 1 new (cleared by InsertInList), 2 split handled, 4 must-enregister /
                                      not foldable, 8 no recalc, 0x40 deferred once (benefit <= 0),
                                      0x80 needs a byte register [C bits used; meanings I] */
    u8            fl6;             /* 0x06 Spillcosts scratch: 8 on the died-in-block list, 0x10 referenced in
                                      the current block; bit 1 checked by SpillOrDefer [C] */
    u8            f07;
    struct GLOBREG* self;          /* 0x08 [C] */
    int           prio;            /* 0x0c sort key (section 3.2) [C] */
    struct REGSYM* color;          /* 0x10 0 = uncoloured; else &_RegSym[reg] (10b14e24..10b14e2a) [C] */
    struct GLOBREG* next;          /* 0x14 SortedGlobregs link; Spillcosts list scratch [C] */
    union { struct GLOBREG* prev;  /* 0x18 SortedGlobregs back link [C] */
            int blkcost; };        /*      Spillcosts: unweighted cost in the current block, reset per block [C] */
    u32           id;              /* 0x1c from _NextGlobregNum 10d12270 or reused from _FreeGlobs [C] */
    struct SBV*   avail;           /* 0x20 registers still allowed; empty => uncolourable [C] */
    int           nrefs;           /* 0x24 references counted by Spillcosts (SubsumeGlobregs reuses it as a def
                                      count and zeroes it) [C] */
    struct BLOCK* firstBlk;        /* 0x28 first block of the range in block-list order [C] */
    struct BLOCK* lastBlk;         /* 0x2c last block [C] */
    struct GLOBREG* hashNext;      /* 0x30 _GlobregHash chain; _FreeGlobs link [C] */
    u8            nEnter;          /* 0x34 enterload/exitsave count; SpillOrDefer spills when 0 [C use, I name] */
    PREF*         prefs;           /* 0x38 [C] */
    struct TUPLE* lastDef;         /* 0x3c last def instruction seen (fold checks) [C] */
    int           benefit;         /* 0x40 weighted savings Σ cost·w (no P) [C] */
    u32           defOrd;          /* 0x44 tie-break: def ordinal (section 3.4) [C] */
} GLOBREG;                         /* at least 0x48 bytes */
```

### 2.3 BLOCK fields used by Color (`CreateBlockBvs` 10b0d990, `ChoosePhysReg` 10b14b70) **[C use, I names]**

| Off | Meaning |
|---|---|
| +0x40 / +0x44 | registers of coloured globregs live into / out of the block (one-word bit vectors) |
| +0x48 / +0x4c | SBV of globregs live into / out of the block |
| +0x50 | SBV of globregs present in the block (CreateBlockBvs copies it at Color entry) |
| +0x54 | registers taken in the block by coloured globregs |
| +0x17e | **loop nest level** (short). `LgFindExitBlocks1` 10b87b10 writes it: 1 for a top-level loop, +1 per nesting level, 0 outside loops (`LgBuildLoopGraphMinimal` 10b85e10 passes 1 and 2) **[C]** |

---

## 3. The colouring loop

### 3.1 Order of operations (`Color` 10b0cf40) **[C]**

```text
if every _NewGlobregs[c] is empty: NoColoring = 1; FPPeeps; return
SubsumeGlobregs; FoldTooCheapDefs; CreateBlockBvs
if FUNC+0xac & 0x20: FPPeeps or FPColor        // not taken by default (x87.md): FP values are class 1 below
for class c = 6 down to 0:                       // class 1 = x87 virtual GF0..GF7 (mapped to the stack later by
                                                 //   X87MapGFxToSTx, x87.md); class 0 = int, coloured last
    if c == 0: MdmDetermineDoubleAlignAndFpo; MaxPhysRegs[0] = CmdGetNumIntRegs()
    if NewGlobregs[c] is empty: continue
    InitialSplitPoints(...)                       // 10b0ded0
    Spillcosts(...)                               // 10b10420: avail sets, prefs, prio, benefit
    SpillObvious(...)                             // 10b11560
    OrderGlobregs(c)                              // 10b11770: builds _SortedGlobregs
    while SortedGlobregs:
        if NeedNewLives after a split: RemoveSplitGlobregs, ColProcessSplitGlobregs,
            Spillcosts and SpillObvious again, InsertNewGlobregs   (10b0d270..10b0d330)
        gr = pop head                                             (10b0d33b)
        if gr.benefit < 0
           or (gr.benefit == 0 and not (firstBlk == lastBlk and sym kind != 0xd
                                        and nrefs > 2 and _Speed)):  (10b0d350..10b0d376)
            SpillOrDefer(gr); continue
        if !(gr.fl5 & 4) and BetterToDefer(gr):                    (10b0d388..10b0d3b6)
            if gr.avail: SortedGlobregs = InsertInList(gr)          // re-queued at new prio
            continue
        if gr.avail is empty: HandleCurrUncolorable(gr); continue  (10b0d3bb..10b0d3c5)
        mark gr coloured; nbrs = InsertSplitPoints(...)            (10b0d464)
        ChoosePhysReg(nbrs, gr, c)                                 (10b0d471)
        UpdateAffectedGlobregs(..., gr, nbrs, ...)                 (10b0d480)
RewriteAsReal                                                       // operands -> physical regs
```

x87: by default (`-QImapX87`, `_Module+0x44c & 0x8000000` set) neither FPPeeps nor FPColor runs here; class 1 (FP) is
coloured by this same loop as GF0..GF7 and mapped to stack slots later. See docs/c2/x87.md.

`_Speed` (10d0d71c) is nonzero under /O2 and zero under /O1. **[C use; that /O1 clears it is C by the /O1 trace in 3.2]**

### 3.2 Priority and benefit (`Spillcosts` 10b10420) **[C, code and trace]**

Spillcosts walks blocks in block-list order (FUNC+8). In each block it walks instructions forward, from
`BLOCK.first` (+0x1c) to `BLOCK.end` (+0x20). For each block B:

- **Block weight** w (10b106d9):
  - /O1: w = 1.
  - /O2: w = `1 << BLOCK+0x17e`, so 1 outside loops, 2 in a loop and 4 in a nested loop.
  - PGO (`_PogoFlag` == 2): w = count·10000/maxcount + 1.
- **Reference cost** c. It goes into `blkcost` (+0x18). Also `nrefs` (+0x24) += 1 and `benefit` (+0x40) += c·w
  (10b10952, 10b109c0, 10b10f80, 10b11002).
  - **/O2: c = 2 for every def and use** of a non-immediate globreg. `CmdLoadCost` 10c23740 returns 2 (1 for an
    immediate candidate, sym kind 0xd). `CmdSubCost` 10c237c0 returns 2 when the operand could be used directly
    from memory. A def that `CmdCanDirectSubstitute` 10c23980 rejects also costs 2.
  - /O1: c = 3 + (ebp available) for stack-frame variables (sym kinds 3..6), 6 otherwise. Direct-substitute uses
    and defs cost ebpAvail + 1, or 4. Immediates are priced by size. Traced: a stack local with ebp available costs
    2 per reference.
  - OPENTERLOAD 0x295 (the load into a register at the range entry) *subtracts* loadcost·w from benefit. OPEXITSAVE
    0x296 subtracts 2 at /O2 (10b108d4).
- **Pressure** P_B = the number of distinct globregs of this class referenced in B. This counts the ones that died
  in B, the live-out ones referenced in B, and immediate-candidate globregs (traced: an extra globreg of sym kind
  0xd, the constant of `cmp gx,0`, was counted) (10b113cf..10b11484).
  Which constants are candidates and which blocks reference them: docs/c2/immcand.md. In short: a constant
  used once outside loops is no web; used twice anywhere it is a web and counts in P of each block that uses it;
  used once inside a loop it is costed like a variable (it counts in P of the loop block and the preheader) but
  never popped. Probe tests/data/rules/RA_immweb.cpp: `1000` once / twice / once in a loop gives 0 / 1 / 0
  rows in `regs`, and `p[i] > 1000` gives the loop counter the same priority as `p[i] > k` with k a parameter
  (37 on 14.00 and 15.00, 32 on 13.10; same P in every block). **[C trace, all four builds]**
- **At the end of B** (10b11484..10b114e8):
  - Every globreg referenced in B gets `prio += blkcost·(P_B·w)`, then `blkcost = 0`.
  - Every globreg live through B but not referenced in it gets `prio -= P_B·w`. Under PGO it gets `prio -= w`.

So:

```text
benefit(v) = Σ_B Σ_{refs r of v in B} c(r)·w_B                      (- enterload cost)
prio(v)    = Σ_{B ref v} (Σ_{refs in B} c(r))·P_B·w_B  −  Σ_{B live-through, unref} P_B·w_B
```

**Checks (traces of `@InsertInList@8` entry and a probe at 10b11487).** The numbers below are what the formula gives
and what the trace shows; in every case the two agree.

| Probe | Blocks (P, w) | Prediction = trace |
|---|---|---|
| t2.c: one block, refs a..d = 2,3,4,5 | (4,1) | prio 16, 24, 32, 40; benefit 4, 6, 8, 10 |
| t6.c: `if (gx) { 6 × g(a) }`, then `g(b)×2, g(c), g(d)` | (4,1) (1,1) (3,1) | a = 8+12 = 20, b = 8−1+12 = 19, c = d = 8−1+6 = 13 |
| t1.c: `do { g(a); g(a); } while (gx);` | (4,1) (1,1) (2,2) (0,1) (3,1) | a = 8−1+16 = 23, b = 8−1−4+18 = 21, c = d = 9 |
| t1.c at /O1 | w = 1 everywhere | a's benefit = 6 (no loop weight) |

**A web that is split is re-costed at the pressure of the later pass; one that is not keeps its first
priority.** The pieces of a split are new globregs, so they raise P in their blocks, and each piece's priority is
its cost times that larger P. A value that crosses a call in a class whose registers the call kills (x87: all of
GF0..GF7) is split before the first pop, so each of its pieces outranks a never-split value of the same cost in
the same block. Traced: `work/scratch/x87life/mini.c` `m2` (10 → 12 and 8 as P goes 1 → 2); Spore RotateSH (P 671 →
1108). x87.md §10 has the consequences for float code. **[C]**

### 3.3 Interference and available sets **[C for the set operations; I for some event names]**

The colourer has no explicit interference graph. Each globreg carries `avail` (+0x20), and neighbours are found
while the globreg itself is being coloured.

1. **Initial avail** = `AvailPhysRegs[class]`, copied in `GrgNewGlobreg` 10b5b7b0. **[C]**
2. **Calls.** For an operand of kind 0xb (the register-kill set that a call or OPKILLREGS carries),
   `avail -= kills` for every globreg live at that point (10b1137e..10b11396). This is why call-crossing values
   lose eax, ecx and edx. If the callee is compiled in the same TU, the kill set is only the registers it writes
   (`MscRecordInterProcRegInfo` / `LoAddCallScratchRegs`, ltcg.md 3), also in a plain /O2 compile without /GL,
   and also when the callee is defined *after* the caller (c2 compiles bottom-up). Probe
   tests/data/rules/RA_callee.cpp: a callee that writes only eax leaves `x` in ecx across the call; a declared-only
   callee sends it to esi. Same on all four builds. **[C ltcg.md 3; M RA_callee]** This is the M&B 6.3 / vs2005
   "callers see a same-TU callee's register use" lever.
3. **Fixed registers.** At a def of a physical register (an operand of kind 1 whose register is in AvailPhysRegs),
   that register is cleared from the avail set of every live globreg. The exception is the source of a
   `mov phys, gr`-class copy: that copy records a preference instead (10b10b8b..10b10bdb, 10b10dd5 ff). At each
   def of a globreg, `avail -= ` the registers live there (`SbvMinus` 10b11093). **[C op; I operand set: `rasim check` takes each web's avail set from the trace when it
is queued, so the subtraction is not replayed; open question 2]**
4. **Globreg–globreg interference** is found by `InsertSplitPoints` 10b13460, which walks the blocks of the
   current range. **[C structure, I precise rule]**
   - At each def of the current globreg, it ORs into `nbrs` the set of globregs live there.
   - At each def of another globreg while the current one is live, it adds that globreg to `nbrs`, unless the def
     is a copy (`mov`, `movss`/`movsd`/`movaps`/`movapd`/`movdqa`/`movq`, opcodes 1, 0x125, 0x189, 0x11f, 0x17f,
     0x181, 0x1fd) from the current globreg. This is the Chaitin copy exception.
   - After the choice, `UpdateAffectedGlobregs` 10b15470 clears the chosen register from the `avail` of every
     member of `nbrs` (10b155xx loop). **[C code and trace, section 4]** This is the only thing that changes an
     avail set between two Spillcosts passes, apart from RestrictToReg (4.4).
   - The neighbour list is recorded per colouring by `regs --export` (`pops[].choice.nbrs`). A split piece made
     in a later pass starts with an avail set that already lacks the registers of its coloured neighbours
     (item 3: Spillcosts subtracts the registers live at its defs). **[C trace]**
   - A neighbour whose avail becomes empty is folded away (`FoldAwaySplitGlobreg` 10b19ed0), recalculated
     (`TryToRecalc` 10b1a180), or split (`InsertAdditionalSplits` 10b15d50). **[C calls]**
5. **Copy coalescing before colouring.** `SubsumeGlobregs` 10b0fdb0 merges `mov x, y` pairs where a side has a
   single def and the other is not killed in between (`ComponentKilled` 10b19fe0). **[C partial read; exact
   condition I]**

### 3.4 The sort order and the tie-break (`OrderGlobregs` 10b11770, `InsertInList` 10b11970) **[C]**

- OrderGlobregs visits `_GlobregHash` buckets 0..0x3ff and each chain (+0x30) in turn. It inserts every globreg of
  the class with InsertInList (eax = gr, edi = head; it returns the head).
- A globreg whose avail is already empty is first split (`InsertAdditionalSplitsOne` 10b16720).
- InsertInList keeps the list sorted by **prio descending (signed), then defOrd descending (unsigned)**: `jg` at
  10b11988, `jae` at 10b11992. When both keys are equal, the newcomer goes before the existing entry, so a full tie
  is won by the globreg **inserted last**. Full ties occur between immediates (defOrd 0) and between split pieces,
  which copy their parent's defOrd (`NewLiveRanges` 10b12480, `RewriteSplitGlobregs` 10b12d20). Insertion order:
  - the initial list: OrderGlobregs visits buckets `num & 0x3ff` ascending, so the **higher bucket wins**;
    within a bucket the chain is visited head first (which one wins there is not yet distinguished by any trace);
  - pieces made by a split round are inserted afterwards by `InsertNewGlobregs` 10b133e0, which walks the split
    set in **ascending web number** (`SbvNext`), so a later round's pieces win over earlier entries, and among one
    round's pieces the **higher `num` wins**.
  `rasim check` with these rules: 29/29, 69/69 and 69/69 pops on the three Fallout 3 snapshots, 2546/2548 on the
  26k-instruction synthetic (work/scratch/big/b250.c). **[C]**
  The order is forceable: `prio FUNC VAR first|last|before:OTHER|after:OTHER|N` sets a web's prio at SpillObvious'
  look (docs/c2/c2force.md "Pop order"; tests/data/c2force/prio_reach.c is a source whose stock compile is a forced
  order, byte for byte).

**One rule for every register class and every build. [C]** There is one list and one insert routine per Color
run; the class only selects which globregs are in it. The compare is the same instruction sequence in all three
c2 builds: `cmp new.prio, cur.prio; jg` (signed), then on equal prio `cmp new.defOrd, cur.defOrd; jae` (unsigned):
14.00 `InsertInList` 10b11986..10b11992, 15.00 51063f16..51063f22, 13.10.3077 10782b41..10782b54 (`jb` to the
walk, the same test). 13.10 colours x87 values through FPColor, whose list is built by `FPAddToPriorityList`
107118e8; its compare is the same pair (1071196b..10711981: `jg`, then `jae` on +0x44). So **among equal
priorities the larger defOrd is popped first**, for int, x87 (GFx) and XMM values alike. What "larger defOrd"
means in source terms is below. Outside this order: webs with benefit ≤ 0, which are deferred and re-queued by
`InsertByBenefit` (3.5).

Probe `tests/data/tieorder.c` (`uv run tools/c2trace.py regs tests/data/tieorder.c --all-classes [--c2 13.10|15.00]
[-- /arch:SSE2]`), pops in order as `name prio/def`; identical on 14.00, 15.00 and 13.10 except where noted:

| Function | Class | Pops (prio/def) | Shows |
|---|---|---|---|
| `ti_blk` | int | a 18/32, b 18/28, c 18/24 → esi, edi, ebx | one block: earlier def = larger defOrd = first |
| `ti_xblk` | int | b 12/34, a 12/13, c 12/9 | across blocks: the def in the later block first |
| `tf_blk` | x87 | a 18/16, b 18/13, c 18/10 → GF0, GF1, GF2 (13.10, FPColor: a 6/16, b 6/13) | the same within a block |
| `tf_xblk` | x87 | b 12/23, a 12/11, c 12/8 (13.10: no tie, FPColor's priorities are 6, 5, 5: a 5/11 before c 5/8) | the same across blocks |
| `tf_blk` with `/arch:SSE2` | XMM | the two tied values: 30/16 then 30/13 → xmm1, xmm2 | the same for class 6 |

The XMM class has no cross-block tie in this probe (its copies give the values different reference counts).
`tests/data/rules/RA_xmmtie.c` (`/arch:SSE2`) has one: `c` in the entry block and `b` after the `if`, both 28;
`b` (defOrd 23) pops before `c` (defOrd 8) on all four builds. **[C trace, RA_xmmtie]**

**defOrd** (+0x44) is written by `RewriteAsGlobregs` 10b5ae50:

- A counter starts at 0 per function and is incremented once per instruction (10b5b04c).
- Blocks are walked in **block-list order**. Instructions within a block are walked **backwards**, from `end->prev`
  (TUPLE+0x10) down to `first`.
- At every def of a globreg, `defOrd = counter` (10b5b099), so the last write wins. For a single-def value this is
  its def's ordinal.
- A split piece is not renumbered: it keeps its parent's defOrd. An immediate's defOrd is 0. A web whose defs
  name two symbols has the defOrd of its earliest symbol's last def (3.6.12, round 6).

Consequences, each tested with the tracer and the listing **[C]**:

- **Within one block, the earlier def has the larger defOrd and wins a tie.** In t2.c, a..d have defOrd 0x30, 0x2c,
  0x28, 0x24. p1.c f3 shows four tied webs taking esi, edi, ebx, ebp in definition order.
- **Across blocks, a def in a later block wins.** In t5.c, a, c and b all have prio 12. b is defined after an `if`
  and gets defOrd 0x22, against 0xd for a and 9 for c. b is coloured first (esi), a second (edi). c is coloured
  third and gets esi again, because it does not interfere with b.
- `id` (+0x1c) decides only full ties. Ids are given in `CreateGlobregs` order, which follows the symbol table, not
  the source. In every probe here they were the *reverse* of definition order. (3.6.9 has the rule as far as it
  is known: the order of first mention, with records freed before Color reused; and what they decide for split
  pieces.)

### 3.5 Deferral, spilling, splitting **[C structure]**

- **benefit ≤ 0** → `SpillOrDefer` 10b0d690.
  - If the globreg is not restricted to a register (`RestrictToReg` 10b1b430, section 4.4), the first time it gets fl5 |= 0x40
    and `InsertByBenefit` 10b119f0 moves it behind the regular entries. Those deferred entries are kept in
    ascending spill-cost (+0x40) order (a newcomer goes before the first deferred entry whose cost is ≥ its own),
    with immediates (sym kind 0xd) appended at the very end. **InsertByBenefit copies the priority (+0x0c) of the
    entry it is linked next to into the re-inserted web** (10b11a24, 10b11a63), so a deferred web pops a second
    time showing its neighbour's priority (often the list's last value, e.g. -11), not a Spillcosts total. `regs`
    shows these as a second pop of the same globreg; `rasim check` excludes them from the totals and checks their
    order separately. **[C]**
  - The second time it is spilled (`Spill` 10b17220) if its range is one block or nEnter == 0. Otherwise it is cut
    into single-block lives (`ForceSingleBlockLives` 10b1b3b0, or `ForceNoAirlocks` 10b1b280), and the same is done
    to any later deferred globreg with benefit ≤ 0.
- **benefit == 0 is still coloured** at /O2 when the range is one block, the value is not an immediate, and it has
  at least 3 references (10b0d357..10b0d376).
- **Foldable defs** (`BetterToDefer` 10b19de0) are values that can be re-materialised from components, such as
  address arithmetic (`CmdGetComponents` 10c24590, `ComputeFoldLegalityAndWorth` 10b191e0). For class 0 their prio
  becomes `min(prio of components) − 1` and they are re-queued, so they are coloured right after their components.
  Otherwise the def is folded (`DoFoldDef` 10b195e0) and the globreg is removed.
- **Uncolourable** (avail empty when popped): `HandleCurrUncolorable` 10b0d830 splits the range
  (`InsertAdditionalSplitsOne`), or with fl5 & 0x80 (byte register) runs `CmdSpillImmedBytes`. Then it tries
  recalculation (`CanRecalc`/`TryToRecalc`).
- Split points and the register-pressure counts behind them (`InitialSplitPoints` 10b0ded0, `InsertSplitPoints`,
  `CmdReduceSplits` 10c24aa0): 3.6.5 gives the structure; the exact member rule is open (section 9).
- The decision rules, test by test, and what a model of them predicts: 3.6.

### 3.6 Spill, defer or split: the decision rules **[C code; traces where stated]**

This section is the rule set behind `rasim check --predict` (tools/c2rs/crates/rasim/src/predict.rs, tracer.md). 3.5 is the
overview; here every test is the code's, with its address. "Web" means one GLOBREG record.

#### 3.6.1 One pop (`Color` 10b0d33b..10b0d48b) **[C]**

The head `g` of `_SortedGlobregs` is unlinked, then, in this order:

| Test (first that holds) | Action |
|---|---|
| `g.benefit < 0`, or `g.benefit == 0` and not (`firstBlk == lastBlk` and not an immediate and `nrefs > 2` and `_Speed`) (10b0d350..10b0d376) | `SpillOrDefer(g)` (3.6.2) |
| `g.fl5 & 4` clear and `BetterToDefer(g)` returns nonzero (10b0d388..10b0d397) | `g` is re-queued with `InsertInList` at the priority BetterToDefer wrote (3.6.3) |
| `g.avail` is empty (10b0d3bb) | `HandleCurrUncolorable(g)`: `fl5 \|= 2`, more split points (`InsertAdditionalSplitsOne`, 3.6.5), the split set is {g} |
| otherwise | `InsertSplitPoints` (neighbours, register pressure), `ChoosePhysReg` (section 4), `UpdateAffectedGlobregs` (3.6.4) |

Each action returns a set of web numbers or null (eax, kept in esi at 10b0d489). **A non-null set starts a split
round before the next pop** (3.6.6), provided the list is not empty (10b0d264).

**Expressions in both arms (f3decomp R871).** The first test decides whether a split piece of a spilled counter gets a
register. `tests/data/rules/R871_branchrow.cpp`: a loop counter `i` under pressure (four values take esi, edi, ebx, ebp)
is split on every build, and its head piece (the `i = 0` def through the loop head) is popped
- with one use of `i` (`row = data + i*stride` once above the `if`): 2 refs, benefit 0, several blocks, so
  `SpillOrDefer`; the final code reads `imul eax, [i]` and stores `mov [i], 0`;
- with the same expression written in both arms: 3 refs, benefit 4, coloured (ecx); the final code has
  `xor ecx, ecx` shared by `i = 0` and the count test, a `jmp` over the reload at the back edge, `imul eax, ecx`.

The two copies are **not** merged before allocation: GlobalOptimize's CSE only removes an expression that is available
on every path, and the arms are siblings, so the IL at Color has two `imul`s (`c2trace.py il --at @Color@4`). They
are merged after Color by `FgTryHeadMerge` (dop2_FinalFlowOpts; `c2trace.py merges` reports "head of a jcc: merged, 3
instructions") on 14.00 and 15.00; on 13.10 the scheduled arms differ at the `imul` (the add is folded into the
address), so both `imul eax, ecx` stay. The allocation (pops, prios 40/25 against 40/15) is the same on all four
builds. So "the pre-CSE uses still count" is right in effect but there is no CSE involved: Globregs and Color run after
GlobalOptimize and simply see both uses. **[C trace on 13.10.3077, 13.10.3052, 14.00, 15.00]**

#### 3.6.2 `SpillOrDefer` 10b0d690 **[C]**

1. **Pin** (10b0d696..10b0d6c5). If `fl6 & 1` is clear and `RestrictToReg(g)` succeeds (4.4: load cost + benefit
   > 0 and a PREF for a register still in avail), `g` goes back to the **head** of the list with
   `avail = {that register}` and `benefit = 1`, so the next pop colours it.
2. **Defer** (10b0d6c6..10b0d6f8). Else, if `fl5 & 0x40` is clear and the list is not empty: `fl5 |= 0x40` and
   `InsertByBenefit(g)`.
3. **Spill** (10b0d6f9..10b0d723). Else, if `fl6 & 1` is clear and (`firstBlk == lastBlk` or `nEnter == 0`):
   `Spill(g)`. The record is retired.
4. **Cut** (10b0d724..10b0d823). Else `ForceNoAirlocks(g)` when `fl6 & 1`, `ForceSingleBlockLives(g)` otherwise;
   `g` goes back to the head with `fl5 |= 2`. Then **every later list entry** `p` with `p.benefit <= 0`, `fl5 & 0x40`
   set, the same immediate-ness as `g`, and (`p.fl6 & 1`, or `p` spans several blocks with `nEnter > 0`) is cut the
   same way and gets `fl5 |= 2`. The returned set is `g` plus those entries.

So a web with benefit <= 0 is looked at twice. The first time it is only moved back; the second time it is
spilled if it lives in one block or has no enterload/exitsave, and cut into block-sized pieces otherwise.

**`InsertByBenefit` 10b119f0**, node for node. `D` is the first list node with `fl5 & 0x40`:

- an immediate (`sym kind 0xd`) goes to the very end;
- no deferred node yet: the end;
- `D` is the list head and (`g.benefit <= D.benefit` or `D` is an immediate): `g` becomes the head;
- otherwise walk on from `D` while the node's benefit is smaller than `g`'s, stopping at an immediate or at the last
  node; `g` goes after that node if it is not an immediate and its benefit is still smaller, else before it.

In every case `g.prio` is overwritten with the priority of the node it is linked next to (10b11a24, 10b11a63):
the deferred tail has no priorities of its own. The tail is therefore ordered by ascending benefit, immediates
last. **[C: the model's list has the traced head at every pop of the validation set, 3.6.8; the copied priority
is compared at every re-pop]**

#### 3.6.3 `BetterToDefer` 10b19de0 and folding a queued def **[C code; traces: 9 re-queues]**

Only for a web whose every reference can be folded (`fl5 & 4` clear). `CmdGetComponents` (10c24590) gives the
globregs its def is computed from; if there are none, or `ComputeFoldLegalityAndWorth` (10b191e0) says no, or a
component has `benefit < 1`, the web is coloured normally. Otherwise, for class 0, `prio = min(component prios) - 1`
and the web is re-queued (10b19e60); for other classes the def is folded at once.

The fold itself happens later, **while a component is being coloured**: `InsertSplitPoints` collects the defs
`d = f(g)` in the range of the web `g` it is colouring whose dst is an uncoloured web with `fl5 & 4` clear and
whose source `g` is not used again (`UsedAgain`, 10b14071..10b140a3), and `ProcessFoldableDefs` (10b19030, called at 10b14a52) folds each one that
`ComputeFoldLegalityAndWorth` accepts and retires its record. Such a web disappears from the list without being
popped. **[C: bitvect.c `SbvFreeNode`: t144 is re-queued at 13 = prio(k) - 1 and retired when k is coloured]**

#### 3.6.4 After a colouring: `UpdateAffectedGlobregs` 10b15470 **[C]**

`nbrs` is InsertSplitPoints' neighbour set, `S` its own split set (3.6.5, register pressure), `r` the chosen
register.

1. For every `n` in `nbrs`: `n.avail -= r`. If `n.avail` is now empty: when `n.fl5 & 4` is clear,
   `FoldAwaySplitGlobreg(n)` (10b19ed0) may fold its def into the uses instead (then `n` leaves `S` and is
   retired); otherwise `n` joins a set `E`.
2. For every `m` in `S`: `fl5 |= 2`; when `m.fl5 & 4` is clear, `FoldAwaySplitGlobreg(m)`; else, if `fl5 & 8` is
   clear and `CanRecalc`, `TryToRecalc(m)` (10b1a180).
3. `InsertAdditionalSplits(E)` puts split points into the webs of `E` (byte-register webs separately); each gets
   `fl5 |= 2`, a recalculation attempt, and joins `S`.
4. `S` is returned (null if empty).

**So a web is split when the colouring of a neighbour takes its last register**, at that moment, not when it is
popped. In the traces this is the usual cause: of the split rounds of the validation set, all but two start
this way or with a cut (3.6.8), and `HandleCurrUncolorable` (a web popped with an empty avail set) never ran.
**[C trace; that it never runs in general is not claimed]**

Other things that change a **queued** web, each seen in a trace:

- **Byte-register pressure.** Where the live values that need a byte register (`fl5 & 0x80`) use up the byte
  registers, InsertSplitPoints restricts the web it is colouring (10b147ac..10b148f3), and
  `CmdProcessBytePressure` (10c24fe0) every other uncoloured web live there, to `_UnByteAbleRegs` (10d0dd54:
  ebp, esi, edi) if it can use one of them; a web that cannot is cut there. **[C code and trace: stress f1, `i`
  goes from eax edx esi edi ebx ebp to esi edi ebp before it is coloured; 128 restrictions in the sweep of 3.6.8]**
- **A spill changes other webs' benefit.** `Spill` calls `CmdUpdateCost` (10c242d0) for each instruction that
  loses its register operand: the other globreg in that instruction gets `benefit += w_B` when it is an immediate
  (/O2), `+= (CmdLoadCost - CmdSubCost)·w_B` otherwise. So spilling `x` makes the constant of `cmp x, K` more
  worth a register. **[C code and trace: at /O2 the amount was 0 for every non-immediate (534 calls) and 1, 2, 4
  or 8, the block weight, for an immediate (32 calls); at /O1 it was 1 or 2. In src/cl/compile.cpp 7 webs were
  popped with another benefit than they were queued with until these calls were replayed. Which instructions
  qualify (operand flag +0x15 & 0x80, tested at 10b175c1) is read only in outline: I]**
- **A spill can delete a def.** If the spilled web has one reference left and that is a def, the instruction is
  deleted; the uncoloured webs it used get `fl5 |= 2` and go into `_NeedNewLives` (10d0d690)
  (10b1784e..10b1788f). The set is looked at only at the end of a split round (10b0d327): if it is not empty,
  another round starts at once. **[C code; trace: bitvect.c /O1 `SbvFirstBitCommon`]**
- **Spillcosts of a later round** adds PREFs to queued webs (use-side copies are counted in every pass, 4.1).
  It does not re-cost them.
- `fl5 & 4` can become set while a web is queued **[C trace, one case: bitvect.c `SbvAnd` t172; cause not read]**.

#### 3.6.5 Where split points go **[C structure; details I unless marked]**

A split point is a pseudo-instruction (`ColMakeSplitPoint` 10b185d0, opcode 0x2f6) carrying a set of web numbers;
`ColMakeSplitPointOne` (10b18700) adds one web to the split point at a place, creating it if needed. Six places
make them:

1. **Register pressure, in `InsertSplitPoints` 10b13460** while web `g` is coloured. It walks each block of `g`'s
   range backwards with a count of the values that need a register at each instruction (coloured values live
   there, plus the operands of the instruction). Where the count would pass `_MaxPhysRegs[class]`, `SpillPseudo`
   takes values out (10b14395), and where it reaches the limit a split point is made after the
   instruction for the uncoloured webs live across it (`ColMakeSplitPoint` at 10b146bf). Those webs are InsertSplitPoints'
   return set `S`. `CmdReduceSplits` (10c24aa0, called at 10b14b33) then prunes the list for class 0. **[C that this is where S comes
   from; the exact member rule is I]** In the traces `S` is mostly a subset of the neighbours that lose
   their last register anyway. Exceptions: b250.c round 1, where 61 webs that still had a register were cut,
   one web in v_match, and the stress file of 3.6.8.
   **The count (Color 5105fdb8 passes g, the class, the round's webs, the neighbour set, and K =
   `_MaxPhysRegs[class]`; 15.00 InsertSplitPoints 51065a30, 14.00 decompile) [C]:** for each block of g's range
   that holds g (B+0x50), R = B+0x44 & `_AvailPhysRegs[class]` (registers busy at the bottom: coloured webs and
   physical registers live out) and g-live = g in B+0x4c & the round's webs. Instructions are walked bottom up, only
   leaves of the class (`_RegClass[ty>>12]`). Dsts first: a coloured web frees its register (defs+1); g ends g-live
   (defs+1); another uncoloured web counts defs+1 unless the instruction is an enterload; a temporary (sym kind 3)
   with +0x15 & 0x10 leaves the live-temp count T (defs+1); a physical register counts defs+1 when its +0x18
   symbol is kind 1, else leaves R when +0x15 & 0x10 (defs+1); a call's regset adds its members in avail to defs.
   Then the live count is |R| + g-live + T (T is not reset per block). Srcs: a coloured web whose register is not
   in R joins it (uses+1); g joins (uses+1) if not live; another uncoloured web counts uses+1 unless the
   instruction is an exitsave or its operand symbol is an immediate's (kind 0xd); a temporary with +0x15 & 0x10
   joins T (uses+1); a physical register (its +0x18 symbol not kind 1, +0x15 & 0x10, not in R) joins R (uses+1).
   If live + max(uses, defs) > K, `SpillPseudo` takes the excess temporaries; if it is >= K and the
   instruction's +0x1c & 1 is clear, `ColMakeSplitPoint` puts a split point after it and sets +0x1c |= 1, so an
   instruction is cut once. The point's webs, in the dumps, are the uncoloured webs live across it (live after,
   not defined by it), 187 of 197; the exact set ColMakeSplitPoint gets is read in 3.6.12, round 10. (Immediates used there are first rewritten to constants: the kind-0xd
   srcs, 10b14390..10b14560 in 14.00.) `tools/splitsim.py` runs this for each int pop of a round that reaches
   ChoosePhysReg, in pop order, with the colours of the webs popped before: **121 of 121 cut instructions, none
   extra**, on the 45 held-out functions (K = 7). **Correction (2026-12-13, 15.00 disassembly) [C]:** the region
   walk (item 3) does **not** run on this set. `UpdateAffectedGlobregs` (15.00 51067850) calls
   `InsertAdditionalSplits` twice, on the byte set (webs left with no byte register, hook `nbr8` at 51067c8a) and
   on the no-register set minus the byte set (`nbr`, 51067e92); InsertSplitPoints' returned set S (`isp`, 51067ab7)
   only joins the round. An `isp` web gets the pressure points, plus the walk's points when it is also in one of the
   two sets. The old model (every `isp` web walked) is `SPLIT_ISP_WALK=1`: 856 of 873 on sp45 but 719 extra points
   on sp40lay. Now, `isp` points right / extra (webs exact): sp45 871 of 873 / 1 (85 of 88); sp40lay (fitted) 5,117
   of 5,145 / 13 (255 of 272); sph40lay (unseen, scored only) 3,166 of 3,323 / 17 (218 of 246).
   x87 webs (class 1, ty >> 12 = 5) get the same walk with K = 8 over GF0..GF7 (`SPLIT_X87`); the walk's per-
   instruction cut flag (+0x1c & 1) is kept per class, and a cut gives points only to webs of its class
   (`SPLIT_X87_FLAGS=1` shares the flags). Whether S is non-empty, from the walk with the traced colours, agrees
   with the trace's `isp` marks at every pop: 57 of 57 on sp40lay, 38 of 38 on sp45.
2. **Byte-register pressure**, same walk (3.6.4).
3. **A web with no register**: `InsertAdditionalSplitsOne` 10b16720 (from OrderGlobregs when a web starts with an
   empty avail set, 10b118bb; from HandleCurrUncolorable, 10b0d8f8) and `InsertAdditionalSplits` 10b15d50 (several webs at once, from
   UpdateAffectedGlobregs). The blocks of the range where the web is present are grown into regions. For each
   block `BlockSplitsOne` (10b16bd0) walks the instructions with the set of registers still free for the web:
   registers of coloured webs and physical registers defined or live there are removed, a call's kill set too. A
   reference of the web reached with an empty set gets a split point in front of it and the set starts again. A
   successor or predecessor where the web is live joins the region while a register is still common; where none
   is, or where two regions meet, a split point goes on the boundary. **The pieces are therefore the maximal
   stretches over which one register is free all the way.**
   **The code (15.00 disassembly, 2026-12-13) [C]:** `InsertAdditionalSplits(func, webs, regs)` calls
   `InsertAdditionalSplitsOne(W, regs)` for each web in ascending number when fewer than 3 webs are split or the
   function has fewer than 100 blocks (`BlockSplits`, the several-web walk, otherwise). `regs` is the class's
   `_AvailPhysRegs` (without ebp / ebx when those are reserved; `_ByteAbleRegs` for byte webs). For each block B
   of the range list (+0x28 .. +0x2c) that holds W (B+0x50) and is not yet a seed (B+0x3c): a new region id; B
   takes it (B+0x38) and the running free set F starts empty, unless B already had a region (then F = regs).
   `BlockSplitsOne(W, B, F, mode 1, regs)` walks B; if it returns 1 and W is live out, then if a successor is
   already in a region a split point goes at B's bottom, otherwise every successor where W is live in joins the
   region and is walked with mode 0, breadth first; a walked block whose successor belongs to another region gets a
   split point at its bottom. `BlockSplitsOne` keeps U, the busy registers (from B+0x40), and F:
   - a split point holding W: mode 1 empties F, mode 0 ends the walk (return 0);
   - an instruction other than an exitsave (15.00 0x2e1): at each src that is W, if F is empty, F = regs − U and a
     split point goes in front of the instruction (mode 0: return 0); else the caller's F = F;
   - instruction +0x1c & 2 (needs a byte register) and W not byte-restricted (+6 & 2): F &= `_UnByteAbleRegs`; if
     that empties it, F = (regs − U) & UnByteAble and a split point goes in front (mode 0: return 0);
   - srcs: the last use (+0x15 & 0x10, not +0x14 & 0x80) of a coloured web or of a temp bound to a physical
     register frees that register from U; any other physical register read leaves F;
   - dsts: a coloured web's or physical register's register leaves F (and joins U, for a web or a bound temp);
     a regset leaf (a call's kills) leaves F;
   - a def of W (not an enterload, not tied, +0x14 & 0xf = 0): F = regs − U, and mode 0 returns 0;
   - at the block's end: if F is empty, a split point at the bottom (before the last tuple) and return 0; else
     the caller's F = F, return 1.
   `tools/splitsim.py` runs this on each traced round (the dump's state at the split, its own traced points of the
   web ignored): 240 of 247 points, 38 of 47 webs exact, 7 extra, on the 45 held-out functions with split rounds
   (`regs` = all seven registers; dropping ebp when no web got it is worse, 34 webs). The rest look like region
   order (a block c2 walks as a seed, the model reaches from a predecessor first).
   **More of the code (15.00, 2026-12-13) [C]:**
   - **Seeds.** Only mode 0 sets B+0x3c = B+0x38, and only when `BlockSplitsOne` reaches the block's end (15.00
     51069486). A block the breadth-first walk stopped in (a split point, a def of W) stays a seed for the outer loop
     (`SPLIT_BFS_SEEDED=1`: every walked block marked, the old model).
   - **The walk sees split points already there.** The 51068ffe test is "any 0x1c tuple holding W", so the walk
     stops at the points InsertSplitPoints made in this round (`SPLIT_NBR_OWN`) and at the points it made itself
     earlier in the same call (`SPLIT_SEE_MADE`).
   - **Byte webs** (W+6 & 2, `regs` = `_ByteAbleRegs`) skip the byte test (`SPLIT_BYTE_WEB`).
   - **Several webs** (`InsertAdditionalSplits` 51068130 with 3 or more webs and `_NumBlocks` >= 100; `_NumBlocks`
     is counted by CreateBlockBvs at Color's entry, so airlock blocks of later rounds do not count). Every block of
     the function that holds any of the webs, in order: busy = the colours of the webs present there plus B+0x54 (the
     physical registers referenced and the call kills, seeded by InitialSplitPoints; `SPLIT_MULTI_PHYS`). With no
     free register, the block is region 0 and `BlockSplits` (51068740) walks it for each web: like
     `BlockSplitsOne` in mode 1 but with no early return and no bottom point (a use with F empty refills F = regs -
     U and gets a point in front; a def refills F). Otherwise the block joins the first predecessor's, then
     successor's, region whose busy union still leaves a register, or starts one. A second pass, last block first,
     puts the boundaries: region 0 gets a point at its top and bottom; another block gets a point at its top when
     no predecessor shares its region, else at the bottom of each predecessor in another region, and likewise at
     its bottom or at the top of each successor in another region. These points hold every web of the set
     (`SPLIT_MULTI=0` walks each web alone; `SPLIT_MULTI_BLOCKS` the threshold).
   Scores now (`nbr` points right / extra, webs exact): sp45 245 of 247 / 0 (45 of 47); sp40lay 1,454 of 1,458 / 2
   (97 of 101), `nbr8` 184 of 184 (12 of 12); sph40lay (unseen) 502 of 518 / 0 (46 of 53), `nbr8` 5 of 5.
   ForceNoAirlocks / ForceSingleBlockLives: sp40lay 247 of 247 / 20 of 20, sph40lay 135 of 135 / 2 of 2.
   `splitsim.py --export SNAP OUT` writes the snapshot with every modelled web's traced split points replaced by
   the model's, so `rasim pieces OUT` runs the split rounds on predicted points: sp40lay pieces exact 602 of 623
   (607 of 624 on the traced points), sp45 253 of 255 (the same).
4. **`ForceSingleBlockLives` 10b1b3b0**: a split point at the top of every block of the range where the web is
   live in (after the label). **[C; tools/splitsim.py: 29 of 29 webs on the held-out set]** The blocks are those
   from the range's first to last block in layout order.
5. **`ForceNoAirlocks` 10b1b280**: every enterload (0x295) of the web whose operand has bit 0x80 (an airlock
   load) is deleted and a split point is put at the top of each neighbouring block (BLOCK+0xc list) where the
   web is live in. **[C code; tools/splitsim.py: 44 of 44 webs, 56 of 56 points]** The list is the successors (3.6.11 item 1).
6. `InitialSplitPoints` 10b0ded0, before the first Spillcosts. Not read. **[I: loop boundaries; not hooked by
   `regs`, so a source probe shows only the pieces, not who cut them]**

#### 3.6.6 The split round (`Color` 10b0d270..10b0d330) **[C]**

1. `RemoveSplitGlobregs` (10b11ad0) unlinks every list node with `fl5 & 2`.
2. `ColProcessSplitGlobregs` (10b11b20), 32 webs at a time: over the blocks that hold one of the webs it rebuilds
   gen/kill and liveness with the split points as boundaries (`CreateGenAndKill` 10b11f30, `ComputeNewLiveness`),
   `NewLiveRanges` (10b12480) makes one new GLOBREG per connected piece, and `RewriteSplitGlobregs` (10b12d20)
   renames the operands and puts an OPEXITSAVE / OPENTERLOAD pair where a value crosses a split point. A piece
   copies its parent's `defOrd`. The old records are retired.
3. `Spillcosts` costs the pieces only, with the formulas of 3.2: a piece's enterload costs it `CmdLoadCost·w`,
   an exitsave 2·w, so a piece that is one use behind an enterload has benefit 0. Its avail set starts full and
   loses the registers of the coloured values live at its defs (3.3). Blocks not touched by the split are not
   walked (a round can cost nothing: b250.c rounds 5 to 30).
4. `SpillObvious` (3.6.7) on the pieces.
5. `InsertNewGlobregs` (10b133e0): `fl5 |= 0x20`, `CmdSetConstraints`, `InsertInList`, in ascending web number.
   Unlike OrderGlobregs it does not look for an empty avail set; such a piece is found when it is popped.
6. If `_NeedNewLives` is not empty and the list is not empty, the next round starts at once.

Webs that were queued and not split keep their priority and benefit (they are not re-costed).

#### 3.6.7 `SpillObvious` 10b11560 **[C]**

For every new web, in ascending web number. "New" includes the first Spillcosts pass of a class: SpillObvious then
looks at every web of the class, not only at split pieces (`so` events at pass 1 in every trace of 3.6.10). **[C trace]**

- `nrefs < 2` and (`benefit <= 0`, or `lastDef` exists and is not an OPENTERLOAD): `Spill`.
  **[C: the test gives c2's answer for all 4,378 new webs of the validation set and 5,085 of the sweep, 3.6.8]**
- `nrefs == 2`: `CmdSubstDef` (10c25df0). It folds the def into the use only when the def is `mov web, mem`
  (a symbol or an indirection), the next instruction is the use, `CmdCanDirectSubstitute` accepts it and, at
  /O2, that instruction is not opcode 0xd. Then the record is retired. In the sweep of 3.6.8 this succeeded
  twice in 1,489 attempts. Modelled in colorsim (`subst_def`, 3.6.12 round 11): 1,702 of 1,704 traced calls.
  A reload (a web defined by an OPENTERLOAD 0x295) never qualifies: see 3.6.10 for when a reload folds instead.
- anything else stays.

Benefit <= 0 is **not** a reason here: a piece with two references and benefit 0 goes into the list and is
handled by SpillOrDefer when its turn comes.

#### 3.6.8 Validation: `rasim check --predict` **[C]**

The model runs the loop above from each round's inputs and is compared with the trace at every decision. After
a miss it is put back on the trace, so each decision is scored against a correct history.

Validation set (`rasim check SNAP --predict`; "a/b" = a of b decisions as c2 made them):

| Function | rounds | list head | branch | spill/defer kind | register | no-register sets | cut sets | split rounds | SpillObvious | state differences |
|---|---|---|---|---|---|---|---|---|---|---|
| eh_helpers.cpp eA | 1 | 6/6 | 6/6 | - | 6/6 | - | - | - | 6/6 | 0 |
| eh_helpers.cpp eB | 1 | 7/7 | 7/7 | - | 7/7 | - | - | - | 7/7 | 0 |
| e2.cpp FUN_00e0a0b0 | 4 | 29/29 | 29/29 | 3/3 | 26/26 | 3/3 | - | 3/3 | 38/38 | 0 |
| v_match.cpp FUN_00c7e9a0 | 12 | 98/98 | 98/98 | 21/21 | 77/77 | 8/8 | 2/2 | 11/11 | 124/124 | 0 |
| b250.c | 34 | 3933/3933 | 3933/3933 | 2573/2573 | 1360/1360 | 28/28 | 4/4 | 33/33 | 4203/4203 | 0 |

Columns: *list head* = the web c2 pops is the head of the model's list; *branch* = SpillOrDefer / no register /
colour (3.6.1); *spill/defer kind* = pin / defer / spill / cut (3.6.2); *no-register sets* = for each colouring
after which a neighbour is left without a register, the set of those neighbours; *cut sets* = the deferred webs cut
together; *split rounds* = traced rounds the model also starts (it starts none that c2 does not).

Per round (the trace calls Spillcosts once per round; v_match was "10 rounds" by the count of passes that cost a
block, two of its 12 cost nothing):

| | round | new webs | list head | branch | spill/defer kind | register | no-reg sets | cut sets | split round starts | SpillObvious |
|---|---|---|---|---|---|---|---|---|---|---|
| e2 | 1 | 31 | 17/17 | 17/17 | - | 17/17 | 1/1 | - | 1/1 | 34/34 |
| | 2 | 2 | 7/7 | 7/7 | 1/1 | 6/6 | 1/1 | - | 1/1 | 2/2 |
| | 3 | 1 | 1/1 | 1/1 | - | 1/1 | 1/1 | - | 1/1 | 1/1 |
| | 4 | 0 | 4/4 | 4/4 | 2/2 | 2/2 | - | - | - | 1/1 |
| v_match | 1 | 89 | 1/1 | 1/1 | - | 1/1 | 1/1 | - | 1/1 | 89/89 |
| | 2 | 7 | 16/16 | 16/16 | - | 16/16 | 1/1 | - | 1/1 | 7/7 |
| | 3 | 10 | 3/3 | 3/3 | - | 3/3 | 1/1 | - | 1/1 | 10/10 |
| | 4 | 1 | 12/12 | 12/12 | - | 12/12 | 1/1 | - | 1/1 | 1/1 |
| | 5 | 7 | 1/1 | 1/1 | - | 1/1 | 1/1 | - | 1/1 | 7/7 |
| | 6 | 0 | 7/7 | 7/7 | - | 7/7 | - | - | 1/1 | - |
| | 7 | 1 | 4/4 | 4/4 | - | 4/4 | 1/1 | - | 1/1 | 2/2 |
| | 8 | 2 | 15/15 | 15/15 | - | 15/15 | 1/1 | - | 1/1 | 2/2 |
| | 9 | 1 | 7/7 | 7/7 | - | 7/7 | 1/1 | - | 1/1 | 1/1 |
| | 10 | 0 | 22/22 | 22/22 | 11/11 | 11/11 | - | 1/1 | 1/1 | - |
| | 11 | 0 | 1/1 | 1/1 | 1/1 | - | - | 1/1 | 1/1 | 2/2 |
| | 12 | 2 | 9/9 | 9/9 | 9/9 | - | - | - | - | 3/3 |
| b250 | 1 | 1070 | 1018/1018 | 1018/1018 | 17/17 | 1001/1001 | - | - | 1/1 | 1070/1070 |
| | 2 | 61 | 10/10 | 10/10 | 9/9 | 1/1 | 1/1 | - | 1/1 | 61/61 |
| | 3 | 1429 | 12/12 | 12/12 | 11/11 | 1/1 | 1/1 | - | 1/1 | 1964/1964 |
| | 4 | 1 | 6/6 | 6/6 | 4/4 | 2/2 | 1/1 | - | 1/1 | 1/1 |
| | 5-8 | 0 | 4/4 | 4/4 | - | 4/4 | 4/4 | - | 4/4 | - |
| | 9 | 0 | 11/11 | 11/11 | 10/10 | 1/1 | 1/1 | - | 1/1 | - |
| | 10-24 | 0 | 15/15 | 15/15 | - | 15/15 | 15/15 | - | 15/15 | - |
| | 25 | 0 | 372/372 | 372/372 | 217/217 | 155/155 | 1/1 | - | 1/1 | - |
| | 26 | 0 | 26/26 | 26/26 | 25/25 | 1/1 | 1/1 | - | 1/1 | - |
| | 27 | 0 | 27/27 | 27/27 | 26/26 | 1/1 | 1/1 | - | 1/1 | - |
| | 28 | 0 | 20/20 | 20/20 | 19/19 | 1/1 | 1/1 | - | 1/1 | - |
| | 29 | 0 | 11/11 | 11/11 | 10/10 | 1/1 | 1/1 | - | 1/1 | - |
| | 30 | 0 | 899/899 | 899/899 | 899/899 | - | - | 1/1 | 1/1 | - |
| | 31 | 354 | 923/923 | 923/923 | 748/748 | 175/175 | - | 1/1 | 1/1 | 535/535 |
| | 32 | 0 | 118/118 | 118/118 | 118/118 | - | - | 1/1 | 1/1 | 2/2 |
| | 33 | 39 | 40/40 | 40/40 | 40/40 | - | - | 1/1 | 1/1 | 360/360 |
| | 34 | 210 | 421/421 | 421/421 | 420/420 | 1/1 | - | - | - | 210/210 |

How much of this is the model's own work: of the 47 split rounds above, 45 are started by a decision the model
makes alone (a neighbour without a register: 39; a cut: 6). The other two (v_match round 6 to 7, b250 round 1 to
2) start only because InsertSplitPoints' replayed set `S` holds webs that still had a register (1 and 61 webs).

Wider sweep, every function of 15 traced compiles (257 functions; the Fallout 3 TUs e2.cpp and v_match.cpp,
src/cl/util.cpp, compile.cpp and dos.cpp, src/c2/bitvect.c, tuple.c and misc.c, tests/data, b100.c, a
byte-register / shift / division stress file; bitvect.c and the stress file also at /O1, the stress file also with
/Oy-): list head 4401/4401, branch 4392/4392 (9 BetterToDefer re-queues are replayed), spill/defer kind 2054/2054
(14 pins; ForceNoAirlocks ran 520 times, ForceSingleBlockLives 6 times), register 2338/2338, no-register sets 141/141,
cut sets 100/100, split rounds 270/270 and none extra, SpillObvious 5085/5085. Two state differences, both the
`fl5 & 4` case of 3.6.4. Misses found while building the model, each now a rule or a replayed input above: the
fold of a queued def, `CmdUpdateCost`, `_NeedNewLives`, byte-register pressure, and a split round that leaves no
piece (the web is dissolved; the round still runs).


What the model does **not** predict, and takes from the trace (each needs the instructions, which the snapshot
does not hold):

- **the pieces of a split round**: how many, their blocks, costs, benefit, avail set, PREFs, flags. *Now
  modelled* from the round's IL (3.6.11, `rasim pieces`, and `check --predict --pieces` takes the pieces' benefit,
  priority, nrefs, single-block flag, nEnter, airlock flag and last def from that model); still from the trace: the
  pieces' avail sets and PREFs, and the split points made at the pops (3.6.11 item 1);
- the neighbour set and copy-partner set of each colouring (3.3 item 4, 4.3);
- InsertSplitPoints' own split set `S` (3.6.5 item 1) and the byte-pressure restrictions;
- whether `CmdSubstDef`, `FoldAwaySplitGlobreg`, `BetterToDefer` and the fold of a queued def succeed, and
  the priority BetterToDefer gives;
- `CmdUpdateCost` benefit changes and `_NeedNewLives`.

So the model answers "given these webs, which are spilled, deferred, pinned, cut or split, in which order, and
when does the next round start"; what the pieces look like is 3.6.11.

Not exercised by any trace so far: `HandleCurrUncolorable` (no web was popped with an empty avail set), a
successful `FoldAwaySplitGlobreg` at /O2, `RestrictToReg`'s `nrefs == 3` exception, classes other than int.

**On cl 13.10 (3077, 3052) and 15.00 [C].** The same model, unchanged, predicts every decision on both builds
once their tables carry the decision hooks (port-1310.md section 15, port-1500.md section 12). The rules
above were re-read in each build's SpillOrDefer, RestrictToReg, CmdLoadCost, SpillObvious, InsertInList and
UpdateAffectedGlobregs; the only differences are opcode numbers (OPENTERLOAD 0x26a / 0x295 / 0x2e0, first
pseudo-opcode 0x249 / 0x273 / 0x2be), which the snapshot carries (`c2.ops`). Results, every column a/a and 0
state differences: eh_helpers eA, the f3 byte-register test (9 rounds), b25.c (13.10: 420 pops in 8 rounds;
15.00: 588 pops in 31 rounds), b250.c on 13.10 (3787 pops, 2427 spill/defer decisions), the 25 traced functions
of M&B slice s0040a640 (`renderer::tessellate`: 27 pops, 6 rounds), M&B `Terrain::tessellate`
(src/game/mesh_slot/mesh_terrain.cpp, 13.10.3077: 117 pops in 14 rounds) and the 23 functions of Spore slice
s0059f510 on 15.00. 13.10's x87 values are coloured by FPColor, outside Color's loop: the model does not
predict FPColor's order or stack slots (as on 14.00 it predicts only the int class), but FPColor's record frees
and allocations are in the event stream, so 3.6.9 holds through them.

#### 3.6.9 Split pieces: record numbers and the reload order **[C code on 13.10, 14.00, 15.00; C trace]**

Every GLOBREG has a record number (+0x1c). It decides the order InsertNewGlobregs puts a round's pieces into the
list (3.4: ascending number, so among full ties the higher number wins) and the order of the reloads that
`GrgAirlockEnterloads` puts at a block entry after a split point. Both follow from four pieces of code, the same
in all three builds (14.00 / 15.00 / 13.10.3077 addresses):

1. **The numbers.** `Globregs` sets `_NextGlobregNum = 1` and `_FreeGlobs = 0` per function (10b564ae / PDB
   `Globregs` / 1077c421). `GrgNewGlobreg` (10b5b7b0 / 510a9d10 / 1077c10f) takes the head of `_FreeGlobs` if
   there is one (the record keeps its old number), else a new record numbered `_NextGlobregNum++`.
   `ColRemoveGlobregFromHashTable` (10b18790 / 5106a940 / 10784d3b) clears a retired record but keeps its number
   and pushes it on `_FreeGlobs`. So the free list is **last in, first out**, and a freed number always comes
   back before a new one. **[C]**
2. **Who frees, who takes.** Freed: every split parent at the end of its round (below), every spilled web
   (Spill), a folded or substituted def (CmdSubstDef, BetterToDefer, FoldAwaySplitGlobreg,
   ProcessFoldableDefs), FoldTooCheapDefs, x87 webs (FPSpillWorthless, FPRewriteAsReal), and before
   Color CreateGlobregs and SubsumeGlobregs. Taken: the pieces of NewLiveRanges, the pieces RewriteSplitGlobregs
   makes for a use or a def that no piece reaches, x87 splits, and before Color every candidate (CreateGlobregs,
   GrgRewriteImmedAsReg, RewriteNewBLTsAsGlobregs). **[C: the callers of both functions in 14.00; in 13.10 and
   15.00 the split-round callers were read and the rest are I]**
3. **A split round** (`ColProcessSplitGlobregs` 10b11b20 / 510640b0 / 1078b2aa): the parents are linked in
   ascending number (SbvNext over the split set, appended), handed to NewLiveRanges 32 at a time in that order,
   each parent's pieces taken one after another (one per connected region; within one parent the newest region
   first, 3.6.11 item 5 **[C]**); then RewriteSplitGlobregs walks the blocks forward and takes a
   record for each use (and def) of a parent that no piece reaches; **only then** are the parents retired, in the same ascending order. So
   a round's pieces never reuse its own parents' numbers; the next round's do, newest first: the next round's
   first parent takes the previous round's highest parent number. **[C code; trace: parents ascending in every
   NewLiveRanges call, 27/27 on 15.00 b25.c, 10/10 on M&B Terrain::tessellate]**
4. **The reloads** (`GrgAirlockEnterloads` 10b59320, called by RewriteSplitGlobregs for each block): for an edge
   into a block, the pieces live into the block and not live out of the predecessor get an enterload each, in
   **ascending piece number** (SbvNext over that set), each at the same insertion point, so the listing shows
   them in that order (CmdInsertEnter inserts before the point). The scheduler keeps their order (M&B c2sched:
   one region, equal priority). **[C code; C listings below]**

So, for the reloads after a loop: **the order is ascending piece number; pieces get numbers in ascending parent
number, first from the free list (newest freed first, which after an earlier round is that round's parents
in descending order), then from the counter in ascending order.** Free-list numbers are smaller than counter
numbers, so their reloads come first. Neither priorities, definition order nor first use after the loop enter.
In M&B `Terrain::tessellate` (13.10) the three reloads after the corner loop all came from the free list: cr, x,
t583 in descending parent number (M&B's own trace, 2026-11-11; the trace of the current mesh_terrain.cpp here
agrees with the rule in all 18 of its reload groups, the three names were not looked up). **[C]**

**What can move it (source levers).** Only the numbers can: the parents' numbers (the function-wide numbering)
and what is on the free list when the round runs.

- *The numbering.* CreateGlobregs walks the function's symbol table, so the numbers follow the order in which
  the compiler first met each local, parameter and temporary, not declaration order: `int y, x;` and `int x, y;`
  with the same statements give the same numbers (splitnum s3, s4). A declarator with an initializer mentions
  the declared variable before its initializer (`int x = a[0] + 1`: x before a, s1); an assignment mentions the
  right-hand side first (`x = a[0] + 1;`: a before x, s4); the parameters came together at the first use of
  one of them (s1, s4) **[C for these probes]**. **Not a general rule for parameters** (probe
  tests/data/rules/RA_recnum.cpp, `regs --export`, `so` events of pass 1, free list empty, the same on all four
  builds): with locals defined from calls (`int x = g(0); int y = g(1);`) and the parameters used only after
  them, the parameters still get 1 and 2, before x and y; and their order is neither first use nor the
  signature: `n_late(a, b)` gives a b, `n_sig(b, a)` b a, `n_ab` (first statement `int x = g(b)`) b a, `n_ba`
  (first statement `v(b)`) a b, `n_aa` (`int x = g(a)`) b a, `n_expr` (`int x = b + 1`) and `n_glob`
  (`int x = gx + 1`) b a, `n_vb` (`int x = g(0); v(b);`) a b.
  Their SYM keys were the same in these variants (`symkeys.py keys`: b 1, a 2), so the key order does not decide
  it either. **[M; the rule CreateGlobregs follows for parameters is I, not read]** For locals the
  first-mention order held in every probe. A dead mention counts: `(void)y;` or
  `if (0) y = 0;` before `x = ...` gives y the lower number (s6, s7), so the order is fixed before dead code
  goes **[C]** (by the front end's symbol order **[I]**). A value defined by a call result (`int a = g(1)`) may
  not keep its first-mention number: in t5.c (port1310/p) `a` has 4 although it is mentioned first, and the
  Color-entry free list holds 1 and 3, i.e. records retired before Color (by SubsumeGlobregs merging the call
  temporary into the variable, **I**). Not every call-defined local: in RA_recnum `int x = g(0); int y = g(1);`
  kept 3 and 4 with an empty free list at Color's entry (next number 5) on all four builds. Temporaries the optimizer makes (tNNN) came after the named ones in every probe here. Any
  extra candidate mentioned earlier shifts everything after it by one, which reorders nothing; reordering two
  first mentions swaps two numbers.
- *Earlier rounds.* One more record freed late in an earlier round (one more spilled web, one more split
  parent, one more folded def) is the first one the next round's first parent takes; one more piece taken in an
  earlier round (a parent with one more region, one more use reached by no piece) removes the newest free
  number. Which source edits do that is what 3.6.1 to 3.6.7 predict (`rasim check --predict` shows each). **[C
  code; no source probe of this lever was made]**

**Probe pair** (tests/data/splitnum.c, also work/scratch/splitnum/s4.c, s6.c; the regression test checks it on
every build). f6 is f4 with `(void)y;` before `x = a[0] + 1;`: the same instructions, the numbers of x and y
swapped (f4: x 6, y 7; f6: y 6, x 7 on 14.00 and 15.00; 5 and 6 on 13.10), so after the loop the reloads swap
and with them the registers:

```text
            f4 (x, y)                       f6 (y, x)                       (13.10, 14.00, 15.00 alike)
  after the loop
            mov edx, DWORD PTR _x$[esp+36]  mov edx, DWORD PTR _y$[esp+36]
            mov eax, DWORD PTR _y$[esp+36]  mov eax, DWORD PTR _x$[esp+36]
  entry     mov edx, [ecx] / mov eax, [ecx+4] become mov eax, [ecx] / mov edx, [ecx+4]
```

s1 against s2 (`int x = ..., y = ...` against `int y = ..., x = ...`) flips the same reloads on all builds
(and the loads at entry, whose order the initializers set). **[C]**

**In rasim.** `rasim check --predict` replays the free list over the snapshot's event stream (Color-entry state:
`_NextGlobregNum` and the first 11 free records, `freelist`; every `remove` pushes, every `new` pops) and
scores every record handed out, that each NewLiveRanges call takes its parents in ascending number, and that
every group of enterloads at one place is in ascending order of the model's numbers. What it replays: which
records are retired when (those are the decisions scored above), how many pieces each parent gets and which
uses need a reload (the IL). Results, every one c2's: b25.c 450 of 450 records on 14.00, 413 of 413 on 13.10
(both builds), 1347 of 1347 on 15.00, reload groups 87/87, 74/74, 68/68; b250.c 3133 of 3133 (14.00) and 2735 of
2735 (13.10), reload groups 716/716 and 692/692 (5463 and 5415 reloads); M&B Terrain::tessellate 93 of 93,
18/18 groups; M&B slice s0040a640 42 of 42; Spore slice s0059f510 50 of 50.

#### 3.6.10 When a reload folds into its variable **[C code on 14.00 and 13.10; C trace on 13.10.3077, 13.10.3052, 14.00, 15.00]**

The shape (M&B `Operation::execute`, the open split-web cases): `int t = (int)params[2];` where `params` is address-taken (a
local array passed to a call; the same holds for globals and address-taken parameters, the aliased candidates of
section 7). One output is `mov eax,[params+16]; mov esi,eax` with the uses before the next call reading eax, the
other `mov esi,[params+16]`: the dword's load goes straight into the variable. Which one comes out is decided
**before Color**, by `Enterloads`, and the threshold is **one** reference besides the reload, not two.

1. **`Enterloads`** (14.00 10b588e0, 13.10.3077 1077f00c, 13.10.3052 10782b4f, 15.00 510a6ea0; run by `Globregs`,
   regalloc_cost.md §1). Per block, forward over the instructions, with a set L of candidates now held in a
   register and a set M of candidates whose reload has had one reference so far:
   - a reference of an aliased candidate that is not in L gets an OPENTERLOAD in front of it (`CmdInsertEnter`,
     10b58c06) and goes into L and M; if it was still in M from an earlier stretch, that earlier reload is undone
     first (`UndoRegCandidate` 10b597e0, call at 10b58afa);
   - a reference while it is in L takes it out of M (the reload has a second reference and stays);
   - an instruction whose destination points-at set (`pas` operand) may write the candidate takes it out of L, and
     `GrgKillerTuple` 10b5bfe0 empties L (tuples of kind 0x15 or opcode 0x2c1 and a table above it; which IL
     instructions those are was not identified);
   - at the end of the block, every candidate still in M and not in BLOCK+0x4c (`SbvMinus` at 10b5915b; +0x4c is
     the live-out SBV, as ColProcessSplitGlobregs uses it, 3.6.11 item 2 **[C]**; consistent with probe fe) is undone: `UndoRegCandidate` puts the memory operand
     back, so its single reference reads memory.
   So **a stretch (from the reload to the next write of the memory or the block end) with exactly one reference has
   no reload web**: `mov t <- s12` stays a load into t's register. With two or more references the reload is a web
   and the copy a register move. **[C code 14.00. 13.10: the 3077 and 3052 functions are the 6030 one by an exact
   instruction-multiset match (port-1310.md §3), with the same callees (GrgAirlockEnterloads, SbvCopy, CmdInsertEnter,
   UndoRegCandidate at three sites, SbvMinus); probes identical on all four builds]**
2. The extra reference comes from the optimizer: before regalloc the dword is copy-propagated into the variable's
   uses up to the first instruction that may write it (a call, once the array's address has escaped), so a use of
   `t` before the next call reads `s12`, a use after it reads `t` (IL at `@Globregs@4`, probes fa, fb). **[C trace;
   the escape reasoning I]** A store through an `int *` parameter did not end the stretch (probe fc: two references,
   reload kept). **[C trace]**
3. **`CmdSubstDef` never folds a reload.** It is called only by SpillObvious (14.00 10b11630, 13.10.3077 10782b1d,
   13.10.3052 1078421d; one call site each), only for `nrefs == 2`, and it first requires the web's def
   (GLOBREG+0x3c) to have opcode 1, `mov` (14.00 `cmp [edi+4],1` at 10c25dfb; 3077 `cmp [ebx+4],1` at 107820c0, the
   rest of its 387 bytes scattered by BBT from 1078c249). A reload's def is OPENTERLOAD 0x295, so the call returns at
   once. The 13.10 function is the same as 14.00's test for test: mov def, a dst leaf with +0x10, the next tuple an
   instruction using the web (`RegFindInSrcList`), src kind 2 (SYM) or 6 (INDIR), `CmdCanDirectSubstitute`, not the
   use's first source when `_Opcode_dope` has 0x40, not opcode 0xd at /O2, then the size checks and
   `SymMakeEquiv`/`TupMakeIndir`, `TupReplaceSrc`, `TupRemove`, `ColRemoveGlobregFromHashTable`. **[C code, both]**
   The M&B reading ("CmdSubstDef needs a piece with exactly 2 references") is right about CmdSubstDef, but
   CmdSubstDef is not what removes a reload. nrefs does not count the OPENTERLOAD: a reload with the copy and one more
   read shows `refs 2` in `regs` (probe fa). **[C trace]**
4. **Split pieces.** A piece made by a split round whose def is a reload is spilled by SpillObvious when `nrefs < 2`
   and benefit <= 0 (3.6.7). A reload costs `CmdLoadCost·w` (3.6.6), so a piece with one use behind its reload has
   benefit 0 and is spilled: its one use, the copy into the variable, reads the slot. That is the same fold in a
   split round. With two uses CmdSubstDef is tried and refuses (item 3) and the benefit is positive, so it is
   coloured. **[C code; the SpillObvious rule is validated on 9,463 webs, 3.6.8. b25.c on 14.00: all 92 reload
   pieces with one reference and benefit <= 0 spilled, all 66 with two references went to CmdSubstDef and none
   was folded (nor any of the 67 `mov`-defined ones)]**
5. **The tie is not a lever.** The reload is the instruction just before the copy, and defOrd numbers each block
   backwards (3.4), so the reload's defOrd is the copy's plus one: in an exact priority tie (same block, two
   references each) the reload pops first, every time (fa: local5 19 / t 18; p2: local12 48 / t 47, local11 46 / p
   45, the "piece, variable, piece, variable" pattern). The order decides registers, not the fold: a reload that
   exists has a reference after the copy, so it interferes with the variable and the two cannot share a register in
   either order (`rasim regs SNAP before:t:local12` on p2: 0 of 10 registers change). The record number (first
   mention) breaks only ties of priority *and* defOrd (3.4), so it cannot reorder this pair either. **[C model; no
   spelling flips the defOrd without changing the IL, so not compiled]**

**Probes** (`work/scratch/fold/p4.cpp`, `p6.cpp`, `p2.cpp`; fa and fb are `tests/data/fold.cpp`, checked on every
build). The globreg tables and listings are the same on 13.10.3077, 13.10.3052, 14.00 and 15.00:

| probe | source after `fill(params); if (chk((int)params[2])) {` | dword's stretch | result |
|---|---|---|---|
| fa | `int t = (int)params[2]; use(t); mark(); use(t);` | copy + `push s5` | reload web local5 (eax): `mov eax,[params+16]; push esi; push eax; mov esi,eax` |
| fb | `int t = (int)params[2]; mark(); use(t); use(t);` | the copy only | no web: `mov esi,[params+16]` |
| fc | fa with `*q = 0;` after the copy | copy + push (the store does not write the dword) | reload web, as fa |
| fe | `int t = ...; if (*q) use(t); mark(); use(t);` | the copy only, but read again in the next block | reload web (live out), `mov eax,[..]; mov esi,eax` |
| ff | `int t = ...; q[0] = t; q[1] = t; q[2] = t; mark(); use(t);` | copy + 3 stores | reload web, refs 4 |
| p2 f2 | M&B `party_count_members_of_type`: `int t = (int)params[2], p = (int)params[1]; int n = cnt(t, p, 1); use(n + cnt(t, p, 0));` | copy + push, for both dwords | `mov eax,[params+16]; ... push eax; mov edi,eax`: ours in M&B |

**For matching.** If the original loads the variable straight from the dword and yours goes through a scratch
register, the dword has a second reference between the reload and the next call in yours: count the reads of the
dword (and of the variable before the call: they are the same after copy propagation) in that stretch. One edit
folds it when there is exactly one extra: move that read past the next call (or anything that may write the array),
or drop it. `rasim fold SNAP VAR` (tracer.md) lists, from a snapshot's IL at Color's entry, every reload copied into
VAR with its stretch, says whether it folds, names the extra references, gives the edit in rasim's EDIT language
(`rasim order SNAP unref:S:B ref:VAR:B:2` to see the priorities after it) and reports the tie; it also gives the
SpillObvious and CmdSubstDef outcome of each of VAR's webs.

#### 3.6.11 What the pieces look like: split points, regions, reloads, stores, costs **[C code on 13.10.3077, 13.10.3052, 14.00, 15.00; C trace]**

A split round turns each web of the split set into pieces. Everything below is mechanical once three inputs are
known: the IL (with the operand flags c2 keeps on each REG leaf), the split points, and the split set. `rasim pieces`
(tools/c2rs/crates/rasim/src/pieces.rs, tracer.md) runs it on the IL c2 had at the round (the `--pieces` export) and compares
every piece with c2's. Addresses are 14.00 / 15.00 / 13.10.3077 / 13.10.3052; 3052's code is 3077's instruction for
instruction (same offsets, constants and callees; the 3052 addresses were found from 3077's by context).

**Operand flags** (REG leaf of a globreg): `+0x14 & 0xf` = the src a two-address dst is tied to (1-based; 0 = not
tied); `+0x15 & 0x10` = last use; `+0x15 & 0x40` = in the block's bottom piece (set by FlagSplitAppears);
`+0x15 & 0x80` = an airlock enterload (GrgAirlockEnterloads); `+0x10` on a def = the def has a memory home to store to.
A SYM leaf's `+0x10` = the number of the globreg whose home it reads.

**1. Split points.** A split point is a tuple (opcode 0x2f6 / 0x341 / 0x2c7; kind 0x1c) holding an SBV of webs, put
*after* a tuple T. `ColMakeSplitPointOne` (10b18700 / 5106a8b0 / 1078bd48 / 107b5c67) makes one for one web,
`ColMakeSplitPoint` (10b185d0 / 5106a770 / 107967b2 / 107aca0e) one for a set minus the webs T references. Both
always allocate a new tuple: there is no reuse; several at one T stack up, the newest nearest T. **[C]** Who makes
them: InitialSplitPoints (before the first Spillcosts: around calls and at loop boundaries **[I: by position in
the dumps]**), InsertSplitPoints (pressure), InsertAdditionalSplits / BlockSplitsOne (a web with no register left),
`ForceSingleBlockLives` (10b1b3b0 / 5106d540 / 107278c6 / 107278c9: one at the top of every block of the range
where the web is live in, after the label, and the block gets `+0x18 |= 0x40000`) and `ForceNoAirlocks` (10b1b280
/ 5106d410 / 1078bee9 / 107b65aa: for every airlock enterload of the web, a split point at the top of each successor
where it is live in, and the enterload is deleted; 14.00 and 13.10 go on scanning successors after a match, 15.00
stops at the first). **[C]** A split point lives one round only: in a block that holds a split web,
CreateGenAndKill keeps only the webs of this round's split set that are present in the block and deletes a point
left empty, and RewriteSplitGlobregs deletes the rest; in a block that holds none, ColProcessSplitGlobregs deletes
the points when the block has `0x40000`. So the points a round uses are the ones made since the previous round
(plus, in the first round, InitialSplitPoints'). **[C: 10b11fba..10b11fed, 10b11cfe, 10b12e65]**

**2. The block list and the batches** (`ColProcessSplitGlobregs` 10b11b20 / 510640b0 / 1078b2aa / 107b45b2). The
blocks whose present set (`BB+0x50`) holds a split web, in block order; their live-in / live-out SBVs (`+0x48`,
`+0x4c`) lose the split webs. Parents in ascending number, 32 per batch, each with one bit; per batch:
CreateGenAndKill, ComputeNewLiveness, NewLiveRanges, FlagSplitAppears. Then `+0x50 -= split set`, every parent
`fl5 |= 2`, RewriteSplitGlobregs, and the parents are retired in ascending number. **[C]**

**3. Local sets** (`CreateGenAndKill` 10b11f30 / 510644c0 / 1078b346 / 107b4a47), each block walked backwards:
a split point kills its webs (and needs their value in memory: `+0x58`); an untied def kills (and, if no kill was
seen below it, is the downward-exposed reference `+0x2c`); a tied def does neither; a use is upward-exposed (gen)
until a kill above it and downward-exposed if no kill below it; a last use (`0x10`) and every def end the "memory
needed" run (`+0x5c`); a memory read of a web's home starts one. The function returns the OR of the defs' `+0x10`.
15.00 moves `+0x58 / +0x5c` to `+0x5c / +0x60`. **[C]**

**4. Liveness** (`ComputeNewLiveness` 10b122d0 / 51064860 / 1078b51c / 107b4bdc): (a) backward: live-in = gen |
(live-out & ~kill), live-out = OR of the successors' live-in; (b) forward: reached-in = OR of the predecessors'
reached-out, & live-in; reached-out = (reached-in & ~kill | downward-exposed) & live-out; the result (`+0x24`,
`+0x28`) is "reached and live". (c) Only when a def has a memory home (the return value of 3): backward "memory
needed below" with gen `+0x58`, kill `+0x5c`; its live-out is the start set of FlagSplitAppears. **[C]** So the value
is live at a point only if a reference reaches it without crossing a split point *and* it is used later.

**5. Pieces = connected regions** (`NewLiveRanges` 10b12480 / 51064a20 / 1078b372 / 107b4e5c), per parent over the
blocks firstBlk..lastBlk that are in the list: a block live in gets a top component, the union of its predecessors'
bottom components; when it is live out and not killed, top and bottom are one and the successors' tops join it;
when it is live out and (not live in or killed), the bottom is the union of the successors' tops. An edge whose two
ends are reached-and-live joins two regions; a def or a split point inside a block separates its top from its
bottom. Each root component gets a record (GrgNewGlobreg; `defOrd` = the parent's), **newest component first** (the
list is LIFO); the piece numbers go into the parent's `+0x20` and into `+0x48 / +0x4c / +0x50` of the blocks where
the piece is live in / out. **[C; trace: the record sequence below]** That settles the order 3.6.9 left as I.

**6. Stores and flags** (`FlagSplitAppears` 10b129a0 / 51064f70 / 1078b79c / 107b5006), each block walked backwards
with the live-out set and "memory needed": after a def whose value a split point or a home read below needs in
memory (def `+0x10` set, parent `fl5 & 0x10` clear), an **OPEXITSAVE** (CmdInsertExit, inserted after the def);
a dead OPENTERLOAD is deleted; another dead def with no store and the variable's own type writes memory directly
(CmdSpillSingleDef); `0x40` marks the references of the block's bottom piece; `0x10` is recomputed (last use
unless the same web is read again later in the instruction). 13.10 tests `0x4000` where 14.00 / 15.00 test
`0x5000` (the x87 type class). **[C]**

**7. Renaming, reloads** (`RewriteSplitGlobregs` 10b12d20 / 510652f0 / 1078b93a / 107b53f4), each block of the list
forwards, first `GrgAirlockEnterloads(FUNC, B, 1)`; the set L of live pieces starts as the pieces live into the
block; a split point removes its parents' pieces from L; a use takes the lowest-numbered piece of its parent in
L; with none: if it is in the bottom piece (`0x40`), the live-out piece **with a reload** (OPENTERLOAD before the
instruction); else if it is the last use (and not x87, not tied) it reads memory (CmdSpillSingleUse; an immediate
becomes the constant, GrgChangeRegToImmed); else **a new piece and a reload** (RewriteSplitGlobregs' "use"
record). A def takes, if tied, its src's piece; if `0x40`, the live-out piece; else **a new piece** ("def"
record). **[C]**

**8. Reloads on edges** (`GrgAirlockEnterloads` 10b59320 / 510a78d0 / 1077c1df / 10780c4e), for a block with two or
more predecessors: for each predecessor P, S = pieces live into the block and not out of P. When P has one
successor: one OPENTERLOAD per piece of S, ascending number, before P's branch (GetEnterInsertPoint; an
immediate's before the compare feeding it), P's live-out and present sets grow by S. Else an **airlock block**
(FgInsertAirlockBlock 10b28ed0 / 510755f0 / 1078f5fb / 10757b3a) is linked just before the block in both the block
and the tuple order, with B's loop level and loop, live in = B.in & P.out, and gets the reloads; the airlock made
for the previous predecessor is reused when its reloads are the same set. Every such reload has `+0x15 |= 0x80`.
**[C]**

**9. How a piece is costed** (Spillcosts, 3.2, on the blocks whose present set holds a new piece): /O2 cost 2 per
reference of a non-immediate, with two exceptions: a tied dst costs 0 when CmdCanDirectSubstitute accepts it
(**[C trace; the exact accept rule I]**: in every probe a two-address dst whose other operand is a register cost 0,
imul's never; `add x, const` cost 2 and `sub x, const` 0); an immediate costs CmdSubCost: 1 when the instruction's
anchor operand (first dst of a mov, else first src) is a symbol or a memory operand with a symbol or displacement,
else 0, and 0 for `cmp x, 0`. An OPENTERLOAD costs the piece `CmdLoadCost·w` (2, an immediate 1) and counts as a
reference for P_B with cost 0; an OPEXITSAVE costs `2·w` and counts in `nEnter`, **except in a loop whose reference
set does not hold the variable** (BB+0x16c / +0x9c → +0x38, the variable's index at sym+0x34; then only nEnter):
10b108e1..10b10913 / 3077 1078cb36, 10749f1b. P_B counts the old uncoloured globregs referenced in B, the coloured
ones, and the new ones referenced (dead or live). **[C]**

**Validation** (`rasim pieces SNAP`: each round from the IL c2 had at that round; "pieces" = the record sequence,
number, parent and NewLiveRanges / use / def of every record handed out, as c2's; "exact" = sequence, every
per-block term, nrefs, benefit, last def, priority, nEnter, single and airlock flag as c2's):

| snapshot | build | rounds | piece sequence | terms (pieces) | exact | refs vs Spillcosts' probes | `--chain` exact |
|---|---|---|---|---|---|---|---|
| splitnum.c f4, f6 | 14.00, 15.00 | 2 | 2/2 | 9/9 | 9/9 | 29/29 (14.00) | 9/9 |
| splitnum.c f4, f6 | 13.10.3077, 3052 | 2 | 2/2 | 8/9 | 8/9 | - | 8/9 |
| b25.c | 14.00 | 16 | 16/16 | 450/450 | 450/450 | 1598/1598 | 443/450 (sequence 6/16) |
| b25.c | 13.10.3077, 3052 | 7 | 7/7 | 413/413 | 413/413 | - | 413/413 |
| b25.c | 15.00 | 30 | 30/30 | 1347/1347 | 1346/1347 | - | 799/1258 (sequence 16/30) |
| v_match FUN_00c7e9a0 | 14.00 | 11 (12 passes) | 11/11 | 35/35 | 35/35 | 156/156 | 35/35 |
| b250.c | 14.00 | 33 | 33/33 | 3133/3133 | 3133/3133 | 13453/13453 | 1148/3130 (sequence 5/33) |
| M&B Terrain::tessellate | 13.10.3077 | 13 | 13/13 | 75/88 | 75/88 | - | 41/84 (sequence 10/13) |
| Spore slice s0059f510 (24 functions, 19 rounds) | 15.00 | 19 | 19/19 | 47/48 | 47/48 | - | 44/48 (sequence 17/19) |

The record sequence (how many pieces, which parent, NewLiveRanges / use / def, which number) was c2's in every
round of every snapshot. Every miss of the per-round column is one reference of a two-address dst costed 0 where
c2 costs 2 or the reverse: the accept rule of CmdCanDirectSubstitute (item 9) is the one rule here not read to the
end. With the rule as read (0 unless the other operand is memory) 14.00 / 15.00 f4 miss `add x, const` (four
references, 2 in c2); with `add x, const` = 2, Terrain::tessellate (13.10) misses 13 pieces that the read rule gets
(85/88), and f4 on 13.10 one `sub x, 0` (0 in c2). The `--chain` misses on b25 (14.00) are one extra def piece per
round from round 3 on: an immediate's airlock reload that c2 no longer has at that round (the model keeps it);
on tessellate the cost misses carry into the next rounds' IL. A chain diverges for good once one round's IL
differs (an extra piece renumbers every later record), so `--chain` falls off on the long chains (b250, b25 on
15.00); per round every b250 piece is exact. `check --predict --pieces` (each round's pieces from the model,
avail sets and PREFs from the trace): every decision of b250.c (3933 pops, 2094 model records), b25.c on 14.00 and
13.10 and v_match as with the trace's records; b25.c on 15.00 one spill/defer decision of 359 differs (the one
benefit miss); Terrain::tessellate 13 list heads of 117 (the tied-dst costs). **[C for everything but item 9's accept rule: I]**

**What is still taken from the trace.** In `--chain` mode only what happens at the pops between two rounds: the
colour and flags of every record, which records were retired (a spilled web's operands become memory operands),
instructions deleted at pops, and the split points the pops made (InsertSplitPoints' pressure points,
InsertAdditionalSplits / BlockSplitsOne, ForceSingleBlockLives, ForceNoAirlocks), put after the same instruction.
Items 1's ForceSingleBlockLives and ForceNoAirlocks are mechanical from the IL; the other two need the registers
free at each instruction (the colours of the live webs, fixed registers, call kill sets) and are not modelled.
Also from the trace: the pieces' avail sets and PREFs (Spillcosts' register side). **[C]** (Later-round PREFs:
4.6.)

#### 3.6.12 The chain: rounds from the model alone (`colorsim --chain`, `rasim pieces --step`) **[M; parts C]**

`tools/colorsim.py --chain` runs every round without the trace's later IL. At each stop colorsim records the
round's split set: the cut web plus the deferred benefit <= 0 webs that ForceSingleBlockLives / ForceNoAirlocks take
(3.6.6), the no-register neighbours (`nbr`, InsertAdditionalSplitsOne), the uncoloured web left without a register,
and the webs InsertSplitPoints' pressure walk cuts (`isp`, 3.6.5 item 1). Then `Chain.step`:

1. Spilled webs (in spill order) are rewritten to memory: enterloads / exitsaves deleted, other operands to a
   frame slot (`s0`) or, for an immediate, the constant; the record goes, its number to the free list (3.6.9).
2. An uncoloured immediate in the split set with no register left has every byte-typed source use replaced by its
   constant before the split (sp40lay / sp45 traced rounds: 282 of 282 such uses; none kept). At a cut instruction
   InsertSplitPoints does the same to the immediates it cuts (TupReplaceSrc, 10b10000.c ~2724-3700) **[C]**.
3. The split points come from splitsim's rules (3.6.5) and the IL is rebuilt with them; blocks with a point get
   B flag 0x40000.
4. `c2scope rasim pieces --step IN.json OUT.json` (pieces.rs `step`, `emit`) builds the pieces (3.6.11) and writes
   the next round's IL, taking numbers from the free list given (top last) or `next`; the parents go back on the
   list in ascending order. The free list at npass 0 comes from the snapshot's `freelist` decision plus the npass-0
   remove / new events when the trace has them (holes ascending otherwise; `CHAIN_FREE`).
5. colorsim builds the next round's inputs from that IL and goes on. `CHAIN_MAX` (60) and a repeat guard (same
   split set, IL and piece count) stop a loop; `CHAIN_DUMP=DIR` writes each round.

Round 3 (2026-12-13) closed these gaps (each has an env toggle; off gives the round-2 behaviour):

- **Leaf symbols** (`RASIM_LEAF_SYM`): `emit` kept every globreg leaf's own symbol (+0x18) instead of one symbol
  per web. A web whose defs name two symbols must keep them apart: CmdCanDirectSubstitute's tied-source test
  reads them (colorin.can_direct_substitute), and with one symbol a tied def cost 0 instead of 2 (00b29820).
- **Free list across x87 rounds** (`CHAIN_FREE_REPLAY`): x87 webs are coloured in the passes before the first int
  round, and their pieces are already in the chain's starting IL, so the numbers they took and retired are
  replayed (all decisions before the chain's first npass, not only npass 0). sp40lay chained 16 to 22.
- **Spilled references** (`CHAIN_SPILL_FORMS`; sp45 / sp40lay dumps before and after a spill): an immediate's
  becomes the constant; a variable's reads its slot `s0` when the instruction has no other memory operand, else it
  goes through a scratch register: `mov r?, s0` before it for an address component (inside `m(..)` and the
  address leaf after it), a push (op 0xd), or a second memory operand; for a def, `mov s0, r?` after it.
- **Uses no piece reaches** (pieces.rs, `RASIM_TMP_RELOAD`): CmdSpillSingleUse's memory read becomes the same
  scratch reload where memory cannot stand (address component, push, second memory operand); the dead def that
  writes memory (CmdSpillSingleDef) writes `s0`, and an exitsave whose value no piece holds is deleted (the def
  already wrote memory).
- **Byte webs left with no register** (`CHAIN_NBR8`): UpdateAffectedGlobregs runs InsertAdditionalSplits on them
  first, walked with eax ecx edx ebx (splitsim's `nbr8`), then on the rest; immediates are not byte webs here
  (their byte uses became constants, item 2). In the traced marks every nbr8 web is a byte web and no nbr web is.
- **Range blocks** (`CHAIN_RANGE`): GLOBREG +0x28 / +0x2c are the first and last block in layout order whose present
  set (`n=`) holds the web: 10,480 of 10,480 ranges at the split (sp45 + sp40lay); the first / last referencing
  block (round 2) was 96%, and a wrong last block cut InsertAdditionalSplits' walk short. sp45 chained 34 to 39.
- **InsertSplitPoints' points for the whole round** (`CHAIN_ISP_ROUND`): after every instruction any of the
  round's pops cut, for the webs uncoloured at the stop, also when the stop is a no-register one.
- **Lea folding at the pop** (`COLOR_FOLD`, BetterToDefer 10b19de0 in its fold mode: DoFoldDef,
  ColRemoveGlobregFromHashTable): a web popped with benefit > 0 whose only def is `lea W, [C + d]` (one component,
  a globreg, no temporary) and whose every use is the whole address `[W]` of a memory operand is folded into its
  uses and retired, when C's variable has no other def. Fitted on sp45 / sp40lay: all 8 folds and all 10 refusals
  among the 22 webs of that shape (the 4 others, with a temporary component, are never asked). This is the
  "c2 removes the web at the pop" miss of 00a445a0, 00da1fc0 and 00ade680. The chain rewrites the uses to the
  lea's address and deletes the lea.

One step checked against the trace (the traced gdump, split set and numbers in, the next traced sdump to compare,
tuple ids of new instructions normalized): 138 of 244 int rounds give the same IL (43 before round 3). The rest
differ mostly in the live-out sets of an airlock's predecessor and its jmp, and in 0x80 operand flags.

Checked and left:

- **0x80 operand flags.** They are set during the colouring of a pass (absent from that pass's sdump, present at its
  split), and the model does not set them. Nothing the chain reads uses them: webstats reads 0x80 only on enterload
  defs (airlock), which `rasim pieces` writes, and the spill credit uses the flag-free form (USE_FLAGS).
- **Rematerialization.** 01045490's three lea "copies" are the def pieces of a web with three lea defs; one step is
  now exact there. Its chain miss is splitsim's point for that web (B fl5 0x10, also missed with the traced
  decisions). The 11 rounds counted as rematerialization in round 2 were not re-checked.
- **SpillObvious webs in InsertSplitPoints' set** (`COLOR_ISP_DEAD`, off). c2 leaves out immediates that
  SpillObvious spilled (00d2f630, 0090e6a0 traced marks), but leaving them out loses 00da1fc0 (traced) and
  0082d480 (chained) on sp40lay, so the model still counts them.
- **CmdReduceSplits / TryToDirectSubstitute** (14.00 10c24aa0 / 10c24f00; 15.00 511fa2d0 / 511fa710, called at
  InsertSplitPoints 51066efb with that call's point list when the list is non-empty and the call's class argument,
  Color's class loop counter at 5105fda2, is 0). **Read [C]; checked against the dumps; not modelled (it never
  fires on the fitted sets).** Which use counts (TryToDirectSubstitute): the cut instruction's opcode is in
  1..0x272 and its kind is not 0xf; its dst, if any, is a register; no src is memory (kind 2, 5 or 6); the leaf is
  the first src register leaf of an uncoloured web that is not an immediate (sym kind 0xd), not kind 3, not the
  excluded web (CmdReduceSplits' third argument, passed through), and not the dst's own web; never for shld / shrd
  (0xca, 0xcb); for op 0x33 only the first src. The set operations (14.00 disassembly; `SbvX(ecx, eax)` is
  ecx op= eax, the operands are registers, not record fields):
  1. At entry, E = the webs of the call's split set S (InsertSplitPoints' returned set) that are not immediates
     (sym +4 != 0xd) and have benefit (GLOBREG +0x40) > 0.
  2. For each point node (node+4 = the cut instruction I; P = the set of the split point after I, `[[I]+0x20]`):
     skip unless P shares a web with E, I+0x1c (byte) == 1 (cut for pressure, not for bytes), and
     TryToDirectSubstitute(I) returns a leaf; W = the leaf's web (leaf +0x1c).
  3. C = P & E; U = the union of every other node's P that shares a web with C, then U &= C (10c24ceb). If U is
     non-empty and W's benefit > 0, nothing changes (10c24d00).
  4. Otherwise P -= C (10c24d0c), C -= U (10c24d15), S -= C (10c24d20): the eligible webs leave this point, and
     those no other point of the call holds leave the split set. I+0x1c = 0 (byte); W goes back into P and S; then
     GrgUpdateLoopRefs, CmdUpdateCost (when the leaf has +0x15 & 0x80); the leaf becomes kind 2 with +0x10 = W's
     number (the dumps' `s<W>` src leaf), and W gets fl5 |= 8.
  **Signature count (2026-12-13).** A reduction leaves two marks in the split round's dump: the cut instruction's
  +0x1c byte is 0, and a src leaf `s<n>` with n a web number. On sp40lay and sp45, none of splitsim's 456 / 121
  int cuts has the byte at 0 (low byte 1 on 450 / 121, 3 on the other 6 on sp40lay), and no gdump src leaf is `s<web>` (every
  non-zero `s` leaf is a 0x1xxxx home, 2,217 / 354). The rule as read predicts the same: at the model's cuts,
  183 / 55 points hold no eligible web, the rest fail TryToDirectSubstitute (dst not a register 88 / 54, opcode or
  kind 74 / 1, memory src 37 / 2, first src register leaf not an uncoloured web 72 / 9), and the two that pass
  (00b78880 round 9) have +0x1c = 3, so 0 predicted, 0 traced. Even ignoring TryToDirectSubstitute's operand rules,
  only 7 / 2 cut instructions with byte 1 read an uncoloured web. sph40lay (unseen) was not looked at. The 13 extra
  InsertSplitPoints points on sp40lay are therefore not reductions: 9 are web 2f of 00da1fc0, 4 elsewhere.
  **Correction (round 5):** 2f is not a SpillObvious immediate (sym kind 3, nrefs 5, never popped; the `so`
  decision is logged for every web SpillObvious visits). Pop 46 of pass 4 takes ebp, its last register, so it is
  marked `isp` and `nbr`. The trace gives it 6 pressure points and one region-walk point (the top of ea8788); the
  model gets 2 of the pressure points from the walk of pop 12 and 1 extra (after e896d4), and its region walk for
  2f (InsertAdditionalSplitsOne) adds 13 points, of which 4 are the trace's other pressure points and 9 are extra.
  So the miss is the region walk for this web, not the set; not fitted. (A rule "later pops' cuts leave out a
  web an earlier pop left with no register" changes nothing on any set and was dropped.)
  The x87 walk's 43 cuts with the byte at 0 (sp40lay) are model cuts at calls with no x87 web live across them
  (no point either way); CmdReduceSplits does not run for x87 (class != 0).

**Round 5 (2026-12-13): a second fitted set, sp40b.** `work/c2model/sp40b` is `sym40b.txt` (40 functions, disjoint
from sp45 / sp40lay / sph40lay) exported with `spexport.sh`; 35 have split rounds. Scored before any change (a
second unseen measurement): colorsim traced 26 of 40 (pops 769 of 1,056), chained 19 of 40 (645); splitsim
InsertSplitPoints 2,068 of 2,167 points (195 of 213 webs, 5 extra), no register 416 of 417, byte 32 of 32,
ForceNoAirlocks / ForceSingleBlockLives all; `rasim pieces` 286 of 296. Fitted-only rules there (each switched
off): splitsim's all hold or have no cases (SPLIT_SEE_MADE, NBR_OWN, X87, X87_FLAGS, ISP_PRESSURE better on; BYTE,
BYTE_WEB, MULTI no cases); colorsim's chain rules all hold or are neutral (CHAIN_IMM, NBR8, FREE_REPLAY, RANGE,
RASIM_LEAF_SYM, COLOR_BYTE_WEBS better on; SPILL_FORMS, ISP_ROUND, TMP_RELOAD, the PREF rules neutral);
COLOR_ISP_DEAD=1 is worse there too. **COLOR_FOLD did not hold**: off, sp40b went to 28 traced / 21 chained. Fitted
on sp40lay + sp40b:
- **Folding (colorsim `fold_candidates`, `fold_comp_coloured`).** The two sp40b losses (00ac1dc0, 00b7e840, the
  same shape twice) fold a lea `t = [C]` whose four uses are x87 loads. Over all three fitted sets, every fold has
  C uncoloured in the round of the pop, and every web of the fold shape whose C got its register earlier in the
  same round is not asked (no `btd`), 5 cases; a C coloured in an earlier round does not stop it (00a445a0 d, b
  fold). `COLOR_FOLD_UNCOL` (default on). Also no fold has C's leaf in the lea marked last use (+0x15 & 0x10),
  and 00da1fc0 2b (C dies there, C uncoloured) is not asked: `COLOR_FOLD_LIVE` (default on; no score change on its
  own).
- **Airlock blocks (rasim `airlock`).** A block laid out just before the block an airlock is inserted in front of,
  that fell through into it, gets a jump (`10 18`) to it (`RASIM_AIRLOCK_JMP`); a block ending in a conditional
  branch falls through too (`RASIM_AIRLOCK_JCC`; 007ff290, 005ed750, 0087deb0, 00b29820 on sp40lay). The pred
  whose edge gets an airlock block keeps its own live-out set: the airlock's loads are made in the airlock
  (`RASIM_AIRLOCK_PLO`; 007ff290 e956e0): sp40lay chained 24 -> 26, `rasim pieces` 607 -> 611 of 624.
- **Dead defs beside a memory operand (rasim, CmdSpillSingleDef).** `mov X, [m]` with X's piece dead after it does
  not become memory-to-memory: the def goes to a scratch register stored after the instruction
  (`RASIM_DEAD_DEF_STORE`; 0087deb0 e8367c). Makes that round's IL the trace's; no score change.
- With these, the one-step IL (flags aside) matches at every chained round of 005ed750, 007ff290, 0087deb0. Their
  remaining chained misses are elsewhere: 005ed750 misses pop 112 in its last round with the IL the same apart from
  operand flags; carrying a record's pointer with its number (a number from the free list comes with its record,
  as every trace pairs them) was tried and is worse (sp40lay chained 23, sp40b 19), so it was dropped.
  0087deb0 and 00587270 / 00d0abd0 miss splitsim points (round 3, round 0).
Tables after round 5 (functions exact, traced / chained): sp45 44 / 39 of 45, sp40lay 37 / 26 of 40, sp40b 28 / 21
of 40, sph40lay (unseen, scored only) 27 / 22 of 40 (was 26 / 22). `rasim pieces`: 253 of 255, 611 of 624, 286 of
296, 401 of 413 (sph40lay; 399 with the round-5 rules off).

**Round 6 (2026-12-13): defOrd, and airlock jumps.** sp40b's 12 traced misses, grouped by the first wrong
decision: 6 are the order of two webs of equal priority (defOrd), 3 are immediates spilled or deferred (c2 pops an
immediate the model doesn't list, or pops it at another priority), 2 are the register pick for the right web, and
1 is benefit / list membership. In the defOrd group the model's defOrd (colorin `deford_il`) differs from c2's:

- **A split piece keeps its parent's defOrd** (3.4, `NewLiveRanges` 10b12480), and an immediate's is 0. In the
  traces a piece pops with its parent's last popped defOrd 131 of 132 times (counted from the `piece` decisions,
  keyed per pass, because record pointers are reused). colorsim now gives a new web in a later round its parent's
  defOrd, from the trace's `piece` decisions (traced) or `rasim pieces --step`'s piece list (`--chain`, the
  `Chain.parent` map). An immediate gets 0. Toggle `COLOR_PIECE_DEFORD=0` turns this off (the round-5 model).
  Before this, a piece's defOrd was numbered from its own defs, which are later in the stream (for example
  006c9e30 a20: model 222, c2 54).
- **A web whose defs name two symbols** (variables merged after `RewriteAsGlobregs` numbered them) keeps the
  defOrd of the symbol of its lowest-numbered def. This holds for 110 of 130 such webs on sp45 / sp40lay / sp40b,
  against 89 for "the last def of any symbol". Example: 007b0a70 t1004 (mov at 4; t1034's sub / sbb at 79 and 80;
  c2 gives 4). Toggle `DEFORD_SYM=0` turns this off. It changes no function on its own (sp40b traced pops 882 →
  885).

The register-pick pair (00922570 web 11, 00cbea20 web 116) is an avail difference: c2 had already removed ebx /
eax and edi, the model hadn't. It is left open.

A second item came from the peephole agent: in chain IL that colours exactly, airlock blocks carry jumps c2 doesn't
have. FgInsertAirlockBlock's jump was emitted on every airlock. In the traces, a new airlock block ends in `10 18`
175 times. It has no jump 6 of 6 times when the block laid out before it is its pred and ends in a jcc, so falls
into it (00d2f630 e88758). The emitter now leaves the jump out in that case (`RASIM_AIRLOCK_FALLIN=0` keeps it).
The round-5 rule that gives a fall-through predecessor a jump no longer adds a second one to an airlock laid out
before another airlock of the same block (007a3260 ea3420; `RASIM_AIRLOCK_JMP2=1` restores it).

Chain rounds whose block opcode sequences equal c2's:

| Set | Before | After | Functions with every round equal, before → after |
|---|---|---|---|
| sp45 | 82 of 95 | 88 of 95 | 38 → 39 of 45 |
| sp40lay | 75 of 144 | 98 of 144 | 23 → 26 of 40 |
| sp40b | 53 of 103 | 53 of 103 | 25 → 25 of 40 |
| sph40lay (unseen) | 46 of 114 | 51 of 114 | 23 → 23 of 40 |

Two items stay open:

- **Load / store type.** An enter / exit load c2 makes takes the type of the web's first leaf 1,219 of 1,229
  times. In the other 10 it takes a type no use of the web has: 007a3260 g38 is `2004` in c2, where the def and
  use are `1004`. This is the symbol's own type, and the export doesn't carry it. Reusing the type of an earlier
  load of the same symbol would fix only 2 of the 10, so it wasn't done.
- **Tuple identity.** Which freed tuple a remade one reuses (00c31d50, 00d65c40) depends on peepsim's TupAlloc
  replay and on rasim's creation order. The opcode comparison above doesn't check it.

The 00da1fc0 2f region walk was not taken up this round.

Tables after round 6:

| Set | Traced, functions | Traced, pops | Chained, functions | Chained, pops |
|---|---|---|---|---|
| sp45 | 44 of 45 | 929 of 940 | 39 of 45 | 795 |
| sp40lay | 38 of 40 (was 37) | 1,801 of 1,887 (was 1,782) | 27 of 40 (was 26) | 1,604 (was 1,537) |
| sp40b | 30 of 40 (was 28) | 885 of 1,056 (was 792) | 21 of 40 | 671 (was 668) |
| sph40lay (unseen, scored only) | 30 of 40 (was 27) | 885 of 1,137 (was 773) | 22 of 40 | 726 (was 724) |

`rasim pieces` is unchanged.

**Round 7 (2026-12-13): TryToRecalc in the chain.** For each fitted function that colours exactly with the traced
IL but not chained (11 on sp40lay, 10 on sp40b), I compared the colouring inputs round by round: the chain's IL
against c2's sdump (web stats, neighbours, avail, PREFs, the new set). The first difference comes before or at the
missed pop in all 21. The largest single cause was **TryToRecalc** (10b1a180, 3.6.4 step 2), involved in 8 of the 21
(00633440, 0074b760, 0095aa80, 00a445a0, 00da1fc0, 006433a0, 00977830, 00d4e350). The chain had not modelled it.

What TryToRecalc does, from the traces:

- For a split web that is not folded, it writes a **copy of the web's def** into the IL during colouring. The
  traced gdump at the split already holds it (00633440: `lea g10, [g4+..]` again, after the call, before the use).
  At the rewrite the copy is a def piece, so the reload and the exit store it would have needed are not made.
- A `recalc` decision is logged at each call (69 on sp45 / sp40lay / sp40b). The record's fl5 0x10 is set exactly
  when copies were made: lea defs 18 of 26 calls, mov-from-memory defs 4 of 42.
- The code (14.00 disassembly, read in part) bails when the def has more than one uncoloured source web, or a
  source with fl5 0x80. It then marks blocks over the web's range: 0x800000 for a block with a split point of the
  web, 0x400000 for a reference after it, and 0x200000 propagated backwards. Only part of the code was read; the
  rest of the rule is fitted.

The chain models it for lea defs (`Chain.recalc`, toggle `CHAIN_RECALC=0`). Conditions for a split web that is not
an immediate:

- Its only register def is `lea` (op 0x12).
- Each source web has at most one register def. A store through `[src]` is not a def. A redefined source is
  refused (3 of 3).
- Each source holds ebx, ebp, esi or edi by then. Sources in eax / edx or uncoloured are refused (0064b6b0,
  008535d0, 00b78880). Toggle: `RECALC_ANYREG=1` drops this condition.
- The sources are live into the use's block, unless it is the def's block (00af5b40). Toggle: `RECALC_ANYLIVE=1`
  drops this condition.

A copy goes before the first use after each split point of the web in a block. It also goes before the first use in
a block the value reaches only through a split point: a forward pass over the blocks, "reached from the def on every
path with no split point" (006433a0: split points in e8982c / e89b6c, the copy in e8b668). Toggle: `RECALC_FLOW=0`
turns this off.

Placement on the traces: 16 of 24 copies sit after a split point in the same block. In no copied web is a use after
a split point left without a copy. mov-from-memory recalcs (4 of 42) are not modelled.

Per function, against round 6 (chained):

- 0074b760 (sp40lay) and 00633440, 00977830 (sp40b) become exact.
- 00a31170 goes from 8 to 42 pops.
- No function loses a pop.

The other first differences are smaller groups:

- the new set (splitsim's points or the split set): 00af5b40, 010fd4c0, 0112eab0, 00d0abd0, 006433a0;
- web stats after other IL differences: 0095aa80, 00c85540, 0087deb0, 00587270, 00bad080.

The two avail register-pick misses on sp40b stay open (round 6), with one clue. 00922570 web 11 is a piece; c2
inserts it without ebx, and no web the model sees as its neighbour holds ebx. The piece is live through e824b4,
whose `u=` is ebx. A rule of "drop the `u=` registers of blocks it is live into" was tried as a quick check and
was not clean.

Tables after round 7. Traced numbers are unchanged from round 6.

| Set | Traced | Chained, functions | Chained, pops |
|---|---|---|---|
| sp45 | 44 of 45 | 39 of 45 | 795 |
| sp40lay | 38 of 40 | 28 of 40 (was 27) | 1,642 (was 1,604) |
| sp40b | 30 of 40 | 23 of 40 (was 21) | 719 (was 671) |
| sph40lay (unseen, scored only) | 30 of 40 | 23 of 40 (was 22) | 832 (was 726) |

**Round 8 (2026-12-13): TryToRecalc from the code.** I read more of 14.00 10b1a180, though still not all of it. What
it does:

1. **Sources.** It walks the src leaves of the web's last def (GLOBREG+0x3c, tuple+0x28):
   - an immediate (sym kind 0xd) is skipped;
   - every other REG leaf's web joins a set of sources;
   - an uncoloured source (GLOBREG+0x10 = 0) is counted, and bails when it needs a byte register (fl5 0x80);
   - more than one uncoloured source bails.

   It does not look at which register a coloured source holds.
2. **Memory.** A memory src whose base or index is a SYM leaf is noted. Under `_Speed`, a use in a deeper loop than
   the def (block+0x17e) then bails.
3. **Block marks** over the web's range blocks (+0x28..+0x2c), with marks cleared first:
   - 0x800000: the block holds a split point (kind 0x1c tuple) of the web;
   - 0x400000: the web is referenced after that split point;
   - 0x200000: copied from 0x400000, then propagated backwards to blocks with no split point whose successors all
     have it.
4. **The walk.** It goes through the range blocks tuple by tuple, tracking whether the value is in its register:
   - a split point of the web sets "not in its register";
   - at a use in that state, the sources are checked against the block's +0x48 set. A failure frees everything and
     returns: no copies at all, not just none for that use. The use is recorded as a copy point.
   - while the value is live, a dst leaf that is a source web bails (10b1aa7f), and a dst that
     `ItfPartialInterf` says may hit the def's memory operand bails (10b1ab15);
   - a src with the last-use flag (+0x15 & 0x10) ends the live state.

Changes to `Chain.recalc`:

- **Sources** now follow the code (`RECALC_CODE`, default on): at most one uncoloured source, any register. This
  replaces round 7's callee-saved rule; the refusals it was fitted to are explained by the liveness check.
- **Liveness** is all-or-nothing: a use whose sources aren't live means no copies for the web.

On sp45 / sp40lay / sp40b the scores are the same as round 7. sph40lay (unseen, scored only) goes 23 → 24 chained
(832 → 846 pops).

**Loads (mov from memory).** The traces fit the store bail: 3 of 3 copied loads have no memory store in their
range, and 20 of 21 refused ones have one. Modelled as "no memory dst in the range blocks" (`RECALC_MOV=1`), it
gains nothing and loses 00ac1dc0 (sp40b) and 00da5660 (sp45), so it is off. The likely cause is CanRecalc (fl5 8),
which isn't modelled: the chain has no way to tell which loads TryToRecalc is called on.

**Next group: the split set.** 00d4e350 round 2 has the same colouring inputs as c2, but colorsim's InsertSplitPoints
set adds web 7 (t1020, uncoloured, never popped that round). The fl5 of marked webs varies (13, 141, 5), so fl5
doesn't explain it. 0112eab0 round 2: c2 splits web b (neighbour left with no register), the model splits f. 00da1fc0
adds 13 / 14. Not resolved; the cut instructions or the liveness InsertSplitPoints sees need per-instruction trace
data.

Tables after round 8:

| Set | Traced | Chained, functions | Chained, pops |
|---|---|---|---|
| sp45 | 44 of 45 | 39 of 45 | 795 |
| sp40lay | 38 of 40 | 28 of 40 | 1,642 |
| sp40b | 30 of 40 | 23 of 40 | 719 |
| sph40lay (unseen, scored only) | 30 of 40 | 24 of 40 (was 23) | 846 (was 832) |

**Round 9 (2026-12-13): CanRecalc, loads, and InsertSplitPoints' set.**

**CanRecalc** (14.00 10b1b1b0, the def tuple in edi) says no when any of these holds:

- the def is an enterload (0x295), or tuple+0x1c & 2;
- the def has more than one dst, a dst with a side effect (`TupQuerySideEffectHelper`), or a SYM dst whose
  sym+6 & 1;
- a src has a side effect;
- a REG src is not a globreg, carries its last-use flag (+0x15 & 0x10), or belongs to a web with fl5 0x10.

**fl5 0x08** ("no recalc") is set in two places:

- Spillcosts 10b1107d, at each def: the def uses a non-globreg register (`UsesNonGlobregRegs` 10b1b230), or a
  second def differs from the last one (opcode, `TupCmpInstrs`, or tuple+0x1c);
- TryToDirectSubstitute 10c24e3a, on a successful substitution.

Checked on the traced split rounds, for split loads (`mov W, [..]`) with one def:

- TryToRecalc is called on 21;
- it is not called on 11: 4 have a source at its last use, 3 have a physical or scratch source, 4 are unexplained
  (probably side-effect memory, which the dump doesn't mark).

`Chain.recalc` now applies these tests to lea and load defs alike (toggle `RECALC_CAN=0` turns them off). The
store bail is now positional: a store or a call between the def and the last copy bails the whole call (00da5660
web 7: called, no copy, a call in between). With both, **loads are on** (`RECALC_MOV`, default 1). They change no
fitted function: 00ac1dc0 and 00da5660, lost in round 8, are back.

**InsertSplitPoints' set.** Restricting it to the round's `N` webs was tried and loses 5 sp40lay functions, so it
was dropped. The code at 14.00 10b145c9..10b146bf shows a selection step the model doesn't have. When an
instruction's uses exceed K minus the live count, the code picks webs once per register of excess. Each pick is
the src operand (tuple+0x28) that:

- is an uncoloured globreg of the class;
- has no last-use flag;
- has the lowest priority (+0xc).

The set those picks go into is passed to `ColMakeSplitPoint` (10b146bf) with the cut instruction. splitsim's
point webs are "the uncoloured webs live across", which matches 187 of 197. Whether `ColMakeSplitPoint` adds the
live-across webs itself, with this set as an extra, wasn't read. That, and checking the pick against 00d4e350 web 7
/ 0112eab0 b-vs-f / 00da1fc0 13-14, is next.

The trace already has what this needs: the cut instruction's operands, their flags, and the webs' priorities are
in the gdump and the pops. No new hook is needed.

Tables after round 9:

| Set | Traced | Chained, functions | Chained, pops |
|---|---|---|---|
| sp45 | 44 of 45 | 39 of 45 | 795 |
| sp40lay | 38 of 40 | 28 of 40 | 1,642 |
| sp40b | 30 of 40 | 23 of 40 | 719 |
| sph40lay (unseen, scored only) | 30 of 40 | 24 of 40 | 850 (was 846) |

**Round 10 (2026-12-13): ColMakeSplitPoint and InsertSplitPoints' set, from the code.**

`ColMakeSplitPoint` (14.00 10b185d0; ecx = the cut instruction, eax = a base set, `[esp+4]` = a minus set,
`[esp+8]` = a plus set) **[C]**:

1. copies the base set, then clears every web named by a top-level REG leaf (kind 1, globreg) of the instruction's
   dst list (+0x2c) and src list (+0x28). Address components inside memory operands are not leaves of those lists,
   so they are not cleared;
2. subtracts the minus set, then ORs in the plus set;
3. if the result is empty, frees it and returns 0. Otherwise it makes a split point (TupAlloc kind 0x1c, opcode
   0x2f6, the set at +0x20) and links it into the list next to the cut instruction.

So it does not add the live-across webs itself. The caller passes them. At 10b146bf InsertSplitPoints passes:

- **base:** its own live set (`[esp+0x14]`). At each block this starts as B+0x4c & the class's webs (Color's
  `[esp+0x1c]`, which grows by `_NewGlobregs` every round). Walking bottom up, a top-level dst leaf clears its web,
  and a top-level src leaf sets it when the web is coloured, or is g, or has the last-use flag.
- **minus:** Color's `[esp+0x18]`, the webs ChoosePhysReg coloured since this class's OrderGlobregs. It holds
  numbers, never reset between rounds.
- **plus:** two kinds of web.
  - The immediates (sym kind 0xd) used as srcs at the cut that are of the class, uncoloured and not g. They are added
    whatever their last-use flag, and their leaves become the constant (TupReplaceSrc).
  - The excess picks (round 9's selection). `local_44` counts the distinct uncoloured src webs of the class other
    than g without the last-use flag; a web is counted at its last leaf in the list, and its immediates without
    the flag are subtracted. When `local_44 > uses - defs` (local_58 - local_68), it makes `local_44 - (uses - defs)`
    picks. Each pick takes the lowest +0xc src web with no last-use flag; on a tie the first in the list wins. Earlier
    picks are not excluded, so all the picks are the same web.

A web a cut instruction reads, that stays live past it, therefore stays out of the point unless it is the pick.
The old rule ("live after, not defined there") put it in.

`Spill` (10b17220) clears the spilled web from B+0x50, +0x48 and +0x4c of each of its blocks, so a web spilled
this round (SpillObvious at the round's start, or Spill at a pop) is not in the live set either.

New rules (splitsim.`top_srcs` / `cut_extra` / `cut_webs`, used by `pressure_points`, colorsim `isp_set` /
`isp_points`):

- **Operands and picks** (`SPLIT_ISP_OPND`, on) **[C]**: the point's set is the live-across webs minus the
  instruction's top-level operands, plus the immediates and the pick. splitsim reads a cut's immediates from the
  round's first dump, because the gdump already holds the constants (`SPLIT_ISP_IMM`, on; same rule).
- **Spilled this round** (`COLOR_ISP_SPILLED`, on) **[C]**: webs spilled in this round leave the set. Folded webs
  stay (`COLOR_ISP_SPILLED_FOLD=1` takes them out too; no score change). This is narrower than `COLOR_ISP_DEAD`,
  which also took out every web ever spilled by its stale number and stays off.
- **Earlier rounds' colours** (`SPLIT_ISP_POPPED`, **off**) **[C]**: the minus set, by number. It changes nothing on
  any fitted set (the uncoloured-at-stop filter already covers it), so it is off by the default rule.
- colorsim's traced rounds now place points only for that round's cuts (`COLOR_ISP_ROUND_RESET`, on). Before
  this, `cut_by` carried earlier rounds' tuples. It changes no score.

Checks:

- **Per cut** (splitsim's cut instructions, traced colours): the point's uncoloured webs match the trace's S line
  at sp45 128 of 130 cuts (was 126), sp40lay 634 of 639 (was 624), sp40b 374 of 381 (was 367). No extra webs
  remain on the fitted sets. The misses are webs other walks add at the same place (nbr) and an airlock enterload
  of an immediate (00b783b0).
- **The round's isp set** (colorsim traced mode, the set at each stop against the trace's `isp` marks): exact in
  sp45 61 of 61 rounds (was 52), sp40lay 86 of 88 (was 77), sp40b 61 of 62 (was 53).
- splitsim InsertSplitPoints points: sp45 871 of 873, 0 extra (was 1); sp40lay 5,124 of 5,145, 3 extra (was 5,117,
  13), webs exact 259 of 272 (was 255); sp40b 2,068 of 2,167, 2 extra (was 5), webs 198 of 213 (was 195);
  sph40lay (scored only) 3,177 of 3,323, 3 extra (was 3,166, 17), webs 223 of 246 (was 218).

The three misses from round 8:

- **00d4e350 npass 2: explained [C].** The cut is `r = g7, [g8], g8`. Web 7 (t1020) is a top-level src without
  the last-use flag, so ColMakeSplitPoint clears it, and there is no pick (local_44 = 1, uses - defs >= 1). The
  chained set is now c2's {1, 4, 17}. The function still misses at pop 16, after the split (the next round's
  order).
- **00da1fc0 npass 2: explained [C].** Webs 13 and 14 are immediates SpillObvious spilled at the start of that
  round. Spill cleared their live bits, so they are out (`COLOR_ISP_SPILLED`). The chained set is now c2's {6, 7, 8,
  9, a, 34}. Its npass-4 set also gains web 30, the immediate at the cut e896d4 (c2's {c, 2f, 30, 36}). The chain
  still misses at pop 28 (a lea fold).
- **0112eab0 npass 2: not InsertSplitPoints.** The two models split the same web under different numbers. At
  npass 1, SpillObvious's CmdSubstDef removes webs 5, 7 and b (traced `subst` ok) and frees their numbers. c2
  therefore numbers the round-0 immediate pieces b and 7, and the model, which doesn't do CmdSubstDef, numbers them
  f and e. "c2 splits b, the model splits f" is the piece of imm parent 1 in both. CmdSubstDef in the chain is next.

Still open in the traced isp sets: 00b78880 npass 9 (extra web 11) and a later round where the model stops at a
different pop, and 00bb1200 npass 3 (web d missing: the model still holds a colour, ebp, for d's record pointer, while c2's d is
uncoloured and was not popped that round; probably a reused record pointer, not checked).

Tables after round 10:

| Set | Traced | Chained, functions | Chained, pops |
|---|---|---|---|
| sp45 | 44 of 45 | 39 of 45 | 795 |
| sp40lay | 38 of 40 | 28 of 40 | 1,642 |
| sp40b | 30 of 40 | 24 of 40 (was 23) | 733 (was 719) |
| sph40lay (unseen, scored only) | 30 of 40 | 24 of 40 | 850 |

**Round 11 (2026-12-13): CmdSubstDef in the chain, and reused records.**

- **CmdSubstDef** (`COLOR_SUBST`, on) **[C]**: SpillObvious (3.6.7) calls it on a new web with two references.
  colorsim's `subst_def` checks the conditions read in 3.6.10 item 3:
  - the web's only def is `mov W, mem`: opcode 1, the dst leaf's +0x10 set, the first src a SYM or an INDIR
    (`m6(..)`) leaf;
  - the next tuple is an instruction whose top-level src REG leaf is W;
  - `CmdCanDirectSubstitute(use, leaf)` accepts (colorin; eax is the leaf `RegFindInSrcList` returned);
  - the leaf is not the use's first src when the 15.00 `_Opcode_dope` (0x510389f8) has bit 0x40, read from the
    binary into `DOPE40`;
  - at /O2 the use is not a push (0xd);
  - an INDIR smaller than the use refuses.

  The web is then retired at that point of SpillObvious's ascending walk, so its number goes on the free list in
  the same order as the Spill retirements around it. The free list is LIFO (top last), as before: 0112eab0's freed
  5, 7, b come back as b, then 7, the order c2's pieces take them. Chain.step's `subst_rewrite` puts the def's
  memory operand (with the use's type) in place of the use's leaf, deletes the def, and lets `spill_rewrite` drop
  the record and its live bits. Against the traced `subst` decisions this is right on 1,702 of 1,704 calls: sp45
  257 of 257, sp40lay 850 of 850, sp40b 595 of 597. The two misses are 00cbea20 webs 35 / 46: the use is a call
  (op 0xe) reading the web as an argument, which colorin's CmdCanDirectSubstitute rejects and c2 accepts.
- **Reused records** (`COLOR_PTR_REUSE`, on) **[C trace]**: c2 gives a new piece the GLOBREG memory of a retired
  web (same record pointer; `new` decisions). colorsim keyed colours and retirement by pointer, so the new web
  inherited the old one's colour, and dropped out of neighbour lists as "gone". A new web now clears both for its
  record. This is what the round-10 note on 00bb1200 saw: web d's record carried an earlier colour. Traced, sp40lay
  38 → 39 and sp40b 30 → 33.
- **Retired webs by record in Chain.step** (`CHAIN_SPILLED_PTR`, on): the chain remembered retired webs by number.
  When a retired web's number came back on a new piece and that piece was spilled too (0112eab0 web 7: substituted
  at npass 1, its number reused by an immediate piece, spilled at npass 3), the second spill was never applied and
  its number never freed. They are now remembered by record pointer.

Each toggle off, the rest on (functions exact, traced / chained):

| Off | sp45 | sp40lay | sp40b |
|---|---|---|---|
| none | 44 / 41 | 39 / 33 | 33 / 28 |
| COLOR_SUBST | 44 / 41 | 39 / 32 | 33 / 26 |
| COLOR_PTR_REUSE | 44 / 41 | 38 / 33 | 29 / 28 |
| CHAIN_SPILLED_PTR | 44 / 39 | 39 / 29 | 33 / 25 |

Each helps both fitted sets (CmdSubstDef and the by-record chain chained, reused records traced). The traced isp-set check of round 10 is now exact in sp45 61 of 61
rounds and sp40lay 88 of 88; sp40b is 63 of 64.

Still open:
- **00bb1200:** ebp is never available to c2 in this function (no web gets it, and its pops' avail sets lack
  it from the first int pop), but the R lines' `a=` and colorsim give it. So at pop 8 (t1018 takes ebx) colorsim's
  neighbours 1, 6 and d still have ebp and the round doesn't stop. splitsim stands in for this with "some web got
  ebp" (`RESERVE_EBP`). The flags at UpdateAffectedGlobregs 51067884 that decide it are not read yet.
- **00cbea20:** the chain misses at its first split (pop 5), not looked at.

Tables after round 11:

| Set | Traced | Chained, functions | Chained, pops |
|---|---|---|---|
| sp45 | 44 of 45 | 41 of 45 (was 39) | 808 (was 795) |
| sp40lay | 39 of 40 (was 38) | 33 of 40 (was 28) | 1,687 (was 1,642) |
| sp40b | 33 of 40 (was 30) | 28 of 40 (was 24) | 766 (was 733) |
| sph40lay (unseen, scored only) | 33 of 40 (was 30) | 31 of 40 (was 24) | 895 (was 850) |

**Round 12 (2026-12-13): the ebp flag, CmdCanDirectSubstitute's src cases, recalc and the chain, byte pressure,
lea PREFs.**

- **ebp: read [C], not modelled.** OrderGlobregs calls `CmdSetConstraints` (14.00 10c25fb0, 15.00 511fb6f0) on
  every web of the class. For a web that needs no byte register it clears ebp from the avail set when the "ebp
  allocatable" flag (14.00 10d0fa08, 15.00 51255a54) is 0, and ebx when the ebx flag (10d0fa00 / 51255a4c) is 0.
  The R lines' `a=` is dumped before this, so it still holds ebp. UpdateAffectedGlobregs (10b15470) and
  InitialSplitPoints build their walk sets from `_AvailPhysRegs` with the same two clears. The flag is set to 1
  by `CmdAdjustIntRegAvail` (10c23320 / 511f8aa0) and cleared:
  - there, when the function has flag 0x20000000 or lacks the FPO bit 0x40 (14.00 FUNC+0xac, 15.00 +0xb0).
    `MdmDetermineDoubleAlignAndFpo` (10c57f80) decides that bit before register allocation;
  - in InitialSplitPoints (10b0ded0 / 51060860) at /O1, when the summed `CmdGetEBPCostBenefit` exceeds its
    threshold + 1;
  - at /O2 by `CmdSetDoubleAlignFlags` (10c26430 / 511fbba0), when `2 x` (the 5^depth sum over instructions whose
    count passes 7) `<= _DoubleAlignThreshold` and `CmdCanDoubleAlign` allows it. The threshold is set by
    MdmDetermineDoubleAlignAndFpo from 10^depth-weighted references to 8-byte FP locals plus 3 x
    `_DoubleToIntCount`, kept only from 15 to 249.

  On the fitted sets three functions never offer ebp: 00bb1200 and 00785500 (sp40b), 00c70e20 (sp40lay). As a
  measurement, `COLOR_EBP_ORACLE=1` (off) reads the flag from c2's own insert avail sets: traced sp40lay 39 to 40
  of 40, sp40b 34 to 35 (00bb1200 then misses at pop 16, where UpdateAffectedGlobregs' walk set would also lack
  ebp). Round 12 said the export could not decide it and a trace field was needed. Both were wrong: round 13
  models it from the export (`tools/dalign.py`, below). The references MdmDetermineDoubleAlignAndFpo counts are
  those after FPColor, whose spill temps (`s0/5008`) are 00bb1200's.
- **CmdCanDirectSubstitute's src cases** (`COLOR_CDS_CODE`, on) **[C]**, 14.00 10c23980, jump table at 10c23ca8 /
  10c23ccc. A call (0xe) accepts its first src and refuses anything else (10c239cb). 0xc1 refuses its first src as
  well as its first dst (10c239f8). 0x33, 0xca and 0xcb (10c239d6), and 0xcc..0xcf (10c23a0a), refuse their
  second src, then test that src's kind (2, 5, 6 refuse). colorin had 0xe as "never" and no src tests. Against
  the traced `subst` calls of the npass-start dumps: sp40b 268 to 270 of 270, sp45 138 of 138 and sp40lay 455 of
  455 unchanged. 00cbea20 webs 35 / 46 now fold.
- **Renaming inside m() when a leaf count changes** (pieces.rs `emit`, `RASIM_REN_SIDE`, on) **[C trace]**. emit
  renamed the globreg leaves inside a memory operand only when the instruction kept as many globreg leaves as
  before. When a spilled web's def became `r?`, the inner leaf kept its parent's number (00cbea20 eb0404:
  `m6(g68..) g74`). The leaves are now paired side by side where a side kept its length.
- **TryToRecalc's fl5 0x10 in the chain** (`CHAIN_RECALC_FL5`, on) **[C]**. A web TryToRecalc made copies for gets
  fl5 |= 0x10 (c2's npass-3 split dump of 00cbea20: web 68, flags 1602). FlagSplitAppears (10b129a0) makes no
  exitsave for a def of such a web, and pieces.rs already tests this. Chain.recalc did not set the bit, so every
  copied web also got an exit store after its def. This was the cause of 00cbea20's first chain miss (pop 9, a
  lea fold the extra store blocked; now pop 38). sp45 chained 41 to 42, sp40lay 33 to 34.
- **Byte pressure at the pop** (`COLOR_BYTE_CODE`, on) **[C; the count read in outline]**. InsertSplitPoints
  10b14774..10b148f3 has three cases. An instruction already flagged (+0x1c & 2) restricts g to ebp / esi / edi.
  A count of exactly K-1 restricts g; it is not flagged when g could take one of them. A count above K-1 goes to
  `CmdProcessBytePressure` for the other webs and is flagged, and g is kept. The count (10b13d90..10b14356) is
  the byte registers of values live across the instruction plus max(defs, uses at their last use) that need
  one. The model counted every coloured web live after or used there, plus the temp, and restricted g at K-1 or
  more. 007b0a70 pop 10: `r? = byte [g2]` with g2 dying gives 1 + max(1, 1) = 2, not 3; c2 keeps ebx. sp40b
  traced 33 to 34, chained 28 to 29; no change elsewhere.
- **lea PREFs from every leaf** (colorin `prefs`, `COLOR_PREF_LEA_ALL`, on) **[C]**. Spillcosts' lea site
  (10b10850..10b108ba) loops over the src leaves: each coloured REG leaf of `lea G, [B + I]` gives G a PREF. The
  model took the base only. sp45 007ab0d0 t238 (base eax, index edx, both in c2's pref events) now picks edx:
  sp45 traced 44 to 45 of 45, chained 42 to 43. Neutral on sp40lay / sp40b.

Each toggle off, the rest on (functions exact, traced / chained; chained pops in brackets):

| Off | sp45 | sp40lay | sp40b |
|---|---|---|---|
| none | 45 / 43 (821) | 39 / 34 (1,719) | 34 / 29 (810) |
| COLOR_CDS_CODE | 45 / 43 (821) | 39 / 34 (1,719) | 34 / 29 (777) |
| RASIM_REN_SIDE | 45 / 43 (821) | 39 / 34 (1,719) | 34 / 29 (781) |
| CHAIN_RECALC_FL5 | 45 / 41 (808) | 39 / 33 (1,687) | 34 / 29 (781) |
| COLOR_BYTE_CODE | 45 / 43 (821) | 39 / 34 (1,719) | 33 / 28 (799) |
| COLOR_PREF_LEA_ALL | 44 / 42 (811) | 39 / 34 (1,719) | 34 / 29 (810) |
| (COLOR_EBP_ORACLE=1, measurement) | 45 / 43 (821) | 40 / 34 (1,722) | 35 / 30 (813) |

The traced misses left, by first wrong decision:

- ebp never offered, 3: 00c70e20, 00785500, 00bb1200;
- avail, 1: 00922570 web 11, which c2 inserts without ebx (round 6);
- order, 3:
  - 00a141c0 is defOrd. The IL-derived defOrd (`deford_il`) gives web 4 101 and web d 92, where c2 has 27 and
    113. The dump's own defOrd field equals c2's here, but it is c2's final value in only 391 of 2,644
    first-round webs (deford_il: 2,115). Not fixed.
  - 010c90a0 and 0113d5d0: an immediate's pop order. Not looked at.

Chained-only misses (traced exact) are 2 on sp45, 5 on sp40lay and 5 on sp40b. They were not grouped this round.

Tables after round 12:

| Set | Traced | Chained, functions | Chained, pops |
|---|---|---|---|
| sp45 | 45 of 45 (was 44) | 43 of 45 (was 41) | 821 of 940 (was 808) |
| sp40lay | 39 of 40 | 34 of 40 (was 33) | 1,719 of 1,887 (was 1,687) |
| sp40b | 34 of 40 (was 33) | 29 of 40 (was 28) | 810 of 1,056 (was 766) |
| sph40lay (unseen, scored only) | 34 of 40 (was 33) | 31 of 40 | 916 of 1,137 (was 895) |

**Round 13 (2026-12-13): the double-align decision, from the code (`tools/dalign.py`, `COLOR_DALIGN`, on) [C].**
Traced with `c2trace.py il --funcraw` (tracer.md) and probes in MdmDetermineDoubleAlignAndFpo and
InitialSplitPoints on the 80 fitted functions, 15.00.

- **Where ebp goes.** CmdAdjustIntRegAvail sets the flag to 1, then clears it when FUNC flags have 0x20000000
  (must align) or lack the FPO bit 0x40. At /O2 the only other clear is `CmdSetDoubleAlignFlags` (15.00 511fbba0,
  14.00 10c26430): MaxPhysRegs[0]--, flag 0, also ebx when flags2 & 0x40000; flags2 |= 0x180; FPO cleared when
  the function uses stack parameters. 00bb1200 and 00c70e20 are double aligned (flags2 0x181 after Color);
  00785500 enters Color with 0x20000000 and without FPO. Every other function of the 80 keeps ebp.
- **The threshold** (MdmDetermineDoubleAlignAndFpo, 15.00 5122f170, called inside Color after FPColor). Per leaf
  of every instruction (dsts, then srcs), weight 10^depth (block +0x17e):
  - a leaf whose SYM is a kind 3 / 4 local or temp of an 8-byte type (`type & 0xfff == 8`): `c` (`d10` for type
    nibble 0xe). For a kind-3 leaf (`s1xxxx`: 0x10000 + the SYM key) the base SYM's type counts, so a `lea` of an
    8-byte `__int64` / struct local (type 0x6008) counts. A kind-2 leaf (`s0`) counts by its own type. This is
    FPColor's spill temps (00bb1200: two references in a depth-1 loop, 20) but not `__real@...` constants (kind 7
    / 8);
  - an 8-byte FP memory leaf: through esp (`[esp+0]:5008`, a pushed double) `_DoubleToIntCount` (dti), any other
    base `c`, but only when some kind-4 SYM has +5 & 2;
  - a stack parameter (kind 5, not passed in a register): FormalsUsed.

  `thr = c + d10 + 3 * dti`. Must-align functions skip it. Otherwise attr 0x80000, `thr >= 250`, or
  `thr > 15` without FormalsUsed double-align at once; `thr < 15` does nothing; else `_DoubleAlignThreshold = thr`.
- **The pressure sum** (InitialSplitPoints, 15.00 51060860). It runs only with the ebp flag set and, at /O2, a
  nonzero threshold. Blocks are walked last to first, instructions backward. S, the set of live int globregs, is
  cut to the block's live-out at the block's end; a dst globreg leaves S, a src joins it. The pseudo pressure
  keeps two counters across blocks (live pseudos, live physical registers in avail) plus max(defs, uses) of the
  instruction, capped at MaxPhysRegs; the operand rules are in `dalign.pressure_walk`. An instruction whose
  |S| + pressure is above 7 adds 5^depth to the sum, sends S to `CmdGetEBPCostBenefit`, and empties S (that reset
  is what made 00bb1200's per-instruction count exact). At the end: `_DoubleAlignThreshold >= 2 x sum` and
  CmdCanDoubleAlign (1 unless flags2 & 0x40000) give CmdSetDoubleAlignFlags.
- **Checked.** The walk matches probes on every instruction of 00bb1200, 00c70e20, 007a3260 and 00b783b0: 981
  instructions, |S| and pressure both exact. Sums 10 / 0 / 180 / 27; thresholds 20 / 16 / 200 / 30. Only 00bb1200
  (20 >= 2 x 10) and 00c70e20 (16 >= 0) pass. On all 80 fitted functions, `c`, `d10`, `dti`, FormalsUsed, the
  threshold and the sum equal the probes.
- **Inputs:**
  - the export's first int Spillcosts dump (the IL after FPColor, with depths, live-outs and R lines);
  - the IL at Color's entry, to tell a constant from a temp in an `s0` leaf. A reused tuple's line is ignored
    when its opcode differs. An OPENTERLOAD / OPEXITSAVE goes by its globreg's SYM from another line or dump;
  - the --symtab S lines at `@Color@4` (sym40b / sym40 / symh40), for SYM kinds, types, keys and homes;
  - the --funcraw F line at `@Color@4` (work/c2model/fr40b / fr40 / frh40) for the must-align and FPO bits and
    the exclusions. Without it they count as clear.
- **Predicted against traced** (the F line after Color, `da=` and `ebp=`; `python3 tools/dalign.py --sets
  sp40b,sp40lay,sph40lay`): sp40b 40 of 40, sp40lay 40 of 40. sph40lay (unseen) scored 39 of 40 on its first run:
  00f68d50 was predicted double aligned. The count went through `s0` leaves of OPENTERLOADs whose
  globreg's constant line was only in another dump. The fix came from fitted 00b119f0 (c 4 against the probes' 2)
  and was the same change. Since the fix: 40 of 40, with 01200ab0 must-aligned (ebp 0) and no function double
  aligned.
- **Not modelled:** /O1, where InitialSplitPoints drops ebp on its cost / benefit (CmdGetEBPCostBenefit), and
  CmdCanDoubleAlign's ebx and global tests (all 80 have flags2 & 0x40000 clear). Module+0xd28 & 2 is taken as
  clear.

colorsim takes ebp out of every int web's avail when dalign says the flag is 0 (`COLOR_DALIGN=0`: round 12). The
same as the oracle: traced / chained (pops):

| Set | Round 12 | Round 13 |
|---|---|---|
| sp45 | 45 / 43 (821) | 45 / 43 (821) |
| sp40lay | 39 / 34 (1,719) | 40 / 34 (1,722) |
| sp40b | 34 / 29 (810) | 35 / 30 (813) |
| sph40lay (unseen, scored once) | 34 / 31 (916) | 35 / 31 (916) |

00bb1200 still misses at pop 16 (traced) and pop 8 (chained). UpdateAffectedGlobregs' walk set, and
MaxPhysRegs one lower, would also change there. Neither is modelled.

**Round 14 (2026-12-13): /O1, InitialSplitPoints' ebp cost / benefit (`tools/dalign.py`, `DALIGN_O1_EBP`, on)
[C].** A /O1 set: the 40 functions of `sym40b` with `/O1` instead of `/O2` (`work/c2model/sym40b_o1.txt`), traced
with `symrun.sh` (`--symtab --symraw --funcraw`; its `raw/` split by `work/c2model/symsplit.py`) and `spexport.sh`
(`work/c2model/sp40b_o1`).

- **The rule.** At /O1 InitialSplitPoints always runs while the ebp flag is set. Two costs and one benefit add
  up over the whole walk:
  - each instruction whose count passes 7 calls `CmdGetEBPCostBenefit` (15.00 511f9bf0) on S. That returns the
    number of webs of S whose SYM is kind 3..6 (added to the cost). It adds the mean of their `CmdLoadCost`
    (511f8f10), by integer division, to the benefit. /O1 load costs: an immediate 2 (0), 3 (-1 or a signed byte)
    or 5 (otherwise, or not an int constant); a local, temp or parameter 3 + the ebp flag (4); anything else 6.
    /O2: 1 for an immediate, else 2;
  - every dst or src leaf that is not a register and whose node is OPLOCAL (0x2c5) adds 1 to the cost
    (51060ffd, 510616f4). For a leaf of kind other than 2, OPLOCALSCALED (0x2c9) also counts. In the dump
    these are the `s0` leaves of locals, temps and parameters (not OPGLOBAL: `__real@...`, `_g_...`, static
    `sNN`), read through the IL line of the same tuple, and the `s1xxxx` leaves whose SYM is kind 3..6.

  After the walk, `cost > benefit + 1` gives MaxPhysRegs[0]-- and ebp flag 0: an ebp frame.
- **Checked against probes** (the walk's cost and benefit at its exit, all 40): benefit equal on 38 of 39
  (009c6a60 and 00d4e350 have one high-pressure instruction too many); cost equal on 29 of 39. The rest are
  within 1..9, mostly `s0` leaves the IL line can't name.
- **ebp against the F line after Color:** sp40b_o1 6 of 40 as committed (no /O1 rule) and 40 of 40 now. 34 of
  the 40 lose ebp at /O1. The /O2 sets are unchanged: sp40b, sp40lay and sph40lay each 40 of 40.

The /O1 baseline, every model as committed in 01840d8, before this round (/O2 `sym40b` / `sp40b` in brackets):

| Model | /O1 | /O2 |
|---|---|---|
| optsim A (instructions after) | 10,597 of 11,317, 6 exact | 10,620 of 11,306, 6 |
| optsim B / C5 | 6,795 of 7,756, 1 exact | 6,821 of 7,802, 1 |
| optsim B1..B5 exact functions | 5 / 12 / 19 / 16 / 12 | 5 / 12 / 19 / 10 / 12 |
| colorsim traced / chained | 0 / 0 of 40 (48 / 48 of 1,094 pops) | 35 / 30 of 40 |
| splitsim isp points / webs exact | 1,062 of 2,857 / 65 of 266 | 2,068 of 2,167 / 198 of 213 |
| splitsim nbr points / webs exact | 125 of 294 / 10 of 53 | 416 of 417 / 55 of 56 |
| peepsim color / update / x87 / flow | 4 / 0 / 20 of 23 / 39 | 10 / 32 / 19 of 23 / 36 |
| peepsim finish / lgo / final | 8 / 39 / 22 | 38 / 40 / 29 |
| dalign ebp | 6 of 40 | 40 of 40 |

With this round, colorsim takes ebp away where dalign says so: traced 0 of 40 (50 pops), chained 0 (49). peepsim's
update interval gives these functions an ebp frame (`frame_ebp`, `PEEP_UPDATE_EBPFRAME`, isel.md 11.4): 0 to 5 of
40, insertions 248 to 455 of 620.

The largest /O1 gaps left, by model (not fitted):
- **colorsim:** the pop order. 29 of 40 miss at pop 1 or 2 (16 at pop 1), and 39 of the 40 first misses are on
  the web, not the register. The /O1 priorities
  (Speed 0 costs: CmdLoadCost above, the benefit terms) are not modelled.
- **splitsim:** InsertSplitPoints' points, 1,062 of 2,857, and the neighbour splits, 125 of 294. These follow
  from the pop order.
- **peepsim finish** (8 of 40): x87 `fld` kept (78), `fmulp` kept (75), `add esp` becoming `pop` (52), `mov`
  deleted (49). **update:** with `PEEP_EBPFRAME_NOJMP=1` (no jmp to the exit label in an ebp frame; off, a /O1 fit)
  18 of 40, 492 of 620. **final** 22 of 40: `mov` (34) and `_jcc` (16) deleted. **color** 4 of 40: reload `mov`s
  (73 insertions), airlock `jmp` pairs (42).
- **optsim:** no gap of its own at /O1. Its passes are the same as at /O2 to within a few instructions.

---

## 4. Which register: `ChoosePhysReg` 10b14b70 **[C]**

Arguments: eax = `nbrs` (an SBV of uncoloured interfering globreg ids from InsertSplitPoints), `[esp+4]` = gr,
`[esp+8]` = class.

```text
weights[*] = 0                                                  10b14b85
for each n in nbrs with n.benefit > 0:                          10b14bd2 (jle 10b14bd6 skips benefit <= 0)
    for each PREF p in n.prefs: if p.reg in n.avail: weights[p.reg] += p.count     10b14c2c
    if |n.avail| == 1 (the only register r):       weights[r] += n.benefit * 100   10b14ca7
for each PREF p in gr.prefs:                       weights[p.reg] -= p.count        10b14d59 (no avail test)
best = none
for r in _RegOrders[class] (eax, ecx, edx, esi, edi, ebx, ebp):                    10b14d6a
    if r in gr.avail and (best == none or weights[r] < weights[best]): best = r    10b14df1 (jge)
gr.color = &_RegSym[best]; free gr.avail
for blocks firstBlk..lastBlk: record best in BLOCK +0x54/+0x40/+0x44 where gr is present/live-in/live-out
for each m in _UpdatePrefsBv with m.color == 0: m.prefs[best].count += 1            (10b15152..)
```

Then `UpdateAffectedGlobregs` 10b15470 clears `best` from the avail set of **every** member of `nbrs`, whatever
its benefit. **[C trace: the avail set of every neighbour, at every later sighting, is its initial set minus the
registers of the neighbours coloured in between; 0 exceptions in 1,500+ colourings, see the table below]**

**The avail bit vector.** `GLOBREG.avail` (+0x20) points to an SBV: a list of chunks `{base, lo, hi, next}`, and
bit *n* of the chunk with `base == n & ~0x3f` is register number *n* (2.1). The set and clear masks are the
64-bit tables at 10cf65e8 (`1 << n`) and 10cf67e8 (read from the binary). For the integer class that is one chunk
with base 0: 0x2 eax, 0x4 ecx, 0x8 edx, 0x10 ebx, 0x40 ebp, 0x80 esi, 0x100 edi. **[C]**

**This is the whole rule. [C]** `rasim check` (tracer.md) replays it from a traced snapshot: each globreg starts
with the avail set and preferences it has when `InsertInList` first queues it; the neighbour list and the partner
list of each colouring are taken from the trace; everything else (every later avail set, every preference count,
every weight, every register) is computed and compared with what ChoosePhysReg read.

| Function | int colourings | register predicted | state divergences |
|---|---|---|---|
| tests/data/eh_helpers.cpp eA, eB, nA, nB | 6, 7, 4, 4 | all | 0 |
| Fallout 3 0x00e0a0b0 (work/scratch/f3/rw/e2.cpp) and 16 source variants of it | 26 or 27 each | all | 0 |
| 0x00e0a950, 0x00e0a550, 0x00e0a850 (same file) | 32, 22, 2 | all | 0 |
| Fallout 3 0x00c7e9a0 (work/scratch/f3/pk/v_match.cpp), an EH function with 10 Spillcosts passes | 77 | 77 | 0 |
| 26k-instruction synthetic (work/scratch/big/b250.c), 34 Spillcosts passes | 1360 | 1360 | 0 |

### 4.1 Where preferences come from: `Spillcosts` **[C code and trace]**

Only two places write PREF nodes: Spillcosts (six sites) and ChoosePhysReg's partner loop (4.3). Summing the
Spillcosts events and the partner increments reproduces every PREF list seen, both when a globreg is queued and
when it is coloured (same runs as the table above).

Spillcosts walks every instruction in every pass. A copy is opcode 1, 0x11f, 0x1fd, 0x17f, 0x181, 0x125 or
0x189; G is an **uncoloured** globreg; S is a physical register or a globreg that already has a colour (then the
preference is for that colour).

| Site | Instruction | Counted |
|---|---|---|
| 10b1082d | `mov G, S`, S a coloured globreg (use side) | in every pass |
| 10b10890 | `lea G, [S]` (opcode 0x12), S a coloured globreg | in every pass |
| 10b10c31 | `mov G, S`, S a physical register (use side) | in every pass |
| 10b10d9c | `lea S, [G + ..]`, S a coloured globreg (def side, base of the address) | in every pass |
| 10b10e68 | `mov S, G`, S a coloured globreg (def side) | only while G is new (`fl5 & 1`, 10b10e25) |
| 10b11238 | `mov S, G`, S a physical register (def side) | only while G is new (10b11208), and one of: the operand has `+0x15 & 0x10` (last use: the flag of 3.6.11 and 6.1 **[C]**), its symbol is its own base (`sym+8 == sym`), or `NoOverlappingEnregisterableSyms` 10b1bb90 returns nonzero |

Typical sources: `mov gr, eax` after a call, `mov eax, gr` before `ret`, arguments arriving in or leaving through
ecx/edx (thiscall, fastcall).

**Use-side copies are counted again in every Spillcosts pass. [C]** `fl5 & 1` is cleared by InsertInList, so the
def-side sites fire once per globreg, but the use-side sites have no such test: each split round (a new
Spillcosts pass, 3.1) adds 1 more for every `mov G, reg` of every globreg that is still uncoloured. Traced in
0x00e0a0b0: `this` has ecx:3 after pass 1 (`mov this, ecx` at entry plus two `mov ecx, this` before calls) and
ecx:4 after the split round that follows pop 17. A later pass is also where a copy with a globreg coloured in the
meantime becomes a preference even if 4.3 did not make it one (in that same pass `t353` got ecx:1 from
`lea t353, [t231 + ..]`, t231 having been coloured ecx at pop 12).

### 4.2 The resulting rules

- With all weights 0, the first available register in eax, ecx, edx, esi, edi, ebx, ebp wins. This is the tracer
  demo `sum` (tracer.md). **[C]**
- A call-crossing value has only esi, edi, ebx, ebp available (3.3.2), so the n-th call-crossing web in colouring
  order takes the n-th free of esi, edi, ebx, ebp. **[C, p1 to p6]**
- **A copy with a register moves the choice.** t3.c `__fastcall f(x, y)`: y arrives in edx and is reassigned
  `y = g(y)` (eax). Its weights are eax −1 and edx −1 (ecx is not available). eax wins the tie by order. The listing
  has `mov eax, edx` at entry. **[C trace]**
- A value avoids a register that an uncoloured neighbour prefers: +count per preference. **[C trace]** 0x00e0a850:
  `c` is coloured with ecx:+1 because its neighbour `this` holds ecx:1; `c` takes eax anyway (0), and `this` then
  gets ecx at −1.
- A value strongly avoids a neighbour's last remaining register: +100·benefit. **[C trace]** 0x00e0a0b0: `t332`
  sees ebp:800 because two neighbours have only ebp left (`mid`, benefit 2, and `p4`, benefit 6); `dst` sees
  ebp:600 for `p4` alone. **[M]** tests/data/rules/RA_lastreg.cpp: a `char` live across calls (avail {ebx},
  benefit 6) makes every earlier call-crossing value see ebx:600, so the third of them takes **ebp** instead of
  ebx and the char gets bl; with the value an `int` (`/DINTC`) the third takes ebx and the int ebp. With
  `/DINTC /Oy-` (no ebp) ebx is the int's last register once esi and edi are taken, so the third value sees
  ebx:600 too, but ebx is all it has: it takes ebx and the int lives in memory. The term only steers a choice
  among registers the value has; it never makes a value give up its last one. All four builds.
- `rasim need SNAP reg:V=R` prints these terms per register under each target (`ebx:400 = +400 ebx is the last
  register left to imm0 (the constant 0) (benefit 4; 100 x benefit), its only register from the start: a byte value
  ...`). M&B 0x4ea290: every value coloured while the immediate candidate `0` (23 references, benefit 4, fl5 & 0x80:
  a byte value live across calls, so ebx, the one callee-saved register with a byte form, is all it can have) is
  queued sees ebx:400; `rc` takes ebx at pop 10 and the immediate is then taken off the list. **[C trace]**
- Consequence for swaps between two callee-saved registers: the value coloured first takes the earlier register
  unless something raises that register's weight for it. A neighbour that prefers it (+1) or has nothing else left
  (+100·benefit) is enough, because all other weights are usually 0.

### 4.3 Copy partners: `_UpdatePrefsBv` **[C code; the symmetry question is I]**

`InsertSplitPoints` 10b13460 fills `_UpdatePrefsBv` while it walks the range of the globreg X being coloured:

- **Use side** (10b14032..10b14047): X is the source of a copy `mov Y, X` and Y is a globreg. Y is added
  unconditionally, coloured or not (a coloured Y gets nothing: 10b15152 tests `color == 0`).
- **Def side** (10b13939..10b139bb): X is defined by a copy `mov X, Y`. If Y is coloured it goes on a new-def list
  instead (`ColGetNewDefList`, used by `FlagAsNotReallyLastUse*`). If Y is uncoloured it is added only when it is
  not in the set at `[esp+0x9c]` (the set that is ORed into `nbrs` right after, so the globregs live there **[I]**),
  or the operand has `+0x15 & 0x10` (last use, 3.6.11 **[C]**). A copy with `TUPLE+0xa & 0xfff == 1` is skipped when either
  operand's symbol has `+0x24 & 1` (10b1394f..10b13971; meaning not identified).

So for one copy the relation depends on which side is coloured first: the destination always becomes a partner of
the source; the source becomes a partner of the destination only if it dies at the copy **[I for "dies": the last-use flag is C, but the other way in, "not in the set at
[esp+0x9c]", is not read; not isolated by a probe, because a copy whose source lives on without interfering with
the destination is removed by copy propagation before Globregs]**. Traces agree: of 13
globregs listed as an uncoloured partner and coloured later, 1 listed the first one back; in 0x00c7e9a0 `local31`
lists the already coloured `values`, while `values` (coloured first) had not listed `local31`. **[C]**

A partner that is skipped here still gets the preference from the next Spillcosts pass if one runs before it is
coloured (4.1, sites 10b1082d and 10b10e68).

### 4.4 `RestrictToReg` 10b1b430: a deferred web is pinned to its preferred register **[C code, one trace]**

`SpillOrDefer` 10b0d690 first calls RestrictToReg (unless `fl6 & 1`). If `CmdLoadCost(sym) + benefit > 0` and the
web has a PREF whose register is still in its avail set, the avail set becomes that one register (the highest
count; the list is scanned from its head and replaced only by a strictly higher count), benefit becomes 1, and
SpillOrDefer puts the web back at the **head** of `_SortedGlobregs` (10b0d6a9), so it is popped again at once and
coloured. One exception is not decoded: `nrefs == 3` with a `lastDef` whose opcode has bit 0x40 in table 10ce1e60
and whose dst operand has `+0x10 == 0` (10b1b4d3..10b1b4ff) **[I: the opcode table's bit 0x40 is not decoded;
seen once, no source probe made]**. `regs` shows this as a `spill/defer` pop followed by a pop of the same globreg
with a single candidate. Seen once: b250.c pop 3513/3514, an immediate with esi:1 and avail eax ecx edx esi edi
ebx, coloured esi.

### 4.5 The same state changes from source (measured; docs/c2/realize.md 2.4a)

Every input of 4.1 to 4.4 has a source-level lever, found by compiling and comparing the traces (`realize.py`, 14.00, 15.00 and 13.10.3077
alike): a **copy partner** (`copy:A:B`) is `T k = V;` before V's next modification (k's later uses), code 0; a copy
whose source dies at it, a `const` copy, merging two variables into one and scoping blocks change nothing but names
(webs are per lifetime). **Interference** (`interf:A:B`) is one value's range reaching the other's definition: a
statement moved past the definition (bag 0), or a use that leaves code (equal arms, realize.md rule 8); **`noreg` /
`canreg`** are the same fact about a clobber (call, shift count, division): the avail set the web is first queued with
loses (gains) eax, ecx, edx, and which web crosses which call is a source-order fact. A **preference** (`pref:V:eax`)
only comes with a copy with a fixed register: the call result in a web of its own (`mov web, eax`) adds one,
folding it into its use removes it, and both change the code by one instruction.

### 4.6 PREFs after a split round **[M, fitted on sp40lay; sp45 checked; sph40lay scored only]**

Four rules make the later rounds' PREF counts agree (colorsim toggles in brackets; each off gives the old count):

1. Spillcosts only walks the blocks whose present set (B+0x50, the dump's `n=`) holds a web of the pass (10b10420;
   `rasim pieces::spillcosts` walks the same blocks), so in a later pass the PREF events of 4.1 come from those
   blocks only (`COLOR_PREF_WALKED`). Before: a piece got an event from a copy in a block only its parent reached.
2. A load through a coloured web, `mov G, [S + ..]`, gives G a PREF for S's register (pref_events site
   `mov G,gr` with S as src; `COLOR_PREF_LOAD`). 00973490, 00d194c0, 005ed750.
3. A partner listed by several copies gets one increment per copy (`PARTNER_COUNT`).
4. The use side of 4.3 (`mov Y, X`) adds Y only where X is not live below the copy (`PARTNER_USE=always` is the
   old rule). This goes against 4.3's reading of 10b14032 as unconditional; the walk that reaches that site may
   only visit X's last uses **[I]**. 00670370, 00bad080, 00af5b40, 005ed750.

Traced-IL colorsim on sp40lay: 31 to 35 of 40 functions exact (1,600 to 1,723 of 1,887 pops in order); sp45 40 to
43 of 45 (872 to 927 of 940); no function lost a pop on either set.

---

## 5. Recipe: predicting the callee-saved assignment of a small function (/O2)

1. List the webs that live across a call. A reassignment like `x = g(x)` starts a new web, because
   `CreateGlobregs` makes one per lifetime.
2. Split the function into blocks at branch targets and conditional jumps. Calls do not end a block. Give each
   block w = 2^(loop depth) (/O1: 1) and P = the number of distinct globregs referenced in it. Count every
   globreg, including values that are not live across a call, loop counters, and immediates used more than once
   (an immediate used once inside a loop also counts in P, in the loop block and the preheader, 3.2).
3. prio = Σ 2·refs_B·P_B·w_B − Σ_{live-through, unreferenced} P_B·w_B.
4. Sort by prio descending. Break ties by defOrd: within a block the earlier def wins; across blocks the later
   block wins.
5. Assign the first free of esi, edi, ebx, ebp, skipping registers taken by an interfering web already coloured.
   Remove ebx or ebp when they are unavailable (2.1). Nonzero preferences (4.1) can override the order.
6. More webs than registers means deferral, splitting and spills (3.5). The recipe no longer predicts then.

Probe results, all as predicted (sources in work/scratch/glass_regcolor_p/; `regs.sh` lists the register each def
of a, b, c, d moves into, in order):

| File | Variation | Threshold seen | Formula |
|---|---|---|---|
| p2.c | n × `g(a)` in an if-arm vs `g(b)×2` after the join | a overtakes b at n = 6 | 8+2n ≥ 19 ⇔ n ≥ 6 |
| p3.c / p5.c | n × `g(a)` in a do-while vs k × `g(b)` after it | n=1: k ≤ 2; n=2: k ≤ 3 | X = P·w = 4 (P=2 with the immediate 0, w=2): a−b = 3X−6k (n=1), 5X−6k (n=2) |
| p6.c | `g(a)` in a nested do-while | a first for k ≤ 4 | X = 8: 3·8 ≥ 6k |
| p3.c at /O1 | the same | the loop does not count | w = 1 |

---

## 6. Scratch temporaries: `RegSimpleAssignBody` 10bda210 / `RegAssign` 10bda7c0 **[C]**

This pass runs after Color and gives every tmpreg a register. There is no later renaming pass: the registers in
the listing are these picks; the scheduler only reorders the instructions afterwards (sched.md). The whole rule
below is replayed by `rasim scratch` (tracer.md), which predicts every integer pick of the validation set (6.5).

### 6.1 The walk (`RegSimpleAssignBody`) **[C code]**

One run per function body and one per EH unwind funclet, each starting with `_RegMap` (10d0fd10, one slot per
register: 0 = free, else the symbol that holds it) cleared and the cursor `_NextIntPos` (10d0f854) pointing at the
first entry of `_IntPhysRegs` (10d0cfd0, dwords 1 2 3 7 8 4 6 0 = eax ecx edx esi edi ebx ebp; ebx and ebp are
cut off when `regAvail` 10d0f9f0 says they are taken). So **the cursor starts at eax in every run and is never
reset inside a run** (the only other write is at EnC tuples, opcode 0x303, under `_EnC` 10d0d31c). **[C]**
At /O2 the conflict sets are built first for the whole run by `RegBuildGlobalConflict` 10bdba20 (6.2); the EH
funclet runs of 0x00c7e9a0 did not go through it (they take the `RegBuildConflict` 10bdb270 branch at 10bda2f0..
10bda339; which of the three flags tested there differs for a funclet was not determined **[I]**).

Then the tuples are walked in IL order:
- a block tuple (kind 0x1a): `RegResetRegMap` 10bdc830 clears `_RegMap` and marks every register in the block's
  live-in set (`BLOCK+0x40`) as held by itself. So nothing a temp holds survives a block boundary, and a
  coloured variable live into the block makes its register busy from the top of the block. **[C]**
- an instruction: `RegAssignSrcs` 10bda4a0, then `RegAssignDsts` 10bda5c0.
  - **Sources first.** A tmpreg operand is replaced by the register `_RegMap` shows for it; if the operand carries
    the last-use flag (operand `+0x15` bit 0x10, set by the conflict builder) the slot is freed. A coloured
    variable's register is freed the same way at its last use (10bda510). **A register freed by a source is
    therefore free for the destination of the same instruction**: `mov t2, [t1+8]` with t1 dying can put t2 in
    t1's register, if the cursor points there or the other candidates are blocked. **[C code; trace: eA pick 2]**
  - **Destinations.** A coloured variable (or a temp Color already placed) being defined marks its register busy
    (10bda650); if a live tmpreg sits there, `RegFixConflict` 10bdc8e0 moves it. A bare physreg operand (eax
    after a call, ecx for a shift count) is *not* entered in `_RegMap`: it is kept clear of temps by the conflict
    sets only. A kill set (operand kind 0xb: the registers a call clobbers) calls `RegFixConflict` for every
    register in it that a non-physreg symbol holds. A tmpreg destination not yet in `_RegMap` is one **pick**:
    a `RegAssign` call. A tmpreg defined twice while still live is one pick. **[C code]**

### 6.2 The conflict sets (`RegBuildGlobalConflict`) **[C code; the sets [C] against memory, 6.5]**

`_BvConflicts[r]` (10d0fba0) is the set of tmpreg ids that must not get register r. It is built before the first
pick, so **it does not depend on any scratch pick**, only on Color's result and the IL. Each block is walked
backwards with P = the physregs live at this point (initially `BLOCK+0x44`, the live-out set) and T = the tmpregs
live at this point:

| event in the backward walk | effect |
|---|---|
| last use of temp t (first time it is met) | T += t; t joins `_BvConflicts[r]` for every r in P (10bdc440); the operand gets the last-use flag |
| def of temp t (not also a source of the instruction) | T -= t |
| last use of a coloured variable in r, or of a temp Color placed in r | `_BvConflicts[r]` \|= T; P += r; last-use flag (10bdc69d, 10bdc1c3) |
| def of a coloured variable in r | P -= r (no conflict is added here) |
| use of a bare physreg r | P += r only |
| def of a bare physreg r | `_BvConflicts[r]` \|= T; P -= r (10bdbe42) |
| kill set (call) containing r | `_BvConflicts[r]` \|= T; P -= r (10bdbffd) |
| a byte-sized temp (type size 1) | joins the sets of esi, edi and ebp, and gets flag `+5` bit 0x80 |

In words: a temp conflicts with r when r is live at the temp's last use, when a value in r has its last use
while the temp is live, or when r is defined bare or clobbered by a call while the temp is live. **A temp that
is live across a call conflicts with eax, ecx and edx**, so it can only be placed by first fit in esi/edi/ebx/ebp
(or spilled); temps that the rotation serves are exactly those that live between two calls. Not covered by the
table: a temp defined after a bare physreg's def and still live after that physreg's last use gets no conflict
with it **[I, from the code; no case seen: the IL has no source spelling that defines a temp between a bare
physreg's def and its last use, and none was found]**.

The same walk sets the temp's **preferred register** (`tmp+0x30`), a register symbol or 0:
- at the temp's def: the instruction is a copy (opcodes 1, 0x11f, 0x1fd, 0x17f, 0x181, 0x125, 0x189) from a
  register operand of a compatible type → that register;
- at each use, overwriting (so the *first* use in program order wins, unless the def rule fired, which runs
  last): a copy of the temp *into* a register → that register (also one `lea` form, 10bdc593 on); otherwise 0. **[C code, no trace case]**

### 6.3 One pick (`RegAssign`) **[C code, C trace]**

1. **Preference.** If `tmp+0x30` is still 0, RegAssign derives it from the defining instruction, whose sources
   have already been turned into registers: a copy from a register (same opcode list, compatible type, not esp)
   → that register; a `lea` (opcode 0x12) whose address is base register only or base + displacement (no symbol,
   and no index unless scale and displacement are 0) → the base register. This is how a preference follows an
   earlier pick: `t2 = t1`, or `lea t2, [t1+8]`, prefers whatever register t1 was given. The preferred
   register is taken when its `_RegMap` slot is free, `regAvail` is set, it is below 6 for a byte temp, and the
   temp is not in its conflict set. **The cursor does not move.** The preferred register may be any register
   (esi, edi: `lea t, [esi+32]` with esi's variable dying takes esi).
2. **Rotation** (only when `_Speed` 10d0d71c, i.e. /O2). Scan from the cursor: eax → ecx → edx → eax, at most
   three entries (the scan wraps when the next entry is 0 or ≥ 4 and stops when it is back at its start). Take the
   first register whose `_RegMap` slot is free and whose conflict set does not hold the temp. `regAvail` is not
   tested here. Then **the cursor is set to the entry after the register taken** (`CmdSetNextPos`; after edx:
   eax), not to the entry after the old cursor. A skipped register is therefore not retried by the next pick.
3. **First fit** (rotation found nothing, or /O1): eax, ecx, edx, esi, edi, [ebx, [ebp]] with the same two tests.
   The cursor does not move.
4. First fit ignoring `_BvConflicts` but requiring `TupFindDstRegInterf` = 0, then `RegSpill` 10bdad70 of the
   register whose next use is farthest (`RegFindPhysRegUse` 10bdacc0). Not seen in the validation set; not
   modelled.

Float temps (type class 5) use the list at 10d0cff0 (GF0..) and the cursors 10d0f850/10d0f84c; they never move
the integer cursor (`CmdGetNextPos`/`CmdSetNextPos` 10c234c0/10c23520 switch on the type's top nibble: 1, 2 and 6
are the integer class). **[C code; trace: e2 picks 3-8, 22-28]**

### 6.4 What this means for a decompiler

A pick is a **rotation pick** when the temp has no usable preference; it gets the cursor's register unless
that one is *forced away*, and the trace (`scratch --why`) names the reason:
- *busy, coloured variable*: Color put a variable, or a call result, in that register and it is live here;
- *busy, temp tN*: an earlier temp of the same block has not had its last use yet (the usual case is the
  second and third argument of a call being computed while the first waits);
- *conflict*: the register is free now but something will be put in it before the temp dies.

Consequences, each seen in the traces **[C]**:
- A pick with a preference taken is cursor-neutral (eA pick 3: removing it changes nothing later).
- One more or one fewer rotation pick shifts every later rotation pick by one register **until a forced pick**:
  a pick with only one candidate lands on it from any cursor and sets the cursor after it, so the rotation is
  back in step. In straight-line code with all three registers free the shift runs to the end of the function
  (the straight-line test of 6.5: 9 of 9 later picks move). In eA, removing pick 1 changes only pick 2. In 0x00c7e9a0,
  inserting a pick before pick 7 changes nothing after it (pick 7 has the single candidate edx).
- So to move the register at one listing offset, look for the nearest earlier pick whose candidate set has more
  than one entry and change the number of rotation picks between the last forced pick and it; `rasim scratch
  SNAP ins:N` / `drop:N` gives the picks that move.
- The picks are in IL order, per block; the listing order differs (sched.md), so use the `off` column.
- In a large switch the cursor carries from case to case, so one case with a pick more or fewer shifts every
  later case up to the next forced pick (and can change which identical tails merge). `c2trace.py scratch
  --phase orig.s` reads the original's picks, prints the phase per case and scans every single `ins:N`/`drop:N`
  for the one that re-aligns the most cases (tracer.md).

`/O1`: `_Speed` is 0, step 2 is skipped, every pick is first fit. Tested with t4.c,
`x1 = s[0]; ... x5 = s[4];`: /O2 gives eax, ecx, edx, eax, ecx; /O1 gives eax five times. **[C]**

### 6.5 Validation **[C]**

`c2trace.py scratch --export` records, per pick, `_RegMap`, `regAvail`, the cursor before and after, the
preference before and after, and the conflict sets (rebuilt from the builder's events of 6.2). `rasim scratch`
replays 6.3 with its own cursor and its own temp → register map:

| function | runs with picks | integer picks predicted (register, kind, cursor) | float picks (not modelled) |
|---|---|---|---|
| tests/data/eh_helpers.cpp eA | 1 | 7 / 7 | 0 |
| tests/data/eh_helpers.cpp eB | 1 | 6 / 6 | 0 |
| Fallout 3 0x00e0a0b0 (work/scratch/f3/rw/e2.cpp) | 1 | 23 / 23 | 13 |
| Fallout 3 0x00c7e9a0 (work/scratch/f3/pk/v_match.cpp) | 5 (4 funclets, body) | 63 / 63 (body 59 / 59) | 16 |

No misses, so there is no miss to explain. The reconstructed conflict sets were also compared with the bits
read from `_BvConflicts[eax/ecx/edx]` in memory at every pick: 21/21 (eA), 104/104 (e2; 4 more out of reach of the
tracer's pointer depth), 225/225 (0x00c7e9a0). What-if answers were checked against real compiles of a
straight-line function (three calls with three loaded arguments each, two stores between): `drop:2` predicted
the 9 later registers of the variant with that load replaced by a constant (9/9), `ins:5` the 8 registers from
the inserted load on in the variant with one more store (8/8). Limits: the four funclet runs have no conflict
sets in the snapshot (one pick each); a what-if assumes the edit leaves Color's result and the other temps'
lifetimes alone, which a real source edit often does not (replacing an argument in eA also changed which
values Color handles).


### 6.6 Registers no pick and no Color pop gave: Riscify (cl 13.10) and the other paths **[C code and trace on 13.10.3077, 13.10.3052; I where marked]**

Not every temp of the final code got its register from a `RegAssign` pick or a `ChoosePhysReg` pop. `c2trace.py
scratch` now names the others (rows `R` and `?`, tracer.md); found from Mount & Blade 0x529c30, 0x43c9c0 and
0x524420 (cl 13.10.3077).

**Riscify (cl 13.10 only).** `dop2_CodegenUpdate` calls `@Riscify@4` (3077: 1078511f, 3052: 107873ee) right after
`RegSimpleAssign`; 14.00 and 15.00 have no such pass (their CodegenUpdate goes from RegSimpleAssignBody to Sizeext /
MdmFlexParams), so this is a 13.10 difference. Riscify walks every block **from its last instruction up**, with the
block's live-out registers (BLOCK+0x44) as the busy set, and for each candidate instruction asks `@GetReg@8` (3077:
10785179, 3052: 10786b9d; its only callers are two sites in Riscify) for a register; a split instruction becomes a load
of the memory operand into a new temp plus the register form: `add eax, [edx+ecx*4]` -> `mov esi, [edx+ecx*4];
add eax, esi` (0x529c30 t437), `or [edx], ecx` -> `mov esi, [edx]; or esi, ecx; mov [edx], esi` (0x43c9c0 t386, t385).
GetReg(busy, byte):
1. pass 0: the entries of `_IntPhysRegs` (eax ecx edx esi edi ebx ebp; ebx / ebp zeroed when not available) after the
   cursor (3077: [108b022c], 3052: [108b0228]), wrapping, up to but not including the cursor's own entry, that are set
   in a per-register table (3077: 108a7638, 3052: 108a7634; every allocatable register in the traces seen), not
   busy, and for a byte value one of eax ecx edx ebx;
2. pass 1: the entries from the first one up to the cursor, without the table test;
3. first fit over the list (stopping at its first empty entry); 0 if nothing is free.
The cursor is set to the entry taken, **by every call**, also when Riscify then leaves the instruction as it was (most
calls: compares, pushes, `add esp`), and it is reset to the last entry (so the next call starts at eax) at the top
of every block (10784dfb). A byte value whose first answer is not byte-addressable gets a second call with the byte
flag (1074982f). `rasim scratch` replays the rule: every call of riscify.c (3077, 3052), 0x529c30 (17 of 17, one of
them finding no register free), 0x43c9c0 (17 of 17) and 0x524420 (34 of
34), cursor right at every call. **[C]**

**Which instructions are split, and which splits survive** (13.10.3077 addresses, 3052 in brackets where read;
traced on tests/data/riscify.c, riscify2.c and M&B 0x43c9c0). **[C code and trace unless marked]**

- Riscify runs only when `_Speed` is set (/O2, /Ot) and `_PogoFlag != 1` (1078511f). `dop2_CodegenUpdate` then runs
  `MdmAvoidMOBStalls` if `_Gcpu > 5` (108a91e0; 6 in every compile seen) and `RiscifyEarlyUndo(_Gcpu == 7 ? 0 : 2)`
  (10774ff9..10775042).
- **GetReg is called for every instruction whose opcode has `_Opcode_dope[op] & 0x400`** (table 10870dc0, tested at
  10784f43 / 10784f4a): xchg push inc dec neg not rcl rcr rol ror sar shl shr adc add and cmp or sbb sub test xor
  (and `_eaddGCref`). **mov, lea and imul never get a call**, so they never move the cursor and are never split. The
  call is made whether or not the instruction has a memory operand: the register forms (`add esp, 4`, `push esi`,
  `cmp eax, ecx`) are the "not split" rows, and they move the cursor too.
- The busy set: the block's live-out registers (BLOCK+0x44); walking up, each instruction's dst registers are
  cleared (not the fixed ones, `_RegAttrib & 2`) and its src registers added.
- **The split** (1078925c..107892a5 [1078db72..1078dbbb]): if GetReg gave a register R, the dst operand list and
  then the src list (107852b7) are scanned for the first memory operand, kind 2 (a memory variable: stack slot,
  local, global) or kind 6 (`[reg+..]`). It is split by `CopyOperand(tuple, leaf, R, dst?)` (10789304 [1078dc1a]),
  which also sets `_RegUsed[R]`; a memory dst becomes load, op, store with the same R. It is refused when its type
  class is 0x4000 (`type & 0xf000`), when its leaf has `+0x14 & 0x20` (meaning not identified **[I]**), or for a byte
  operand (`type & 0xfff == 1`) when R is esi, edi or ebp and a second, byte-only GetReg finds nothing (10749824).
  If GetReg finds no register (0, 107852a7) the instruction stays. Nothing else decides: not test against cmp, not the
  immediate's size, not the block's pressure (except through GetReg finding nothing).
- **Undo 1, `RiscifyEarlyUndo(size)`**: puts back the splits (`+9 & 4`) whose operation has `type & 0xfff == size`:
  with argument 2 (every /G6 compile) only 16-bit operations; under /G7 (argument 0) every split.
  `MdmAvoidMOBStalls` undoes nothing (the 0x43c9c0 IL is the same before and after it) **[C trace; I for its
  mechanism]**.
- **Undo 2, `Riscify_undo`** (107b29e8 / 107b29ff [107896d0]) in `dop2_PreEncode`, after `Schedule` and before
  `MdmSuperHack`, when `_Speed && _Gcpu != 7`: `RiscUndoOne` (107b7d09 [1078dd58]) on every split tuple puts the
  memory operand back when `mov R, [m]; op R, x; mov [m], R` are still adjacent with the same R (read-modify-write),
  or when `mov R, [m]` is right before the op, R is not a dst of it and appears once in its srcs (a load);
  `test R, R` (R twice) becomes `cmp [m], 0`, at PreEncode only for an absolute address (kind 6 without base or
  index).
- So **a split survives only when the scheduler moved something between the load and its use (or between the op
  and the store)**, or when a later pass renamed R in the use (0x43c9c0 R14: `test ecx, 0x100` became `test ch, 1`,
  so `RegnumFindInLeafList(ecx)` fails). tests/data/riscify2.c: `rmw0` (`p[i] |= b` alone) is split into esi and
  put back (final `or [eax+ecx*4], edx`, no push esi: undoing a split whose R is above edx makes `_RegUsed` and the
  callee saves be recomputed); `rmw`, with calls before it, keeps `mov edx, [..]; or edx, eax; pop edi; mov [..],
  edx`. This replaces an earlier [I] reading ("undone when the register is a callee-saved one the function does not
  otherwise save"): the dropped save is a consequence of the undo, not its cause.

`c2trace.py scratch` prints the reason under every R row (`not split: no memory operand`, `not split: GetReg
found no free register`, `split, undone by RiscifyEarlyUndo`, `split, undone after Schedule`, `split, kept: <ops>
scheduled between the load and its use or store`, `split, kept: the use no longer names R`), read from the IL at
Riscify's entry, after it and at Encode; `rasim scratch want:` repeats it for the call and the calls before it.

What it means: a Riscify temp's register is decided by the GetReg calls before it **in the walk**, i.e. by the
candidate instructions (any of the opcodes above, with or without a memory operand) after it in the same block.
0x43c9c0 t385/t386 (the split of `or [out], ecx`, call R15) get esi because call R14 (`test [orig], 0x100`, split
into t387 in ecx) comes first in the walk; without it (`rasim scratch SNAP rdrop:14`) they get eax, the original's
register. The original splits that test too (its `mov ecx, [esp+0x10]; test ch, 1`), so `rdrop:14` is not the
original's history: for R15 to get eax the original must have had no candidate instruction between the OR and the
block's end at Riscify time, or the OR already in register form (`mov eax, [edx]; or eax, ecx` from the IL, nothing
for Riscify to split), which gives its tail without the `mov eax, esi` **[I]**. Ten spellings were traced (a named
`v` for `out->v[0]` before or after the OR, nested ifs, the OR in both arms of the queue test, a pointer alias,
other operand orders): none gives the original's tail; the closest, the OR repeated in both arms, gives the
non-empty arm its own block and the eax split but does not merge the arms back (10/14 against 9/13 now).
0x529c30 t437 gets esi from cursor eax; one more call before it in the walk (`rins:3`) gives edi, the original's.
These are the what-ifs `rasim scratch` answers (`want:t437=edi`); `rdrop:K` means instruction K is gone, in
another block, or one of mov / lea / imul, not merely without a memory operand. The answer itself is forceable:
`riscify FUNC K REG|none` (docs/c2/c2force.md "Riscify": GetReg's register for call K, or no split; refused
reserved / busy / byte / reset).

**Other temps with no record** (the `?` rows), read from the IL at `RewriteAsReal`'s entry (end of Color) and, on
13.10, at Riscify's entry:
- registered before RewriteAsReal without a ChoosePhysReg pop: call results (eax), `this` copies into ecx, a temp
  chain that ends in a copy to a fixed register (`mov eax=t144 <- t82` gives t82, t151, t147 eax); on 13.10 that
  happens between `InitialSplitPoints`' entry and the first `Spillcosts` **[C for the window, I for the mechanism]**;
- registered between RewriteAsReal and Riscify, with no RegAssign call: the destination of a two-address
  instruction whose source dies there (`and edi=t89 <- edi=_k, 15`) **[C for the window, I for the mechanism]**;
- a RegAssign pick under another IL name: the pick's tmpreg is shared by several IL temps (0x524420 pick 25 is `mov
  t728 <- eax=t815` and the final code's t814 is the same tmpreg), so the pick is listed with `[temp t814 in the final
  code]`. **[C]**

## 7. Which values reach Color: the candidate rule (`GrgIdentifyCandidates`, `EnumerateSymbols`) **[C]**

Every value that needs a register goes down one of two paths. **Globregs** are coloured by priority (sections 3
and 4) and never touch the scratch cursor. **Tmpregs** are given registers afterwards by regasg's rotation
(section 6). Which path a value takes is decided by symbol kind, not by how it is used:

1. `GrgIdentifyCandidates` 10b562e0 (run in `dop2_PreLowerGlobalOpts`, before Lower; il_pipeline.md §5.3) walks
   every instruction's src and dst operands. A memory-variable leaf (tuple kind 2, OPLOCAL/OPGLOBAL) is turned
   in place into a candidate register leaf (kind 1, OPREG 0x279, register = the dummy SYM 10d0d7e8) when all of
   these hold (10b5634c..10b563cd):
   - the leaf is not volatile (leaf+0x14 & 0x40 clear);
   - the symbol's equivalence base has an SSR (`[[sym+8]] != 0`: a user variable or parameter), **or** it is a
     kind-3 temporary with no single defining tuple (`sym+0x14 == 0`);
   - its type is enregisterable (byte table 10ceb338 indexed by `TyGetIndex`) and not x87 (`type & 0xf000 !=
     0x5000`; x87 values go to FPColor);
   - its kind is not 0xa (function);
   - `_Wvm_flag` (10d0ddac) == 0, `_Globopt_flag` (10d0d708) != 0 and `_FWvmSafe` (10d07a24) == 0: native code
     (not the managed/MSIL back end), global optimisation on (/Og, so /O1, /O2, /Ox; il_pipeline.md), not
     verifiable managed code. **[C: `CgCanForceDoubleAlign` 10b06130 tests the same three addresses in this
     order (`cmp [10d0ddac],0; jne` / `cmp [10d0d708],0; je` / `cmp [10d07a24],0; jne`) and its decompile, which
     has the PDB names, reads `_Wvm_flag != 0 || _Globopt_flag == 0 || _FWvmSafe != 0`]**
   A call's target operand is skipped (kind 0xf with the leaf at src[0]), as is opcode 0x2d9 with +0x30 & 2.
2. `EnumerateSymbols` 10b568f0 then gives each base symbol a candidate bit (10b56956 switch on the kind byte):
   - kind 3 (temporary): **only if `+0x14 == 0`** (no single def); otherwise it is counted as excluded;
   - kinds 4 and 5 (local, parameter): always; address-taken ones (`+5 & 2`) also go into the aliased set
     (`_GrgBvAliasedCands`, which GrgAvoidLousyLoadsInLoops uses);
   - kinds 7 and 8: always, in the aliased set;
   - kind 0xa: functions whose SSR is dllimport (attr 0x400) without a body (0x4000), each member of size 4.
     These are the `__imp_` pointers that appear as globregs, e.g. `_imp__FUN_00d9b080@4` (`k10` in `regs`);
   - anything else, or a type the table rejects: not a candidate.

**Which temporaries have no single def.** Temporaries made by the optimiser to hold a value across instructions
are temp *variables* (`TupMakeTmpVar`, OPLOCAL, printed `tv<key>`): common-subexpression temps, loop-invariant
hoists (Fallout 3 0x00a89680: `lea t243 = center+100` in the preheader), and `a[i]` reused in the demo `sum`
(`t132`: SyDef 0 at Color, traced). They become globregs. Temporaries made when expressions are lowered
(`TupMakeTmpReg`, one def recorded in `+0x14`) are tmpregs and always go to the scratch rotation.

**Consequences for matching:**
- A value loaded and used once (`push this->name`, `f(p->x)`) is a tmpreg. It takes the next scratch register
  in the eax/ecx/edx rotation and moves the cursor.
- The same value read through a named local or a reused local is a globreg. Color gives it the cheapest free
  register (usually eax, if nothing interferes), and the cursor does not move. Seen in Fallout 3 0x008e7d40:
  `char* nm = name; FUN_005c8b00(nm, ...)` turned `mov ecx,[esi+0x2a0]; push ecx` into `push eax`.
- The extra symbol is not free. It adds a web to Color, which can change other variables' live ranges and
  priorities. In 0x008e7d40 it merged `this`'s two lifetimes (priority 64 and 40) into one (83), which then took
  edi instead of esi. That is a callee-saved swap across the whole function.
- How the extra symbol caused that, traced step by step (0x008e7d40, `regs --why this,scene` per Spillcosts pass):
  live-range splitting is driven by **colouring order**. When a globreg is coloured, `InsertSplitPoints` 10b13460
  (via `ColMakeSplitPoint` 10b146c4) splits the ranges of uncoloured neighbours, and `InsertAdditionalSplits` /
  `ColProcessSplitGlobregs` / a new Spillcosts pass turn the pieces into new globregs. A variable coloured
  *before* its neighbours keeps one range; one coloured after them is split. In the baseline, `this` was 79 in pass
  2, tied with `scene` (79), and `scene` wins the tie on defOrd (140 > 7, §3.4). So `this` was split later into an
  esi piece (40) and an edi piece (64), as in the original. The named local at site 1 raised the pressure of block
  12 from 5 to 6. `this` has two references there (cost 4), so it gained exactly +4 = 83 and was coloured before
  `scene`, whole, in edi. Rule: **a new globreg raises the priority of every variable referenced in its blocks by
  (that variable's cost in the block) × w**, which can reorder near-ties far away.
- An optimiser temp appears only when the optimiser can reuse a value. Two reads of `this->name` with a call
  between them are not CSE'd, because the call may write `name`.

---

## 8. Mapping to the empirical levers

M&B docs/codegen.md was measured on **cl 13.10 (VC7.1)**, not on this c2: docs/codegen.md line 152 and M&B 1.1.
Agreement there is evidence that the algorithm family is the same, and a disagreement may come from the version.

### Explained

| Lever | Explanation |
|---|---|
| M&B 7, "Callee-saved register order", rule 1 (order esi, edi, ebx, ebp; reference-count priority; ties to first defined) | `_IntRegOrder` minus the call kills (2.1, 3.3); prio = 2·refs·P in one block (3.2); defOrd tie-break (3.4). "Ties to first defined" holds **within a block** only. |
| rule 2 (what counts: `x += y` is 2; `x = q(x)` is a new web; naming a call result adds its copy) | each def and use costs 2 (3.2); one GLOBREG per lifetime (`CreateGlobregs`); the `mov v, eax` after a call is a def reference, and a bare call result is a tmpreg, which is not a globreg **[C trace: tests/data/rules/RA_callres.cpp `g(a) - g(b)` has 0 globregs, `int r = g(a); r - g(b)` has 1 (r); the code is the same, the tmpreg kept across the call takes esi by first fit (6.2); all four builds]** |
| rule 3 (a use under an `if` is worth about 1/2 or 1/3, boundaries a little above the exact fractions) | the P_B factor and the live-through penalty (3.2). Thresholds are exact for this c2 (section 5); the fractions approximate P_arm / P_main |
| rule 4 (in a switch, each case's values take the free registers in priority order) | webs dead in a case don't occupy its registers; each case's webs are coloured by prio among what is left |
| rule 5 (the 70 KB interpreter depends on function-wide state, and removing cases changes it non-monotonically) | prio is a sum over **all** blocks: long-lived webs pay −P_B·w_B in every case they pass through unused, P_B depends on every other web in B, and with more than 4 call-crossing webs, deferral and splitting start (3.5) |
| M&B 6.1 ("whole-function, keyed by internal ids") | whole-function: yes. "Ids": the key is prio, then defOrd (an instruction ordinal); the globreg id breaks only full ties |
| M&B 6.4 / 6.5 (scratch rotation; a chain from the first temporary; one extra temporary rotates later code) | `_NextIntPos` round robin over eax, ecx, edx, one cursor per function in IL order (section 6) |
| M&B 6.3, 6.5 "Callee visibility", vs2005 "Callers see a same-TU callee's register use" | call kill sets subtract from avail (3.3.2); a same-TU callee's kill set is the registers it writes (ltcg.md 3), so eax, ecx or edx can stay available across the call, without /GL and whether the callee is defined before or after the caller **[C ltcg.md 3; M tests/data/rules/RA_callee.cpp]** |
| M&B 7 "naming a global's re-read raises its priority" | the named local is a globreg with more references, while a re-read is a fresh load into a tmpreg |
| vs2005 "Declaration order of locals moved registers" (`strqlen`) | declaration order itself is not an input. Moving a declaration with an initializer moves the def, which changes defOrd and the block it is in **[C trace, M: tests/data/rules/RA_declorder.cpp, two tied call results: `int x, y;` and `int y, x;` give the same pops and registers; `int y = g(..); int x = g(..);` swaps them (d_ix: x defOrd 18, y 13; d_iy: y 17, x 13); all four builds]** |

### Contradicted or refined

- **M&B rule 3, "Loop bodies don't count more"**: false for cl 14 at /O2. A reference in a loop body is weighted
  w = 2 per nest level (`1 << BLOCK+0x17e`, 10b106d9; p3, p5, p6). It is true at /O1, where `_Speed` = 0 and
  w = 1, and possibly for cl 13.10. vs2005-cpp's cl.exe is built /O1, so there it holds.
- **"Ties go to the web defined first"** is wrong across blocks. A def in a later block (in block-list order) wins
  (t5.c).
- **M&B 6.2 "commutative and SIB order keyed by ids"** is not part of this allocator. Nothing here orders operands.
  Where 6.2 says the cause is a temporary's id, the register side of that may come from defOrd or the tmpreg cursor
  **[I]**.

### Not explained here

- vs2005 "Declaration order sets the order of zero-initialised registers" (`tail = 0; head = 0` → xor ebp, ebx,
  edi). The values involve zero constants, which may be immediate-candidate globregs with their own costs and
  folding (`FoldTooCheapDefs` 10b0da80). Not probed.
- M&B 15, reload order after a loop (`Terrain::tessellate`): reloads are spill and split code (`Spill`,
  `InsertSplitPoints`), which this spec does not cover.

---

## 9. Open questions

1. The exact split-point rule (`InitialSplitPoints` 10b0ded0, `InsertSplitPoints` 10b13460, `CmdReduceSplits`
   10c24aa0) and when `NeedNewLives` (10d0d690) forces a recompute. Only these decide functions with more than
   about 4 call-crossing webs. 3.6.5 has the structure and 3.6.4 the `NeedNewLives` rule; what is still
   open is the exact set InsertSplitPoints cuts under register pressure and how the pieces come out
   (`BlockSplitsOne`), which is why `rasim check --predict` replays the pieces.
2. Which operand set `SbvMinus` subtracts at each def (10b11093). It is presumed to be the physical registers live
   at that point.
3. `Globregs` candidate selection: which variables become globregs, and which stay in memory or as tmpregs
   (`GrgIdentifyCandidates`, `GrgSpillCheapSyms` 10b5c160, `Enterloads`).
4. `SubsumeGlobregs`'s exact conditions, and how coalescing changes refs and P.
5. FPColor (x87). The byte-register path (fl5 & 0x80, `CmdProcessBytePressure` 10c24fe0) is described in 3.6.4;
   its trigger count (how many byte values are live against how many byte registers) is read only in outline.
6. Whether cl 13.10 (M&B) has the same formula without loop weighting. This c2 cannot test that.
