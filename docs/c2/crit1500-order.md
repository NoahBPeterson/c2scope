# Instruction order in cl 15.00: which dependences exist and which may be broken

Read on 2026-12-17 in the 15.00.30729.1 `c2.dll` (the compiler Spore was built with), with our 14.00 C as the guide:
`DagBuildGraph` 5106e000, `SchmdDepIsBreakable` 51237090, `SchmdBreakDep` 512379d0, and the helpers they cannot be
understood without. Probes are single compiles with the traced 15.00 compiler on this Mac.

**Answer in short.** The three functions have the same logic in 15.00 as in 14.00. Every difference in the listings
is compiler noise or a moved number. The dependence rules of docs/c2/sched.md (rules 3, 4 and 8) therefore hold for
Spore, and this file adds what sched.md left open: exactly when a dependence is breakable, what the break rewrites,
and what the final order says about the source. One thing near these functions did change: `SchSelectInstrs` calls
the new `SchmdShouldDelayCmp` (511da2d6), already described in port-1500.md 6.3.

Marks: **read** = read in the 15.00 code. **probed** = also seen in a 15.00 compile or trace (section 7 names it).

## 1. What moved between the versions (settle this before comparing listings)

| What | 14.00 | 15.00 | Evidence |
|---|---|---|---|
| Pseudo-opcodes (0x1bc and up) | n | n + 0x4b | OPPROBE 0x2f1 → 0x33c, OPSIDEEFFECT 0x2d9 → 0x324, OPUSERLABEL 0x300 → 0x34b, OPHARDINTRIN 0x298 → 0x2e3, OPSPADJUST 0x2bd → 0x308, OPBASED 0x27c → 0x2c7, OPINDEXED 0x27d → 0x2c8, OPSCALED 0x27f → 0x2ca, OPPAREN 0x294 → 0x2df (names from both `TupOpcodeName` tables) |
| Machine opcodes used here | same numbers | same numbers | int 7, lea 0x12, dec 0x1e, inc 0x21, mul 0x22, add 0x2d, or 0x30, sub 0x32, xor 0x34, fxch 0x5f, fwait 0x8e, cli 0x9c, pushf 0xad, sti 0xb2, emms 0xe5 |
| FUNC flags word | +0xac | +0xb0 | 5106e38e |
| Module flags word | +0x44c | +0xd20 | 5106e3a0 |
| TUPLE, leaf, DAGNODE, DAGEDGE fields | | unchanged | every offset in the three functions is the same on both sides |
| Scheduler cost table size | 0x273 rows | 0x2be rows | 511da18e |
| Calling convention of `DagChkSymDefs` | node in ebx, 2 stack words | 3 stack words | 5106f1b9 `ret 0xc` |

## 2. The three functions, region by region

| Function | 14.00 → 15.00 | Verdict | What the "-" / "+" regions are |
|---|---|---|---|
| DagBuildGraph | 10b1be00 → 5106e000 | same logic | Frame pointer instead of esp frame; the volatile flag kept in a stack word ([ebp-4]) instead of ebx; `add 1` → `inc`; opcode numbers and the two flag offsets of section 1; the volatile-chain edge made by a call to `DagMakeDep` (5106e469) where 14.00 had it inline. All five jump tables decode to the same cases (5106e55c, 5106e56c, 5106e578, 5106e5a8). |
| SchmdDepIsBreakable | 10c5f930 → 51237090 | same logic | Frame pointer; the displacement kept in [ebp-8] instead of ebx; opcode numbers. Both switch tables decode the same (51237738 / 51237754 for the true case, 51237778 / 51237790 for the anti case). |
| SchmdBreakDep | 10c601e0 → 512379d0 | same logic | 14.00 has `TupUnlinkSrc` inline twice (10c60431..10c604b7, 10c604d9..10c60566), 15.00 calls it (51237c2b, 51237c4f): that is the whole size difference. One tail merged differently in cases 7 / 8 (51237d20). The 22-entry jump table decodes the same (51237f80). |

Helpers read for the same question, all the same logic: DagMakeTrueDeps 5106e5e0, DagMakeAntiOutputDeps 5106e6c0,
DagMakeControlPoint 5106ea20, DagChkSymDefs 5106f020 (the stall code is now a call to `SchmdAdjustRegTrueDepStall`,
5106f082), DagChkSymRefs 5106ef60, DagChkMemrefDefs 5106f470 and DagChkMemrefRefs 5106f350 (15.00 calls
`TupHasVolatileSrc` / `TupHasVolatileDst`, 14.00 has their bodies inline: the 190 and 200 byte shrink), DagCreateNode
5106e850, DagMakeDep 5106e940, SchmdFindAGI 512377c0, SchmdPseudoCCDef 51238040, SchmdNeedToCheckTrueDep 51236fc0,
SchComputeStaticPriority 511d9e60, Schedule 511d9d20, SchBlockTail 511da570. SchSchedGraph 511da040 gained a line
number check (`LinVirtualToPhysicalLine`, 511da168) that touches debug lines only.

## 3. Which dependences exist (DagBuildGraph and its helpers)

The graph is built per region, instructions in IL order. An edge A → B means B may not be issued before A.

| # | Rule | 15.00 address | Status |
|---|---|---|---|
| D1 | A register read gets a **true** edge (bit 1) from the newest earlier write of that register, with the writer's latency. The search stops at a write that covers the register whole. | 5106e617, 5106f055 | probed (every trace) |
| D2 | A register write gets an **output** edge (4) from earlier writes and an **anti** edge (2) from every earlier read since the last barrier. | 5106e713, 5106e71e | probed |
| D3 | Flags are a register, with two exceptions. A flags write that a later instruction of the region overwrites before anything reads it gets no output edge (`SchmdPseudoCCDef`; the walk ends at a branch). A flags write that is read gets an output edge from **every** earlier flags writer, not only the newest. | 5106e706, 51238040, 5106f0ec | probed (`adds`: no edge between `add eax,3` and `add ecx,5`; `adc`: edges 1>4, 2>4) |
| D4 | `xor r,r`, `or r,-1` and `fxch` read nothing: no true edges. Their writes still get output and anti edges. | 51236fc0, 5106e13b | probed (`leause2`: only anti / output edges into `xor eax,eax`) |
| D5 | A local, parameter or temporary whose address is not taken is its own name: store → later load is 0x20 with latency 1, load → later store 0x40, store → later store 0x80, and only against the same stack location. | 5106e651, 5106e75b, 5106e769, 5106f126 | probed (`/O1`: `dec _n` → `cmp _n,0` is `out+st>ld/1`) |
| D6 | Every other memory operand (a dereference, a global, an address-taken local, a points-at set) goes on the memory lists: store → later load 0x20 (latency 0), load → later store 0x40, store → later store 0x80, each only when the alias test says the two may overlap. Two loads never get an edge. | 5106e661, 5106e776, 5106e786, 5106f54d, 5106f400 | probed (`st2`, `ldst`, `stld`, `glob`) |
| D7 | The alias test, as seen: two pointers → may overlap; one base register at different offsets → not; a pointer and a global → may; two different globals → not. | ItfPartialInterf, called at 5106f54d, 5106f3da | probed (`st2`, `same`, `fld2`, `glob`) |
| D8 | For a load of a named variable the search stops at the store that covers it whole. For a dereference it never stops. A dereference of points-at class 2 gets no edge to earlier stores. | 5106f4c0, 5106f491 | read; the stop probed (`glob`: G1's load has edges from the pointer store and G1's store, none older) |
| D9 | Barriers. A call, `int`, `fwait`, `pushf`, `emms`, `OPSPADJUST` take their operand edges first and then become a barrier. `OPHARDINTRIN`, `cli`, `sti` become a barrier with no operand edges. Branches, returns, switches, labels, EH instructions (not `OPPROBE`, not `OPSIDEEFFECT`), pragmas (an `OPUSERLABEL` only if it is an annotation) and tuple lists become a barrier before their operands are looked at. | 5106e166..5106e196, 5106e10d..5106e128, 5106e0c6..5106e105 | probed for call, `int`, OPHARDINTRIN, `jmp`, `_jcc`, `_eret`; the rest read |
| D10 | Making a barrier: every instruction since the last barrier that has no successor yet gets a control edge (0x80000) to it, then all lists are emptied. An instruction with no predecessor gets a control edge from the last barrier. So nothing crosses a barrier, and no register or memory edge reaches across one. | 5106ea20, 5106e3d0..5106e420 | probed (`calls`, `bar`, `brk`) |
| D11 | A store to the C++ EH record (`_GEH_rec`) in a function with FUNC flags 0x140000, unless Module flag 0x8000 is set, is a barrier. Otherwise, in an SEH function, a store to `_SEH_rec` is. | 5106e376..5106e3cb | read (sched.md rule 3 has the 15.00 measurement `RX_ehsched`; not rerun) |
| D12 | Volatile operands chain: each instruction with a volatile register, variable or dereference operand gets an edge (0x2000) from the previous such instruction. A volatile points-at set operand alone does not put its instruction in the chain. | 5106e422..5106e471; the skip is table entry 12 at 5106e578 → 5106e224 | chain probed (`vol`); the points-at exception read |
| D13 | Region: at most 81 tuples, cut at a branch (included), switch, label, exit or `OPEPILOGSTART`. | 511da591 | read (same as 14.00) |

## 4. Which dependences may be broken (SchmdDepIsBreakable, SchmdFindAGI)

Only an edge between a **step** (`add`, `sub`, `inc`, `dec`, `lea`, `mul` writing a register) and a **user** (an
instruction with a memory operand whose base or index is that register) can be broken. Every other edge is fixed.
Memory edges (0x20, 0x40, 0x80), volatile edges and control edges are never broken.

Common conditions (`SchmdFindAGI` 512377c0, read):

| Condition | Address |
|---|---|
| Neither instruction is a barrier | 512370b8, 512370c1 |
| The step's first register destination that is not the flags is the register; it has no memory destination before it | 512377e0..512377fa |
| Only the user's first memory operand counts (sources first, then destinations), and the register must be its base or index, as the same register symbol | 51237815..5123785a |
| The user reads no flags (`adc`, `sbb`, `setcc`, `cmov` are out) | 5123785c..51237872 |
| The user's first source is not that register; its second source is not that register unless it is the address leaf itself | 5123787a..512378ab |

Step **before** the user in the IL (a true edge, bit 1; the user is issued first with a rewritten address):

| Step | Kind | Extra condition | New address of the user | Address | Status |
|---|---|---|---|---|---|
| `add r, imm` | 1 | | disp + imm (× scale if r is the index) | 512370f4, 51237a39 | probed (`preinc`: `xor eax,[edx+4]; add edx,4`) |
| `add r, r2` | 2 | `/O2` only; the user's address is `[r]` or `[r*1]` shaped (OPBASED, or OPSCALED with scale 1) | r2 added as index (or as base) | 5123712f, 51237a89 | probed (`addrr`: `xor eax,[edx+esi]; add edx,esi`) |
| `sub r, imm` | 3 | r is not register 5 (esp) | disp − imm | 51237182, 51237ac7 | probed (`predec`: `add eax,[edx-4]; sub edx,4`) |
| `inc r` | 0xb | | disp + 1 | 512371d7, 51237b15 | probed (`preincb`) |
| `dec r` | 0xc | r is not esp | disp − 1 | 51237204, 51237b43 | probed (`predecb`) |
| `lea r, [ea]` | 5, 7, 9 | `/O2` only; the user's address has no symbol. 5: user is `[r]` or `[r*1]`, takes the lea's whole address. 7: r is the user's base and the lea is `[b+d]` or `[i*1+d]`. 9: r is the user's index and the two scales together fit. | the lea's address substituted | 512372dd, 51237324, 51237c04, 51237cce, 51237d28 | kind 5 probed (`leause2`: `mov edx,[ecx+eax*8+4]; lea eax,[ecx+eax*8+4]`); 7 and 9 read |
| `mul r, imm` | 4 | imm (× the present scale) is 1, 2, 4 or 8 | r becomes a scaled index | 51237247, 51237b80 | read; never seen, and the rewrite then looks for an address operand a `mul` does not have |

Then for all of them (5123741e..51237504):

| Condition | Address | Status |
|---|---|---|
| `/O1` (`Speed` 51253d10 is 0): no break when the user's address has no symbol and no displacement and the break would give it one | 512373dd..51237405 | probed (`predec /O1`: `sub ecx,4; add eax,[ecx]`) |
| The edge carries anti or output bits too (the user also writes a register the step reads or writes, or **the user's flags are read later**, D3): not breakable. Exception: a `lea` that does not read its own result is split into a true edge (kinds 6, 8, 10) and a fixed edge, which still holds the user. | 5123741e..51237485 | flags case probed (`flagslive`, `cmplive`: `add eax,4; cmp [eax],ecx; jne`); the lea split traced: the lea has one successor more when its priority is computed (tests/data/realize2.cpp `lw__base`) |
| When breakable, the user inherits the step's own true and control predecessors | 512374a0..51237504 | read |

Step **after** the user in the IL (an anti edge, bit 2, no true bit; the step is issued first and the user's
address is corrected):

| Step | Kind | Extra condition | New address of the user | Address | Status |
|---|---|---|---|---|---|
| `add r, imm` | 0x10 | r is not esp | disp − imm | 5123753d, 51237dac | probed (`antist`: `add ecx,12; mov [ecx-8],eax`; `dot`) |
| `sub r, imm` | 0x11 | | disp + imm | 51237592, 51237ddc | probed (`antistsub`: `sub ecx,12; mov [ecx+16],eax`) |
| `lea r, [r+d]` / `[r*1+d]` | 0x13 / 0x14 | the lea has no symbol | disp − d | 512375ca, 51237e1e, 51237e3d | read |
| `inc r` | 0x15 | r is not esp | disp − 1 | 5123766f, 51237e68 | read |
| `dec r` | 0x16 | | disp + 1 | 512376ab, 51237e94 | probed (`antistdec`: `dec ecx; mov [ecx+2],al`) |
| (`add r, r2`) | 0x12 | no code sets it | | 51237e0c | read: dead case |

Then (512376cd..5123771c): not when r is esp and the new displacement would be negative; under `/O1` not when the
user has no symbol and no displacement and would get one (probed: `antist0 /O1` keeps `mov [ecx],eax; add ecx,12`,
`antist /O1` breaks); not when the edge also has the output bit.

## 5. When a breakable edge is really broken (SchComputeStaticPriority, SchSelectInstrs, SchmdBreakDep)

| # | Rule | Address | Status |
|---|---|---|---|
| B1 | Heights and priorities are computed with all edges, before any edge is marked. Marking happens after, for every edge (511d9ef5). So a breakable edge still gives its source the greater height. | 511d9e98..511d9ef5 | read; the traced heights agree |
| B2 | An instruction is ready when all its remaining predecessors are breakable ones. One whose predecessors are all breakable gets a control edge from the nearest earlier barrier. | 511d9f04..511d9f10, 511da3da..511da404 | read |
| B3 | The break is carried out only when the instruction is picked while a breakable predecessor has not been issued (`SchmdBreakDep` called at 511da39d). If the predecessor went first anyway, nothing is rewritten. | 511da381..511da3ad | probed |
| B4 | So a **step-before-user** edge breaks when the user has the higher priority: in practice a load or an operation with a memory source (the memory bonus, 32 height levels). A **store** after a step stays after it. | | probed (`store5`, `storeval`, `storeself /O2`: `add ecx,4; mov [ecx],edx`) |
| B5 | A **user-before-step** edge breaks when the user is held up by something else (its value is not computed yet, or it runs on the x87 unit) while the step is ready. A user that is ready goes first: it is always higher than the step (B1). | | probed (`antist`: the store waits for `idiv`; `dot`: `fld [eax+4]; fmul [ecx+4]; add eax,8; fld [eax-8]`; `antiadd`: a ready load stays in front) |
| B6 | After a break the edge is deleted; a step left with no successor gets a control edge to the next barrier. | 51237ecc..51237f61 | read |

## 6. The rules turned round: what an order in the final code proves

Within one region (between two labels or branches, at most 81 instructions):

| When the machine code shows | The source was | Not | Status |
|---|---|---|---|
| Two stores through different pointers, or a pointer store and a store to a global, in some order | written in that order | the other order: the 0x80 edge is never broken | probed (`st2` / `st2r`) |
| A load through one pointer after a store through another (or a global after a pointer store) | read after the store in the source | a read before it: the scheduler raises loads, it cannot have sunk this one | probed (`ldst`, `stld`) |
| Two stores to different fields of one object, with equal operands, in some order | written in that order (a tie goes to the earlier statement) | | probed (`fld2` / `fld2r`). Unequal operands decide by priority first: then the order proves nothing |
| A store to a field **above** later loads of other fields of the same object | followed in the source by something that holds it: a barrier that emits no code (`_ReadWriteBarrier()`), a volatile access, or the loads go through another pointer value | plain `s->c = 5; return s->a + s->b;`, which gives loads first, store last | probed (`same` against `bar`) |
| Loads of a call's arguments above the copy of the previous call's result, a store just in front of the call | nothing: this is the normal sinking, source order unknown from it | | probed (`calls`) |
| In a loop: `op r,[p+K]` (a load, or an operation reading memory) then `add p,K` (`inc`, `sub`, `dec` alike) | `++p;` (or `p += n`) **before** the use, the use written `*p` | `x = p[1]; p++`: the loop optimizer then moves the bias out of the loop, giving `add p,K` once in front and `op r,[p]; add p,K` inside | probed both ways (`preinc` / `preinc_lit`, `predec` / `predec_lit`, `/O2` and `/O1`) |
| `add p,K; mov [p+d-K],v` (a store at the old offset right after the step), straight-line code | either `p[d] = v; p += K` or `p += K; p[d-K] = v`: the same bytes | | probed (`antist` / `antist_lit`, `/O2` and `/O1`) |
| `add p,K; cmp [p],x; jcc` or `sub p,K; add s,[p]; jcc`: the step in front of a user whose flags are branched on | the step before the use, as it stands | a hint of another spelling: this edge is not breakable, so the neighbour `mov r,[p+K]; add p,K` in the same function is no contradiction | probed (`flagslive`, `cmplive`) |
| `add p,K; mov [p],v`: a step in front of a store with no displacement | the step before the store | | probed (`store5`) |
| `mov r,[b+i*s+d]; lea q,[b+i*s+d]` with the same address twice (`/O2`) | the address taken first and read through: `q = &b[..]; v = *q;`, q used again later | | probed (`leause2`); under `/O1` the lea comes first |
| Under `/O1`: `sub p,4; add eax,[p]` | the same source as the `/O2` form `add eax,[p-4]; sub p,4`: `/O1` will not add a displacement byte | a different statement order | probed (`predec /O1`) |
| Instructions in the order of the volatile accesses | written in that order | | probed (`vol`) |
| Two flag-writing instructions swapped against the source (`add eax,3` / `add ecx,5`) | nothing: dead flag writes carry no edge | | probed (`adds`) |

The general statement: the final order of a region is a legal order of the fixed edges of section 3, so **any two
instructions joined by a memory, volatile, control, output or unbroken register edge stand in source (IL) order**.
Everything else is priority (sched.md rules 5 to 7), with ties in IL order. A step and its user are the only pair
that can stand against the IL, and then the user's displacement shows it.

## 7. Probes

Sources in work/passwalk/c1500/order/p/, each compiled once per flag set with
`uv run python work/passwalk/c1500/order/pr.py SRC FUNC /O2` (the traced 15.00 compiler; it prints the region's
instructions, the traced edges with their kinds, the issue order, the edges whose sink went first, and the listing).

| File | Functions | Shows |
|---|---|---|
| a1.c | predec, preinc, preincb, predecb, postinc, postinc2 | true breaks for sub / add / inc / dec; no break needed for post-increment |
| b1.c | dot, sum1, sum1d, addrr, leause, leause2 | anti break with the x87 unit; `add r,r2`; lea kind 5; the `/O1` refusals |
| c1.c | st2, st2r, fld2, fld2r, ldst, stld, same, glob, vol, calls, adds | the memory edge kinds, ties, the volatile chain, the call barrier, dead flags |
| d1.c | dotb, antiinc, antidec, antiadd, antisub, antiadd0 | a ready user stays in front of its step (B5) |
| e1.c | antist, antist0, antistsub, antistinc, antistdec, storeself, store5, storeval | anti breaks for add / sub / dec with a held-up store, the `/O1` displacement rule, stores do not jump their step |
| f1.c (+ cmpf.py) | each function and its literal reading | which rereadings give the same bytes |
| g1.c | flagslive, cmplive, adc | read flags make the edge unbreakable |
| h1.c | bar, brk | OPHARDINTRIN and `int` are barriers |

Other scratch: order/sd.py (side-by-side listing of any named function, jump table dumps), order/ops.py (opcode
names by number in either build), order/*.txt (the helpers' listings).

## 8. Errors found in our 14.00 C (not fixed)

| File | Where | Error | Binary |
|---|---|---|---|
| src/c2/dag.c | DagMakeTrueDeps, memory case | `DagChkMemrefDefs(l, n, DEP_TRUE, t)` passes kind 1 | pushes 0x20 (10b1c475; 15.00 5106e661). A store → load memory edge is 0x20, never 1; the traces agree. With 1 these edges would look breakable to SchmdDepIsBreakable. |
| src/c2/dag.c | DagBuildGraph, `case TK_INDIR: case TK_SYMSET:` in both the use and the def switch | the volatile bit of a TK_SYMSET leaf is or-ed into `vol` | kind 12 enters after the `or` (14.00 tables 10b1c384 → 10b1c006 and 10b1c3b4 → 10b1c104; 15.00 5106e224, 5106e315): a points-at set never puts its instruction in the volatile chain |
| src/c2/schedmd.c | SchmdDepIsBreakable, true-dependence branch, six calls | `SchmdFindAGI(dt, st, &reg)`: consumer and producer swapped | eax = st (the step), ecx = dt (the user): 10c5f992..10c5f996 and the five like it; 15.00 512370f8..512370fc. The anti branch's calls are right. |
| src/c2/schedmd.c | comments in SchmdDepIsBreakable and SchmdBreakDep | `case 0x1e: // inc` and `case 0x21: // dec` are swapped (0x1e is dec, 0x21 is inc; the code under them is right); `case 0x22` is `mul`, not `shl` (the counts 1, 2, 4, 8 are multipliers) | TupOpcodeName of both builds |
| src/c2/dag.c | `DEP_SYMOUT 0x20 // output dependence of a def on a non-register` | 0x20 is store → later load | DagMakeTrueDeps 10b1c469, 10b1c475 |
| src/c2/dag.c | `DagInstrSrcsVolatile`, and the loop in DagChkMemrefRefs | not errors: they are `TupHasVolatileSrc` and `TupHasVolatileDst`, inlined in 14.00 and called in 15.00 (5106f4b3, 5106f3ab, 5106f3cc) | |

## 9. Not settled

- The esp conditions (no true break for `sub esp` / `dec esp`, no anti break for `add esp` / `inc esp`, no negative
  displacement from esp) are read only. "Register 5 is esp" comes from our C's comments, not from a probe.
- lea kinds 7 and 9, the split kinds 6 / 8 / 10, the anti lea kinds 0x13 / 0x14 and anti `inc` (0x15): read, no
  probe produced them (the `inc` probe's IL already had the step first).
- The `mul` case (kind 4): read; looks unreachable, not proven so.
- The EH record barrier (D11) and the barriers `fwait`, `pushf`, `emms`, `cli`, `sti`, `OPSPADJUST`, tuple lists and
  annotations: read, not probed here.
- Points-at class 2 and 3 and the leaf flag `+0x15 & 8` in the memory tests: read as in 14.00; their meaning is as
  open as in sched.md.
- The loop rule of section 6 (`++p; *p` against `p[1]; p++`) is probed for one simple loop shape per direction; the
  pass that moves the bias (not one of these three functions) was not read.
- Whether a region of more than one break can differ from its literal rereading in straight-line code: one case
  probed (`antist`), no general proof.
- `SchmdFindCBranchDep` in our C does not read like the mechanism sched.md describes for it; it was not part of this
  task and was not compared.
