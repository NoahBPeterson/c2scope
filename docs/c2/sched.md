# c2 instruction scheduler: which order independent instructions come out in

This spec covers `Schedule@8` (sched.obj, schedmd.obj, dag.obj) in cl 14.00.50727.762's `Bin/c2.dll`: the last
pass that reorders instructions, after register allocation, flow opts and LoFinalLower, just before encoding. It
only permutes instructions inside a region; registers, addressing modes and code size are already fixed (except for
the displacement rewrite of rule 8). It is meant for matching: given a draft, predict the order of loads, stores,
pushes, compares and stack adjustments the compiler will emit, and know which source change can move them.

**[C]** = CONFIRMED (read in the code, and/or shown by a compile or trace; each claim says which). **[I]** =
INFERRED. **[M]** = measured: a probe in `tests/data/rules/RX_*.cpp` decides it on all four builds (checks in `tests/probes/misc.py`). Probes: `work/scratch/sched/` (`s*.cpp`, `q.cpp`, `c.cpp`, `w.cpp`, `v.cpp`, predictions in `*.pred`
written before compiling). Tool: `uv run tools/c2sched.py <src> --func SUBSTR [--all] [--verify [-v]] -- <cl args>`
prints, per region, the DAG numbers of every instruction (lex, height, successors, flags, priority) and the order
it issued them in; `--verify` checks rules 2-5 against every region of the compile.

The model in one sentence: **within each region, a list scheduler emits, one integer and one x87 instruction per
cycle, the ready instruction with the highest priority `1024·(height + successors) + 32768·[reads memory] +
2²³·[sets the flags of the region's final jcc]`, ties going to the earlier instruction.**

Checked on 13,798 scheduled instructions (the Fallout 3 unit `work/scratch/f3/pk/v_gg.cpp` at the game flags,
and `src/cl/*.cpp` at their `/O1` flags): height rule 13,798/13,798, priority formula 13,790/13,798, selection
model 13,795/13,798 picks (section 9).

---

## Rules you can use when matching

1. **Where it runs.** `dop2_PreEncode` 0x10c07850 calls `Schedule` only with the global optimiser on (`/O1`,
   `/O2`, not `/Od`), and not for functions with SEH (`__try`: FUNC.sym+0x20 & 0x1000), and not for functions
   with flag 0x100000 unless they also have flag 8. Observed **[C, compiles]**:
   - `/Od`: never scheduled. `__try/__except`: not scheduled (seh.cpp).
   - C++ EH: a function with only a destructor local is scheduled under `/EHsc` and `/EHa`; a function with
     `try/catch` is scheduled under `/EHsc` and `/EHs` but **not under `/EHa`** (tc.cpp). So 0x100000 is
     "has a C++ try under async EH" (c1's SSR+0x50 bit 9, il_pipeline.md 2) **[M: `tests/data/rules/RX_ehsched.cpp`,
     `@Schedule@8` reached or not, all four builds alike]**: under `/EHa` `catch (...)`, `catch (int)` and a try
     whose body has no call are all unscheduled; a function that calls a (not inlined) function with a try, and a
     destructor-only function, are scheduled; under `/EHs` and `/EHsc` all of them are.
   - `/O1` and `/O2` both schedule. `_Speed` only changes which dependencies may be broken (rule 8) and an x87
     check (`SchmdBadForFPSch`).
2. **Regions.** Scheduling starts after `OPPROLOGEND` and walks to `OPEXIT`. `SchBlockTail` 0x10c725c0 cuts a
   region at the next BRANCH (kind 18, included as the region's last node), SWITCH, LABEL, EXIT or
   `OPEPILOGSTART`, **or after 81 tuples** (big.cpp: a 300-instruction straight block came out as regions of
   81, 81, 81, 59, each unchanged). A region with fewer than 2 instructions is skipped (`SchNeedSchedule`).
   Nothing ever moves between regions, so a label (any jump target, loop head) is a hard wall. **[C code +
   big.cpp]**
   The 81 counts tuples, not instructions: a tuple that emits no code counts too. An `OPPAREN` (the marker of a
   parenthesised float expression: `-(a * (0.1f * b))` has one, `a * -(0.1f * b)` none) is one such tuple, a
   13.10 Riscify split that is put back after Schedule another. So two sources with the same final instructions
   can cut a long block one instruction apart, and the instruction left outside changes the DAG inside: a flags
   writer at the region's end gets output edges that it does not get when the next flags reader or writer is in
   the region (`SchmdPseudoCCDef`). Mount & Blade 0x4f66e0: 81 tuples with one OPPAREN, the block's `test`
   outside, `add esp, 4` held before `add ecx, 376`; without the parentheses the test is tuple 81, the edge is not
   made and the code is the original's. schedwant prints `cut by the 81-tuple limit` on such a region with the
   pseudo tuples in it (with their source lines; not every OPPAREN is removable: on 13.10 `(a*b + c*d) + e*f`
   needs its parentheses, without them c2 reorders the sum and the code differs, M&B 0x412fe0, while the one under a
   unary minus was not needed), and `schedwant.py SRC --cuts [--func F] -- FLAGS` lists every
   such region of a unit without an original: the code-less tuples, the region's last three nodes and the
   instruction after the cut. **[C: one traced function on 13.10.3052, reported by the Mount & Blade project]**
3. **Barriers inside a region (control points).** `DagBuildGraph` 0x10b1be00 makes these nodes depend on every
   earlier node and every later node depend on them: **calls**, returns, EH instructions (`OPPUSHSTATE` and the
   other kind-21 tuples except `OPPROBE`; `OPSIDEEFFECT` is exempt), `int`, `pushf`, `fwait`, `emms`, `cli`/`sti`,
   `OPSPADJUST`, `OPHARDINTRIN`, pragmas (an `OPUSERLABEL` only if it is an annotation), TUPLIST, and a store to the
   EH registration record (`_GEH_rec`) in a function with FUNC+0xac & 0x140000, or to `_SEH_rec` under SEH. The
   state store of a destructor-only function under `/EHsc` is *not* a barrier (a9, rule 10); under `/EHa` it
   behaves like one **[M: `RX_ehsched.cpp` `e_dtor`, all four builds: the `__$EHRec$ = 0` store after the
   constructor call sinks below the next loads under `/EHsc` and `/EHs`, stays above them under `/EHa`]**. In the
   `/EHa` DAG the state stores carry the calls' memory operands (`mov s4 pas9:8000 <- 0 pas9:8000 pas23:8000` on
   14.00/15.00, pas8/pas16 on 13.10), the `/EHsc` ones none (`c2sched.py --all`) **[C trace]**; whether a
   register-only instruction may still cross it was not probed. So **nothing crosses a call**: argument setup stays between the previous call and its
   call, and the code after a call stays after it. **[C code, every probe]**
4. **Dependencies (DAG edges)** **[C code; latencies from 13,798 edges, section 9]**. Edge types: 1 true (read
   after write), 2 anti (write after read), 4 output (write after write), 0x40 memory, 0x2000 volatile, 0x80000
   control, combined. The memory bits split by direction **[C: traced edges, Spore 0x00598db0]**: 0x20 store → later load,
   0x40 load → later store, 0x80 store → later store. Registers (including esp and the flags) give true/anti/output edges; a named or slot operand is memory in all
   three directions (store → load 0x20 even between two uses of one symbol, load → store 0x40) **[C: traced edges,
   561 of 572 held-out regions]**. **Only a true edge has
   a latency**, the producer's latency:
   - the P5 table `OpSchedInfoP5` 0x10cdd328 (12-byte rows: latency, cost, unit; dump: `work/scratch/sched/optab.txt`):
     mov/push/pop/lea/add/sub/and/or/xor/cmp/inc/dec/test/shifts 1, movzx/movsx 3, imul 10, mul 11, div 17,
     idiv 22 (plus 0/8/24 for an 8/16/32-bit operand, `SchmdAdjustDagLatency`), call 0, fld 1, fadd/fmul 3,
     fdiv 39;
   - plus `SchmdAdjustDagLatency` 0x10c60ab0: an ALU op (push/pop/add/adc/and/cmp/or/sbb/sub/test/xor/inc/dec/neg)
     with a memory source +1, with a memory destination +2;
   - plus 6 when a narrow register write feeds a wider read (partial-register stall, `_DAT_10cd9808`);
   - the compare feeding the region's jcc: latency 1 (`SchmdFindCBranchDep`).
   - a store -> load memory edge made by `DagChkSymDefs` (a named symbol reloaded after its store): latency 1;
     the same edge made by `DagChkMemrefDefs` (the symbol's address is referenced, e.g. through the memset of a
     partial initializer `char a[4] = {0}`): latency 0 (13.10.3077 107c387f, 13.00.9466 107bf7c0; puzzle 1oA5o,
     port-1300-9466.md 9.1; schedwant's `lat0:X>Y`).
   All other edges have latency 0.
   **Memory disambiguation** (`DagChkMemrefDefs`/`Refs`, which call the PAS interference test `ItfPartialInterf`
   / `ItfTotalInterf`) behaves like this **[C, probes s3/s5]**:
   - two accesses through the same base register at disjoint byte ranges are independent (n1: `[eax+4]`/`[eax+8]`
     loads move above a store to `[eax]`; n3: a byte store at `+21` does not hold back loads at `+0`/`+4`);
   - through different base registers: dependent (n2, m2), also between `int*` and `short*` (m8: no type-based
     aliasing);
   - a pointer access and a named global: dependent (m3, m4, n4, n5);
   - two different globals: independent (m5, n4);
   - stack parameters and locals whose address is not taken: independent of everything (every probe: `mov reg,
     _p$` loads move freely).
   4a. **The final address is not what is disambiguated** (f3decomp R1270, R1275). A store whose address was not
     `base + constant` when the interference information was built (ItfBuildInterference, before GlobalOptimize)
     keeps a whole-object (or other-pointer) reference after the address folds. It then gets memory edges from
     every earlier store through the object and to every later one, although the listing shows `[esi+4]` next to
     `[esi+20]`. **[C: IL at @ItfBuildInterference@4 + traced edges (`schedwant --edges`: `5 > 6 mem-output`,
     `3 > 6 mem-output`) + probes tests/data/rules/R1270_store_index.cpp, R1275_member_ctor.cpp]**
     - Index not a literal at that point: `int n = 0; s->size = n; s->buf[n] = 0;` (address `s+4 + _n`),
       `s->buf[s->size = 0] = 0` (VC8's `_Eos`: `s+4 + t` with `t = 1*0` unfolded; 14.00/15.00 only, 13.10 folds
       it and the store is free), `s->buf[s->size] = 0` after `s->size = 0`. A literal index, `const int n = 0`,
       or an inline helper called with the literal (`Eos(s, 0)`: the argument is substituted at inline time) are
       free. All four builds except the in-place form on 13.10.
     - Through another pointer symbol: `char* q = s->buf; q[0] = 0;`, and **a member subobject's inlined
       constructor**: its `this` becomes a local pointer (`s3 = this+12; [s3] = 0`), so in a derived constructor
       the vtable store gains a successor and is pinned above the argument push and the EH state store
       (`xor eax,eax; mov [esi], vtbl; mov [esi+12], eax; push edi; mov [state], eax; ...`), instead of sinking
       to the call. `m.Clear()` (an inline member function, its `this` stays an expression), `Zero(int&)`, plain
       member stores: no edge. All four builds.
     - The effect: earlier stores of the object cannot sink past the pinned store, so they issue right after
       their own operands (R1270: `mov [esi+24], 15` stays right after the size store instead of sinking to the
       call). `schedwant.py` proposes it as **`alias:X`** (X gains store-to-store edges with every other pointer
       store of the region) and prints these spellings.
5. **Height** (`SchComputeStaticPriority` 0x10c71f00): walking the region backwards from its exit pseudo-node
   (height 0), **height(n) = 1 + max over successors s of (height(s) + latency(n→s))**. So height counts the
   instructions on the longest path to the end of the region, plus the latencies on it. **[C code; 13,798/13,798]**
6. **Priority** (static; `_preSched` is never set in this build, so the dynamic priority equals it):

       prio = (height + successors) << 10        // successors = number of DAG out-edges (DAGNODE +0x26)
            + reads_memory << 15                 // a SYM or INDIR source operand (DAGNODE +0x40 bit 2)
            + sets_branch_flags << 23            // true-dep predecessor of the region's final jcc / jecxz
            + 1 if it is an x87 store            // (+0x40 bit 3 and type class 5)

   `successors` is the count at that moment: SchComputeStaticPriority first marks the node's own out-edges, and marking a
   breakable `lea` edge that carries anti / output bits too splits it (one successor more, rule 8). Edges broken or added
   later do not change a priority, so the DAGNODE count read afterwards can differ from the one used.

   The shifts are the table `_SchmdHWT` 0x10cd981c = {23, 10, 10, -1, -2, 15, 0} (the critical-path bit has
   shift -1, i.e. no weight). **[C code; proved for 15.00; every node, see "The proof"]**
   The memory bonus is worth 32 height levels and the branch-flag bonus beats everything: in practice **loads
   go as early as their dependencies allow, and the compare goes as early as its operands and the last earlier
   flag writer allow**.
7. **Selection** (`SchSchedGraph` 0x10c720d0, `SchSelectInstrs` 0x10c722c0, `SchmdGetP6FuncUnit` 0x10c5f710)
   **[C code; proved for 15.00; every pick, see "The proof"]**:
   - A node enters the ready list when all its predecessors have been issued (or only breakable ones remain,
     rule 8). The list is sorted by priority, descending; **equal priority goes to the lower lexical index, i.e.
     source/IL order** (`SchAddToReadyList` 0x10c72490).
   - Each cycle, walk the list and issue the first node whose unit is free and whose earliest cycle `est` is <=
     `cycle + busy[unit]`; then walk again from the top, up to 3 issues (`_SchmdIssueRate`). Issuing adds the op's
     cost to `busy[unit]`; every cycle subtracts 1; a unit takes one node per cycle and none while `busy >= 3`.
   - An issue on unit U at cycle C raises each successor's est to `C + max(busy[U], 0) + latency`, with busy as at
     the start of the cycle: SchSchedGraph adds the cycle's costs after SchSelectInstrs returns (every build; 15.00
     511da182). The "any" unit (imul) is unit 0 when every unit's busy is below its limit, with no one-per-cycle test:
     two imuls can go in one cycle.
   - The list is walked again from its head for every slot, so a node made ready by slot 1 can go in slot 2 of the same
     cycle, never before the node that freed it.
   - **cl 15.00 holds a `cmp` / `test` back** while its jcc waits for another instruction (`SchmdShouldDelayCmp`,
     port-1500.md 6.3).
   - Units (low byte of the table's unit field): 0 = every integer instruction, 2 = x87, 4 = mul/imul ("any free
     unit", then counted on unit 0). So **at most one integer and one x87 instruction per cycle**, which is why
     integer instructions interleave with x87 runs (x87.md rule 15) and never with each other.
   - Because `busy` is added to the cycle in the `est` test, latency rarely reorders integer code: after a movzx
     (latency 3, cost 3) its consumer is still eligible on the next cycle (v.cpp, a failed prediction). Latency
     matters only where it exceeds the cost (ALU with a memory operand, fadd/fmul) and for imul/div, whose cost
     stalls the integer unit (a5: nothing issues for 8 cycles after `imul`, but the order is unchanged).
   - Practical shortcut that reproduced every probe: **repeatedly emit the ready instruction with the highest
     (prio, -lex)**.
8. **Dependency breaking (AGI avoidance).** `SchmdDepIsBreakable` 0x10c5f930 marks a true edge from `add/sub reg,
   imm`, `inc`/`dec reg`, `lea` (and op 0x22 by 1/2/4/8 when it fits a scale) to a later memory operand `[reg+d]`
   as breakable;
   `SchmdBreakDep` 0x10c601e0 lets the consumer issue first by rewriting its displacement. The reverse also
   happens: the pointer bump is hoisted above earlier uses, whose displacements are reduced. Seen in the Fallout 3
   draft of 0x008e7d40 (v_gg.cpp, `FUN_00c7e9a0`): source order `fld [esi+48]; fstp; fld [esi+52]; ...;
   add esi,32` came out as `fld [esi+48]; add esi,32; fstp; push esi; fld [esi+20]; ...` (three breaks; the
   listing shows `[esi+20]` for the IL's `[esi+52]`). Some cases need `_Speed` (`/O2`). A plain loop
   `add edx,4 ... mov ecx,[edx]` did not move (a3: an anti-dependence on ecx held the load), so whether a
   break happens needs the trace. **[C code + trace + listing]**
   Marking and breaking edit the graph (crit1500-order.md 4 has the conditions): the user of a breakable edge inherits
   the producer's own true and control predecessors; a `lea` edge with anti / output bits is split, and its second half
   still holds the user; a node whose predecessors are all breakable is ordered after the closest earlier control point;
   and a predecessor that loses its last successor to a break is tied to the next control point, so the region's jcc (and
   on 15.00 the compare before it) waits for it.
9. **Prolog and epilog** (`SchmdAdjustProEpi` 0x10c5f000, `SchmdRestoreProEpi` 0x10c5f510) **[C code + s6/w
   probes]**:
   - Before scheduling, `OPPROLOGEND` is moved up to just after the last prolog instruction that must stay
     (push ebp / mov ebp,esp / and esp,-N / frame-register setup, and `sub esp,N` **if the first block stores a
     scalar local**, `SchmdStackDefInFirstBlk`). The remaining prolog instructions (at most 10: callee-saved
     `push`es, `sub esp,N` otherwise) join the first region and are scheduled like any other. Likewise
     `OPEPILOGSTART` moves down so the epilog `pop`s join the last region. Not done for SEH functions, C++-EH
     functions (flags 0x140000) or under POGO instrumentation. If a prolog instruction ends up more than 29
     tuples into the block, the prolog is put back.
   - Consequences: `push ebx; push esi; mov esi,[esp+p]; mov eax,[esi]; push edi` (p1); `push ebx; mov ebx,
     [esp+n]; push esi; push edi` (p2): parameter loads slip between the callee-saved pushes, each push still
     before the first write of its register (anti-dependence) and the pushes in order (esp chain).
   - `sub esp,N` sinks when the first block has no scalar-local store: in w1 and m7 it comes out **after** the
     stores into the local array (writes below esp, offsets adjusted); in w3 a `lea eax,_t$[esp]` precedes it.
     With a scalar local store in the first block (w2) it stays first.
10. **Patterns that follow** (each held in the probes; use them to read a listing back to source order):
    - **Compare early:** a block ending in jcc puts the `cmp`/`test` right after the last instruction that writes
      its operands or the flags; flag-neutral moves, stores and leas move below it: `cmp [x],5; mov [ecx+4],eax;
      jle` (a1, c1, q3), and `cmp DWORD PTR _x$,0` first in c2 when nothing before it writes the flags.
    - **Loads first, stores last:** loads (memory bonus) rise to the top of the region; a store with nothing
      after it but the call sinks to **just before the call, after the argument pushes**: `push 0; push 0; push 0;
      mov [ecx],eax; mov [ecx+4],eax; call` (q1, n1, w2). Under `/EHsc` the EH state store `mov
      __$EHRec$.state, 0` likewise sinks to just before the call (a9); under `/EHa` it stays put (rule 3).
    - **Argument loads before pushes:** `g(p->a, p->b, p->c)` gives `mov ecx,[eax+8]; mov edx,[eax+4]; mov
      eax,[eax]; push ecx; push edx; push eax` (a4): the push chain gives the first-pushed argument's load the
      greatest height.
    - **Call result copies sink:** `call h; mov ecx,_y$; push ecx; mov esi,eax; call h` (q2, p1): the copy of
      a call's result into a callee-saved register goes below the next call's argument setup.
    - **cdecl cleanup sinks:** `call; mov eax,[esi+12]; add esp,12; ...` (f2, a7, q9): the `add esp,N` after a
      call has a low priority and goes after loads that follow the call (stack-symbol offsets are adjusted).
    - **Epilog loads:** the return value's load comes before the `pop`s (f2, q9).
    - **Ties keep source order:** independent instructions with equal priority (two stores before a call, two
      equal chains) come out in IL order, so swapping two source statements swaps them only when they tie.

## How to move an instruction from source

`tools/schedwant.py SRC --func F --asm-vs orig.s` does this search: per region it reads the original's order (the
region found in our code, the original's code aligned with it), replays rules 5-7 (exact on every region traced so
far) and tries DAG perturbations: `unalias:X` (X loses its memory edges), `alias:X` (a pointer store X gains
store-to-store edges with the region's other pointer stores: rule 4a's spellings, R1270/R1275), `cut:X>Y`,
`ns:X±1`, and pairs. Spore
0x00598db0: the original issues the row pointer load before the copy's two loads; `unalias` of both loads is the
answer, and the copy from the parameters (`k2.instanceID = a0; ..; row = k2`, not from the address-taken `key`) is a
byte match. A memory edge between a local's store and a load through a global can come from the local's address going
to calls: give **every** callee that takes the address a visible body in the unit (`__declspec(noinline)`); one of two
changed nothing (M&B 0x482240, 13.10.3052: 8 such edges gone, that region's order exact; reported by that project, not
re-run here). **A store to a local pinned before pointer loads, where the local's address is the next
call's argument**: the points-at sets hold one symbol per *scope* with an address-taken variable (below, "Points-at
sets"), so the store aliases every pointer that may hold an escaped address of that scope. The original's order
(`lea ecx, [a]; push ecx; mov ecx, [eax]; add ecx, 0xcc; mov [a], K; call`) comes from an inline wrapper that takes the
value by value, `inline void f(float v) { real_f(&v); }` called as `f(K)`: the store is the wrapper's parameter, in the
wrapper's scope. The literal bound to a `const float&` parameter keeps the temporary in the caller (store stays
early), and so does a block of its own in the caller on 13.10.3052 (on 13.10.3077 a block was enough in
scratch probes: `float h; g(&h); ... { float angle = K; p->rot(&angle); }`, the edge `8 > 11 mem-true` to the first load gone, the one to the load through the loaded pointer kept). The inlined
parameter can also land in a dead parameter's home slot of the caller, which is the same signature seen from the frame.
schedwant prints this under a WANTED `unalias:X` whose X is such a store or a load it pins. **[C: traced edges on a probe
(13.10.3077); two Mount & Blade functions on 13.10.3052, 0x49bbb0 and 0x49bea0, reported by that project]** When no perturbation helps, the pre-schedule order differs (an operand sort, statement order, or for
reloads the allocator's insertion order; equal priorities fall back to it), or the region has another instruction
count than the original's: before the search schedwant prints `region has N fewer/more instructions than the
original's window (ours A, the original's B, between the aligned instructions at its ends; check icount)` when the
stretch of our listing between the instructions aligned at the region's ends holds another number of instructions
than the original's stretch (M&B 0x43bdb0 region 23: 1 fewer, the original's dead `fst [esp+0x3c]` that our cl
drops). No reordering gives such a region the original's code; icount names the instruction.

Since 2026-11-22 the region is placed through our listing (each tuple's offset at @Encode@4, matched to the
original around where the two listings align), the replay runs cycle by cycle with the unit / busy / est model of
rule 7 and lets a breakable dependence (rule 8, read off the trace: a node added with predecessors left) go first,
and the last line counts the regions (in the original's order / differ / not located). Before, matching the
pre-schedule IL (`_jcc`, a load rewritten by a break or folded into a cmp) to the original found no region on any
Mount & Blade function (13.10), and the replay missed the break of 0x4ea030's `lea esi` / `mov eax,[esi]` and the
x87/integer interleave of 0x4dc350. Now: 0x4ea030 region 4 found, replay = traced, `unalias:3` (the store of the
address-taken `idx`) among 48 answers; 0x406e50 all 37 regions in the original's order (its diff is the
allocator's); 0x4dc350 regions 1 and 2 replayed exactly, no perturbation gives the original's order. Test:
`schedwant_break_tests` (tests/data/schedbreak.cpp).

**The DAG diff (`--dagdiff`).** `schedwant.py SRC --func F --asm-vs orig.s --dagdiff [--region K]` prints, per
region whose order differs, our DAG against the original's order instead of the perturbation search. The original's
order is a topological order of the original's DAG, so every edge of ours X -> Y where the original issues Y before
X is one the original does not have: those are exactly the edges that block its order (`BLOCKS cut:X>Y type`, memory
edges first, both nodes' text), whatever else differs. Backward edges that are breakable (rule 8) are listed apart
(`breaks`: they do not hold the consumer). The memory edges the original's order keeps are listed in one line. Then
the replay with the blocking edges cut: "they are the whole difference", or the first position where priority (or
the lexical order) still differs; with no blocking edge, the difference is priority alone, and it prints the wanted
order as the directive that forces it (`order FUNC R:L1<L2<...`; `c2force --minimize` shortens it). What a blocking edge
means: memory, an alias the original's source did not have (an address-taken local, a store through a pointer the
disambiguation cannot place: rule 4, `unalias:X` / `cut:X>Y` in the search); anti / output, a register reuse
(allocation); true, a different value. Mount & Blade (13.10.3052), each found before by trial spellings: 0x479e20
region 7, `BLOCKS cut:15>16 mem-true` (the store of the temporary into `hi.y`, s315, before the load of `r->shape`,
`[ebx=_r+24]`) and `cut:15>17` (the load through it), cutting both: 13 of 31 positions, then priority; 0x479980
region 9, one blocking edge `cut:25>26 mem-true` (the `o.w` store s616 before the load of `f`'s vtable through
`[_f]`), and cutting it gives the original's order.

On x64 (cl 17.00, `--c2 17.00`) the same command runs on tools/c2sched_x64.py's model (sched17.md 6.3): the DAG
predicted from the IL (or the traced one), static priorities recomputed per perturbation, the K8 or Atom replay
with breakable edges. It adds **`move:X<Y` / `move:X>Y`**: X's statement moved in the IL and the DAG rebuilt, the
direct answer when the original has a store or load in another place (zlib inflateReset with `strm->msg = Z_NULL`
moved: `move:5>9`; tests/data/sched17/schedwant17.c: `move:2>6`, `sched17_schedwant_tests`). `unalias` on x64 means
the two accesses' points-at sets do not meet (sched17.md 6.2: one base pointer at disjoint offsets, a local whose
address is never taken, a pointer argument against a local).

Registers are allocated before this pass, so only priorities and dependencies can be changed:
- Height and successor counts come from the DAG: adding or removing a use of a value, or changing which value
  feeds a push, changes them (q4: in `a*b + c*d` the load of `c` jumps above the first `imul`, while in `a*b +
  (c^d)` (a5) it does not).
- A value the register allocator puts in the same register as an earlier value creates an anti-dependence
  that pins the order (m1, m6, n6: a load into eax cannot rise above a store that reads eax). This is often why
  an expected reordering does not happen.
- Aliasing: going through the same base pointer (rather than a second pointer to the same object) lets loads
  pass stores at other offsets (rule 4).
- A label (loop head, `if` join, any jump target) ends the region: code cannot move across it.

---

## The DAG from the IL (tools/dagsim.py, cl 15.00)

`tools/dagsim.py LOG..` builds each scheduled region's DAG from the pre-schedule IL of a kept scheduler trace
(`c2sched.py --keep`, with `C2TRACE_ILPAS=0x1c C2TRACE_PASDUMP=1` for the alias data) and scores it against the traced
`DagBuildGraph` edges; `-v` lists the misses. Rules (`DagBuildGraph`, 14.00 10b10000.c:10166, read in the code and
checked against traces):

- Nodes in IL order. Each source is checked against the def list (true edge, newest def first); each destination
  against the def list (output edge) and the use list (anti edge). A def-list walk stops at a definition that
  covers the operand entirely (`ItfTotalInterf`); memory never stops it. The use list is cleared only at control points.
- Control points: branches (`_jcc`, `jmp`, `ret`, ..) become the control point before their own operands are checked;
  calls (and `int`, `pushf`, `fwait`, intrinsics) check their operands first, then become the control point before
  their destinations join the lists. Making a control point adds an edge (0x80000) from every node since the last one
  that has no successor, then clears the lists; a node with no predecessor gets an edge from the control point.
- A call's register set expands to eax, ecx, edx and xmm0-7 definitions.
- `SchmdPseudoCCDef`: a flags definition that a later instruction of the region overwrites before anything reads
  it gets no output edges. A return that defines the flags (`_eret`) counts as overwriting them: the `add esp`
  after a call right before a return gets no output edge from the call (13 more held-out regions exact).
  `SchmdFindCBranchDep` (the mechanism of the 17.00 code, sched17.md 1.5): it makes no edge of its own. The jcc is
  a control point, so every node with no successor yet gets a control edge (0x80000) to it; of those, the newest
  instruction that writes the flags (any opcode, an intrinsic too) gets |1 on that edge, latency 1. A flags def that
  something after it already depends on (`cmp eax, esi` then `_epop esi`; `test al, al` then `mov eax, ..`; `add eax`
  then a store of eax) gets no edge to the branch. **[C: 17.00 code; 15.00 traced edges: 111 of 113 regions on 84
  unseen functions, where the earlier "adjacent def, else a compare" rule gave 107]**
- An intrinsic (`OPHARDINTRIN`) is a control point with no operand edges at all, register or memory (34 of 34
  traced edges); `OPPUSHSTATE` is a control point too.
- `lea` reads no memory; a load that feeds an indirect call's target register is an ordinary load (an earlier
  model dropped its memory edges; with the alias dump c2 gives them, 565 vs 561 of 572 held-out); a flags reader's
  search for its producer stops at a compare's flags definition (`cmp` / `test` between a call and a `setcc`: no edge
  from the call; 568 vs 565 held-out; stopping at any non-pseudo flags definition scores the same) **[M]**; a scalar XMM view (`xmm0s`, `xmm0d`) is
  the register's low 4 / 8 bytes, so it does not cover a call's clobber of the whole register and the clobber gets an
  output edge from every scalar load before it (570 vs 568 held-out) **[M]**; an x87 value read from another stack
  slot than the one it was made in (a push in between: `fmul ST(0)=t69`, `fld`, `fcomip ... ST(1)=t69`) gets a true
  edge from its maker, matched by symbol, for the first such reader only (2 instances, one held-out and one
  training; the rule's source is not read) **[I]**; `xor r, r`
  makes no true edge, but its sources stay on the use list (anti edges to the next write); `__real@`/`__xmm@` literals are not memory.
- Memory (`ItfPartialInterf`): with the alias dump, two dereferences use `ItfPasInterf` (PAS 2 never, 1 or equal
  always; two PASMap rows of one pointer value number compare byte ranges; otherwise the parents' bit vectors
  `_PointsAtSetBvs` intersect) and a dereference against a named symbol uses `ItfIsMemberOfPas` (locals and
  parameters only when their address is taken and they are in the set's list, even for PAS 1, which otherwise holds
  everything: `mov fs:[0], esp` gets no edge to a never-addressed parameter, 571 vs 570 held-out; the 17.00 notes
  sched17.md agree); globals when in the list or the list
  holds UnknownGlobMemSym / KnownGlobMemSym). The type exception (FP against pointer) and the stack-pack overlay are
  not modelled.
- Edge latency: section 4 above (the producer's latency on true edges; 1 on the compare-to-jcc edge and the
  store-to-load edge of a named symbol; 0 otherwise).

Stack symbols after packing (`_PostStackPack`): two stack symbols (kinds 3-6) interfere when their frame ranges overlap
(`ItfSymsPartialInterf`; the frame location is the base's home plus the view's offset), and a stack symbol is a member
of a points-at set when its base is (`ItfIsMemberOfPas` reads the view's base, sym+8) or when an address-taken symbol
packed into the same location is (`ItfStackLocIsMemberOfPas`, `_OverlayList`). The leaf kind decides memory: 2 is a
memory symbol whatever its type word, 3 and 4 are address constants. A store-to-load edge has latency 1 when it joins
two symbols (`DagChkSymDefs`), 0 when it comes from the memory lists.

Measured (fitted on the first two sets below; 100 held-out functions, 572 regions; 60 training functions, 214): DAG exact in 572 (100%) and 214 regions,
14,608 of 14,608 held-out edge types right (no extra edges); node latency right on 6,465 of 6,480; the replay on the
predicted DAG and latencies gives c2's issue order in 570 of 572 held-out regions, the same as the replay on c2's own
DAG (it agrees with that replay in 572 of 572), and 214 of 214. **Unseen check** (84 functions not looked at while fitting, `work/c2model/skh5`,
113 regions, exported with the alias dump): DAG exact in 111 (98%), 7,674 of 7,680 edge types; the replay on the
predicted DAG gives c2's issue order in 113 of 113. Left: a store of a global's address (its extra alias-set operand,
`pas13`, makes the model add load / store edges c2 does not; dropping such operands everywhere is much worse, 102),
and an x87 `fyl2x` reading a value through another slot with no push in between. (Exported without the alias dump the
same functions give 87 of 113: the alias dump is an input, see model_status.md row 16.) On the older exports without base pointers
(sk4 / skh3, homes only) the same model gives 204 of 214 and 551 of 572 (replay 211 and 568): the missing edges are
stack slot against a call's points-at set, which needs the base pointer to find the slot's overlay group. Left: missing anti edges (7), a few true edges.

Results: see model_status.md row 16. `tools/dagreplay.py` replays the selection (schedwant `Region.replay`) on
the predicted edges and compares with the replay on the traced edges.

## Points-at sets: what ComputePointsAtSets builds, and the IL-only prediction (`DAG_IL_ALIAS=1`)

The alias answers of the memory rule above (`ItfPasInterf`, `ItfIsMemberOfPas`) read tables built once per function
by `ItfBuildInterference` (14.00 10b73430, 15.00 510ba810), before GlobalOptimize. Read in the 14.00 decompile
(work/decomp/c2.dll/c/10b70000.c) with the PDB names; 15.00 has the same functions (`ComputePointsAtSets` 510c0e90,
4,519 bytes against 4,482; `MapPointsAtSets` 510c2990) and the same numbering (`lea eax, [eax + eax*2 + 6]` after
`ComputeAddressTaken` at 510ba8ec). Tags: **[C]** read in the code, **[C: traced]** read in the code and seen in the
skh4 / sk5 alias dumps, **[I]** inferred from the dumps only.

**Order in ItfBuildInterference** [C]: `ComputeAddressTaken` returns n, the number of scopes that hold an
address-taken symbol (`_SetSymList`, one "scope symbol" each); `_NextPasIndex = 3n + 6`; `_KnownGlobMemSymIndex =
3n + 6`, `_GlobMemSymIndex = 3n + 7`, `_FirstArrayPasIndex = 3n + 8`; `AllocateSymAliasInfoStructs` gives each
symbol its own address set (index at [sym] + 0x5f); reaching definitions; `ComputeReachesAndAliases` (returns
`_NumDummyIndices`, = 3n + 6 in every dump); `ComputeDefAliasesClosure`; 16 indices for temporaries
(`_FirstTmpvarPasIndex`); `ComputePointsAtSets`; `MapPointsAtSets`; `BuildPasTypeTables`, `BuildPASLists`.

**The 10,000-instruction limit** [C]: `ComputeAddressTaken` counts the function's instruction tuples (`TUP_IS_INSTR`:
IL tuples, not machine instructions) and, when there are **more than 10,000**, sets `FuncTooBigForReachingDefs` and
returns 1. The count is taken after inlining and after the flow graph is built (`dop2_InitialOptsAndSetup`: `Inline`,
`FgBuildFlowGraph`, `ItfBuildInterference`), so inlined bodies count, and once per function. For such a function:

- locals, parameters and globals c2 would otherwise track get no reaching definitions
  (`AllocateSymAliasInfoStructs`). A pointer variable that holds `&x` therefore "goes global" even when it is never
  read again: `x` is then in the set of every call and dereference that touches unknown memory, in the whole function,
  before the address is taken as well as after. Under the limit a dead `char* p = &x;` has no effect.
- there is one scope only (n = 1): `MergeAliasedSyms` puts the address-taken locals of all scopes into one set, so
  an inner block no longer limits which calls reach a local.
- no callee summary is recorded for it (`ItfSummarizeFuncInterf`, `ItfFlagParamsGoingGlobal` are skipped), so its
  callers treat it as an unknown function (callee.md).
- dereferences of constant addresses get no constant-deref set, and `ItfCSERefineInfo` returns at once.

Where this was read: the consequences in the 14.00 source; the compare with 0x2710 and the jump on "greater" inside
`ComputeAddressTaken` in the DLLs of 13.10.3052 (107a3d4b), 13.10.3077 (1077be49), 14.00.50727.42 (10b725b6), 14.00.50727.762
(10b74299), 15.00.30729.1 (510bb6cb), 17.00.61030 x86 (50e10dd6) and x64 (1010bf87), 19.38 x64 (1017b470). The same compare
is in 13.00, 13.10.6030 and both Xbox 360 builds, in a function not identified there [I]. That the consequences are the
same outside 14.00 is [I], except the first on 13.10.3052, which was measured: one switch function cut to different numbers of
cases behaved as tracked at 8,756 machine instructions and as untracked at 10,211 (M&B 0x49fa10; the two counts
are of the listing, the limit itself is in tuples).

**What it does to a store of a compare** (`r = a >= 0; f();`) [C for the code path in 14.00, measured on 13.10.3052]: when
`r` is in the set of a call that follows in the same block, Globregs undoes `r` as a register candidate
(`Enterloads`, `UndoRegCandidate`: the call may read or write it), the copy from the compare's temporary stays a store, and the
code is `setge cl; mov [r], cl`. When `r` is in no such set it stays a candidate, `SubsumePseudos` merges the
temporary into it, and if it then gets no register the code is `setge byte ptr [r]`. A store with no such call between
it and the end of its block folds either way. So `setge [mem]` in front of a call says that the call's set does not hold
the local. `volatile` also gives the two-instruction form.

**What a set is** [C]: two arrays indexed by set number: `_PointsAtSets[i]`, a list of symbols, and
`_PointsAtSetBvs[i]`, a bit vector over **symbol numbers** (sym + 0x38), not set numbers. Bit 0 is
`UnknownGlobMemSym` (the tracer prints it and `KnownGlobMemSym` as `s0`, kind 0xc, like the scope symbols).
`ItfPasInterf` intersects bit vectors; `ItfIsMemberOfPas` walks lists.

**Numbering** (calls carry their set as a `pasN` operand; a memory leaf's is `]@N` in the dump):

| set | what | tag |
|---|---|---|
| 0 | not given one: in the traces only `lea` leaves | [C: traced] |
| 1 | everything: interferes with every set, every symbol is a member (absolute addresses, `fs:[0]`) | [C] |
| 2 | nothing | [C] |
| 4, 5 | empty bit vectors; 5 is the outgoing-argument stores through `esp` (`[esp+4]@5`), which meet only each other (equal numbers) | [C: traced] |
| 6 .. 3n+5 | three per scope (6, 7, 8; 9, a, b; ...). List: `UnknownGlobMemSym` and the scope symbol, whose own list (+0x34) holds the scope's escaped locals; bits: those locals, `UnknownGlobMemSym`'s (every global the function names, DummyGlobal, DummySafeGlobal), `KnownGlobMemSym`'s when `_ItfHasGlobalBarrier`. An inner scope's sets hold the outer ones' members too (9 = 6 + `_x4`). A call carries the first set of its innermost scope: 6 in 1,330 call operands, 9 in 654, 12 in 32 | [C: traced] |
| 3n+6, 3n+7 | KnownGlobMemSym, GlobMemSym (all globals and escaped locals, bit 0) | [C] |
| from 3n+8 | one per symbol: list and bit = the symbol (the set a dereference of `&x` gets); the deref sets of tracked pointers (`GetDerefIndex`, members are `#k` temporaries); the constant-deref set `_ConstDerefIndex` (empty bits): every virtual-call slot load (335 of 335 loads of type 1004 that feed an indirect call's target); sets made for calls that receive a tracked pointer (a scope set plus the `#k`, e.g. pas44 = set 9 + `#24 #25`) | [C]; virtual slots, call sets [C: traced] |
| >= `_NextPasIndex` | derived rows of `_PASMap` (16 bytes: parent set, pointer value number, size, offset), built in `MapPointsAtSets` from per-set lists of (value, size, offset); value number = `_MaxGlobalValueNum` + k + 1 | [C] |

Which dereferences get a derived row **[C: traced]**: those whose base pointer is stored through somewhere in the
function (904 of 923 derived leaves; 815 of 834 plain loads go through a base never stored through). Two rows of one
value number compare byte ranges; anything else compares the parents' bits, so a plain load and a derived store through
the same register interfere whatever their offsets. Which scope set a dereference through an unknown pointer gets:
the function's (6) for a parameter (`_self`, `_aN`, an incoming register), the scope's of the code around it
otherwise (`[t446+236]@9` inside scope 9) **[I]**.

**ItfIsMemberOfPas** (10b72660) [C]: set 1: yes. Kinds 4 / 5 (locals, parameters): only with +5 & 2 (address taken);
with +5 & 4 as well the walk looks inside scope symbols' lists (so a local is in its scope's sets and the inner ones),
without it only sets >= `_NumDummyIndices` that list it. Kinds 7 / 8 (globals): never with +5 & 4 and not & 2 (a
"known" global, e.g. the `sN` float literals, `~7.4`); otherwise when the list holds the symbol or
`UnknownGlobMemSym` (`KnownGlobMemSym` when the symbol's type lacks bit 0x2000).

### The prediction from the IL (`DAG_IL_ALIAS=1`, `il_alias_prepare` / `il_interf` in tools/dagsim.py)

Inputs: the pre-schedule IL with symbol homes (`~kind.flags.leafkind.frameloc.size.base`) and the calls' `pasN`
operands; no `]@N`, no `T P` lines. Per function:

- **Stack objects** = home base pointers (kinds 3-6, not leaf kind 4, which is a code address); flags OR-ed over the
  symbols with that base; frame range = their union. Escaped: kind 4 / 5 with +5 & 2; in the scope sets when & 4 as
  well: a parameter in 6, a local in the scope of the first call after its first address use (`lea`, leaf kind 3).
- **Scopes**: a call's destination `pasN` with N in 6, 9, 12, 15 is a scope set, others are call sets made for tracked pointers.
  A scope set holds the escaped objects of its scope and of the outer ones (lower numbers); any other call set
  holds all of them and the return buffer.
- **Memory leaves**: `esp` base: set 5. A type-1004 load whose value is an indirect `call` / `jmp` target: the
  constant-deref set (meets nothing). A base whose value comes from `___$ReturnUdt`: the return buffer's own object
  (only other return-buffer leaves and non-scope call sets). No base register: set 1. Otherwise a pointer of unknown
  target: global memory plus the escaped objects of scope 6 (a parameter) or of the scope whose calls' source lines
  span the instruction (else the nearest call's). Key: the base register's symbol (`esi=_self` -> `_self`).
- **Two leaves**: same key: byte ranges (sizes from the type word's low 12 bits); else both hold global memory:
  interfere. **Leaf or call against a named / stack symbol**: a global unless "known" (+5 & 4 without & 2) is in
  every set with global memory; a stack symbol when its object is in the set or, after stack packing, an object in the
  set shares its frame bytes (`ItfStackLocIsMemberOfPas`). Stack packing is guessed on when an object has +5 & 0x20
  (right in 230 of 231 functions). `pasN` on other instructions: a block move's sets are its `edi` / `esi` pointers'
  objects when those come from an address constant; a stored address constant's set is that object.
- **The dump is taken earlier than the pre-schedule IL**: by schedule time copies are propagated (`_t1002` in `edi`
  instead of `_a4`, a call's result renamed). The origin walk follows `mov` / `lea` copies back, and when a variable has
  no definition left it takes what its register last held. The key stands for c2's value number; where c2 saw a
  different pointer value (a `this` adjusted by an inlined base constructor, `t = self + 4; [t+0]`, folded later to
  `[self+4]`) the IL cannot show it.

- **Tracked pointees** (added 2026-12-13, second pass): see "Tracked pointers" below. A virtual call whose `pasN`
  is not a scope set marks the pointer it dispatches through: the `[P+0]` vptr load feeding the slot load gets that
  call's own class (meets only that call and set 1). A `pasN` in a call's sources that is not among its destinations
  is the try-state set (below): global memory, the scope's escaped objects, the EH frame object (`__$EHRec`, the
  highest +5 & 0x20 object) and every other +5 & 0x20 object already stored before the call.
- **Plain loads through a stored-through base** **[I]**: a load through P after a vtable-pointer store into `[P+k]`
  (a `_g_` constant of type 1004) with no call between, whose result is then the base of a `[d+0]` load (a vptr read):
  plain scope set, not P's derived row, so it meets those stores whatever the offsets (4 of 4 such loads in skh4/sk5;
  without the vptr-read condition 4 of 5, the fifth a destructor that frees the loaded pointer).

### Tracked pointers: IndirPasAux, GetDerefIndex, ComputeSymPointsAtSets (14.00 10b783e0, 10b785e0, 10b7a8e0)

- **IndirPasAux** [C]: an indirection's base operand without a symbol only marks parameter dereferences
  (`ItfMarkParamDeref`: kind 5, +5 & 8, `_BottomOpt`, type class 3 / 4 / 0xc, sets `_BvDstDeref` / `_BvSrcDeref`).
  With a symbol, `GetSymsAliased` first: an address constant gives that symbol's own set (more than one: every
  operand goes global through `ProcessOprGoingGlobal` and the default set is used). Otherwise `GetUserVarsAux` finds
  the user variables the base value comes from: none / unknown (-1): the default (scope) set; several: the generic
  temp `_GenericTmpSym` and `GetDerefIndex`; one: that variable, and **only when its +5 & 8 is set** `GetDerefIndex`,
  else the scope set.
- **GetDerefIndex** [C]: walks the variable's reaching definitions (`SymReachingDefs`). None: set 5 (empty). One,
  already seen with the same value (`ItfSameValue`): its set again. Otherwise a new index (`_NextPasIndex++`, the
  `#k` deref sets) when there are several definitions, the variable is the generic temp, its type is a by-reference
  aggregate, `WpaSymCanBeRestrict` holds without type bit 0x800000, or `GetCopy` finds no copy source; else the
  copied variable's set for the same value.
- **ComputeSymPointsAtSets** [C] fills each such set from the definitions of its value: a definition below
  `param_4` (the entry's dummy definitions, i.e. a parameter's incoming value) adds `UnknownGlobMemSym` and marks
  the set in `_BvUnknownAliasPas`; a definition whose value is a kind-0xe symbol (the `#k` chain from
  `NewDerefSym`) adds the chain and stops `UnknownGlobMemSym` being added; others add the symbols the definition
  points at (not kinds 0xa / 0xb). **`WpaSymIsRestrict`** (with +5 & 8, not kind 0xc) also stops
  `UnknownGlobMemSym`: such a set is `#k` only, met by nothing but the calls whose own set adds those `#k`.
  `UnknownGlobMemSym` here is the true unknown (its bits are the globals) and **not** a scope symbol, so a tracked
  parameter's deref set never holds this function's escaped locals (FUN_00c74d30: stores through `_self` vs a load
  of `_a16`'s low byte, which is in set 6) [C: traced].
- **What the IL cannot show** [C: traced]: the +5 & 8 flag at this point and the restrict facts. Dereferences through
  a parameter named directly in the IL (`[esi=_self+k]`, `[eax=_a4+k]`) get their own set for 60 pointer uses in
  skh4/sk5 and a scope set for about 1,000; the home flags the IL prints (`~5.8.`, `~5.28.`) occur on both sides
  (231 scope-set dereferences through `~5.8` parameters), and whether the pointer is passed to a call, pushed,
  stored or offset does not separate them either (all 20 combinations seen go both ways). `WpaSymIsRestrict` /
  `WpaSymCanBeRestrict` are LTCG whole-program answers about the callers. Missing input: per parameter, the +5 & 8
  flag at `ComputePointsAtSets` time and whether WPA calls it restrict (a `_rp_aN` symbol in the set dump marks the
  restrict copy, seen in 2 functions).

### Value numbers of `this`-adjusted pointers (not modelled)

`MapPointsAtSets` (10b7b220) [C] gives a memory operand a derived row only when its pas field (tuple +0x1c) holds a
value number (>= `_FirstValueNumber`) and +0x14 & 0x80 is clear, or an array index value; the row is keyed by
(value number, shape from `GetShapeAndOffset`, offset, size). The value number is the global optimizer's, assigned
before copy propagation folded `t = self + 4; [t+0]` into `[self+4]`. In FUN_006678f0 and FUN_00b11600 each vtable
store `[self+k]` (k != 0) has its own value number at offset 0, so all those stores meet each other; in FUN_00d3bb10,
FUN_00fece20 and FUN_00ade680 the same-looking stores share `self`'s value number [C: traced]. FUN_00d3bb10 even keeps
the adjusted pointer as `_t1004 = lea [self+8]` and still shares the number. Missing input: each operand's value
number (or the pre-copy-propagation IL); the final IL is identical in both groups. FUN_008ec170 (`[self+92]@3e` with
its own number among `self` stores) and FUN_00b1a900 (`[self+8]@53`, a computed-value store) are the same gap.

Measured (`DAG_IL_ALIAS=1 C2_BUILD=15.00.30729.1`, fitted on skh4 and sk5; skh5 not looked at while fitting):

| | alias dump | IL-only before (2026-12-13) | IL-only, first pass | IL-only, tracked + plain |
|---|---|---|---|---|
| skh4 DAG exact (572 held-out regions) | 572 | 447 | 559 | 564 |
| sk5 DAG exact (214 training) | 214 | 172 | 211 | 213 |
| skh5 DAG exact (113 unseen) | 111 | 89 | 110 | 110 |
| issue order from the predicted DAG (dagreplay `node`), skh4 / sk5 / skh5 | 570 / 214 / 113 | 554 / 208 / 111 | 564 / 211 / 112 | 569 / 213 / 112 |

The second pass fixed FUN_00badf20, FUN_00d194c0, FUN_00806370, FUN_005767f0 (tracked vptr loads), FUN_007ac410
(try-state call set) and FUN_00d3bb10, FUN_0061d240 (plain loads).

Left (8 + 1 + 3 regions): value numbers (FUN_006678f0 x2, FUN_00b11600 x2, FUN_00b1a900 on skh4; FUN_008ec170 on
sk5: 6); restrict / tracked parameters that no IL feature predicts (FUN_00a4f0b0: `[_a4+40]` in a `#k`-only set
because WPA calls `_a4` restrict; FUN_00c74d30: `_self`'s deref set without the escaped `_a16`: 2); one local put in
the wrong scope (FUN_00bd3c30: 1). On skh5 (unchanged): a stored global address (`pas13`, also wrong with the dump)
with a `this` value number, a tracked pointee (FUN_0101bad0, `[_t1002+0]` vs a pas6 call), and the x87 `fyl2x` case
(also wrong with the dump).

## Data structures

- **DAGNODE** (0x44 bytes, `DagCreateNode` 0x10b1c650): +0x00/+0x04 node list, +0x08 predecessor edges, +0x0c
  successor edges, +0x10/+0x14 ready-list links, +0x1c tuple, +0x24 unissued predecessors, +0x26 successor
  count, +0x28 breakable predecessors, +0x2c static priority, +0x30 dynamic priority, +0x34 earliest cycle,
  +0x38 height, +0x3a lexical index (`_Dag_LexicalOrder`), +0x3c latency, +0x3e unit, +0x40 flags (bit 0
  critical path, 1 sets branch flags, 2 reads memory, 3 writes memory, 4 issued, 5 control point). **[C]**
- **DAGEDGE** (0x18): +0x00 next successor edge, +0x04 next predecessor edge, +0x08 from, +0x0c to, +0x10 type
  bits, +0x14 latency, +0x16 break kind. **[C]**
- Globals: `_dagGraph` 0x10d0fb88, ready list `_readyHead` 0x10d0fb78 / `_readyTail` 0x10d0fb74, issue array
  0x10d0fb60, cycle `_SCHED_ccc` 0x10d0fb4c, unit busy counters 0x10d0f810 (stride 12), `_preSched` 0x10d0fb48
  (only ever written 0, in `Schedule`). **[C]**

## Probes (predictions written before compiling, `*.pred`)

| probe | prediction | result |
|---|---|---|
| s2 a1 | `cmp x,5` right after x's load, above the store | held |
| s2 a4 | loads c, b, a, then three pushes, call | held |
| s2 a7 | p's load issued before `add esp,12` | held |
| s2 a3 | loop load issued above `add p,4` with displacement +4 | **failed** (anti-dependence on ecx) |
| s2 a5 | imul first, xor behind it | held (trivial) |
| s2 a9 | destructor-only EH function scheduled under /EHsc, not under /EHa | /EHsc held; **/EHa failed** (scheduled; only try/catch under /EHa is excluded) |
| s3 m2 m3 m4 m5 m8 m9 | aliasing outcomes of rule 4 | held (6) |
| s3 m1 m6 | load above a store at another offset | inconclusive: same-register anti-dependence (rerun as n1/n3) |
| s5 n1-n5 | aliasing with distinct registers | held (5) |
| q1 | loads, pushes, stores (source order), call | held in shape; the two loads came out x before p |
| q2 | result copy below the next argument setup | held exactly |
| q3 | `cmp y,3` first | held exactly |
| q4 | `mov a; mov c; imul; imul; add` | held exactly |
| q6 | load before the second argument push, store before the call | partly: the second call became a tail jump |
| q9 | `add eax,[esi+4]` before `add esp,4` | partly: load before `add esp` held, the allocator chose `mov ecx,eax; mov eax,[esi+4]` |
| c1 c2 | cmp right after the last flag writer / first | held exactly (2) |
| v1 v2 | lea fills the movzx latency slot | **failed** (busy term hides the latency, rule 7) |
| w1 w2 | `sub esp` sinks / stays first | held (2) |
| w3 | `sub esp` stays first | **failed** (a lea of the local came before it) |

Totals: 25 held, 3 partly, 4 failed, 2 inconclusive. The whole-compile checks (`--verify`) are the stronger
evidence for rules 5-7: on v_gg.cpp (/O2 game flags) and the seven `src/cl` units (/O1), 13,798 nodes: height
13,798, priority 13,790, selection with the unit/busy model 13,795 (the 3 misses are at cycle 0 of x87 regions in
v_gg.cpp), plain "highest (prio, -lex) with est <= cycle" 13,658 of 13,729.

## The proof

`c2sched.py --verify` runs the scheduler as a state machine (class `P6`) that reads only the region's DAG, the break
marks of `SchmdDepIsBreakable` and each node's fixed fields (op, unit, flags, lexical index). At every slot of every cycle its pick
is compared with the traced one, and so is the end of every cycle. With no miss the machine reproduces the region alone.

Tested **[M]** (2026-12-25): no miss in the heights, the priorities, the picks or the cycle ends.

| code | builds | picks |
|---|---|---|
| tests/data (54 to 62 of 63 files compile), /O2 | 12.00.8966, 13.00.9044, 13.00.9466, 13.10.3052, 13.10.3077, 14.00, 15.00 | 45,361 |
| the same, /O2 /G6 | 12.00.8966 (55 files) | 5,223 |
| lifted game functions, /O1, /O2, /arch:SSE2 /fp:fast | 15.00 (717 functions), 14.00 and 13.10.3077 (120 each) | 227,678 |

(12.00.8966 at its default /G5 and 13.00.9044 use the Pentium model `simulate_p5`, which still takes readiness from the
trace.)

Proved against the machine code of c2.dll 15.00.30729.1 with z3, for every field value: `python3
tools/regsm/schedpick.py` (25 s). It covers the walk over the ready list with its unit, held-compare and earliest-cycle tests; taking a
node off the list; a successor edge's est, predecessor counts and readiness; the sorted insert (**priority is compared
unsigned**, then the lexical index); the costs after a cycle; the height step and the priority formula. Ten wrong models (`schedpick.py
tie`, ...) must fail, and do. Not proved, only tested: which edges break, what breaking does to the graph
(`SchmdDepIsBreakable`, `SchmdBreakDep`), and the DAG itself (`DagBuildGraph`).

**schedwant runs the same machine** (since 2026-12-25; before, a loop of its own that took as breakable only the edges
that broke in the trace, and did not make marking's graph edits). A perturbed DAG gets what DagBuildGraph would add: a node
left without a predecessor (successor) is tied to the closest earlier (next) control point. Checked **[M]**:

| schedwant's replay | before | now |
|---|---|---|
| the traced DAG gives the traced order and priorities: tests/data, the six P6 builds | 4,847 of 4,952 regions | 4,952 |
| the same, 120 files of lifted game functions, 15.00 | 3,048 of 3,137 | 3,137 |
| a region given the DAG of another one with the same instructions issues in that one's order (12.00.8966, 13.10.3077, 14.00, 15.00) | 151 of 156 | 155 |

The one miss is an added x87 edge that is breakable in the other region, which the first region's marks cannot say; no
perturbation adds such an edge. The break kinds are the traced ones: a perturbation that would change whether an edge is
breakable is not modelled. (13.00.9044's Pentium replay is unchanged: 638 of 639 regions.)

## Unknown / not covered

- **The aliasing rule behind rule 4 (when a load may cross a store), read in the code. [C code; probes where
  named]** `DagChkMemrefRefs` 10b1d0f0 / `DagChkMemrefDefs` 10b1d2d0 add a memory edge (type 0x40) between two
  memory operands of a region exactly when `ItfPartialInterf` 10b71f80 returns non-zero. A load never crosses a
  call: calls are control points (rule 3), whatever they touch. `ItfPartialInterf(A, B)`:
  - **named variable against named variable** (operand kind SYM, or a register operand that stands for one):
    interfere iff same base symbol and overlapping byte ranges (`offset`, `offset + size` at sym+0x24/+0x20).
    Two different globals, or two fields of one struct variable, never interfere.
  - **dereference against named variable**: `ItfIsMemberOfPas` 10b72660 (after stack packing
    `ItfStackLocIsMemberOfPas` 10b72930): is the variable a member of the dereference's points-at set? A
    local or parameter whose address was never taken is in no set, so it is independent of every pointer
    access.
  - **dereference against dereference** (INDIR leaves; the alias class is the PAS index at leaf+0x1c, assigned
    by `ComputePointsAtSets` before GlobalOptimize): `ItfPasInterf` 10b72990.
    1. Either index is 2: no interference. Either index is 1, or the two are equal: interference.
    2. Both indices are ≥ `_NextPasIndex` (these are entries of `_PASMap`, 16 bytes each: parent PAS, pointer
       value number, size, offset; made when `_PtrValueSensitivity` is on) **and have the same pointer value
       number**: interfere iff the byte ranges `[offset, offset+size)` overlap. This is "same base register,
       disjoint offsets are independent" (probes n1, n3).
    3. Otherwise each index is replaced by its parent and the two points-at sets are intersected
       (`FbvAnyCommon` on `_PointsAtSetBvs`). No common member: no interference (after stack packing, locals
       that share a stack slot are checked as well, `StkGetOverlayedSyms`). Two pointer parameters both
       point at "unknown memory", so they intersect: dependent (n2, m2), with no regard to `int*` against
       `short*` (m8).
    4. **One exception by type:** if the sets intersect but one class is dereferenced only as floating point
       (`ItfIndirPasIsFP` 10b7c970, table `_PasFPIndirTable`) and the other only as a pointer
       (`ItfIndirPasIsPtr`, `_PasPtrIndirTable`; both built by `BuildPasTypeTables` 10b7c9a0), they do
       **not** interfere. Probe `work/scratch/openq/alias.c`, where the same function serves GlobalOptimize:
       `float x = a[0]; *b = v; return x + a[0];` with `int **b` reads `a[0]` once, after the store (`mov [ecx],
       eax; .. fld [eax]; fadd [eax]`), and `int *x = a[0]; *b = v;` with `float *b` likewise (`fstp [eax]; mov
       eax,[ecx]; add eax,eax`); with `int *b` and a float `a`, or `int **b` and an int `a`, the value is
       kept and `a[0]` is reloaded after the store. **[C code + compile]**
  - Operands flagged volatile (leaf+0x15 & 8) always get the edge, except against an INDIR of PAS 3; a
    definition through an INDIR of PAS 2 gets no memory edges at all. What classes 2 and 3 stand for was not
    traced (2 behaves as "aliases nothing"). **[C code, I meaning]**
  - `ItfTotalInterf` 10b721a0 is the stronger test "B lies entirely inside A" (same symbol and range
    containment, or two INDIRs of the same value-numbered class); `DagChkMemrefDefs` uses it for a store to a
    named variable to stop the search at the store that fully overwrites it.
  - Not probed: arrays indexed by registers and `this`-relative members through two different registers
    (by the code they follow 2 and 3: same pointer value number → range test, otherwise set intersection).
- When exactly a dependency is breakable (`SchmdDepIsBreakable`'s cases for lea/shl and the `_Speed`
  differences), and how `SchmdBreakDep` chooses which uses to rewrite.
- `SchmdBuildFPTrueDep` (the x87 stack-order chain) and `SchmdShiftOPParenDep` were not read; x87.md rule 15
  covers their effect.
- Flag 8 in FUNC+0xac (rule 1) was identified only by outcome.

## The code (tools/c2rs/crates/sched)

The tools are Rust only: tools/c2sched.py and tools/schedwant.py start `c2scope c2sched` and `c2scope schedwant`
(tools/c2rs/README.md). `c2sched.py --log LOG --func F` reads a kept `c2trace.log` (a `--keep DIR` run, effectmine's
`sched/` dirs) instead of compiling. models.rs holds the three x86 and Xbox 360 issue models `--verify` checks,
replay.rs the same models driven by an edited DAG (schedwant's perturbations, in parallel threads), want.rs the
perturbations and what each means in source, matching.rs the placing of a region in the original, ppc.rs the PowerPC
aligner. tests/sched_saved.py holds the saved answers of all four tools on kept traces of seven builds.
