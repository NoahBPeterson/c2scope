# The tools on the Xbox 360 cross compiler: c2.dll 15.00.8153 (XDK 9328, PowerPC)

The build `15.00.8153-xbox360` of `tools/c2builds/` (aliases `xbox360`, `xenon`, `8153`) is the back end of the
Xbox 360 XDK 2.0.9328 (June 2009): cl 15.00.8153, the Visual C++ 2008 compiler with a PowerPC (Xenon) code
generator (the XDK 6274 compiler, 14.00.6251, is the build `14.00.6251-xbox360`: docs/c2/port-x360-6251.md). The
compiler itself is a 32-bit x86 Windows program, so the tracer patches and hooks it exactly as it does
the desktop builds; only its output is PowerPC. This file records the binaries, how every address was found, what
works, what was measured and what is not ported.

Tags: **[C]** confirmed (read in the code at the cited address, or seen in a trace), **[I]** inferred. Addresses are
RVAs (image base 0x10b00000) unless written as VAs.

## 1. Summary

- `c2trace il` dumps the IL at any of 16 passes, with register names and opcode names (shared IL opcodes from an
  opcode probe aligned with x86 15.00's order; 101 PowerPC machine opcodes named from the listing). **[C]**
- `c2trace regs` reports the register allocator's decisions, and `rasim check` reproduces them: on 14 zlib 1.2.1
  functions (inflate_table, inflate_fast, deflate_slow, send_tree, longest_match ..; 6,782 priority terms, 674 pops)
  0 priority mismatches and every colouring order predicted. The x86 Spillcosts formula (cost·P·w per referencing
  block, −P·w per live-through block, w = 2 per loop level) and pop order (prio desc, defOrd desc) hold unchanged.
  **[C]**
- Register choice (section 5.1): ChoosePhysReg is x86's rule with this target's registers. `rasim check` predicts
  1,304 of 1,304 integer register picks on the 54 zlib functions with a colouring (714 of 714 on the 14 above), every
  one from the simulated state, 0 state divergences. `regs --why` prints each pick's weights and where they come
  from; `rasim regs`, `need reg:V=rN` and `want` search source edits with PowerPC registers. **[C]**
- `c2sched` reports the list scheduler per region (DAG data, issue cycle; two instructions per cycle: Xenon's dual
  issue). On zlib inflate_table the static priority rule holds for 1786 of 1786 nodes with this build's row, and the
  simple selection rule (max (prio, −lex) among ready nodes with est ≤ cycle) predicts 1241 of 1249 picks. The
  DAG edges are logged (rule 5: every node's height reproduced) and `--verify` replays the slots with a Xenon issue
  model (section 6.2; x360_ops.cpp 1,139 of 1,140 slots, 40 vector-heavy GTA IV sources 299,626 of 299,662; the replay counted 8153's repeated ready-list adds twice until 2026-12-20, which looked like unmodelled stalls); `schedwant --want-lex` replays a region with it, and `schedwant
  --asm-vs` / `--image` read the original's order with alliebyte's PowerPC aligner (section 6.3). **[C]**
- `x360check` compiles one function and compares it with a game image word by word, relocations resolved against
  `FUN_` / `g_` placeholders (REL24, REFHI / REFLO, ADDR32). Seven small Left 4 Dead 2 functions written from
  their code match (engine_360: leaf stores and a global's address, then calls: a call and a virtual call through
  its result, two calls on global addresses, a call that passes its argument through and returns `this`); wrong
  sources are reported at the differing word. **[C]**
- `x360img` turns game files into PE images: STFS packages (XBLA, arcade), XDVDFS disc images, decrypted XEX2 (no keys:
  decrypt first; basic compression), and reads which XDK and compiler build made a game (Rich header). **[C]**
- `symkeys` replays every symbol key (27,233 of 27,233 on o_loop and 7 zlib functions) and lists the commutative
  operand sorts (`sites`): two allocators, five pools, SymInit's frame key (section 6.1). **[C]**
- `icount` (icount.md 3.2): counts and pass attribution on PowerPC; the passes in the table's `icount_passes`
  (37 entries mapped by call-list position against 15.00.30729.1's PDB names). **[C]**
- `rasim check --predict` (Color's decisions predicted, section 5.1): zlib 1.2.1 /O2 88 functions with an integer
  pass and /O1 87, 0 misses; the float class (fp0 .. fp31) is checked as well: on 80 float-heavy GTA IV
  reconstruction sources compiled with this cl, 1,829 of 1,829 float picks and 2,300 of 2,300 integer picks. **[C]**
- `realize_ppc.py` (docs/c2/realize.md "Xbox 360") realises rasim's answers with this cl and x360check's compare.
- The vector registers (vr0 .. vr127): decoded (`tools/ppcvmx.py`), coloured and checked by `rasim` (section 5.2;
  2,528 of 2,528 picks on 283 GTA IV sources with this build's second vector order). **[C]**
- `addrwhy.py` (symkeys.md 14.4): rA / rB of every indexed (X-form) load and store is the first / second operand
  of the folded add's pass-2 sort, as on 6251; each address tied to its sort K through the OPADD's tuple. **[C]**
- Not ported (section 7): `scratch` (an x86 pass), the x87 view, `slots`, the load-hit-store stall window of the
  issue model (section 6.2), `lift2il` (x86 only).

## 2. Which binaries

| file | version | sha256 (first 16) |
|---|---|---|
| c2.dll | 15.00.8153 "Microsoft Xbox 360 Compiler Back End" | `54c9b25b057948af` |
| cl.exe, c1.dll, c1xx.dll | 15.00.8153 | |
| link.exe | 9.00.8153 | |

- From `XDKSetupXenon9328.exe` (InstallShield; `7z x` extracts it, nothing is run): `XDK/bin/win32` (the compiler
  and its runtime: msvcr90, msvcp90, atl90, tlbref, pgodb90, mspdbXX, msobjXX, `1033/clui.dll`), `include/xbox`,
  `lib/xbox`. The tech preview `TechPreview/Mar09Compiler` (cl 15.00.8327) runs too, with `WINEPATH` set to
  `XDK/bin/win32` for its runtime DLLs; it is not a build table yet.
- No PDB on Microsoft's symbol server for c2, c1xx, cl or link of either build (404; the same request for
  15.00.30729's c2.pdb redirects to the file). **[C]**
- Setup: a stage with `bin -> XDK/bin/win32`, `include -> XDK/include/xbox`, `lib -> XDK/lib/xbox`
  (`work/xdk/stage`), then `uv run tools/c2build.py setup --c2 xbox360` (the table's `setup.from`). The patched
  c2.dll's cave calls `LoadLibraryExW(L"c2trace.dll", 0, 0)` (table `patch.loadlib: "exw"`: this c2.dll imports
  no other loader); c2trace.dll is built with x86 15.00 (`dll_build`).
- A matching game: Left 4 Dead 2 (disc, November 2009): every module's Rich header names build 8153 (C++ 15.00,
  C 15.00, masm 9.00, linker 9.00) and its XEX headers XDK 2.0.9328. Not this compiler: TRON (XBLA, XDK 6534,
  cl 14.00.6502), Zombie Apocalypse: Never Die Alone (XBLA, XDK 11886, cl 16.00); Xbox Live Indie Games are XNA
  (.NET assemblies, no native code). `uv run tools/x360img.py info GAME.xex` answers this for any title.

## 3. Symbols and how functions were located

There are no names. Two references with public PDBs were tried: x86 15.00.30729 (`c2port.py match`: 5 of the 47
hooked functions, all weak) and its x64 cross c2 (4 of 64). The PowerPC back end is mostly other code, and where the
source is shared the compiled bytes differ (another register allocation of c2 itself), so byte signatures fail.
What worked:

1. **Anchors by structure.** Calls to the four weak matches lead to the back-end driver 0x75834, which calls the
   passes in x86's order: PostLowerPreRegAlloc 0x74dc0, GlobalRegAlloc 0x74e1b, CodegenUpdate 0x74ef6,
   PostCodegenFlowOpts 0x74fc9, 0x75014 (PreEncode's slot, **[I]**), FinalFlowOpts 0x7508f, CodegenFinish 0x75111,
   EncodeAndRelated 0x751ec. A trace of dop2_Codegen 0x75bec fires once per compiled function. **[C]**
2. **A loose matcher** (`work/xdk/port/loose.py`: register-erased instruction multisets, callee lists aligned by
   dynamic programming from the anchors outward): 1778 functions, 16 of the hooked ones. Its names are leads, not
   facts: it called dop2_GlobalRegAlloc "EmitFunction" and Schedule "LoFinishFinalLower".
3. **Reading the code** against x86 15.00's, decision by decision, and **traces** that confirm each address (a hook
   fires the expected number of times with the expected arguments).

| function | rva | how |
|---|---|---|
| dop2_GlobalRegAlloc | 74e1b | driver's 2nd pass: FgEarlyTailDup, Schedule, Globregs, Schedule, Color, Schedule |
| Globregs | 50b36 | called by dop2_GlobalRegAlloc |
| Color | 2bcc1 | dop2_GlobalRegAlloc; class loop and pop as x86's (section 5) |
| Spillcosts | 2768f | Color's class loop, again after splits; the prio updates |
| OrderGlobregs, SpillObvious, InitialSplitPoints | 2b6d8, 2b606, 26f0f | Color's class loop |
| SpillOrDefer, BetterToDefer, InsertInList, HandleCurrUncolorable | 2b429, 29477, 258a3, 2b56b | Color's decisions |
| InsertSplitPoints, ChoosePhysReg, UpdateAffectedGlobregs | 2a536, 28860, 2baf0 | Color, in x86's order |
| RemoveSplitGlobregs | 259df | same code as x86's |
| Schedule, SchSchedGraph, SchSelectInstrs, SchAddToReadyList, SchComputeStaticPriority | dba9c, db986, db7da, db6d5, db52b | traced (section 6) |
| EncEmitFunc | 2e176 | dop2_EncodeAndRelated's last call |

Globals: `_CurFunc` 0x10c38108 (traced: `[[[_CurFunc]]+4]` is every function's name, the x86 layout), `_RegName`
0x10b12328 (357 names: noreg r0 sp toc r3..r31 fp0..fp31 cr cr0..cr7 .. lr ctr .. vr0..vr127), the colouring list
head 0x10c3ba64, the register weights 0x10c3b4d0, register orders 0x10c304e4, the issue array 0x10c35058, the
static-priority row pointer 0x10c69cac, OpSchedInfo 0x10b1c390 (0x295 rows of 12 bytes).

## 4. The IL

The tuple and leaf layout is x86 15.00's: the dump needed no layout change. **[C]** This c2.dll has no opcode-name
table, so names come from the build table (`opnames`, written to c2trace.dll as `op` lines; `set opcount 0`):

- Shared IL opcodes: `tests/data/x360_ops.cpp` exercises each operation; its IL at dop2_Codegen names them by
  their operands. They sit at x86's positions minus 0x27..0x2d: ARG 2ae, ASSIGN 2af .. NEG 2b5 (−0x29), RET 2c0,
  ADD 2c5 .. REM 2ce (−0x2b), SHR 2cf (no DIVREM), CMP 2d4 .. GOTO 2de (−0x2d), SWITCH 2e8, QUESTION 2ea. 2e7 is
  Xbox-only (the counted-loop branch, `bdnz`). Runs between anchors whose members are not all present are marked
  `?` (op2b6..2bf, op2c1..2c4, op2d0..2d3); 2f8 is the function's entry / exit pseudo-op (not named yet). **[C]**
- Machine opcodes: `tools/x360/opnamer.py` pairs the IL at EncEmitFunc (one tuple per emitted instruction) with the
  /FAsc listing: 429 of 429 functions (zlib, tests/data, the probe; /O2 /O1 /Od) give 101 names. Simplified forms
  fold into one opcode (bc, bclr, mtspr, rlwinm, tw, bdz); a mnemonic made by several opcodes keeps the first and
  suffixes the others (`lis_286`, `addi_287`: the relocated halves of a global's address). **[C]**

## 5. Register allocation

Color has x86 15.00's structure **[C: 0x2bcc1 read against x86 0x2f880]**: classes 7 down to 0
(`[0x10c37fc8 + 4·class]`), per class InitialSplitPoints, Spillcosts, SpillObvious, OrderGlobregs, then the pop
loop: head 0x10c3ba64, `next` +0x14, `prev` +0x18; benefit +0x40 ≤ 0 → SpillOrDefer; BetterToDefer → InsertInList;
an empty register set (`[gr+0x20]`) → HandleCurrUncolorable; else InsertSplitPoints, ChoosePhysReg (ecx = gr,
edx = class), UpdateAffectedGlobregs. GLOBREG fields are x86's (prio +0xc, benefit +0x40, nrefs +0x24, defOrd
+0x44, id +0x1c, symbol +0). The 13 `regs` events:

| event | site | logs |
|---|---|---|
| 0 Color | entry | function name, base line, IL |
| 1 class | OrderGlobregs entry | edx |
| 2 pop | 0x2bec8 | edi = the popped gr and its fields |
| 3 colour | 0x2bf7b, after the call | edi, `[[gr+0x10]+0x1c]` by name (c2regs reads a hook-3 entry with a name as the colour) |
| 4 candidate | 0x28942 | each register tried and its weight (before the free test: x86 logs only free ones) |
| 5, 6 | SpillOrDefer, HandleCurrUncolorable | ecx |
| 7 | Spillcosts entry | a priority pass starts |
| 8 | 0x27dc5 | block end: esi = P·w, edi = w |
| 9, 10 | 0x27dd0, 0x27dff | died in / live out of the block: prio += blkcost·P·w |
| 11 | 0x27e0d | live through, unreferenced: prio −= P·w (when `[0x10c35d1c]` = 2 the subtraction is w) |
| 12 | 0x259f1 | RemoveSplitGlobregs: a split piece unlinked |

Every probe was checked: no branch target inside its stolen bytes (0x27e1b, the first choice for event 11, has one).
The register order of the integer class is r11 r10 .. r3 r31 .. r14 (ChoosePhysReg's candidate walk on o_loop).

### 5.1 Register choice

ChoosePhysReg (0x28860) is x86's code with this target's registers **[C: read against x86 0x2b2f0]**: for every
register R still in the value's set, w[R] = Σ over its uncoloured neighbours with benefit > 0 of their PREF count for
R (if R is still in their set) + 100·benefit when R is a neighbour's last register, minus the value's own PREF count
for R. The lowest w wins; a tie goes to the earlier register in the order (`_RegOrders[class]`, the same on 14.00.6251
and 15.00.8153):

| class | order |
|---|---|
| 0 int | r11 r10 r9 r8 r7 r6 r5 r4 r3 r31 r30 .. r14 |
| 1 float | fp0 fp13 fp12 .. fp1 fp31 fp30 .. fp14 |

After the pick, UpdateAffectedGlobregs takes the register out of every neighbour's set, and `_UpdatePrefsBv` gives
each uncoloured copy partner one more PREF for it (x86's loop). 8153 has one call more (0xf3e0c), which only switches
class 5's (VMX) order (section 5.2). Calls clobber r3 .. r12. The register numbers are `_RegName`'s: 1 r0, 2 sp, 3 toc, 4 .. 32 =
r3 .. r31, 33 .. 64 = fp0 .. fp31. The build table carries these as `regs_model` (names, order per class, the call
clobbers), and `regs --export` writes them into the snapshot (`regnames`, `regorder`, `regclobber`), from which
`rasim` takes its registers (x86's when a snapshot has none).

Where the PREFs come from: Spillcosts counts a copy between a value and a coloured value or a physical register
(AddPref 0x25d00, `ecx` = the value, `edx` = the register's symbol). PowerPC Spillcosts has four such sites and no
`lea` sites (x86 has six); the copy opcodes are 0x272, 0x7b, 0x293 and 0x270 (6251: 0x291 for 0x293). The build
table names them in `regs_pref_sites`.

The 12 events added to hooks.regs (13 .. 24; 6251's addresses in port-x360-6251.md section 5):

| event | site | logs |
|---|---|---|
| 13 neighbour | 0x28892 | a neighbour: gr, id, its register set, benefit, coloured, name |
| 14 its PREF | 0x2889f | the neighbour's PREF count for one register |
| 15 the set | 0x28901 | the value's own register set |
| 16 own PREF | 0x28908 | the value's PREF count for one register |
| 17 partner | 0x28a7e | a copy partner given one more PREF (coloured or not) |
| 18, 19 insert | InsertInList, 0x258ab | a value put back in the pop list: set, benefit, its PREFs (3 + 4) |
| 20 | InsertByBenefit | the same list, by benefit (the PowerPC build calls it where x86 has the inlined loop) |
| 21 `mov G,gr` | 0x27877 | use side: G copied from a coloured value |
| 22 `mov G,reg` | 0x27a1e | use side: G copied from a physical register; the 8th value is the source's kind, and only kind 2 (a register) counts |
| 23 `mov gr,G` | 0x27ae2 | def side: a coloured value copied from G (G new) |
| 24 `mov reg,G` | 0x27ce3 | def side: a physical register copied from G (G's last use, or the register is G's own symbol) |

The x86 probe for event 3 sits on ChoosePhysReg's entry; here it is in Color after the call (0x2bf7b), so events
13 .. 17 of a pick arrive before its event 3. c2regs (and the Rust parser behind `regs --log`) keeps them with the
popped value (event 2) and attaches them at event 3 (`POSTCHOICE`: hook 3 is not `@ChoosePhysReg`). Every probe was
checked with `portmatch.py probe`: it starts on an instruction boundary and no branch lands in its stolen bytes.

Measured **[C]** (/O2, `rasim check`, `registers: N of N int colourings predicted from the simulated state`):

| build | zlib 1.2.1, 54 functions | the 14 functions of section 1 | o_loop | GTA IV (6251) |
|---|---|---|---|---|
| 15.00.8153 | 1,304 of 1,304 | 714 of 714 | 14 of 14 | |
| 14.00.6251 | 1,424 of 1,424 | 795 of 795 | 6 of 6 | 121 of 121 (9 functions) |

0 state divergences everywhere: every value's register set and PREF counts at its pick, rebuilt by rasim from the
pops, the inserts and the Spillcosts events, are the ones c2 read.

The float class goes through the same ChoosePhysReg and is checked on a class view of the snapshot (port-x360-6251.md
5.3: class 1 renumbered and treated as class 0; `rasim CMD SNAP --class 1`). On this build `_RegName` has `d0` at 33,
so fp0 .. fp31 are 34 .. 65 (the table's `regs_model` had 6251's 33 .. 64 before; the float order is fp0 fp13 .. fp1
fp31 .. fp14 by name on both). 80 float-heavy GTA IV reconstruction sources (395 functions), `check` and `check
--predict`: 1,829 of 1,829 float picks, every float decision predicted, 0 state differences. **[C]**

`rasim check --predict` runs Color's loop as a model (port-x360-6251.md 5.2 has the decision events, at both builds'
addresses). zlib 1.2.1 /O2: 88 functions, 0 misses (list head 2,008 / 2,008, register 1,949 / 1,949, SpillObvious
2,166 / 2,166, spill / defer 59 / 59, split rounds 9 / 9, record numbers 123 / 123); /O1: 87 functions, 0 misses
(register 1,824 / 1,824, record numbers 74 / 74). The GTA IV sources above with this cl: 129 integer passes, one
miss (0x822C70B0: a split round c2 starts before the pass's first pop; 20 of 21 split rounds), record numbers 416 /
416. **[C]**

`regs --why V` prints the pick under the priority terms:

    why n (pop 5): prio 10 = 10
        register r11: weight -1, the lowest of 25 registers still allowed; ties with r4 go to the earlier register in the order
          the first allowed register in the order (r11 r10 r9 ..)
          not allowed: r10 r3
          r11      -1 = -1 its own preference (1 copy with r11: copy partner t88 coloured r11)
          r4       -1 = -1 its own preference (1 copy with r4: mov n,reg)

(6251, tests/data/x360_ops.cpp o_loop.) `rasim need SNAP reg:V=rN` and `rasim want` search the same edits as on
x86 (references per block, live ranges, colouring order, interference, preferences, copies); `noreg` / `pref` speak
of r3 .. r12 for calls and r3 .. r10 for arguments. `realize_ppc.py` applies the answers (docs/c2/realize.md
"Xbox 360"): blocks map to source lines through the PowerPC IL (Spillcosts' block probe logs the BB since 2026-12-20).

### 5.2 The vector registers

The vector class (5, vr0 .. vr127; `_RegName` 229 .. 356 here) is coloured by the same Color; port-x360-6251.md
section 5.5 has the decoder (`tools/ppcvmx.py`), the walk, the call clobbers (vr0 .. vr63), the 128-bit rasim build
and the measurements of both builds. What is this build's own **[C]**:

- **Two orders.** Before its walk ChoosePhysReg calls a target hook (0x10bf3e0c, `ecx` = the class, `edx` = the
  web): for class 5, when the register count `[0x10c2696c]` is 0x80, it sets `_RegOrders[5]` (0x10c304f8) to
  0x10c2ff50 (vr0, vr13 .. vr1, vr31 .. vr14, vr63 .. vr32, vr127 .. vr64; 6251's only order) if the web's byte +6
  (`fl6`, the `x` record of `regs --export`) has bit 0x80, else to 0x10c30158 (vr63 .. vr32 first, then vr0, vr13 ..
  vr1, vr31 .. vr14, vr127 .. vr64). The table key `regs_model.order_alt` carries the second order and the bit;
  `regs --export` writes it as `regorder_alt`, and rasim walks it for a web without the bit (`regset::order_for`).
  On 283 vector-heavy GTA IV sources: 2,528 of 2,528 vector picks with it, 1,950 without (a web without the bit
  lands in vr32 .. vr63 587 times of 644; with it in vr0 .. vr31 1,852 of 1,884).
- **Fewer vector webs.** Some vector values never reach Color here: x360_vec.cpp's v_add has no Color pass at all,
  and v_keep's 40 vectors (live across a call, in vr88 .. vr127 in the listing) are not webs; 102 vector pops on
  that file against 6251's 136. Those registers are assigned elsewhere and not checked.

## 6. Scheduling

Schedule (0xdba9c) runs before register allocation and again after Color, from dop2_GlobalRegAlloc, when
`[0x10c262d8]` is set (it is at /O2), and from dop2_CodegenFinish. **[C: traces]** Its helpers are x86's with moved
fields: DAGNODE prio +0x38 (x86 +0x2c), sort key +0x3c (+0x30), height +0x48 (+0x38), lex +0x44 (+0x3a), est
+0x40 (+0x34), flags +0x4e (+0x40), nsucc +0x26 (same). The static priority is the sum of node terms shifted by
the row at `[0x10c69cac]`, read at runtime: B −1, height 13, nsucc 8, C −1, −2, L 10, x87 store 0
(`sched_hwt`). SchSelectInstrs takes the cycle as its argument and returns how many it issued (two per cycle at
most: Xenon's dual issue). Latencies: OpSchedInfo word 2 is an instruction class 0..10, and a class × class
matrix at 0x10c340b8 gives producer → consumer latencies; they are logged per edge (6.2), not predicted.

### 6.2 The DAG edges and the issue model

The 14.00.6251 port (port-x360-6251.md 5.1) has the full description; 8153 has the same edge layout and a different
issue rate and slot test. **[C: read in code, checked by trace]**

- **Edge probe** `10bdb565` (in SchComputeStaticPriority 0xdb52b, the height loop; the same instruction pair as
  6251's d0989 and x86 15.00's 511d9ea1, found with `tools/x360/portmatch.py`): from, to, latency, type. Height = 1 +
  max(successor height + edge latency) holds for every node (x360_ops.cpp 392 of 392; 40 GTA IV sources 9010 of 9010). There is no
  producer latency: `c2sched --verify` prints each type's latencies as `latN`.
- **Units** as on 6251 (OpSchedInfo's second table `[0x10c69cb0]` = 0x10b1a478: word 2 the unit, word 1 the cost;
  unit count 0x10c33e7c, capacities 0x10c33e80). The slot callback (0x10c13921) differs: unit 0 (pseudo-ops) always
  passes, at most two nodes of nonzero units a cycle, and a unit is available when its busy count is <= 0
  (0x10c13393).
- **Issue rate** `[0x10c34ea0]`: 2, or 4 when `[0x10c35040]` and `[0x10c262ae]` are set, and 0 while a
  load-hit-store window is open (0x10c133b3 / 0x10c1331e: a load after a store to the same place waits 0x28 cycles,
  +0xf for the ops in the list 0x10c33ec0). The SchSelectInstrs hook logs the rate each cycle and the replay takes
  it from the trace; the stall window itself is not modelled. `--verify` matches x360_ops.cpp's picks 1,139 of 1,140
  (one slot-1 pick in o_loop's first cycle) and 299,626 of 299,662 on 40 vector-heavy GTA IV sources (heights
  81,006 of 81,006; static priorities 80,886 of 81,006). Until 2026-12-20 the replay read 981 of 1,140 and, on 40
  GTA IV sources, 8,096 of 26,509, blamed on stalls: 8153 logs a node's ready-list add more than once inside one
  select, the replay kept one entry per add and removed one at the issue, and the stale copy was "picked" in every
  later cycle. A `schedwant` replay of a perturbed DAG follows the traced rates while it still issues the traced
  order, then assumes 2 (its ready set comes from the DAG, so the double add never reached it).

### 6.3 The original's order: the PowerPC aligner (by alliebyte)

`schedwant --asm-vs ORIG` / `--image GAME.pe --va VA` place each region of the last Schedule run in our listing
and read the original's order from the words that differ there, with the PowerPC aligner by alliebyte (LSC4),
adapted from alliebyte/c2scope research/6251/alignment (`tools/x360/ppcalign.py`; the method, its abstentions and
the measurements are in port-x360-6251.md 5.2). On 8153: the code-less boundary is this table's
`sched_xenon.rows` (0x295; OPUSERLABEL is 0x317), and it holds on 30 GTA IV sources compiled with 8153 (199
code-less nodes, none emitted; 6,615 named nodes below it, all emitted, one `addi` folded into a frame address the
exception). 8153's last run schedules some regions twice (the same tuples again; the second order is emitted): the
aligner takes the last. Its pseudo-ops sit one or two numbers above 6251's: 0x281 / 0x282 lea (0x282 a slot's
address plus a constant), 0x283 loffs, 0x286 lau, 0x287 lal, 0x28c lcarry, 0x293 vmr; 52 machine opcodes were named
from votes (vector, FP, record forms). 827 of 837 regions placed right, 10 abstained, 0 wrong. No 8153 game image
was checked: the order verdicts are from controls on our own words. **[C]**

### 6.1 Symbol keys

SymAlloc (0xc7b5b) takes the kind in cl; temporaries have their own allocator (0xc7ea9, SymAlloc's tmp path as a
function: role `alloc2`, always class tmp). The symbol table is `[0x10c67684]`; per class a free list and a pool of
32-key blocks, read in SymAlloc / SymFree / SymInit **[C]**:

| class | alloc kinds | free list | pool | free (head kind) |
|---|---|---|---|---|
| tmp | 3, 6 | +0x2c | +0x24 | 3 |
| frame | 4, 5, 0xd | +0x30 | +0x18 | 0, 1, 2, 4, 5 |
| glob | 7, 8 | +0x34 | +0x1c | 6, 7, 8 |
| other | 9, 0xa, 0xb | +0x38 | +0x28 | 9 and above |
| (the model's hash) | 0, 1, 2, 0xc, 0xe, 0xf | none | +0x20, made on first use | |

SymInit makes the frame, glob, tmp and other blocks in that order and takes frame key 0 itself (`symkeys_init_used`).
SymFree (0xc7da7) walks the chain (probe 0xc7dbd: the member's key, the head's kind). The current line is
`[0x10c262c8]` (30 of 30 votes from matched functions that read x86's 0x51253cf0). Operand sorts: MscMergeSort
(0x7cfb8; list ecx, compare edx) is also called by the Fact*Sort family, so the role keeps the return-address test
(`symkeys_sort_ret` 0x10b89a00); OptLeftWeightTree's node is in ebp; the tree-node fields are x86's.

## 7. Not ported

- `scratch`: x86's scratch-register pass (eax/ecx/edx rotation) has no PowerPC counterpart here; temporaries are
  globregs.
- The x87 view, `regs --pieces`, `origin`, `regs_imm`: x86-only or not needed.
- `slots`: ColorStackElements (loose 0x61f41) and colorElemental are found, but the x86 packer's 18 probe roles
  encode x86 frames (ESP / EBP frames, parameter homes on the stack, the T >= 112 undo); PowerPC passes arguments in
  registers and addresses its frame from r1, so the roles need their own reading, not new addresses.
- `loadcse` (its own report), `merges`, `regmap`, `tsweep`: they compare x86 listings; PowerPC listings and a
  PowerPC alignment (x360check has the word compare) come first. `realize` has its PowerPC tool, `realize_ppc.py`.
  `icount` is ported (icount.md 3.2: a PowerPC listing reader and alignment keys, `--image GAME.pe --va VA --size N`
  for the original, the passes in the table's `icount_passes`); it runs loadcse's rules on the IL internally.
- The issue model's load-hit-store stall window (section 6.2): the rate is read from the trace, not predicted, so a
  `schedwant` replay of a changed DAG on 8153 assumes rate 2 once it leaves the traced order.
- `lift2il` / `il2c_lift`: x86 only. `x360check` is the comparison half of a PowerPC lifter.
- The c2s compile server has no Xbox toolchain: traced compiles of this build run locally under wine.
