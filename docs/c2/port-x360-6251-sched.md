# XDK 6274 (cl 14.00.6251): scheduler replay and checks on GTA IV functions

Additions to [port-x360-6251.md](port-x360-6251.md), which describes the build table `14.00.6251-xbox360`; read that
first. Contributed from the LSC4 project (a GTA IV decompilation built with this compiler). This page covers:
- **Section 1:** `c2trace regs` checked on 11 matched GTA IV functions.
- **Section 2:** the scheduler's helpers and globals, and the DAG-edge probe. `tools/x360sched/replay.py` replays both
  issue slots, and `tools/x360sched/edges.py` dumps a region's DAG edges.
- **Section 3:** the replay measured on a 126-build synthetic corpus.
- **Section 4:** what we learned trying to fix instruction order from the source.

It also adds a fallback that builds c2trace.dll with the host Visual Studio's x86 cl (vcvars32) when no `dll_build`
toolchain is set up. Build alias throughout: `--c2 6251` (or `C2_BUILD=6251`).

## 1. Validation on GTA IV functions

Eleven GTA IV functions that the LSC4 project has matched byte for byte against the game's code, all /O2, with no
inline asm, 75 to 168 instructions, and callee-saved registers in use. Their sources are in the LSC4 C++ repository
(`src/ADDR.cpp`).

| function | instr | rows | rasim terms ok | pops in order | callee-saved set = original's |
|---|---|---|---|---|---|
| 822EBAA8 | 142 | 35 | 294/294 | 38/38 | yes |
| 8273FF78 | 93 | 18 | 370/370 | 22/22 | yes |
| 8273CEF8 | 92 | 18 | 355/355 | 22/22 | yes |
| 8223D970 | 75 | 22 | 141/141 | 22/22 | no: original also has r17 |
| 827CB488 | 91 | 29 | 253/253 | 31/31 | no: original also has r20 |
| 826E9738 | 107 | 27 | 175/175 | 27/27 | yes |
| 82516D70 | 107 | 29 | 124/124 | 19/19 | yes |
| 82402168 | 112 | 28 | 58/58 | 15/15 | yes |
| 825482E0 | 168 | 46 | 89/89 | 33/33 | yes |
| 826F4288 | 112 | 26 | 81/81 | 27/27 | yes |
| 823F6A20 (extra) | 153 | 63 | 325/325 | 45/45 | yes |

Columns. *rows*: values that got a register in `regs --all-classes` (int, fp, vr), spill/defer rows left out.
*rasim terms ok*, *pops in order*: `rasim check` on `--export` (priority terms; the colouring order of the int pops,
re-pops after a deferral included, so it can exceed the row count).

Notes.
- Every priority term (2,265 over the 11 functions) and every pop total agreed, and the colouring order was
  predicted in every function.
- Against the game's code (the right column of `match.py`): in 9 of 11 the set of callee-saved registers the trace
  gives to values equals the set the original uses. In the other two the original uses one more register, below the
  trace's lowest: 8223D970 has r17 as the destination of six `lwz r17,-0x25ec(r3)` loads of globals, 827CB488 has
  `mr r20,r3` and `cmpld cr6,r3,r20`. Our own compile has the same `mr r20,r3` (so it is the compiler's choice),
  but the value is not in the `regs` table: a single-def temporary taken by the scratch pass, not by Color (not
  traced here). Of the 7 parameters of 8223D970 that the trace puts in callee-saved registers, 6 are
  loaded into exactly those registers in the original (`lhz r27,0xf0(r1)`, `r24` at 0xfc, `r23` 0xfa, `r22` 0xf8,
  `r21` 0xf6, `r20` 0xf2; the 7th, dest, is `mr r19,..`), and every register parameter of the other functions appears as `mr rN,rK` in the original's
  first 45 instructions. Not checked: every local's register against the listing.
- Events 6 and 12. **HandleCurrUncolorable (6) fired 0 times** in these 11 functions and in 150 more matched
  functions (3,000 to 14,000 bytes of source with loops, `work/val/scan.sh`; up to 623 pops and 36 SpillOrDefer
  calls in one function): as on every other build (port-1310.md, port-1500.md) it is not confirmed by a trace. **RemoveSplitGlobregs
  (12) fires**: 0 times in the 11, but in 16 of the 150, up to 53 times (821F3578; 8228C590 10 times, 821EA4D0 10).
  Smallest cases: 8253E7F0 (once; 32 globregs, 2 spills), 821E56D0 (2), 8272D728 (4). In the three small ones every
  gr it reports was also popped by event 2; in 8228C590 only 2 of its 10 distinct grs were (the others are not
  explained: probably split pieces made after the pops, not checked). Event 12 is therefore confirmed to fire at the
  right place in Color, not that its argument is right in every case.

## 2. Scheduler

`c2sched --c2 6251` works: the scheduler is 8153's (port-x360.md section 6) with the same DAGNODE offsets, the same
static-priority row and the same two-per-cycle issue. Every address below was found from Schedule's code (capstone
sweep of `.text`), not from an 8153 binary.

### 2.1 Functions and globals

| function | rva | how | tag |
|---|---|---|---|
| Schedule | d0e7b | 2 callers (dop2_GlobalRegAlloc with edx = 1, dop2_CodegenFinish); walks the blocks, per region calls the five below in 8153's order; traced twice per function at /O2 | C |
| SchBlockTail | d08a5 | Schedule's region cut: ends at tuple kinds 0x12 / 0x14 / 0x19 / 0x1b, OPEXIT (0x30c), or after 0x50 tuples (81, sched.md rule 2) | C |
| SchNeedSchedule | d090a | Schedule; returns 1 when the region holds 2 or more instructions (tuple+9 bit 0) | I |
| DagBuildGraph | 2aa2f | Schedule, per region, before the priorities; 24 callees in dag.obj's range | I |
| SchComputeStaticPriority | d0950 | heights by the backward walk (+0x48 = 1 + max(succ +0x48 + edge +0x14)), critical bit +0x4e & 1, prio +0x38 = six node terms each shifted by a word of the row at `[0x109532c0]` (helper d0805: shl, or shr for a negative count), key +0x3c = prio | C |
| SchSchedGraph | d0d6a | zeroes the units (102157), seeds the ready list, loops SchSelectInstrs over the cycle `[0x1091fd40]`, adds the costs (1021c3) and ticks the units (102176) | C |
| SchSelectInstrs | d0be1 | ecx = cycle; re-keys (1021f4) and re-sorts (d0b6d) the list, issues up to `[0x1091fb9c]` = 2 nodes into 0x1091fd58[], returns how many | C |
| SchAddToReadyList | d0ae2 | list insert by +0x3c desc, then the lex word +0x44 asc (compare d0844) | C |
| SchmdGetFuncUnit | 1023c2 | through `[0x1091fb90]`: the node's unit +0x4c, refused when a node issued this cycle has it or when 10218f says the unit is full | C |

| global | address | | tag |
|---|---|---|---|
| static-priority row (`_SchmdHWT_ptr`) | `[0x109532c0]` = 0x1091ebc4 | 8 words: -1, 13, 8, -1, -2, 10, 0, 0 (B, height, nsucc, C, -, L, x87 store, dynamic bonus): 8153's `sched_hwt` | C (set at 1023f7, rule 6 holds 100%) |
| OpSchedInfo | `[0x109532c4]` = 0x10819db0 | 0x293 rows of 12 bytes (latency, cost, unit); cost = column 1 (10210e). The table's `opsched` 1081bcb0 gives identical results in every check on this page | C (code) |
| issue rate, units | 0x1091eb8c (2), 0x1091eb94 (11 units), 0x1091eb98 (unit limits) | copied by 1023f7 to 0x1091fb9c / 0x1091fb94 / 0x1091fba0 (12-byte unit rows: limit, -, count, busy) | C (code) |
| ready list head / tail, exit node | 0x1091fd6c / 0x1091fd68, `[0x1091fd4c]` | | C (code) |
| issue array | 0x1091fd58 (3 slots) | | C (trace) |

Table keys (tools/c2builds/14.00.6251-xbox360.json): `hooks.sched` (Schedule and Globregs log the IL as 8153's; the
ready event logs +0x1c, +0x38, +0x48, +0x44, +0x26, +0x24, +0x4e, +0x40, the op, the unit +0x4c and the key +0x3c;
SchSelectInstrs logs the cycle at entry and the 3 slots at exit), `sched_ready`, `sched_cyc_entry`, `sched_hwt`,
`opsched`. **New on this build: the DAG-edge probe** (hook 5, which 8153 lacks): `0x108d0989` inside
SchComputeStaticPriority's height loop, `eax` = the node, `ecx` = its successor edge (+0xc the successor, +0x14 the
latency word, +0x16 the break kind, +0x10 logged as the type); the 5th value is the node's op, not a producer
latency, so `--verify`'s "edge latency by dep type" columns are not meaningful here. Rule 5 is checked with it.

Differences from x86 14.00 (sched.md): the row gives prio = height << 13 + nsucc << 8 + L << 10 (+1 x87 store);
the ready list is re-keyed each cycle: a node with est <= cycle gets key = prio + (7 if its unit's busy <= 0, 0 if
busy > 12, else (6 - busy) >> 1) (the row's 8th shift, 0). Only ties of prio feel the bonus. **[C: code]**
Edge latencies are large (50 on many true edges: OpSchedInfo rows (50, 1, 1)), so `est` matters more than on x86:
the selection rule ignoring est predicts 445 of 533 picks.

### 2.2 Measured (the stage's PASS bar)

Ten matched GTA IV functions (32 to 79 instructions, no inline asm), both
Schedule runs, only the named function:

| addr | flags | instrs | height | static priority | selection (slot 0) |
|---|---|---|---|---|---|
| 82288808 | /O1 | 33 | 56/56 | 56/56 | 40/40 |
| 8270A9A8 | /O2 | 42 | 50/50 | 50/50 | 41/41 |
| 825797B8 | /O2 | 41 | 44/44 | 44/44 | 34/34 |
| 824F1220 | /O2 | 33 | 56/56 | 56/56 | 46/46 |
| 82488B90 (Place) | /O2 | 67 | 134/134 | 134/134 | 101/101 |
| 82292F08 | /O2 | 79 | 126/126 | 126/126 | 89/89 |
| 82166C48 | /O2 | 49 | 59/59 | 59/59 | 41/41 |
| 82712E58 | /O2 | 32 | 70/70 | 70/70 | 56/56 |
| 827FC618 | /O2 | 49 | 83/83 | 83/83 | 50/50 |
| 826096B8 | /O2 | 33 | 50/50 | 50/50 | 35/35 |
| total | | | **728/728** | **728/728 (100%)** | **533/533 (100%)** |

`--verify`'s selection rule is upstream's (the max (prio, -lex) among ready nodes with est <= cycle, checked on the
first node of each cycle). `tools/x360sched/replay.py` replays both slots with the model of 2.1 (re-key, unit
conflict, unit limit, est <= cycle + busy, costs from OpSchedInfo): **728 of 728 picks** (533 slot 0, 195 slot 1).
On zlib adler32 (the stage 1 file): height 112/112, priority 112/112, selection 87/88, replay 111/112 (one slot-1 pick:
a node released by slot 0's issue in the same cycle). `--verify`'s "unit/busy model (simulate)" line is the x86 P6
model and does not apply to Xenon (`sched_model` is not set). **[C: traces]**

### 2.3 Reproduce

    export MSYS_NO_PATHCONV=1 C2TRACE_REMOTE=0 CCACHE=0
    uv run tools/c2sched.py --c2 6251 SRC.cpp --func NAME --keep K --verify -- /c /O2
    C2_BUILD=6251 uv run python tools/x360sched/replay.py K/c2trace.log:NAME
    C2_BUILD=6251 uv run python tools/x360sched/edges.py LOG NAME RUN REGION [LEX..]           # a region's DAG edges

Not verified: the dynamic bonus never decided a pick in these 10 functions (no tie of prio between eligible nodes on
units of different busy), so its formula is read, not seen; SchNeedSchedule's and DagBuildGraph's insides; the edge
type bits beyond what 8153 / x86 use; dependency breaking (break kind +0x16) and whether the region cut at 81
tuples behaves as x86's (825050F8's region 0 has 81); the Rust engine (`c2scope sched log`) on this build's logs
(not built here: the Python path ran).

## 3. Lab corpus

A synthetic corpus of before/after C++ pairs built by an LSC4 teammate (126 builds, 1,408 pairs, 2,816 sides; not
public), traced with this port. The corpus was only compiled; none of its scripts were run.

| step | result |
|---|---|
| stock `cl.exe` 14.00.6251, flags from builds.csv, outputs in `out/`: side hashes (raw bytes from the symbol to the next public code symbol of its section) equal to pairs.csv | **2,816 of 2,816** (126 of 126 builds compile) |
| the same hashes from the objects of the traced compiles (`trace/BUILD/*.obj`) | 2,816 of 2,816 (the hooks do not change the code) |
| builds traced (c2sched `--func '' --all`, one compile logging every function; plus one `c2trace regs --all-classes` compile) | 126 of 126, no failure |
| pairs with equal hashes ("identical" in both columns) | 525 |
| pairs with different hashes, traced | **883** |
| `replay.py` on every function of every log (both Schedule runs of each), picks replayed / total | **177,403 / 177,565 (99.91%)**: slot 0 131,430 / 131,430, slot 1 45,973 / 46,135 (162 misses, the same kind as 2.2's adler32 pick: a slot-1 node released by slot 0's issue) |

First scheduler divergence, by kind. Each side's last Schedule run (CodegenFinish) is aligned region by region by the
position of each instruction (lex). A region with another instruction count is `structure`; otherwise the first pick
(cycle, slot) where the sides issue different instructions is explained for each side, as why.py does, by the DAG edge
between the two instructions (or the unissued predecessor that keeps one back), latency (est > cycle), priority
(prio, height, nsucc) or unit; no divergence is `none` (same issue order in every region; the code differs in an
operand or outside a scheduled region). A pair counts under the variant side's reason.

| technique | pairs | priority | memory edge | register edge | latency | unit | structure | none |
|---|---|---|---|---|---|
| typed-selector-only | 90 | 0 | 0 | 1 | 0 | 0 | 89 | 0 |
| both | 90 | 0 | 0 | 1 | 0 | 0 | 89 | 0 |
| index_to_end_cursor | 72 | 4 | 0 | 0 | 0 | 0 | 68 | 0 |
| index_to_counted_cursor | 71 | 3 | 0 | 0 | 0 | 0 | 63 | 5 |
| immutable_snapshot_to_const_ref | 72 | 24 | 0 | 0 | 0 | 0 | 30 | 18 |
| precompute | 48 | 0 | 0 | 0 | 0 | 0 | 48 | 0 |
| DECIMAL_PROMOTION | 48 | 0 | 0 | 1 | 0 | 0 | 47 | 0 |
| countdown | 48 | 0 | 0 | 0 | 0 | 1 | 45 | 2 |
| child | 35 | 0 | 0 | 0 | 0 | 0 | 35 | 0 |
| guard | 35 | 0 | 0 | 0 | 0 | 0 | 35 | 0 |
| carry | 35 | 0 | 0 | 0 | 0 | 0 | 35 | 0 |
| args | 33 | 7 | 0 | 1 | 1 | 0 | 18 | 6 |
| stores | 34 | 7 | 0 | 2 | 1 | 0 | 13 | 11 |
| reuse | 43 | 3 | 0 | 0 | 0 | 0 | 15 | 25 |
| early | 48 | 1 | 0 | 0 | 0 | 0 | 12 | 35 |
| NAME_COMPONENT | 12 | 0 | 0 | 2 | 0 | 0 | 6 | 4 |
| signed_end | 48 | 0 | 0 | 0 | 0 | 0 | 0 | 48 |
| 9 techniques with 1 to 4 pairs each | 21 | 2 | 0 | 0 | 1 | 0 | 12 | 6 |
| **total** | **883** | **51** | **0** | **8** | **3** | **1** | **660** | **160** |

Reading: most variants change the instruction count of the first scheduled region (660 of 883), so the scheduler
sees another input rather than deciding another way. Where the count is equal, 51 first divergences are priority
(ht + ns), 8 a register edge (true, anti: a register reused), 3 latency, 1 unit, and none a memory edge. 160 pairs
issue in the same order everywhere (`signed_end` all 48: only an operand differs). The register notes
(callee-saved set, colouring order by variable, first differing register) are in the CSV; temporaries are matched by
their order, since their numbers differ per compile.

Not verified: that changing the decision named for a pair (what-if) gives the other side's order; that the variant
side's reason is the right one to count (the baseline side's is in the CSV); the first-divergence region index counts
scheduled regions only (regions with fewer than 2 instructions are not logged); the register notes cover the
register candidates (globregs) only, not the scratch pass; the 162 replay misses are not classified one by one.

## 4. Fixing instruction order from the source: a negative result

We tried to turn the trace into matches. For each of 20 near misses whose only difference is instruction order,
`why.py` (an LSC4 tool, not included) named the deciding step in 18:
- priority: 9;
- a DAG edge: 6;
- latency: 2;
- a unit conflict: 1.

The other 2 differ across a branch. For 3 of them, each with a different kind of decision, we wrote 15 source edits
aimed at flipping that decision, and none reached the game's order. The deciding facts were:
- a chain of `volatile` stores;
- possible aliasing through a buffer whose address escapes to a call;
- latency in the first Schedule run.

The edits either left the code unchanged or changed register allocation. Section 3's corpus agrees: of 883 rewrites
that changed the code, only 63 changed the issue order with the same instructions in every region. So on this
compiler, the trace explains an order difference well, but a source edit rarely flips it on its own.
