# c2count: block, branch and jump-table counts inside c2.dll

`tools/c2count.py` counts how often each basic block, each direction of each conditional branch and each jump-table
target of chosen c2.dll functions runs while the compiler compiles ordinary code. The counts add up over any number
of cl (and `link /LTCG`) runs and over c2's threads. The compiler's output does not change: every object (and every
/LTCG image) can be compared with a stock compile of the same source (`--verify`).

What it is for: a profile-guided build of c2.dll (Visual C++ 2012's c2.dll was built with /LTCG:PGO) chose block order,
cold sections and inlining from a training profile that Microsoft never shipped. Counting the shipped c2.dll while it
compiles ordinary code approximates that profile, function by function, for a decompilation that has to reproduce
those choices (c2force's `counts` line, docs/c2/c2force.md "Profile counts").

Default compiler: c2.dll 17.00.61030 from `VC/bin/x86_amd64` (the x86-hosted compiler that makes x64 code; image base
0x10000000, sha256 0108f8b0..., build table tools/c2builds/17.00.61030-x64.json). `--c2 BUILD` picks another x86-hosted
c2.dll that has a build table and a toolchain in work/toolchain/c2-BUILD.

## Quick start

```sh
uv run tools/c2count.py setup                         # once: work/c2count/17.00.61030-x64/ (copy of VC/Bin, patched entry)
# the functions: VA[:SIZE][+COLD:SIZE..], or VAs looked up in a functions.csv (va,size,cold,...,names)
uv run tools/c2count.py plan --csv ../MSVC-2012-Decomp/data/functions.csv 100e5600 10184d70 --out plan
uv run tools/c2count.py batch --plan plan --out counts --verify --mix O1=/O1 --mix O2=/O2 --mix GL="/O2 /GL" src/*.c
uv run tools/c2count.py report --plan plan counts --check [--by-mix] [--func SchSelectInstrs] [--json out.json]
uv run tools/c2count.py show --plan plan SchSelectInstrs    # the counted copy, disassembled
```

`run --plan P --out D [--verify] -- CL ARGS` is one compile. `batch` runs every source under every mix (default O1
and O2), `--jobs N` at once, `--flags` added to every mix; a mix with `/GL` compiles `/GL` and then links the object
alone with `/LTCG /DLL /NOENTRY /FORCE:UNRESOLVED`, so c2 runs in link.exe (also counted). Each mix writes its count
files to its own directory under `--out`; `report` sums every `c2count-*.bin` under the directories it is given and
`--by-mix` prints each directory's counts as well.

Report lines:

```
[all] ?LpAddNewChildLoop@@YIXPAPAUtagNATURALLOOP@@PAU1@@Z 101880e0  entries 15
  block 101880e0..101880e7 hits 15         jcc 101880e5 taken 3 not-taken 12
  block 101880e7..101880eb hits 12         (ret)
  block 101880eb..101880f4 hits 4          jcc 101880f2 taken 1 not-taken 3
  block 101880f4..101880f8 hits 3          jcc 101880f6 taken 0 not-taken 3
  block 101880f8..101880fd hits 3          (ret)
# check: flow conserved in every block
```

`entries` is how often the function was entered at its entry (calls and tail jumps). A table jump prints
`table VA: TARGET:HITS ...` (the slots that share a target added). `(from outside N)` on a block: entries into that
block from code other than the function's own (a jump from another function, an exception handler's continuation).
`--json` writes the same per function and view.

## How it counts

c2count.dll is loaded by the same entry-point cave c2trace uses (tools/c2trace.py `cave`, with the DLL name
c2count.dll); without `C2COUNT_PLAN` in the environment it does nothing, so the copy compiles like the stock compiler.

**Whole-function copies.** `plan` decodes each function with capstone from c2.dll's bytes: recursive descent from the
entry (hot range and cold pieces are one function), jump tables followed, blocks split at every branch target, and it
writes a copy of every function, block by block, into a position-independent blob:

- each block starts with a counter: `lock add dword [c], 1; jnc +7; lock inc dword [c+4]` (64-bit, atomic per
  thread: c2 17.00 runs threads, `_beginthreadex` and a thread pool);
- a jcc becomes `jcc taken-stub` (rel32) followed by the not-taken counter; the taken stub counts and jumps to the
  target's copy. Both sides are counted, so `taken + not-taken = hits` is a check, not a definition;
- a table jump `jmp [idx*4 + T]` becomes `jmp [T' + idx*4]` with a new table of per-slot stubs (count, then jump to
  the target's copy). When the table's size is not certain (no `cmp idx, N` directly followed by `ja` / `jae` with
  nothing writing idx before the jump), the copy first checks the index and sends an index past the counted slots
  through the original table;
- every other instruction is copied unchanged (32-bit x86 has no ip-relative operands); rel32 calls and jumps to
  code outside the function are re-aimed; absolute c2 addresses in copied instructions (c2.dll's .reloc entries)
  move with c2's load address (c2.dll is ASLR-enabled and does not load at 0x10000000 under wine).

**Flags.** A counter changes the flags. It is wrapped in `pushfd` / `popfd` only where the flags are live: a
least-fixpoint liveness over the function's blocks (an instruction that reads a flag, `adc`, `setcc`, `cmovcc`, a
jcc, makes them live; `cmp`, `test`, `add`, `sub`, `and`, `or`, `xor`, `neg`, `imul`, `call` kill them; `inc`, `dec`
and shifts pass them through; a successor outside the function counts as live).

**Head patches.** In c2.dll itself only block heads are written: a 5-byte `jmp` to an "entry stub" (count the entry
from outside, then jump to the block's copy) at every block of 5 bytes or more. The function's entry is one of them,
so every call lands in the copy, and from then on control stays in the copy. The other patched heads catch entries
that do not come through the function's own code: an exception handler's continuation address, a jump from another
function. `plan` scans all of c2.dll's .text for rel32 calls and jumps and makes every target inside a planned
function a block head (`entered from other functions at ...` in the plan's notes). An entry block shorter than 5
bytes takes the jmp over the next block's head only when the function sets up no exception frame (no `fs:`); those
heads are then entered only from inside (noted). A function whose entry block is too short otherwise is skipped.

**Counters on their own pages.** The counters are in a read-write allocation of their own, the code in a read-execute
one. With counters on the same page as the copied code, every counter write made the x86 emulator (Rosetta, under
wine on Apple silicon) treat the page as self-modifying code; multi-threaded compiles then hung or failed with C1001
at random. Keeping code and counted data apart also avoids self-modifying-code machine clears on real x86.

At process detach c2count.dll writes `%C2COUNT_OUT%\c2count-<pid>-<tick>.bin`: a header (magic, plan id, counter
count, status) and the 64-bit counters. A status other than 0 means nothing was patched (the plan was unreadable, or
a patch site's bytes were not the plan's: another c2.dll); `report` lists such files.

### What it does not count, and what it cannot plan

- Code no descent reaches (no jump from the entry, the tables or another function leads there) is listed as a `gap`
  in the plan's notes and runs uncounted if it ever runs. Padding (int3, nop forms, a dead `jmp short` over padding)
  and byte index tables are not gaps.
- A table slot that goes outside the function's ranges (a cold piece missing from the list) is counted as an edge;
  its code is not.
- Skipped at plan time, with the reason: an entry block too short for the jmp in a function with an exception frame,
  `loop`/`loopne`/`jecxz`, code that decodes two ways (overlapping instructions), a function whose ranges overlap
  another listed function's (`__SEH_prolog4` / `__SEH_epilog4` share code).
- Counts are per process 64-bit; a process that is killed (TerminateProcess, a crash) writes nothing.

### The flow check

`report --check` checks every block: hits = entries from outside + the incoming edges, where an edge from a jcc is
its taken or not-taken count, an edge from a table slot that slot's count, and an edge from a block that ends in a
jmp or falls through that block's hits. The last assumes the block ran to its end, so two things show up as
differences and are not counting errors: a thread that blocks inside a block forever (c2's thread pool workers,
`ThreadPool::Thread::Main`, are killed at process exit inside their wait) and an exception that leaves a block
mid-way. A jcc block also reports when `taken + not-taken != hits`.

## Validation (2026-12-20)

- **Output unchanged.** Every compile of the corpus below, counted and stock, gave the same object bytes (COFF time
  stamp masked), and every `/GL` + `/LTCG` link the same image (PE time stamp and checksum masked): 195 of 195 with
  the 24 functions below; with every function of MSVC-2012-Decomp's data/functions.csv counted (10,292 functions,
  484,917 counters; 34 skipped as above) 130 of 130 (zlib and jpeg-6b under /O2 and /O2 /GL, the C++ files
  under /O2 /EHsc and /O2 /GL /EHsc).
- **Flow conserved.** In every block of the 24 functions over the whole corpus. With all 10,292 functions over the
  130 compiles: in every block but one, `ThreadPool::Thread::Main`'s wait (101aa715: its workers are killed at exit
  inside the block before it, as described above). An earlier run also caught `__security_check_cookie`'s `rep ret`,
  then decoded as a fall-through; it is a return now.
- **Against a known run.** On zlib's deflate.c with /O2: `dop2_Codegen` (100971a0) and `dop2_PreLowerGlobalOpts`
  (1004ef00) entered 22 times each, which is the number of functions in the listing (22 `PROC`s); c2trace hooks on
  the same compile (`c2trace.py --c2 17.00 -H @dop2_Codegen@4 -H 100e5600`, `C2TRACE_FUNC=` empty) count 22 entries
  of dop2_Codegen and 5,000 of SchSelectInstrs; c2count counted 22 and 5,000.

Corpus: zlib 1.2.3 (14 files), IJG jpeg-6b (48 library and tool files), and three small C++ files written for it
(a class hierarchy with virtual calls, exceptions and `shared_ptr`; word counting with `unordered_map`, `map` and
lambdas; a matrix class with a switch and Gaussian elimination), each under /O1, /O2 and /O2 /GL + link /LTCG
(C++ with /EHsc).

## Overhead

Times are wall-clock under wine on an Apple silicon Mac (x86 code translated by Rosetta), counted against stock
compiles of the same files in the same batch, with `--jobs 2`:

| functions counted | counters | zlib + jpeg-6b (C) | C++ files |
|---|---|---|---|
| 24 (MSVC-2012-Decomp's test list) | 1,203 | 458.6 s against 458.4 s, x1.00 (186 compiles) | 45.6 s against 45.3 s, x1.01 (9) |
| all 10,292 of data/functions.csv | 484,917 | 389.4 s against 170.1 s, x2.29 (124: /O2 x2.20, /GL x2.34) | 29.6 s against 13.2 s, x2.24 (6) |

With every function counted, each process pays about 0.8 s up front (reading the 18 MB plan, writing 3.9 MB of
counts at exit; an empty file compiles in 1.6 s against 0.9 s). The rest is the counter code itself: a counter is
three instructions where the flags are dead (`lock add`, `jnc`, and the rarely taken `lock inc`), five where they are
live. A /GL mix pays the fixed cost twice (cl and link). There is no int3 or exception per hit and no
self-modifying code.

## From counts to a `counts` line

`counts` turns the counts of one function into a c2force `counts` line (docs/c2/c2force.md "Profile counts") for the
source of that function, so a decompiled function can be compiled under the profile the corpus gave:

```sh
# 1. one compile of the source that is byte-exact with the original, with the counters placed but no profile:
#    the project's forced lines (prove_layout's marker, or a c2force directive file) plus countsmap and speed off
uv run tools/prove_layout.py --repo DECOMP --keep K 0x10119740 --with countsmap: --with speed:off
# 2. the line, from that compile's listing and log
uv run tools/c2count.py counts --plan plan counts --va 10119740 \
    --func '?ExternalQueryInterface@CObjectContrib@@QAEHPBU_GUID@@PAPAX@Z' \
    --asm K/10119740/forced/interface_queries.asm --log K/10119740/forced/c2trace.log [--mix O2] [--json map.json]
# ?ExternalQueryInterface@CObjectContrib@@QAEHPBU_GUID@@PAPAX@Z 10119740: 3 of 3 branches of the original mapped
#   by the counters' places in the byte-exact build
counts ?ExternalQueryInterface@CObjectContrib@@QAEHPBU_GUID@@PAPAX@Z entry=68 fill L2#1=0/68 L2#2=0/68 L2#3=0/0
```

`countsmap FUNC` (docs/c2/c2force.md "Profile counts") makes c2 place its branch counters (PogoAnnotateTuples) and
then compile without a profile, so a byte-exact build stays byte-exact; `countslog` output then ends with the final
code: every instruction's length (`countscode`) and each jump with its target label, condition and counter
(`countsjump`). c2 keeps a branch's counter on its jump through layout, so a counter is tied to an instruction of the
final code, not to a source line. `speed FUNC off` is needed because the counters are read as for a profiled compile
(so their numbers are those of the later `counts` compile) and a profiled function is otherwise compiled for speed.
On MSVC-2012-Decomp's 90-function sample the countsmap build was byte-exact for 88; the other two (0x101b1ed0, 0x1015d190) are
exact with the project's forced lines alone and differ with countsmap (not examined; the converter then says the
listing is not the original's code and aligns approximately).

How it maps (`--map code`, the default when the log has a `countscode` line and the listing is the original's code):

1. Our instructions: the `countscode` lengths are paired with the listing's instructions in order (the listing's
   `npad` has no tuple), and each piece's bytes are checked against the original's (base relocations and rel32
   operands masked). Not the same code: `--map approx` (below).
2. Each conditional jump of the original (from the plan) is the listing instruction at its offset; its tuple's
   `countsjump` names the counter (a rotated loop's guard copy reads `@a+2`, `sub 1`). A counter that
   belongs to an inlined helper (`own`) is not one of the function's: the jump is listed as unmapped, with the
   helper's name (its counts go on the helper's own line, `cK` for one copy).
3. Orientation, the original's taken arm against the counter row's taken arm: the jump goes to the label the row
   names (`lab`); else the condition codes (the row's IL code against the jump's x86 code, either signedness); else
   the row's label right after the jump (it falls there) or after a `jcc; jmp label` pair. On the sample the label and
   the condition codes agreed at all 120 jumps both decided; the label-after-the-jump rule disagreed once (c2 reused
   the label at another place), so it comes last.
4. Counts: a row one jump maps gets `L<l>[#k]=T/F`; a rotated loop (two jumps of one row, one backward or a guard
   counter) gets the bottom test in `@a`/`@a+1` and the guard in `@a+2`/`@a+3`.

`--map line` is the older method (each original branch to a counter row by source line and the lines of its two
arms); it is still used when the log has no final code (a log from before countsmap, or a function c2 did not
compile). It cannot tell copies of one line apart (inlined helpers, loops c2 copied): on the sample it gave no key
for ExternalQueryInterface's three counters (all on one line) and summed an inlined `wcslen` loop's jump into a
counter of check_file.

A loop the original keeps as written, which `fill` marks rotatable (`filled: loop test` in the log of a
`counts FUNC entry=1 fill` compile, passed with `--loops LOG`), gets `bi@a.0=0:0:0` (an instrumented build's record of
a loop that was not rotated) only on a second line, `# alt:`: on the sample, adding it unconditionally made 7
functions that are exact without it differ, while 3 needed it (0x101a61e0, 0x10156350, 0x101b0bf0). Compile both
when the first is not exact.

What it does not fill in, each named on a `# unmapped:` line with the reason:

- `c2 made this jcc after the counters, it has none`: a switch lowered to compares, an intrinsic's loop (`wcslen`),
  or a test c2 added after PogoAnnotateTuples. 30 jumps in 11 of the sample's 90 functions. `fill` derives them.
- `a compare c2 made from a switch (counter 0)`: the jump carries the switch's range-check probe. 4 jumps, 1 function.
- `no branch of the original (folded, merged or made by c2 later)`: a counter row no jump of the original maps to
  (the branch was folded or merged before the code was final). 12 rows in 11 functions.
- jump tables: their hits per target are printed; `switch@L` keys need the case values (the sample had none).

**Open functions (`--map approx`).** Without a byte-exact build (`--map auto` falls back to this when the listing's
code is not the original's), the converter aligns the original's basic blocks with the listing's. Each block's
instructions are normalised: registers, frame offsets and relocated values masked, calls by callee name (a callee
the plan does not name is `?` on both sides). Anchors are the entry and blocks that alone on each side hold one call
target, constant or displacement. From each matched pair the alignment spreads to the successors: a jcc's two arms
either way round, scored by their similarity and by the condition (the same jcc or its negation); a switch's cases
by index (the plan's table slots against the listing's `DD` entries); `jmp`-only blocks are passed through; a pair
of dissimilar blocks is moved one block further on either side when that pair is clearly more alike (a block one
build split or added). A jump of the original gets a key only when:

- its block is matched and its similarity is at least `--strict` (default 0.6);
- the arms' match is decided, and it agrees with the condition codes. When the codes do not pair (another compare),
  the arms' scores must be 0.5 or more apart. A condition that contradicts the arms is never enough.

Every other jump is a `# unmapped:` line with the reason and its numbers (`not sure enough`, `its block is not
matched to one of ours`, `our matching jcc has no counter`). `--json FILE` also lists every candidate with its
similarity, margin and condition agreement (`candidates`), for tuning `--strict`.

Measured on the sample by degrading the byte-exact builds and checking the approximate mapping against the exact one.
Each of the 86 functions with a byte-exact countsmap build and counts had 325 branches with a truth. A: the
crude build, a flat profile (`counts FUNC entry=1000 fill`) compiled for speed, so other instructions and another
block order. B: the build without the project's forced lines, so another block order:

| | precision | recall | under 60 bytes | 60 to 119 | 120 or more |
|---|---|---|---|---|---|
| A, `--strict 0.6` | 317 / 317 | 317 / 325 (98%) | 137 / 137 | 162 / 169 | 18 / 19 |
| A, `--strict 0` | 320 / 320 | 320 / 325 | | | |
| B, `--strict 0.6` | 320 / 320 | 320 / 325 (98%) | 135 / 137 | 167 / 169 | 18 / 19 |

(A also maps 13 jumps that have no counter in the exact build, which cannot be checked.) Before the condition rule
above, 5 keys over the two builds were wrong, all of them orientation: 3 where c2 reused a label tuple at another place
(now the condition codes decide orientation before the label), 2 where the arms' scores contradicted the condition.
`--strict` hardly matters on functions this small: the condition codes carry the decision.

Limits. These builds are of the same source; an open function's draft differs more. On LgoEvaluateZero (0x1006d150,
an open function of 4,471 instructions and 453 jumps; its draft has 3,355 instructions against the original's 3,291
in the hot range) the alignment matches 492 of the original's 628 blocks and maps 221 of the 453 jumps (10 s);
the rest are 145 `not sure enough` (most with a similarity of 0.5 to 0.6), 77 in blocks it could not match and
245 counter rows no jump maps. There is no truth to check those 221 against. `fill` derives what is not given, so
a partial line is still consistent, but an unmapped hot branch gets fill's even split. The converter needs a /FAs
listing: an /LTCG-only function such as NColBestCoverage (0x1006a030) has none, and `counts` cannot map it.


**Results on 90 functions (2026-12-20).** MSVC-2012-Decomp's `forced` functions (a 90-function sample, each
byte-exact with its project lines), counted over the corpus below. Each was compiled with nothing but the converter's
`counts` line and `speed FUNC off`, and compared with the original. 73 ran in the corpus (17 never ran: entry 0):

| | flat `entry=1000 fill` | line method | counters' places |
|---|---|---|---|
| byte-exact, of 73 | 11 | 30 | 37 (40 with the `# alt:` line) |
| under 60 bytes (32) | 8 | 21 | 20 (23) |
| 60 to 119 bytes (38) | 3 | 9 | 15 |
| 120 bytes or more (3) | 0 | 0 | 2 |
| with a cold piece (11) | 0 | 1 | 7 |
| original branches mapped (of 379) | | 265 | 341 |
| functions with no `# unmapped` line | | 35 (22 exact) | 61 (34 exact) |

Two that the line method got exact are not: it left out keys the counters' places give (0x10197690's second copy
of a test, 2120/0; eight more keys in 0x10134fd0), and with them the line no longer gives the original's order,
so there the corpus counts and the original's profile disagree. What is left: 29 have the right code in another block order and 6 differ in code (DIFFERS; not examined). Three of the cold-piece functions that are not exact were read by hand, and in each the
original's order contradicts the corpus counts, not the mapping: CoffGetOffset's first test is taken 937 times and
falls 806 times in the corpus, and the original lays out the falling arm first (the same line with the two counts
swapped gives the original); PtInlCGPathMixesSegments's first test is taken 103 of 126 times here, and the original
treats the taken arm as the rare one; InlSetConsts's `flag & 2` arm never ran here, and the original keeps it in the
hot piece. The fourth, WillEmitWarning, is refused as inconsistent: a switch c2 lowered to compares, whose counter
needs a `switch@L` key. The line method failed on cold-piece functions for another reason: most of them are copies
of one source line (ExternalQueryInterface's loop of three tests on one line, 5 functions), which only the
counters' places tell apart.

**Results (2026-12-20), an earlier run.** 15 of MSVC-2012-Decomp's 20-function test list of small `forced` functions
(the other five were skipped because the run read a stale local `main`; all 20 are on its origin/main), counted over the corpus below (O1, O2 and GL
summed), each compiled with nothing but its `counts` line and `speed FUNC off` (the project builds /O1; under a
profile c2 compiles a function with counts for speed, which gave 2 to 28 bytes more code in every case): **8 of 15
byte-exact with no `layout` line** (WpaSSAIsConstValidForGlobProp, LpAddNewChildLoop, MdmIsFirstInstruction,
MscAvoidGlobalRefetching, SSSetIsWpaNoConst, AcquireShared, ECGGetEscapingTypesFromEntryPoints, FbvCmp). Controls
(MSVC-2012-Decomp's run over the same 15): `speed off` alone gives 0 exact; a flat profile,
`counts FUNC entry=1000 fill` + `speed off` (every branch even), gives 3 (0x101a7b80, 0x1011b030, 0x10052dc0) against
the measured counts' 8. The other 7 have the right code in
another block order: the corpus's branch odds are not the training run's at some branch (FindNextEntryMarkedForInstantiation:
`sym` is null at 164 of 245 first tests here, and the original's order needs the non-null arm at 51% or more), or a
branch is unmapped (RgnFindContainingKind, ItfUseOrDefInRange, ExceptPrevInstrOrLab, which never ran here, and
LurGetRotateOpcode, a switch c2 lowered to compares). Per mix (`--mix`): O1 alone 7, O2 alone 7, GL alone 8;
10 of 15 are exact under at least one mix. RgnFindContainingKind and LpAddNewChildLoop are exact under O1 and O2
but not GL. DD_SubscriptNotCanonical, WpaSSAIsConstValidForGlobProp and SSSetIsWpaNoConst are exact only under GL
(the last two run only in an /LTCG link; with O1 or O2 alone their entry count is 0). So the mix matters, function by
function, and no one mix explains all of them.

## Files

- tools/c2count.py: setup, plan, run, batch, report, show, counts
- tools/c2count_dll.c: the DLL (no CRT; built by `setup` with the x86 cl c2trace.dll uses, `dll_build` in the table)
- work/c2count/BUILD/: the counting toolchain (VC/Bin copied, c2.dll patched, c2count.dll; INCLUDE, LIB, SDK linked)
- tests/probes/c2count.py: setup, a plan, a counted compile identical to the stock one, flow conserved, the entry
  count of dop2_Codegen equal to the listing's function count; the converter on three functions
  (tests/data/c2count: their plan entries and counts, countsmap listings and logs): copies of one line, a loop of
  three copies, orientation by label and condition code, `--map approx` on an exact build

Debugging switches for `plan` (environment): `C2COUNT_BARE=1` writes the copies without counter code (all counts 0:
tells a relocation problem from a counter problem), `C2COUNT_SAVEALL=1` (or a list of counter kinds, `block,nt,
taken,slot,ext`) wraps those counters in pushfd / popfd whatever the liveness says.
