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
  484,917 counters; 34 skipped as above) RESULT_ALL.
- **Flow conserved.** In every block of the 24 functions over the whole corpus. With all 10,292 functions on
  deflate.c and inflate.c: every block except two, both explained: `__security_check_cookie`'s `rep ret` (counted as
  a fall-through until `rep ret` was treated as a return; fixed) and the thread pool's worker loop above.
- **Against a known run.** On zlib's deflate.c with /O2: `dop2_Codegen` (100971a0) and `dop2_PreLowerGlobalOpts`
  (1004ef00) entered 22 times each, which is the number of functions in the listing (22 `PROC`s); c2trace hooks on
  the same compile (`c2trace.py --c2 17.00 -H @dop2_Codegen@4 -H 100e5600`, `C2TRACE_FUNC=` empty) count 22 entries
  of dop2_Codegen and 5,000 of SchSelectInstrs; c2count counted 22 and 5,000.

Corpus: zlib 1.2.3 (14 files), IJG jpeg-6b (48 library and tool files), and three small C++ files written for it
(a class hierarchy with virtual calls, exceptions and `shared_ptr`; word counting with `unordered_map`, `map` and
lambdas; a matrix class with a switch and Gaussian elimination), each under /O1, /O2 and /O2 /GL + link /LTCG
(C++ with /EHsc).

## Overhead

OVERHEAD_TEXT

## Files

- tools/c2count.py: setup, plan, run, batch, report, show
- tools/c2count_dll.c: the DLL (no CRT; built by `setup` with the x86 cl c2trace.dll uses, `dll_build` in the table)
- work/c2count/BUILD/: the counting toolchain (VC/Bin copied, c2.dll patched, c2count.dll; INCLUDE, LIB, SDK linked)
- tests/probes/c2count.py: setup, a plan, a counted compile identical to the stock one, flow conserved, the entry
  count of dop2_Codegen equal to the listing's function count

Debugging switches for `plan` (environment): `C2COUNT_BARE=1` writes the copies without counter code (all counts 0:
tells a relocation problem from a counter problem), `C2COUNT_SAVEALL=1` (or a list of counter kinds, `block,nt,
taken,slot,ext`) wraps those counters in pushfd / popfd whatever the liveness says.
