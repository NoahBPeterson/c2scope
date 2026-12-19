# Static equivalence judge (`tools/judge.py`)

Is a non-matching draft *right* (it only compiles differently) or *wrong* (it does something else)? bdiff and rdiff
measure how close the bytes are; they cannot tell. Mount & Blade 0x4db660, `((UiA*)row[2])->f184`:

| source | bdiff | rdiff | judge |
|---|---|---|---|
| `f184 = 1` (the draft) | 9 | 2 | MISMATCH: ours stores `1`, the original `or(1, ld(...))` |
| `f184 \|= 1` | 48 | 7 | EQUIVALENT |

Both byte scores prefer the wrong source. The judge compares what the two codes *do*.

```sh
uv run tools/judge.py SRC --func F --asm-vs orig.s [--show] -- FLAGS      # compile ours, judge
uv run tools/judge.py --listing ours.asm --func F --asm-vs orig.s          # an existing /FAsc listing
uv run tools/judge.py export rows.jsonl -o jobs.jsonl --symbols mb=DIR ...  # rows {id, func, orig, asm}: decode here
uv run tools/judge.py run jobs.jsonl -o out.jsonl --jobs 4 --timeout 300   # standard library only: runs anywhere
uv run tools/judge.py mutants jobs.jsonl --ids FILE -o mutants.jsonl       # the soundness check below
uv run tools/judge.py hints out.jsonl --out DIR [--project mb]             # the pairings, one <va>.json per row
```

Batches: decode with `export` (capstone, cheap), judge with `run` on another machine if the local one is busy: each
job is its own subprocess with a timeout and a comparison budget, so no function can take the machine's memory.
`--symbols` takes a project's symbol files (`VA name` lines: Mount & Blade `symbols/slices`, Spore `symbols`).

## 1. Model

Both functions are executed symbolically. Every register, local stack slot and x87 stack entry holds an
expression over entry values; memory is a sequence of effects. What instruction selection, register allocation and
scheduling change does not survive the translation:

- linear forms: `add`, `sub`, `lea`, `inc`, `dec`, `neg`, `shl` by a constant, scaled indices all become one sum;
  `and` / `or` / `xor` / `mul` / float `add` and `mul` are flattened and commutative;
- `test r, r` is `cmp r, 0` for the conditions where the flags agree; a `sub` sets the flags of `cmp`; arithmetic
  sets "result" flags (`e`, `ne`, `s`, `ns` against 0); `xor r, r; setcc r8` is a zero-extension;
- loads are values: `ld(size, address, the stores and calls that may alias it)`. A folded load and a separate one
  are the same; a split read-modify-write and `or [m], 1` are the same;
- a local stack slot is a variable named by its offset from the entry esp; pushes are state (call arguments), not
  memory; once any local's address escapes (`lea` of a frame address), locals are memory with a paired address;
- effects compared: stores (address, value, size), calls (target, stack arguments, ecx for thiscall and virtual
  calls, ecx/edx for fastcall; the callee's stack cleanup from our decorated name), `rep` string operations, the
  branch condition (in either sense: layout inverts it), the returned value (eax / edx:eax / st(0) by the decorated
  name's return type). Runs of stores that cannot alias are compared in a canonical order.

**Pairing.** The two sides' names meet through one consistent pairing built while comparing: an entry value of a
loop head in our code with the original's, an effect with an effect, our symbol (a relocation) with the original's
address (one to one; a symbol the project's map names must be at that address), an escaped frame object with the
original's. An entry value may also be paired with a constant.

**Paths.** Execution is cut only at loop heads (targets of back edges): any other join is run through on each path,
so the two sides may merge and duplicate tails differently (Mount & Blade 0x48f9f0: our `ret 0` and `ret ebp`
against the original's one exit). A block that only moves values on (`xor ebp, ebp` before a loop) is part of the
edge. At a loop head every entry pairing must hold on every incoming paired edge: induction over the paths, so loops
are covered without bounds.

## 2. Verdicts

- **EQUIVALENT**: every paired path does the same and every loop-head pairing holds on every edge. Sound up to
  the instruction model and the symbol pairings: `unanchored` counts the pairings no project map confirmed
  (`--show` lists them). Two callees that each appear once can be paired either way round consistently (§3).
- **MISMATCH**: the first effect, condition, edge value or return value that differs, with both expressions.
  Very likely a real difference, but not proved: another pairing, a code motion across a loop head, or the frame
  model (§4) can hide an equivalence. Confirm with an emulator (Mount & Blade / Spore `tools/difftest/equiv.py`).
- **UNKNOWN**: outside the model (a jump table, a loop structure that does not pair, an unsupported instruction,
  a stack depth it cannot follow, the comparison budget).

## 3. Measured (2026-11-20)

130 near-miss functions (the model F rows: 61 Mount & Blade, 13.10; 69 Spore, 15.00; the listings of their scans),
judged on the Windows worker at Idle priority, six jobs at a time, 300 s each: **36 EQUIVALENT, 52 MISMATCH,
40 UNKNOWN, 2 ERROR**. 25 of the 36 assume at least one unanchored symbol pairing.

Against Mount & Blade's own verdicts (`docs/equiv_verdicts.json`, emulation and proofs): of 23 PROVEN rows, 9
EQUIVALENT (8 since the call-convention fixes below), 11 UNKNOWN, 3 MISMATCH (0x49b4f0: the escaped-frame model,
§4; 0x451c50 and 0x47c6b0: the scan's listing and the original differ in the first block, not explained yet). Of
17 PASS rows, 5 EQUIVALENT, 7 MISMATCH. (An earlier note here called 0x41b960 a callee mismatch; it is not: `range_equals` is 0x42c160 on both sides, and
the difference is a local store scheduled across `mov ecx, [esi]`.)

**Soundness check** (`mutants`): single-instruction mutants of the original of every EQUIVALENT row (an
immediate + 1, a displacement + 4, a branch inverted, an instruction dropped, the operands of a sub / cmp swapped
where the order matters). 353 mutants: 314 MISMATCH, 34 UNKNOWN, 5 EQUIVALENT. The five: three in Spore 0x420390
(a dead store to an incoming argument and the two loads that feed it), one store to a stack slot that a later store
at another depth overwrites (Mount & Blade 0x43c9c0, probably dead), and one branch inverted between two callees
with no symbol map entry (0x43f6d0: the swapped pairing is consistent; the verdict reports 5 unanchored pairings).
Bugs this check found and that are fixed: a comparison cache keyed by object ids (reused once freed: 12 of 33
mutants survived), capstone's one-operand x87 forms (`faddp st(i)` is st(i) = st(i) + st(0) popped, `fmul st(i)`
is st(0) = st(0) * st(i)), and a symbol pairing that was not one to one.

Tests: `judge_tests` in tests/run_tests.py (synthetic code: renaming, lea / add, split RMW, `=` / `|=`, store order,
an inverted branch with swapped blocks, a loop in other registers, call arguments, the x87 forms, the callee swap
with and without a symbol map, mutants of a loop).

**Current sources (2026-11-20, evening).** The rows above were judged on the listings of earlier scans. A triage of
the 52 MISMATCHes found 7 judging the wrong function (a listing lookup that took the first PROC whose name
*contains* the decorated name: a local class's member inside `compute_normals` came first; and renamed functions in
the row data), the Spore jobs anchored with Mount & Blade's symbol map, and 3 stale listings. Fixed (an exact PROC
name wins; one symbol map per project), every row compiled from its current source with its own c2 build:
**43 EQUIVALENT, 43 MISMATCH, 42 UNKNOWN, 2 ERROR** (30 of the 43 with an assumed pairing); of Mount & Blade's 23
PROVEN rows 8 EQUIVALENT, 12 UNKNOWN, 1 MISMATCH (0x49b4f0: four frame stores on either side of a branch); mutants
of the equivalent rows: 5 of 425 survive, the same five as above. Of the triage's REAL rows the Spore session fixed
0x0091c2d0 (now proven equivalent) and 0x0106eb40, and its own checker found the differences in 0x008027a0,
0x008300e0, 0x008e2b90 and 0x0054def0; Mount & Blade fixed 0x4db660 with `|= 1`.

## 3b. Inputs for /LTCG binaries (2026-12-15)

Environment variables, all optional:

- `JUDGE_SYMBOLS`: path(s) (os.pathsep-separated) of a public-symbol map, `VA name` per line. A global paired
  through the map is anchored. The original's store address counts for the store-order tie-break only if the map
  names it. Without the map, pairing is by consistency alone, which once paired one global with another.
- `JUDGE_CONV`: tools/ltcgconv.py's table of the original's custom /LTCG conventions (`{va: {args, clobbers,
  keeps, pops, sym}}`). The function's own entry registers are paired with our parameters one to one. At a call,
  the original's register arguments are some of our parameters, the stack arguments the rest, in order.
- `JUDGE_ARGMAP` (tools/argmap.py): the table lists a callee's argument registers but not which parameter each
  carries. Without this file a call's register arguments pair in any order that fits, and the verdict says
  "argument order unproven at N call(s)". With it, a register pairs with the parameter that the callee's own
  EQUIVALENT proof gave it. Any pairing that proves the callee equivalent will do (two parameters it treats alike
  give the same result either way). Build it in rounds:
  1. Judge the callees with `JUDGE_ARGMAP_OUT=pairings.jsonl`.
  2. Run `argmap.py pairings.jsonl`. It skips proofs that themselves rest on an unproven order.
  3. Judge the callees again with `JUDGE_ARGMAP` set, and repeat.

  On c2.dll (1,286 callees with 2+ register arguments) two rounds mapped 285 callees. 64 of 119 order-unproven
  EQUIVALENTs became proven, and one became MISMATCH: a real swapped `(src, dst)` pair in the decompiled source.
  Mutants that swap two register arguments before a mapped call are MISMATCH; the order-free pairing called them
  EQUIVALENT.

- `JUDGE_PURE` (tools/purefn.py): the original's functions that write no memory but their own frame (678 of 5,093 in
  c2.dll). A load has the same value before and after a call to one; /LTCG keeps such values in registers.

The map is better built from the top than from nothing (2026-12-15). Growing it from proofs that rest on nothing loses
every chain of callees (it found 409 entries, the older map had 649, none disagreed). Instead take the larger map as a
hypothesis, judge everything, keep only the entries this round's proofs derive again, and repeat until nothing is
dropped: each proof then rests only on entries that are themselves proven (work/passwalk/fix.sh).

**Mistakes in the convention table look like mismatches.** ltcgconv.py gave 184 functions a register they don't take:
`or eax, -1` counted as reading eax, the one-argument `__security_check_cookie` as reading edx, the `_FM*` assembly
library's pushes as arguments. Fixed 2026-12-15.

Also since 2026-11-20:
- An instruction with two relocations (an immediate symbol and a memory symbol) evaluates each one.
- `cmp x, k` / `test x, x` branches record `x == k` on their taken / not-taken edge.
- `x - k == 0` reads as `x == k`.
- A register argument whose low part alone was written pairs with a value no wider than that part (a 16-bit
  load).
- At a loop head, the original's merge of an entry register's undefined upper bits is accepted when the low parts
  agree. The verdict says it assumed this.

## 4. Hints for another prover

`hints` writes what the judge paired, per row: `regs` and `slots` (our register / stack slot, offset from esp at
entry, holding the original's value at every loop head the judge compared), `at` (the same per loop head, keyed by
the original's address), escaped stack addresses (in `slots`), `globals` (our symbol: the original's address) with
`assumed` naming those no project map anchored, and the row's `verdict`. A straight-line function has no loop heads:
its hints are frame slots and globals only. Hints from a MISMATCH or UNKNOWN row hold up to the point the judge
stopped.

## 5. Limits

- **Escaped frames.** When any local's address escapes, every local slot is memory, so a spill placed elsewhere
  is a different store (false MISMATCH). Mount & Blade's prover names the same blocker
  (`equiv_proofs_for_spore.md`, lesson 5).
  **Tried: `--frame-objects` (experimental, off).** Pass 1 treats every local as memory and pairs the escaped
  addresses; pass 2 treats only the bytes of our listing's escaped objects as memory (`_x$ = -12 ; size = 12`;
  the frame base the values are relative to differs by function, 0 or -4, and is measured from our own accesses),
  the original's object at its paired address with our object's size. On the 130 rows it ran on 20 and changed no
  verdict to EQUIVALENT: escaped frames are not where the false MISMATCHes come from. It is also unsound where the
  original's object is larger than ours (Spore 0xc3db50 writes a float 4 bytes past our object: a mutant of that
  store was EQUIVALENT), hence off.
- Calls: a direct callee's convention and stack cleanup come from our decorated name (the original takes the
  paired call's); a call through a vtable (`[[obj] + k]`) is thiscall; any other indirect call is cdecl when an
  `add esp` follows it and callee-cleaned otherwise, read on each side; `__chkstk` / `_alloca_probe` move esp by
  eax; a function may end in a call that does not return.
- Jump tables, `lock xadd`, `lahf`, x87 control words, x87 values live across a loop head: UNKNOWN.
- Callee-saved registers are not checked to be restored; floating-point precision (x87 80-bit against a 32-bit
  store) is modelled as `fround` at stores only.
- Added 2026-12-15 (c2.dll): a byte or word slot off the dword grid is a slot of its own (UNKNOWN if another access overlaps
  it); ecx / edx are compared at a standard fastcall call only up to the callee's parameter count (JUDGE_CONV's names); a
  block that only repeats a test its path has decided is stepped over on that side; `test x, k` and `and x, k` with
  `je` / `jne` are one condition; a paired register's bits above the highest ever compared need not agree; ebp set once by
  `mov ebp, esp` is the frame pointer in loops too; a local whose address is taken and that is never read is no memory
  (the original may use a dead parameter's slot for it; checked that it never reads the slot later); one value may sit in
  a register and in its parameter's slot; call results are named per path. JUDGE_NODES (20000) bounds the paths.

## 5b. Added 2026-12-15, second half

Rules (each is a proof step, not an assumption):
- **Branch facts are about values.** `cmp x, k; je` makes x equal to k for every copy of x on that path: a register, its
  low part, a stack slot, a later load of the same version of the same memory. `cmp reg, [mem]` makes the loaded value
  equal to what reg has held since the loop head. A test the facts decide is stepped over, also behind a block that only
  moves values.
- **A register may hold a field's value across a loop head** (it was only globals before): the address must be made of
  that head's entry values, and the equality is checked on every edge into it.
- **Commutative operands that fit both ways** (`v->type ^ leaf->type`) are not paired at first sight. They wait until
  the rest of the proof has fixed the pairing; if both ways are still open, each is tried through the whole induction.
- Low bits of a wider load are the narrower load (`movzx ecx, word [x]; test cl, 0x81`).
- A one- or two-byte argument whose register holds a call's leftovers above it is compared on its low part.
- A cdecl call followed by `add esp, N` has N / 4 arguments; a push below them is a frame slot or belongs to a later call.
- A callee-saved register that is a parameter and is never popped is passed, not saved, when it is pushed.

Holes closed (found by mutating the originals, tools: work/passwalk/mut.py):
- a jump table that could not be read let the code behind it go uncompared: now UNKNOWN, as is any original code that no
  branch reaches;
- ecx / edx at a call through a pointer were not compared: now they are, and a difference is in the verdict.

Mutation result on nine functions proven with these rules: 204 mutants, 1 passed, and that one swaps the operands of a
`cmp` read only by `jne`.

## 5c. Linked mode (2026-12-15)

Our whole c2 link against the original c2.dll, machine code on both sides. A per-module object has no inlining across
files, no custom registers and other branch layouts; the link has all three.

    C2_LIBS=<msvcrt.lib,kernel32.lib,...> uv run tools/c2score.py          # the link: work/ltcg/c2all
    uv run tools/linkside.py                                               # our functions, conventions, data flow
    uv run tools/c2judge.py --linked --vas VA... [--jobs N]                # verdicts

`JUDGE_LINK` selects another extraction, `JUDGE_LINKMAP` the argument map.

- **Argument places.** LTCG gives a function its own registers, and ours may differ from the original's. Which of our
  places is which of the original's comes from the callee's own proof. The map is a greatest fixpoint: assume every proof
  of the last round, judge again, drop what no longer follows, repeat until nothing changes (work/passwalk/lfix.sh). A
  callee with no proof has its arguments paired in any order, and the verdict counts those calls ("argument order
  unproven at N call(s)").
- **Frame data flow** (`tools/ptrext.py`, run on each binary): how far each pointer argument is followed, which frame
  addresses are still reachable at each point, and which registers or slots hold the same value at a join. A frame slot is
  memory only where an address of it can still be used.
- **Calls to functions without side effects are values**, so their order and number do not count.
- **Every reachable block of the original must have been compared**, else UNKNOWN.
- `cookie ^ esp` (/GS) is compared without the frame's size.
- A variadic function can take its first parameter in a register (`warning(level, number, ...)`): read off each side's table.

Assumptions, each stated in the verdict: a global or a frame slot not reached through a pointer, an argument order without
a proof, a symbol of ours paired with an address that has no public name.

Hole closed: two jump tables of different lengths were compared only up to the shorter one. That had hidden a real bug in
SymWalkTuples.

**What its failures are good for** (`work/passwalk/argbugs.py`): group the first mismatches in which both sides call the
same function with different arguments, by callee. A callee that fails at many call sites is usually declared or called
wrongly by us. The first pass over the list found the wrong calls listed in docs/codegen.md 2c.

### Rules added later the same day

- **A dead output in a frame slot** (`dead_out_linked`): the two sides may pass the address of different slots to a
  callee when neither side reads its slot afterwards (checked on every path, loops and merged edges included). The
  original often reuses a parameter's home as such a slot; a retry then tries this rule before a plain pairing.
- **Narrow moves carry no pointer** (`tools/ptrext.py`): a `mov` of 1 or 2 bytes neither keeps nor leaks an address,
  so a `mov [x], dx` no longer makes a frame slot "escape".
- With both, GoptCopyPropagation 0x10b51e10 is EQUIVALENT in the linked image (2,591 paths and loop heads).
- `tools/c2judge.py` keeps 2,000 characters of the reason; "same callee, other arguments" lines are a bug list:
  the original's value is the right one.

### Rules added 2026-12-16

- **Calls that do not return** (`fatal`, `exit`, an assertion's `int 3`) end a path; a `jmp` to another function is a call
  and a return; a loop may be cut at another block than its first; the return kind comes from our source
  (`work/passwalk/rettypes.py`), so a `void` function's leftover eax is not compared and a byte result is compared as a byte.
- **One side branches alone** when the two sides test things in another order. Each path carries the conditions taken on
  both sides and is dropped when they contradict each other.
- **DLL imports** are called as their name says: cdecl (the dwords `add esp, n` removes) or `@n`, nothing in registers.
- **Other calls through a pointer** compare ecx and edx. A difference counts as none when the original's register holds
  only leftovers (what a call left there, an entry register that is no parameter); any other one is reported as an assumption.
- **Signed compares of 8 or 16 bits** (`cmp ax, k; jl`) differ from the same compare after `movzx`. When neither operand can
  have its sign bit set, signed and unsigned are the same.
- A store of a value that the same run of stores has already put there is dropped.

**Two holes closed, both found by the mutation test** (`work/passwalk/mutl.py`: one changed instruction in a proven
original must break the proof). `push ecx` as a function's first instruction was always read as reserving a slot, so
`p2malloc(size)` counted as ignoring its argument and no caller's size was compared. And a call through a pointer held in a
parameter compared no registers at all, so the `where` of every `TupMake...(..., insert, where)` was never checked.
Mutants in a table's bound, or in a value that a precomputed table of the original also holds, still pass; they were read
one by one and are harmless.

### Z3 as the last resort (2026-12-16)

When two expressions differ only in form (`(x >> 10) & 1` and `(x & 0x400) != 0`), `tools/judgesmt.py` splits both into
arithmetic over leaves, pairs the leaves with the judge's own rules, tries 160 inputs and then asks z3 for one on which they
differ. Only `unsat` proves anything; a timeout, `unknown` or a missing z3 leaves the function unproven. On 300 unproven
functions it moved 13 further and proved 4 more. `JUDGE_SMT=0` turns it off. Test: `tests/judgesmt_test.py`.
Writing it exposed a wrong rule: `sar` of an 8- or 16-bit operand did not sign-extend the operand first.
