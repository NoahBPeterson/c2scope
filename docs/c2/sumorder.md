# sumorder: the source edit that turns a sort round

`symkeys.py sites --asm-vs` says which commutative sorts (x87 sums, products) come out in another order than the original's.
`symkeys.py levers` says which symbol keys would have to move, but not what to write. `tools/sumorder.py` searches for the C++:

```
uv run tools/sumorder.py SRC --func F --asm-vs orig.s -- /O2 /MT /Gy /TP          # why, then the search
uv run tools/sumorder.py SRC --func F --asm-vs orig.s --why -- ...                # one traced compile: why only
uv run tools/sumorder.py SRC --func F --asm-vs orig.s --list                      # the edits it would make, no compile
```

It is Rust (`tools/c2rs/crates/sumorder`, `c2scope sumorder`); the Python program starts it and makes the traced compiles.
The builds are those of `symkeys.py sites --asm-vs`.

## 1. Why a sort is wrong

A sort weight is `SU << 24 | count << 16 | hash16` (symkeys.md 2); the larger is evaluated first, the sort is stable and runs
twice. The report gives, per WRONG sort, each operand's weight in both passes and the part that decides each pair:

| decided by | what turns it round |
|---|---|
| SU | the operand's shape: `[p+0]` is SU 1 in pass 1 where `[p+4]` is SU 2; no key does it (`sulever.py`) |
| count | the number of terms under the operand: grouping |
| hash | the key of a symbol under the operand |
| tie | equal weights in pass 2: the order is pass 1's, so either pass 2's hash has to differ or pass 1's order has to change |

Then it gives one symbol's key every value modulo 2048 and prints the values that give every wanted order and break no right
one. The hash of a memory operand `[base+0]` keeps few bits of the base's key (`8 + (h(base) << 8)`), so the answer is often a
residue: "key mod 8 = 7". For a variable of an inline helper that is expanded several times it also prints what the same variable of
the other expansions has to stay at.

## 2. The search

1. Each construct class is applied at every place it fits. No edit adds a line. `--list` prints them.
2. Each edit is traced alone. An edit whose code differs by more than registers, frame offsets, `fxch` and order is dropped
   ("new code"); one that leaves the symbol stream as it was too ("no effect"). From the others the tool keeps the difference
   of their allocation stream from the base's.
3. Differences made at different places are put into the base's stream together and the allocator model gives every key, so a
   combination costs no compile. All pairs are predicted; from three edits on, the `--beam` best smaller sets are extended
   (`--depth`). The operand weights then say whether every wanted order holds and every right one is kept.
4. The `--verify` best predicted sets are compiled; places left over go to sets that miss no order for certain but leave a wrong
   sort open (section 3). The best source goes to `--out`, with a patch on stdout.

| class | the edit |
|---|---|
| `subscript` | `v[i]` as `(*(v.begin() + (i)))`, `v.begin()[i]`, `(&v[0])[i]` |
| `helper-params` | one call through a copy of its inline helper with the parameters in the other order, or one taken by value |
| `helper-body` | the same with a second reference to a parameter, or the result in a named local |
| `helper-layer` | the call through one more inline function |
| `arg-local` | an argument named by a reference before the statement |
| `result-local` | the helper's result in a named local |
| `target-ref` | the assigned object named by a reference |
| `ref-twice` | a reference declared twice, one use through the second |
| `const-name` | a float constant named by a local |
| `value-name` | an array element passed to a call named by a local |
| `loop-var` | a loop variable declared before its loop |
| `op-swap` | the operands of a `+` or `*` exchanged |
| `op-layer` | a `+`, `-` or `*` through an inline function template: parameters in order, reversed, or one by value |
| `names` | N more initialised locals at the start of a block (traced for N = 1, predicted to `--names`) |

A `helper-*` edit writes the copy (`rot__so2_r`) on the line where the helper ends. It says "this call was another helper, or the
same one written otherwise"; look for the function the original had before keeping it. `names` is likewise a statement about how many
locals the original had, not about their being unused.

The table the tool prints has, per class, how many edits were made, not tried (`--max-compiles`), did not compile, changed the code,
had no effect and moved keys. "none found" therefore means: none of these, alone or in sets of up to `--depth`.

A candidate's trace can be a few hundred MB. Its files lie in one folder under `--out` that is removed as soon as it is scored,
at most two candidates are compiled at once, and only the unchanged source's trace goes into the compile cache.

## 3. What it does not do

- A tie whose order is pass 1's is predicted from pass 1's sort where both passes have the operand under one name. Elsewhere such
  a set is marked open and only a compile tells.
- Two edits that change the same stretch of the symbol stream are not combined.
- Edits to header helpers, to other functions of the unit and to declarations of types are not made.
- It fixes orders. Another difference (a copy, a register) stays: the exit status is 0 only at bdiff 0.

## 4. Measured

Three Mount & Blade functions, cl 13.10.3052, `/O2 /MT /Gy /TP`, 2026-12-31; bdiff as in tracer.md:

| function | WRONG before | predicted sets that gave the predicted orders | bdiff | WRONG after |
|---|---|---|---|---|
| `mesh::set_part` 0x495ba0 | 2 of 67 | 3 of 3 (and 0 of 21 open sets) | 14 -> 0 | 0 |
| `PolyMesh::build_ribbons` 0x4e6a70 | 1 of 125 | 24 of 24 (all at bdiff 0) | 10 -> 0 | 0 |
| `capsule::draw` 0x40a640 | 1 of 15 | 22 of 24 | 26 -> 24 | 0 |

Measured again on 2027-01-01 with all 14 classes and two workers: 178 s, 954 s and 89 s. (`build_ribbons` ran before step 4 above
took open sets into its free places; its 24 sets left none free.)

What is left of `capsule::draw` is no operand order. Both sides have 155 instructions, `icount.py` finds none extra or missing, and the
difference lies in the scheduling region that fills the matrix (75 instructions). `schedwant.py` replays our order there, but
none of its 18,024 changes to the dependence graph gives the original's. A hand-written `tsweep.py` grid (84 combinations of seven
spellings of `half`, four of the cross product's body, three of its call) got no lower than bdiff 24. No source edit is known.

The same search on `tests/data/sumorder/sum.cpp` (own source), the original being a variant of it; bdiff before -> after:

| original | 13.10.3052 | 14.00.50727.762 |
|---|---|---|
| one call's helper with its parameters reversed | 4 -> 0 | 10 -> 0 |
| the first call's result in a named local | 24 -> 0 | 28 -> 0 |
| the second call's result in a named local | 24 -> 0 | 28 -> 0 |
| the third call's argument named by a reference | 8 -> 0 | 41 -> 0 |
| one element reached through `begin()` | 18 -> 0 | 0, nothing wrong |
| 3 unused initialised locals | 70 -> 0 | 69 -> 0, by another edit |
| 5 unused initialised locals | 49 -> 0 | 51 -> 0 |

An edit at bdiff 0 is not always the original's own spelling: for the second call's result the tool named the first call's, and for
the 3 locals on 14.00 a reference and a named result. On these units most predictions are left open by equal weights (31 of 41 constructs on
13.10.3052, 19 or 20 of 41 on 14.00), so the compiles of the best sets decide.
