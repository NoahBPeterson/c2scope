# Which known function is inlined here? (`tools/inlinefind.py`)

A near miss often comes down to a statement written out by hand where the original called a small inline function.
The call leaves its marks (a result variable, copies of parameters, another block order: inline.md rules 10 to 15), so
the draft cannot match until the function is there. `inlinefind.py` reads a function of the original binary and names
the small functions the project already knows whose code lies in it: where, on which arguments, and where the result
goes. Asked for by the Mount & Blade decompilation, whose `Party::collect_targets` (0x4b3910) has one predicate inlined
twice, compiled differently each time.

```sh
# the project's own inline functions, once (each unit compiled with /Ob0 behind the project's flags)
uv run tools/inlinefind.py lib src/a.cpp src/b.cpp --out work/inlinefind/game.lib --c2 13.10.3052 -- /O2 /MT /Gy /TP /Iinclude
uv run tools/inlinefind.py lib @units.txt --out game.lib --c2 13.10.3052         # `SRC<tab>FLAGS` per line
# one function
uv run tools/inlinefind.py --image GAME.exe --functions functions.csv --lib game.lib --names libc_names.txt --va 0x4b3910
# against the draft: our object or /FAsc listing
uv run tools/inlinefind.py ... --va 0x4b3910 --draft unit.obj --func 'Party::collect_targets'
# many functions, JSON lines
uv run tools/inlinefind.py scan ... --vas open_rows.txt --drafts drafts.jsonl --out hits.jsonl
uv run tools/inlinefind.py leads hits.jsonl --against earlier.jsonl --out leads.md      # that scan as a list to read
```

**Nothing is left out silently.** A unit that does not compile is not in the library, and a row whose draft does not compile
(or whose function is not found in it) is searched but not compared. `lib` and `scan` name each on stderr and in their output
(`missing_units`, `not_compared` in the scan's last line), `leads` at the head of its file, and all three exit with status 3;
`--allow-missing` makes that 0. In `leads --against`, a lead of the earlier scan that is gone stands under the reason: compared
again and no longer reported, the draft has it now, or not known because the row was not compared this time.

A line of `--drafts`: `{"va", "obj", "func", "ob0", "unit"}`. `ob0` is the unit's /Ob0 object: from it the scan reads what the
draft's *source* calls, so that a helper the source has is no lead. `{"va", "unit", "error"}` for a draft that does not compile.

The search runs in Rust (`tools/c2rs`, `c2scope inlinefind`); without that binary, or with `C2SCOPE_PY=1`, the Python engine in
inlinefind.py gives the same hits some 50 times slower. A LIB belongs to the engine that made it.

`--functions` is the image's function list: `VA SIZE [NAME]` lines, a CSV with a header, or JSONL (a `corpus.py` corpus
works). The first use builds an index of the image under `work/inlinefind` (0.2 s for 4,000 functions).

## 1. Candidates

Two sources; either works alone (`--no-image-helpers`, or no `--lib`).

- **The image's own functions** of up to `--max-size` bytes (300): a small function usually has an out-of-line body
  as well, and then its address identifies it even when nobody has named it.
- **The project's functions**, read from its units compiled with `/Ob0`. Under /Ob0 every inline, `__forceinline` and
  static function a unit calls gets a body of its own; no appendix that takes addresses is needed (which cannot name
  private members, constructors or overloads). An /Ob0 body still *calls* the inline functions it uses, and in the
  original those calls are gone too. So each candidate exists twice: as compiled, and with those calls replaced by the
  callee's instructions (`codeflow.splice`: at machine level the arguments already lie where the callee reads them).

When both have the function (the same name, or the same code) the hit shows the address and the source name.

## 2. The representation, and why

Each function becomes **values** (`tools/codeflow.py`): every compare, store, call and result as an expression over the
function's inputs, with blocks joined by their branches. Registers, frame slots, spills, copies, instruction choice and
the order inside a block are gone, and those are what an inlined copy changes. What was considered:

- *Instruction patterns* (neartriage's shapes, byte signatures): fail on the first folded argument. In 0x4b3910 one
  copy writes its result to a frame slot between a compare and its jump, the other keeps it in eax.
- *lift.py's token stream*: hides registers, but a token says what kind of operation, not on what; two copies of
  "a mask, two compares" on different operands look alike, and nothing ties the operands together.
- *lift2il.py / il2c_lift.py*: aim at IL and C++ that recompiles; far more machinery per function, and code the lifter
  refuses would hide the function.
- *judge.py*: the right kind of value, for two whole functions that are meant to be equal. It stops at an instruction
  it does not know and names every value anew at a block's start. codeflow uses judge's expression algebra (sums, masks,
  canonical compares), follows values across blocks and loops, gives an unknown instruction's result a fresh name and
  goes on.

## 3. Matching

The candidate's expressions become patterns: its parameters, its callees' results, its loop variables and its locals'
addresses are variables. Both control flow graphs are walked in step from each place where the candidate's first branch,
store or call could lie. A variable is bound at its first use and must then stay the same. That covers:

- **an argument that is any expression**: `p + 8` against `[esi+0x5978]`, a constant (the pattern is evaluated again
  with it, and tests it decides are dropped), the address of a local (reads through it become the local's value);
- **jumps instead of `ret`**: the walk ends at the candidate's returns; the caller then shows one place that holds each
  returned constant (a register, a slot), or different blocks for each (`tested directly`), or neither: then the match
  is dropped;
- **`setcc` against branches**, either sense of a branch, any order of independent stores, other code in between;
- **a second copy**: once one is found the function is searched again for the same candidate with lower limits.

## 4. When is a match worth reporting?

Every equal constant, operation, callee and repeated operand has a weight in bits: minus the logarithm of its share among
the values of the same kind in the whole image (compare constants, masks, field offsets, callees ..). `x == 0` is worth
about one bit, a compare with 0x54d twelve. A constant met again in the same candidate, a field offset that a parameter
absorbed, field-by-field copies and block copies count for little. The log of the caller's block count is subtracted
(that many places were tried): the rest is the reported **evidence**.

- A candidate whose own code is worth under 16 bits is **not searched**: getters, `return a ? b : c`, two-line setters. Nor
  is one worth under a quarter of a bit per byte: most of it is work on its own locals that cannot be compared, and the
  rest would pass for the whole. The report says how many were left out.
- A first copy needs 14 bits and 95% of the candidate (`--min-evidence`, `--min-ratio`). On Mount & Blade, 0 of 37
  matches with a smaller share were the named function.
- **confidence** `high`: 20 bits and 95%; `medium`: 14 bits, or most of the caller is the candidate's code (two variants
  of one source); `low`: a partial second copy, or results that are not told apart.
- `also in N other functions`: the candidate's hits over the whole image, for the reader; a common helper is no worse
  a candidate for being common.
- `fits as well`: other candidates with the same code (`vector<A>::size` and `vector<B>::size` of equal element size,
  two names for one helper). The binary cannot tell these apart.

A match says that this code is there. That the original's source *called* the function is the likely reading, not proven.

With `--draft`, each hit ends with what the draft has: the same code inlined, a CALL, some of the copies, or
`the original inlines X here; the draft has no X`.

## 5. Measured

**Generated programs** (`tests/inlinefind_truth.py`): random helpers and callers compiled with /Ob0 and with /Ob2; a callee
called in the first and not in the second was inlined (this agrees with c2's own log, `c2force --force inlinelog:`, on
30 of 30 callers checked, 13.10.3052 and 14.00). Half as many helpers again are never called, as decoys. Seeds 101 to 104, not used
while the rules were made; 13.10.3052, 14.00, 15.00, 17.00 x86 and x64 together, per caller and callee:

| helper's size | inlined | found | recall | reports | right |
|---|---|---|---|---|---|
| up to 15 bytes | 207 | 17 | 8% | 17 | 17 |
| 16 to 25 | 409 | 288 | 70% | 333 | 333 |
| 26 to 40 | 1,139 | 804 | 71% | 799 | 799 |
| 41 to 60 | 736 | 573 | 78% | 592 | 592 |
| over 60 | 231 | 212 | 92% | 216 | 216 |
| all | 2,722 | 1,894 | 70% | 1,957 | 1,957 |

Generated code is kind to precision: its helpers use many different constants. Real code is not:

**Mount & Blade** (13.10.3052), 150 of its byte-exact functions, the candidates from the image and from its units (8,041
searched, 2,891 left out). The truth here is only what the *project's source* calls, and that source often repeats a
helper's statements where the original probably called it:

| confidence | reports | the source calls it | the source calls a function with this code under another name |
|---|---|---|---|
| high | 195 | 61 | 17 |
| medium | 73 | 24 | 7 |
| low | 8 | 0 | 2 |

40 of the high reports whose helper the source does not name were read by hand (one reader, so an estimate): 26 are the
helper (`frand`, `rand_below`, `vector4::out_length`, a blend function six times in one caller ..), 6 are the same code with
another purpose, 8 are wrong. Over all high reports that makes about 4 of 5 right; of the ones a draft does not have,
about 2 of 3. Recall by name is low: 64 of 688 inlined callees (9%; 16% from 26 to 100 bytes). Most of the rest are the
standard library's one-line functions, which are below what can be told apart.

`Party::collect_targets` (0x4b3910), the request's example: `terrain_is_water` (0x4893b0) at 4b3a09..4b3a23 on `[edi+0x5978]`,
result in a frame slot, and at 4b3a37..4b3a49 on the caller's own object, result in eax; also `Party::map_speed` (0x4b25c0) at
4b3926..4b3968, which the draft did not have either.

## 6. Limits

- What a constant argument folds away completely cannot be found, nor results the compiler rewrote with their use
  (`(x >> 5) ^ 24` becomes `(x ^ 768) >> 5`; a test of a value that is never 0).
- Below about 16 bytes nearly everything is too generic. This is most of an STL-heavy program's inline calls.
- Dot products, lengths and other plain arithmetic match any code that does the same sum.
- Stores the scheduler or tail merging moved into another block are missed, and so is a copy whose blocks were merged
  with another's.
- 64-bit constants are compared by their low 32 bits, and an x64 image's addresses are printed by theirs. PowerPC is not supported.
- An indirect call's stack arguments are guessed (all pushes since the last call) unless `add esp` follows it; a wrong
  guess renames frame slots behind it in that function.
- A /FAsc listing as draft has no jump table contents: give the object for functions with a `switch`.
