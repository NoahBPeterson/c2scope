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
```

`--functions` is the image's function list: `VA SIZE [NAME]` lines, a CSV with a header, or JSONL (a `corpus.py` corpus
works). The first use builds an index of the image under `work/inlinefind` (about a minute for 4,000 functions).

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

- A candidate whose own code is worth under 16 bits is **not searched**: getters, `return a ? b : c`, two-line setters.
  The report says how many were left out.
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

(numbers to follow)

## 6. Limits

- What a constant argument folds away completely cannot be found, nor results the compiler rewrote with their use
  (`(x >> 5) ^ 24` becomes `(x ^ 768) >> 5`; a test of a value that is never 0).
- Below about 16 bytes nearly everything is too generic. This is most of an STL-heavy program's inline calls.
- Dot products, lengths and other plain arithmetic match any code that does the same sum.
- Stores the scheduler or tail merging moved into another block are missed, and so is a copy whose blocks were merged
  with another's.
- 64-bit constants are compared by their low 32 bits. PowerPC is not supported.
- An indirect call's stack arguments are guessed (all pushes since the last call) unless `add esp` follows it; a wrong
  guess renames frame slots behind it in that function.
- A /FAsc listing as draft has no jump table contents: give the object for functions with a `switch`.
