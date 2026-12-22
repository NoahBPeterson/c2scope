# Which known function is inlined here? (`tools/inlinefind.py`)

A near miss can come down to a statement written out by hand where the original called a small inline function.
The call may leave its marks (a result variable, copies of parameters, another block order: inline.md rules 10 to 15), and
then the draft does not match until the function is there. `inlinefind.py` reads a function of the original binary and names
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
- **confidence** (that the code is there) `high`: 20 bits and 95%; `medium`: 14 bits, or most of the caller is the candidate's code (two variants
  of one source); `low`: a partial second copy, or results that are not told apart.
- `also in N other functions`: the candidate's hits over the whole image, for the reader; a common helper is no worse
  a candidate for being common.
- `fits as well`: other candidates with the same code (`vector<A>::size` and `vector<B>::size` of equal element size,
  two names for one helper). The binary cannot tell these apart.

A match says that this code is there. Whether the original's source *called* the function is another question (section 5).

**Twins.** Two instances of a template often have the same code but for a callee of their own, and only one of them may have
a body in the image: `vector<A*>::push_back` fits where the source has `vector<B*>`. With the unit's /Ob0 object (`ob0`) the scan
looks for the function the draft's source calls that is another instance of a template that fits, or whose code lies there
under looser limits (`source_twin`), and shows that name (`shown`). `leads` has a section of its own for places where the
original has the code and the draft calls the function or its twin, more often than the original does: an inlining
difference (`c2inline.py`, inline.md), not a missing helper. Another section has the places where the draft computes the same and
more than registers and stack slots differs, or where its source calls the function and the code is not there: the body's form is
the question, not whether there is a helper.

`leads --source DIR` (DIR: the folder the drafts' `unit` paths are relative to) adds "the source names X" where the row's own
definition calls the helper, or a function that fits as well, by that name: then look at the form of the body first. It reads the text
as it is now, not as it was when the draft was compiled, and rows whose definition it does not find are listed.

With `--draft`, each hit ends with what the draft has: the same code (inlined or written out), a CALL, some of the copies, or
`the code of X is here; the draft has no such code`.

## 5. Measured

**Generated programs** (`tests/inlinefind_truth.py`): random helpers and callers compiled with /Ob0 and with /Ob2; a callee
called in the first and not in the second was inlined (this agrees with c2's own log, `c2force --force inlinelog:`, on
30 of 30 callers checked, 13.10.3052 and 14.00). Half as many helpers again are never called, as decoys. Seeds 101 to 104, not used
while the rules were made; 13.10.3052, 14.00, 15.00, 17.00 x86 and x64 together, per caller and callee:

| helper's size | inlined | found | recall | reports | right |
|---|---|---|---|---|---|
| up to 15 bytes | 207 | 17 | 8% | 17 | 17 |
| 16 to 25 | 409 | 288 | 70% | 333 | 333 |
| 26 to 40 | 1,139 | 804 | 71% | 795 | 795 |
| 41 to 60 | 736 | 570 | 77% | 585 | 585 |
| over 60 | 231 | 210 | 91% | 214 | 214 |
| all | 2,722 | 1,889 | 69% | 1,944 | 1,944 |

**What a report proves: that this code is there.** Not that the original's source called the function. Byte-exact functions say
how often it did: there the source is known, and it either calls the helper or writes its statements out, with the same bytes.
Mount & Blade (13.10.3052), all 2,491 byte-exact functions of 40 bytes and more, high reports:

| reported code | places | the source calls it |
|---|---|---|
| the project's own helpers | 1,794 | 588 (33%) |
| standard library templates | 983 | 840 (85%) |

The project's own helpers, counted once per function and helper:

| helper's size | one copy in the function | two or more |
|---|---|---|
| up to 25 bytes | 25 of 97 (26%) | 4 of 26 (15%) |
| 26 to 40 | 121 of 387 (31%) | 40 of 101 (40%) |
| 41 to 60 | 78 of 286 (27%) | 22 of 68 (32%) |
| over 60 | 61 of 225 (27%) | 23 of 51 (45%) |

A sample of 150 byte-exact functions with the whole report counted (`inlinefind_truth.py --corpus`): 243 reports, 77 (32%) of
functions the source calls; 62 of the 744 inlined callees are found (8%). 446 of the
744 are 25 bytes or less, where little can be proved (22 found).

These are the shares the report prints. They are a lower bound for the original: where writing the code out gives the same
bytes too, nobody can tell which it had, and for matching it makes no difference there. Several copies raise the share a
little; that the same helper is found in other functions of the unit does not; nor could anything in the copy itself (loads
shared with the code around it, several returns) be shown to tell the two apart (26 cases with a global load, too few).

So a report is useful **where draft and original differ at that place**, and `leads --image EXE --drafts FILE` orders by that:
neartriage's alignment, the differing instructions inside the reported range against all of the row's. A place without one is
listed as "the draft has this code", whatever the source says.

**In the field** (Mount & Blade, 2026-12-22; distance of the draft before and after, 0 = byte-exact):

| function | code found | result |
|---|---|---|
| 0x516ac0 | `Timer::elapsed`, 7 places, 28 of the 65 differing instructions there | 65 to 39 with the helper alone, then 0 with three ordinary fixes |
| 0x4876e0 | `Timer::elapsed`, 2 places, 8 of 33 | 33 to 4 with the helper alone, 0 with another method of the class for the store behind it |
| 0x47b7b0 | `rgl::centre`, 3 places, 19 of 82 | 71 to 36: the place was right, the name was not. The gain came from the form of the project's own transform helpers: a named local filled member by member and returned. A constructor call with the same expressions gave 59, explicit parentheses 87 |
| 0x412c30 | `push_back`, 35 of 54 | 50 to 26 by rewriting the search loop there; the draft already called `push_back`, it was not the missing piece |
| 0x47c1d0 | an inline `normalize` | 188 to 9, together with a change of the indexing; the same helper out of line gave 146 where the inline one gave 36 |
| 0x4792d0 | `Timer::elapsed`, 2 places | 127 to 122 |
| 0x514d40, 0x444370 | `Timer::elapsed` | no change |
| 0x4b3910 | `Party::map_speed`, no differing instruction there | worse: 10 to 42 |
| 0x43db90 | `AgentTable::get`, 17 of 46 | 41 to 0: the table's own operator[] at the call site in place of a helper through a pointer, and one comparison of two calls; seven forms of the helper alone gave 41 to 51 |
| 0x44f3c0 | a rotation, 4 of 13 | 13 to 0: two inline helpers in place of running totals, then one frame key more, as `symkeys levers` predicted |
| 0x44eb00 | `matrix::rot`, 30 of 47 | 56 to 52 (their measure) |
| 0x4260a0 | `cross`, 14 of 40 | 37 to 20 |
| 0x463cc0 | `sphere::transform`, 2 of 6 | 7 to 2: an inlined point transform in place of sums spelled by hand |
| 0x4b2880 | `face::plane_z`, said to be 14 of 16 | 15 to 0, not through the lead: its place was given too long (a copy now ends at its last instruction) and none of the 16 lies in it. The cause: a helper returned `&v[0]` and was then indexed, where the original uses the vector's operator[]; the same change took 0x4b36a0 from 125 to 107 |
| 0x49ebd0 (`map_uv::rot`), 0x4ec4d0 (`push_back`) | | no gain in nine forms; worse |
| 0x43dd70, 0x451710, 0x46bc70, 0x432c40 | `frand`, which the drafts already had | no change |

The first four headed the list that `leads` orders by differing instructions. 0x4b3910, the four `frand` rows and 0x47c1d0 came from a list
that did not order, and had a fault besides (drafts were not searched for helpers that begin with a call). All these lists had
another: a helper that indexes a global table, or reads a field inside a global, was never found in a draft (the image has one
constant there, the object a symbol and an offset). Every draft was said to lack `Timer::elapsed`; those of 0x4876e0, 0x4792d0,
0x514d40 and 0x444370 have it in every place, 0x516ac0's in 3 of 7. That the helper took 0x4876e0 from 33 to 4 all the same is
why `leads` lists code the draft has, but in other instructions, as a section of its own.

**A lead says where to look.** The exact form of the inline body (a named local or a direct return) can decide the match, so
try both forms before dropping a lead: in 0x516ac0 a float local for the helper's result kept cl from folding a constant into
the next factor, in 0x47b7b0 the named local was the whole gain.

Recall by name on real code is low: of 688 callees inlined in 150 byte-exact functions 64 were reported (9%; 16% from 26 to
100 bytes). Most of the rest are the standard library's one-line functions, below what can be told apart.

`Party::collect_targets` (0x4b3910), the request's example: `terrain_is_water` (0x4893b0) at 4b3a09..4b3a23 on `[edi+0x5978]`,
result in a frame slot, and at 4b3a37..4b3a49 on the caller's own object, result in eax; also `Party::map_speed` (0x4b25c0) at
4b3926..4b3968, code that the draft writes out.

## 6. The other way round: `inlinefind.py expanded`

```sh
uv run tools/inlinefind.py expanded --image GAME.exe --functions functions.csv --drafts drafts.jsonl --out expanded.md
```

Helpers the original *calls* and the draft *expands*. The original's direct calls are counted against the draft's object and
its /Ob0 object (which still calls everything the source names); listed is a helper the source reaches, itself or through
another one the draft expands, that the object calls less often than the original does. No search and no evidence score: calls
are facts. The list needs names in LIST as the objects spell them. Usual reasons: the original's helper was defined in another
unit or later, is a virtual or a larger body, or the caller had no inlining budget left. Marking it `noinline` only tests the
idea (Mount & Blade 0x4552c0: 48 to 63 alone); all uses in the unit being calls (the column over the whole image) says more.
Mount & Blade, 281 open rows: 18 places in 14 rows, in 2 s. Its request.

## 7. Limits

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
- `x < 1` and `x <= k` of a bare register or slot keep the form they were compiled to, and `esi` counts as unknown behind a
  `rep stos`: a copy that differs in one of these is missed.
- **Work is bounded**: 3,000,000 steps per function (stretches walked, stores and calls compared) and 30,000 per candidate in it, the
  same count in both engines. A search that hits a limit says so (`LIMIT` in the text, `limited` and `cut_short` in the JSON): on
  Mount & Blade 11 of 4,080 functions stopped early and 51 had a candidate cut short.
- **Cost** (Rust, 10 cores shared with other work): Mount & Blade's image (2.4 MB, 4,080 functions, 8,000 candidates) indexed in
  0.2 to 0.4 s, searched whole in 45 to 60 s with 225 MB; one function in 0.7 s with 175 MB, 2 to 3 s with the count over the
  whole image. Spore (89,000 functions) indexed in 4.4 s. The Python engine takes about 1.1 s per function on average, and minutes for
  the first use.

The Rust engine is checked against the Python one by `tests/inlinefind_find_diff.py` (`programs`, `image`, `scans`) and
`tests/inlinefind_rs_diff.py` (the analysis): every field of every hit equal on all 4,080 Mount & Blade functions (6,224 hits),
on 103 of its open rows with their drafts (852 hits) and, after the fix for globals, on 68 (580 hits), on 600 Spore functions (116 hits) and on generated programs of five builds.
