# Lifter roadmap: the critical path

**Goal:** give the lifter a function's machine code and get back C++ that compiles to the same bytes, without guessing.

**Score to move:** matches over all functions, with the lifter's first answer and with every version tried. No function
is kept aside: rules are learned from all of them (since 2026-12-24). The "held-out" numbers below are from before that.

| Date | Held-out 1,500, lift alone | Benchmark 5,000, lift alone | Benchmark 5,000, with rewrites |
|---|---|---|---|
| 2026-12-10, start | 80 (5.3%) | 198 (4.0%) | 459 (9.2%) |
| 2026-12-10, a better first version | 93 (6.2%) | 248 (5.0%) | not rerun |
| 2026-12-11, after a night of fixes | **152 (10.1%)** | **447 (8.9%)** | not rerun |

**Both held-out scores, 2026-12-17** (the corpus has lost some of the 1,500 rows since, so before and after are the same rows):

| Held-out | Before the six agents' rules | After |
|---|---|---|
| first version only | 148 of 1,479 (10.0%) | 149 (10.1%) |
| best of all versions, about 100 seconds per function | 236 of 1,473 (16.0%) | **298 (20.2%)** |

**Second round, 2026-12-17** (six more agents' rules, merged as 8bf16d7): first version only 149 -> **160 of 1,479**; best of
all versions 298 -> **342 of 1,473 (23.2%)**; 1,000
functions nobody studied, best of all versions 717 -> **765** (first version right 519 -> 564); regression set 986 -> **1,000 of 1,198**.
A lift cut off by the 60-second limit now keeps the versions it has.

**Third round, 2026-12-24** (four sets of rules, one for each way the first C++ differed from the source, and a check that
runs it). First version only, functions whose source is known: 806 -> **875 of 1,198**, none lost; functions without a
match when the set was made: 55 -> **59 of 499**. The held-out set above was not run again.

| Rules (docs/c2/lift2il.md) | What they undo | Alone, of 1,198 | Added in the merge |
|---|---|---|---|
| `liftrun.py`'s findings (il2c.md section 6) | C++ that did something else than the original | 814 | +8 |
| `stmtorder.py` | c2's scheduler: statements in machine-code order | 832 | +40 with the next row |
| `srcflow.py` | lowered switches, jumps sent past a known test, merged returns | 819 | |
| `loopform.py` | loops turned around, stepped pointers, counts down to zero | 818 | +9 |
| `objforms.py` | small objects as dwords, inlined helpers | 817 | +8 |
| `exprform.py` | one temporary per instruction | 806 | 4 more, but only when several versions are tried |

- Of 1,409 functions whose lifted IL behaves like the original, the recompiled C++ does so for 1,291 (92%); 44 are wrong,
  32 differ only after a null read (`tools/liftrun.py`).
- The searches compile up to 60 versions in one cl process (`tools/clbatch.py`): 47 -> 272 compiles a second with 8
  processes. 40 of 200 solved functions used their whole 60 seconds before and none does now, yet only 2 of them match:
  most misses do not miss for lack of time. New rewrites are what is missing.
- Known left: a joined return (0105bde0), larger objects in the frame (00f2e440, 00896210), a structure copy against
  copies field by field in the same order (00eec3d0, 0058a950), `exprform`'s guesses in the first version.

**Fourth round, 2026-12-24** (rules learned from 7,239 functions the lifter missed, and a better search behind the first
answer). First answer only, before -> after:

| Functions | Before | After |
|---|---|---|
| 1,198 with known source | 878 | **894** |
| 1,000 hard ones (drawn from those the lifter had been missing) | 288 | **389** |
| 1,500 more hard ones | 432 | **524** |

| Rules (docs/c2/lift2il.md) | What they write as the source had it | Alone, of the 1,000 |
|---|---|---|
| `objvals.py`, `calleebody.py`, `condtemp.py`, `insertform.py` | small objects as values | 320 |
| `libforms.py`, `vecinsert.py`, `vecone.py`, `vecrange.py`, `hashins.py`, `leafbody.py` | whole library algorithms | 314 |
| `valform.py` | which form a value had | 309 |
| `refptr.py`, `argobj.py` | counted pointers | 304 |
| `flowform.py` | loops and branches with two ways out | 299 |
| `lastform.py`, `iterform.py`, `stepbase.py`, `tailscope.py` | iterators, member containers, last calls | 297 |

With the search the 1,500 gave 880 (58.7%) before these rules were merged. 1,090 functions the rules changed were run beside
the original: every exact match among them agrees. The rules' own errors found that way are fixed, except where only the
bytes of an empty object differ.

**Fifth round, 2026-12-24** (short; stopped before its agents were done). First answer only:

| Functions | Before | After |
|---|---|---|
| 1,198 with known source | 894 | **897** |
| 1,000 hard ones | 389 | **394** |
| 1,500 more hard ones | 524 | **539** |

25 gained, 2 lost (00577b20, 00fef140, by `rejoin.py`). New: `rejoin.py` (jumps sent past a test whose answer was known),
`loopturn.py` and `loopcall.py` (loops with several ways out), `basearg.py` (an object passed as its second base class),
`fpool.py` / `fltform.py` (float constants and grouping), `valplace.py` (vector components, stepped pointers).

Of the 340 functions whose C++ the round changed and that need no `goto`, 317 behave like the original, 14 could not be judged
(a static callee) and 9 were wrong before as well.

**Where the three steps stand** (one game's functions, stock compiler, no inline assembly in the counts):

| Step | Share of real functions |
|---|---|
| machine code -> IL that behaves the same, all functions of two games | 99.9% of 88,870 and 98.2% of 3,951 |
| -> C++ that behaves the same, a sample of 8,000 and the 272 biggest | about 99.8% |
| -> C++ with the same bytes, by size, first answer / full search | up to 64 bytes 96 / 98%, 128: 68 / 82%, 256: 41 / 67%, 512: 22 / 36%, 1,024: 9 / 18%, 2,048: 3 / 7% |

The last row counts functions already solved by hand and unsolved ones alike: of the unsolved ones between 8 and 455 bytes the full
search matched 11 to 15% without inline assembly (2,700 functions, in three groups by size).

**What the next round should start with**
- The control flow is not the cause of about half of the misses that end in a `goto`: 353 of 887 loop misses already have the original's
  control flow. Values and registers have to be right in the same version.
- Rank versions by `regionjoin.cost` (differing instructions, those that differ without registers three times): the version nearest
  to the later match stood at place 0.12 of the list, against 0.17 by `ins` and 0.21 by bdiff. `second.rank` and `best` in
  lbench still use the weaker ones.
- Families: sorts, list and hash-table walks, erase; a constructor that takes a source object and not its loaded values.

The second line of the 2026-12-17 table is what decompiling a binary gets, since the original bytes are there to check against (3 of the 298 hold
inline assembly, 4 a `goto`). 649 of its misses ran out of time. Measure with `work/passwalk/measure.sh TAG small first all`.

The benchmark number flatters us a little now: many fixes came from reading its near misses. The held-out number does
not have that problem.

## The path

A function matches only if every step is right, so the earliest step that goes wrong is the one to fix.

| Step | What has to be right | What we know |
|---|---|---|
| **1. Recover** | machine code -> what the compiler was working with (its internal form, "IL"): the variables, types, loops and calls | **Usually right.** All 36 functions of a random sample lifted, and where we read closely the meaning was mostly correct. Clear errors: some `switch`es, small classes passed by value, calls the compiler merged |
| **2. Write** | IL -> C++ that the compiler turns back into that IL | **Looks like the main loss.** Hand edits to how the C++ was written made 11 of 16 tried functions match |
| **3. Choose** | among versions that mean the same thing, the one that gives the original's registers and instruction order | Our best versions of about 5% of misses look right up to here (27 of 92 tested, scaled up) |

Caution: that sample is small, uses functions Spore has already solved (easier than the rest), and the hand edits were
made knowing the real source. An older figure, 70% for Write, is withdrawn: the tool behind it could not handle 29 of
the 36.

### Why 21 functions did not match (2026-12-10)

| What we got wrong | Functions | Matched after a hand fix |
|---|---|---|
| Naming a value that should be used in place (`x = load; f(x)` for `f(load)`), which changes the registers | 5 | 4 |
| How branches rejoin: one shared ending written as several, or the reverse | 4 | 3 |
| `switch` written as `if`s, or a re-read value missed | 2 | 2 |
| A counter stepped after its use instead of before | 2 | 1 |
| A class passed by value, taken for a number | 2 | 1 |
| Other: math order, float types, merged or inlined code, alignment | 6 | 0 |

Two of the first row's four already match through a rewrite. What is missing there is not the idea but the choice: our
first version names every value.

## What worked (night of 2026-12-10 to 11)

Nearly every gain came from one habit: take a near miss, work out from the compiler's own rules *why* it differs, and fix
the way we write the C++. The biggest:

| We wrote | The original is | Effect |
|---|---|---|
| a flag loop for `size ? size * 2 : 1` (growing a vector) | two plain tests | 0 -> 53 of 63 such functions |
| one base pointer for "copy the last element into the new slot" | two pointers | 19 matches |
| named pieces of a `memcpy` copy | one expression. Each name adds to the compiler's register pressure and can change which value gets which register | 16 matches |
| a variable declared at the top | declared in the block that uses it: until then the compiler knows its address has not escaped | 11 matches |
| `x < 0` | `x & 0x80000000` (a sign-bit flag; Havok) | 6 matches |
| `InterlockedExchangeAdd(p, 1)` | `InterlockedIncrement(p)` | 6 matches |
| a member's fields read from the object's base | read through the pointer to the member, once there is one | 10 matches (after the check above) |
| a call's object worked out after its arguments | before them, in a pointer cl keeps (`__restrict`) | 4 matches (after the check); 23 unsolved Spore functions have the shape |

## IL shape (2026-12-11, evening)

Most misses are `structure`: the IL MSVC makes from our lifted C++ differs from the IL it made from the real C++ (65 of
112 misses with 10-99 instructions, 192 of 284 with 100-999, on 1,200 solved functions). Four branches, each a set of
extra versions tried after the existing ones (so none can lose a match), plus two fixes that change the first answer:

| Branch | What | 1,200 solved | 500 unsolved |
|---|---|---|---|
| ilraise | lifted IL brought closer to MSVC's IL, written back for the writer | +3 | - |
| calls (callfold.py) | `g(f())` instead of `t = f(); g(t)` where cl's argument order allows; globals read at each use | +9 | +1 |
| loads (inplace.py) | a load read at each use, also inside the `if` that follows | +1 | 0 |
| x87 / floats | x87 values at joins and jumps back (was wrong C++), float fabs/sqrt, float call results nested | +4 | +1 |
| shapes (ilshape.py) | fewer float casts and parentheses (each costs cl a copy), guard returns, bool returns | +4 | 0 |

| members (memberptr.py), round 2 | `v.size()` as an inline call on the member; a pointer to a member being filled | +2 | +2 |
| copies (ilcopy.py), round 2 | inlined smart-pointer reset, values read back / recomputed at each use | +5 | +1 |
| EH (eh_scopes, condcall.py), round 2 | `return new N(..)`, objects in reused argument slots, a call tested inside its `if` | +2 | 0 |

Round 2 merged: 1,200 solved 852 -> 861 (71.8%), 500 unsolved 64 -> 67 (13.4%), none lost (benchmark not rerun).

Benchmark 5,000 after round 1, writer's versions, no search: **643 -> 665 (13.3%), none lost**; 1,200 solved: 834 -> 852 (71.0%).
Of the 665, 434 are the first answer. 17 rows are now refused that used to give wrong C++ (x87 stacks at jumps back).
Lift-alone (the score above) not rerun.

What the IL comparison showed: identical IL is neither needed nor enough. 165 of 280 matches with 10-99 instructions
have IL different from MSVC's; extra copies in the IL of our C++ (a named variable where the source had none) are the
most common structural difference (149 of 232 structure misses). Tools: tools/ilraise.py, work/ilcheck/ (side.py,
issues.py with CPP=1, table.py).

## Feeding lifted IL straight into c2's back end (2026-12-11, night)

`tools/c2feed.py` / `tools/lfeed.py` (docs/c2/c2feed.md): our hook DLL replaces a function's IL inside c2 and lets c2
finish the compile. No C++ is written; the lifted C++ only lends its symbols. A fed result is never a match for the
project, only a test of the lifted IL.

- Round trip (c2's own IL fed back, also as text): 71 of 72 test functions identical bytes; 1 switch unsupported.
- Lifted IL fed, 30 random solved functions with 10-99 instructions: **10 MATCH** (9 fed before the global
  optimizer, 5 at Lower), against 19 for the lifted C++. 2 of the 10 are functions the lifted C++ misses: there the
  lift is right and the C++ writing loses it.
- Most other misses are still the converter (refusals, crashes), not yet the lift.

**2026-12-12, all 1,226 solved functions** (feed13, tools/lfeed.py at both points, work/feed/feed13f_*.jsonl):
- Fed MATCH at either point: **713 of 1,226 (58.2%)** (Lower 554, early 654); feed5/6 had 655.
- Converter failures at both points (crash, refusal, not fed, timeout; not counting no skeleton or lifter
  "Unsupported"): **54 of 1,226 (4.4%)**.
- What moved it (docs/c2/c2feed.md, "What c2 needs from fed IL"): the scope markers at the early point (stores to
  address-taken locals were dead), dropping unread setcc / div results (c2 crashed looking for their use), float
  argument temps, intrinsic 0x219 after varargs calls, ordered float compares.
- Left: crashes in big functions (ComputeReachingDefs, color.c asserts), early-point hangs in c2 (c2 spins; 34 in
  feed5/6, the same functions now), words of an address-taken block with no symbol of their own.
- Stock cl from the rewritten C++ writer: 854 -> 884 of 1,200 solved (30 gained, none lost).
- Held-out lift-alone (1,500, no search, ho1212): **154 of 1,500 (10.3%)**, was 152; 4 gained, 2 lost. One loss
  (00c7dc20) is lift2il's loop-test rule (8ed3c39: an address constant in a backward `cmp; jl` stays an address; it
  changes which C++ the writer picks); the other (00aeb090) is not that rule. Timeouts 10 -> 29 (box load; none of
  the new ones matched before).

**2026-12-12, later: hangs and crashes** (02d49c8, 8bebf02; work/feed/feed14_*.jsonl, feedA/B_*.jsonl):
- Fed MATCH at either point: **724 of 1,226**. Converter failures at both points: **54 -> 26 of 1,226 (2.1%)**.
  Early-point hangs: **15 -> 0**. No match lost at either point.
- Hangs: two temps copying into each other around a loop (`n30 = n29 ... n29 = n30`). c2's GoptReverseCopyProp
  waits for each before the other and never ends. Such temps now become locals, as the front end's variables are.
- 17 early crashes (LoUseSdsuCC): a lifted temp `t70` was bound to the skeleton's unrelated `t70` by name, and
  brought along c2 state from the skeleton's compile. Lifted temps no longer bind to skeleton temps.
- Wrong code + crash: words of an address-taken frame array with no symbol were kept as values and their stores
  lost (006b0ce0). They now go through the array's address.
- Disk filling up on the box: c2 uses gigabytes on big functions and wine backs that memory with temp files in /tmp
  (3.4 GB each). Use a 200 GB disk for full runs (peak seen: 53 GB).
- Left (26): 17 refusals where the lifted C++ has no symbol the lifted IL names (a callee the writer inlined, a
  global's address it folded, a frame word); 9 crashes in large functions.

## Reversing the front end (started 2026-12-12)

The lifted C++ fails most on large functions (held-out lift-alone: 41% under 64 bytes, 8% at 256-511, 1% above
512). The C++ writer guesses source spellings with ~40 rewrite passes. docs/c2/c1_inverse.md replaces that with
c1's own lowering rules: c1xx writes the syntax tree in postfix order, and c2's reader makes the tuples, so the
inverse is "undo the reader's moves, then invert a tree walk". The new writer is `tools/c1w.py`; `tools/c1rt.py`
is the round trip (C++ -> IL -> c1w -> C++ -> IL: the same?).

| milestone | check | result |
|---|---|---|
| 1. round trip on test programs | identical IL at MscRVO | **done 2026-12-12.** 151 probe functions: 54 -> 145 (148 with the same tuples, only scope markers differ). 78 rule-test functions without EH or member objects (not tuned on): 78 same tuples, 76 identical. 320 random statement programs: 320 same tuples, 286 identical. Open: EH and member-object constructors (26 rule-test functions), a folded `const` array element, a `(char)` cast on a parameter |
| 2. round trip on Spore source, by size | identical IL rate per size bucket | **done 2026-12-12.** 49 matched source files, 306 hand-written functions (392 compiler-made initialisers left out). Written 148 of 306 (48%); of those, identical IL 77 (52%), same tuples 103 (70%). By size, identical of written: <64 B 46 of 71 (65%), 64-127 15 of 38, 128-255 11 of 24, 256-511 4 of 8, 512+ 1 of 7. Before the fixes: 67 identical, 86 same tuples of 132 written. Fixed: virtual calls on slots above 0, float parentheses and `f` constants, explicit constructor/operator calls, namespace and macro-built definitions (`c1rt --pp`). Refused, mostly: class objects by value (58 `DoInsertValue` rows, struct copies OPMBASSIGN 20), intrinsics 8, EH states 7. Open diffs: writes through a cast global (`*(int*)g = v` is a nameless symbol in c1's IL), `bool` locals returned. None of these occur in lifted IL except bool returns |
| 3. the writer on fed lifted IL | lbench MATCH on the fed-only rows | **done 2026-12-12.** The 41 non-thunk rows that matched only when fed (2026-12-11) now give 31 of 41 MATCH with today's lifter. c1w's body in place of il2c_lift's (`L2C_C1W=1`, tools/c1lift.py): 30 of 41 (wins 2, loses 3). As extra variants tried after the existing ones (`L2C_C1WVAR=1`): **32 of 41**, +1, none lost. Finding: lifted IL is c2's output (machine block order, values in registers read many times, loops strength-reduced), so c1w's statement parser takes almost none of it (124 of 175 bodies came back with gotos) and its folding finds little to fold. c1lift uses c1w's expressions with il2c's structurer. Inverting c1 only pays once c2's own moves are undone first |
| 4. writer in the lifter | held-out matches by size | **done 2026-12-12: no gain.** c1w's body as extra variants (`L2C_C1WVAR=1`, off by default): 1,198 solved 872 -> 882 (one through a c1w variant, 0094d550; the rest are run-to-run noise from the 60 s variant budget), 500 held-out 68 -> 66 (none new; the two lost matched through ordinary variants, crowded out by the extra ones). Not turned on |
| 5. retire il2c_lift passes | benchmark does not drop | **done 2026-12-12: none retired.** The pass c1w overlaps is foldtmp (single-use temps folded). With c1w's variants on and `L2C_FOLDTMP=0`: 1,198 solved 877 -> 870 (13 lost). The rewrite passes stay. **Conclusion:** inverting c1 is right for c1-shaped IL (milestones 1-2) but adds almost nothing on lifted IL, which is c2's output; the lever is undoing c2's moves (block order, register reuse, loop strength reduction) before any C++ writer |

## Critical path dependency: a model of c2's decisions (added 2026-12-12)

The compiler is deterministic, so if we had a complete model of its decisions (register allocation, instruction
scheduling, common-subexpression merging, block layout), we could write the right spelling the first time without
compiling anything. Every step above depends on it: today the lifter cannot predict which C++ spelling gives the
original bytes, so it writes dozens of variants per function and compiles each (about 20 s of compiling per function in
the 2026-12-12 sweep; 98% of unsolved functions use the whole 60 s budget and still miss). The front-end milestones
showed the guessing does not come from c1: it comes from c2's choices.

Each decision we model removes a class of guesses; where no model exists yet, search stays, ordered by measured win
rate. Plan:

| step | what | check |
|---|---|---|
| 1. measure | classify the first difference of each near miss (register choice, instruction order, block order, merged or unmerged subexpression, other): 666 sweep misses with >= 99% of instructions aligned, 297 within 8 bytes | which decision fixes the most functions |
| 2. model | read that decision's rule out of c2 (traced, not guessed), as was done for the register priority table | the model predicts c2's choice on functions it was not built from |
| 3. use | the writer picks the spelling the model says gives the original's choice | held-out lift-alone up; compiles per match down toward 1 |
| 4. repeat | next decision by size | |

Search meanwhile (since 2026-12-24 docs/c2/lift2il.md "The search when the first answer misses"; before that, tools/lbench.py): `L2C_VARIANT_RANK` (order by wins, tools/vrank.py), `L2C_VARIANT_MIN` (drop
variants that never win), `L2C_EARLY_INS` (stop when the first form is far off); per-row `ntried`, `vsecs`,
`first_ins` are recorded to choose these.

Measured 2026-12-12 on the 500 held-out (rank built without them; work/lbench/spore/vr_*):

| setting | matches | compiles | tries per match |
|---|---|---|---|
| as before | 68 | 56,157 | 14.2 |
| ranked | 68 (none lost) | 55,601 | 6.8 |
| ranked, never-winning variants dropped (`MIN=1`) | 66 (2 lost) | 15,867 (-72%) | 5.5 |
| ranked, early stop below 85% aligned | 66 (2 lost) | 36,864 (-34%) | 6.6 |

Ranking is free but saves little: 86% of rows never match and try every variant either way. Dropping never-winning
variants is the real speedup, at 3% of matches. Sweeps now rank by default (run3.sh; `VMIN=1` to drop).

First differences of the 872 sweep near misses (>= 99% aligned): structure 276, register choice 184, copies 147,
instruction order 137, frame 128.

**A forward model of Color (2026-12-13; docs/c2/model_status.md, tools/colorin.py, tools/colorsim.py).** Every input
the register model used to read from a trace (liveness, neighbours, available registers, preferences, priorities,
benefits, definition order) is now computed from c2's IL at the allocator's entry, and the whole colouring loop runs
forward from it with no trace state. On 60 matched Spore functions: int registers exact (every pop, order and
register) for **29 of 30 functions** over all split rounds, XMM for **16 of 16**; on 200 held-out functions the
rules were not built on, int **122 of 129 (95%)** and XMM **42 of 42**; every web's priority and benefit is exact on both sets. Each split round's IL still comes
from the trace (the piece model reproduces it round by round but is not chained yet). What this gives the writer: for
any C++ the lifter writes, c2feed / the trace gives the IL and colorsim says which register each value gets, without
the back end's later passes; and for a wanted allocation it says which input (priority, preference, neighbour) to
change. Next: the held-out check, chaining the round IL, and the scratch picks on top.

**Step 2 begun, register choice (2026-12-12; work/c1w/regder, priogap.txt).** derive (c2force) on 182 of the 184
register misses: forcing c2's register decisions alone gives a byte MATCH on **110 (60%)**; STUCK 42 (20 differ in
instruction count, so not registers alone), nothing derived 16, review 14. 26 of the 110 need exactly one line: one
value popped before another off the Color priority list. On our source c2's numbers for those pairs: a priority gap in
20 (mostly -1 to -12), a tie broken the other way in 2, not traced in 4. So the allocator is modelled well enough; what
differs is the input: our C++ gives a value fewer references, or keeps it live across more blocks, than the original
did. Next: per pair, which spelling moves the priority (a value read again instead of kept, a narrower scope), turned
into a writer rule that targets the original's pop order. First rule, tools/sinkstep.py (a single-use load folded into its use, a pointer step
between them moved after the use; 00cee380: the loop's element pointer had taken ecx from its end pointer): on the
89 register-miss sources it changes, stock cl matches 3, 2 closer, 19 further. As extra variants (`L2C_SINK=1`, on in
sweeps, tried last when ranked): 184 register misses 0 -> 1 MATCH, none lost, 15 closer. A default rule has to know
*which* values the original named; folding all of them is wrong as often as right.

One name at a time (work/c1w/foldeach): each of the 674 single-use temps of the 110 derive-MATCH functions folded
alone, stock cl. **4 of 110 match** (00c22240, 00c31990, 00cee380, 00f248b0); 625 of the 674 folds change no byte, 7
bring the function closer, 38 move it further. So an extra name is rarely the whole cause; 23 of the 110 need one forced
line that is not a pop order (a register pick among free ones: ChoosePhysReg's preference weights). Next: rerun derive
with its directive files kept, and count the line kinds across the 110 (pop order vs pick vs spill vs scratch), to
see which input of the allocator our C++ gets wrong.

Done (work/c1w/regder/keep, derive_keep.jsonl; all 110 MATCH again when forced). Forced lines by kind: **scratch 149**
(eax/ecx/edx picks for short-lived values, the local allocator, not Color), prio 57 (pop order), reg 43 (a pick
among free registers), order 12, swap 11, slot 5. Per function: scratch only 32, pop order only 28, pick only 11,
pick + scratch 10, swap only 6; 44 of 110 need one line. **So the first decision to model is the scratch
(local) allocator**, then the Color pop order: together they settle 60 of the 110 alone. Next: `c2trace.py scratch
--why` on the 32 scratch-only functions, to find what in our C++ changes the pick.
First one (0072ac10): RegAssign's scratch picks rotate a cursor eax > ecx > edx; ours makes two rotating picks
before t80 (an `lea` and a `mov` for address arithmetic), so t80 lands on edx where the original has eax: the
original had one fewer (or two more) scratch temps before it. This is the parked "register rotation" item: the
model is known (the cursor), and the writer has to produce the original's count of scratch temps between picks.
Next: the same check over all 32 (is every forced pick a constant cursor shift, and which statement adds the extra
temp), then a writer rule that counts rotations to the target register.

Over all 32 (work/c1w/rotchk.py, rotchk.json): every forced pick is a rotating (ROT) pick. In **23 of 32** all of a
function's wrong picks are one phase error of the cursor: 14 a constant shift in eax > ecx > edx, 9 an eax/edx swap at
every pick (ecx busy there, so the ring is two long and one pick off flips each one). The other 9 include a family of
4 near-identical functions (00673570, 006731e0, 007cc000, 0080bbe0: eax and ecx swapped, edx right). So for 72% of
the scratch misses the model needs one number: how many rotating picks the original made before the first wrong one.
Next: map each pick to the statement whose code makes it (the `line N` column), find which statement before the first
wrong pick adds or lacks a pick, and make the writer choose spellings by their pick count.

The pick has two inputs, not one (work/c1w/freeset.py): the cursor, and which scratch registers hold a live value
then. At the first wrong pick of each of the 32, the original's register is free in ours in **31** (in 1 it is busy
in ours). In **7** the first wrong pick is the function's first pick, so no cursor history: there the original had
one more scratch register busy, i.e. kept a value live longer (007dc5e0: `self` in ecx still live; ours reuses a copy
instead of reading through `self` again). The other 24 are the cursor or a busy register, not yet told apart. So the
writer rule needs both counts per statement: picks made, and scratch registers left live across it.
Correction, 007dc5e0 tested: reading through `self` again (both places) changes no byte, since cl merges the reloads.
Ours writes `mov ecx, [ecx+52]` (self's last use, so ecx is free and next after the busy eax); the original writes
`mov edx, [ecx+0x34]`. With no earlier integer pick, the original's cursor was moved by a pick that left no
instruction (the trace marks those `gone`: picked, then folded), or ecx was held by something with no reload. Next:
list the `gone` picks in the original-matching forced builds against ours; those are the hidden temporaries.

`c2trace.py scratch --phase ORIG.s` (already built: aligns our picks to the original's registers and replays the
pick rule with one pick inserted or removed) over all 32 (work/c1w/phaseall.py, droppick.py): **one edit puts
every readable pick on the original's register in 22 of 32**: 18 remove a pick of ours, 3 insert one (007dc5e0's
is our first pick, `mov ecx, [ecx+52]`: the original made no pick there). The extra pick is a load into a short
temp (`mov t, [reg+off]`, 10) or an address into one (`lea t, [reg+off]`, 7), typically an offset of `self` or of a
parameter that the original used in place (as a memory operand, or an address cl folded) where our C++ computes it as
its own value first (`t1045 = a4 + 192;` then used). That is a writer rule with a test: a value whose only uses can
take `[reg+off]` as an operand is written inline, so cl makes no pick for it. Next: write it (il2c_lift or a pass
like sinkstep), check on these 22, then bsmall / b500 for losses.
Tested and dropped the same evening: writing every `t = B + K` address temp in place (16 of the 184 register-miss
sources have one) gives 0 matches, 0 closer, 7 further; on 00d86130 no byte changes, because cl's own CSE makes the
temp again. So the extra pick is not our naming of the address; what the original did differently there is still
open. The `--phase` scan's single edit says *where* a pick is extra, not which source shape removes it: the next
step is to read the 18 sites by hand, as was done for the register priority table.

First site read (0072ac10): the extra pick is a *lost preference*, not an extra temp. `memcpy`'s result named
(`t1018 = memcpy(..); ...; t1022 = t1018 + t7;`) is a Color variable holding eax to its last use, so the final
`lea` cannot take eax (its preferred register) and rotates to edx; the original used the call's result in place
(`memcpy(..) + n * 4`), a temp that dies at the `lea`. Written so, stock cl gives the original's bytes. Rule
(sinkstep.sink_all(calls=True)): fold temps holding a call's result or load-free arithmetic into their single use,
repeated; loads stay named (folding 0072ac10's load too moved it 4 bytes off). On the 142 register-miss sources it
changes: 3 match, 7 closer, 16 further, so extra variants only (`+callin`, also on the register-model form
`regs+callin`). **184 register misses through the lifter with `L2C_SINK=1`: 0 -> 3 MATCH (00c31990, 00cee380,
00ec92b0, the last 533 bytes), none lost, 20 closer.** Held-out 500 (box, ranked order, run one after the other): 68 -> 68, none gained, none lost, so `L2C_SINK` is now on by default. Second site read (00a587a0, work/c1w/asmdiff.py): one register differs (`mov ecx, [edi+324]` for `mov edx`);
our `t1009 = *(volatile int*)(self + 340)` is a Color variable, the original's read was a temp whose scratch pick
moved the cursor. Writing that one read in the `if` it feeds (volatile kept) gives the original's bytes; without the
volatile, 46 bytes off. As a rule (sinkstep.sink_cond: every such temp folded into its condition) it folds a second
load too and gives 0 of 79, 2 closer, 8 further: like the others it must pick *which* value to fold, so it is not
in the lifter. That choice is the next step: predict from c2's rule which values the original left as temps.

## Which compiler step costs the matches (2026-12-26)

Question: if one step of c2 were undone perfectly, how many more functions would match? Measured by not doing the step: a private
copy of cl 15.00's c2 with functions patched to return at once, the real sources compiled with it, that code lifted, the lifted C++
compiled with the same patched c2 and compared. 160 functions under 1,500 bytes with known source, all drawn from those whose first
answer needed a goto and missed. First answer only, no search:

| Switched off | Matches of 160 |
|---|---|
| nothing | 1 |
| jump cleanup (tail, cross and head merges, FgCodeMotion) | 6 |
| that, FgEarlyTailDup and FgReturnValueMerge | 7 |
| scheduling (`Schedule`) | 9 |
| common subexpressions (GoptCommonSubExpression) | 5 |
| jump cleanup and scheduling | 13 |
| inlining (`/Ob0`) | 13 |
| inlining, jump cleanup and scheduling together | **15** |

- No late step is the main loss. With all three off, 145 of 160 still miss, so for these functions the loss is in what is left:
  values and types as the C++ writer spells them, and the rest of the global optimizer and the register allocator.
- A goto in the raw lift is mostly not the cause of the miss: it is there in 159 of 160 with the jump cleanup off.
- Of 134 of those misses compared line by line (register names, stack offsets and addresses masked), 16 have no other difference, 33
  have 1 to 3 places, 41 have 4 to 9, 44 have 10 or more. Seen in the near ones: a structure copied word by word or by a call, a
  16-bit value written as 32-bit (`dec word` against `add word, 0xffff`), a test on a loaded byte or on memory, one constant used
  twice, a load placed before or after a neighbour, extra or missing destructor calls.
- Not measured: loop optimizations (the patched c2 crashed); the whole global optimizer off (no `/Og`) gave 0, but the lifter is not made for
  such code. The 160 are misses by choice, so the table ranks steps; it is not a match rate.

## Which c2 functions to decompile first (2026-12-15)

The user's order: c2.dll functions are chosen by the lifter misses they explain, not evenly. Measured with
`tools/passwalk.py`: the IL of the real C++ and of our lifted C++ at the entry of every pass, for 116 solved functions the
lifter misses and 116 it matches, of about the same sizes (m5_base_bsmall; data in work/passwalk/).

| at the entry of | misses: lines that differ, median (none differ in) | matches |
|---|---|---|
| Inline (the source difference) | 60 (0) | 37 (7) |
| GlobalOptimize | 48 (0) | 22 (9) |
| dop2_Codegen (optimizer done) | 13 (6) | 2 (37) |
| EncEmitFunc | 10 (8) | 0 (84) |

The source differs in both groups; a function matches when the optimizer erases the difference. So the rules to know are
the ones that decide whether a difference is erased. Lines are shapes (registers and names erased), so this does not see
register choice, and a pass that "adds" can be reacting to an earlier difference.

1. **Copies that survive**: an extra OPASSIGN is left after the optimizer in 89 of 116 misses (56 of 116 matches).
   GoptSingleUseCopyPropLegal, GoptSingleUseCpropUse / Def, GoptSingleUseCopyProp, GoptFindCopyValue, GoptCopyPropagation.
2. **GoptCanonicalize** widens the difference in 55 misses (37 matches). Read in full on 2026-12-16 (docs/c2/opt.md 3.11):
   the growth is the pass giving each memory read and each `?:` value a tuple of its own (74% `OPLOAD`, 17% `OPASSIGN` of the
   added lines), so differences that were already there are counted again; it takes no decision in these misses. Its real
   decisions are `%` by a constant (a variable gets the multiply, an expression keeps `idiv`) and the `/fp:fast` reciprocal.
3. **Scheduler**: widens it in 50 misses, 0 matches. SchmdDepIsBreakable, SchmdBreakDep, DagBuildGraph.
4. **lea**: an extra one after the optimizer in 35 misses (6 matches). BuildAddr, AdrFoldLea, LoptBuildAddressModes.
5. Value merging: HshBuildTable, HshFindEntry, GoptCommonSubExpression, GoptCheckTooCheapCse.

Fix a wrong declaration (tools/declcheck.py) first where it touches one of these.

**Scope (2026-12-16).** Off the path, so not worked on: the .NET (MSIL) reader, profile-guided optimization, OpenMP, and the
whole-DLL match count. Whole-DLL links only check functions of this list.

| Lifter problem | c2 functions | Status |
|---|---|---|
| surviving copies, value merging | the 8 of items 1 and 5 | proven equivalent: use them in the lifter |
| expression shape | GoptCanonicalize | read against the original, one wrong condition fixed (block copy), not yet checked in a link; rules in opt.md 3.11 |
| instruction order | DagBuildGraph, SchmdDepIsBreakable, SchmdBreakDep | not proven; DagBuildGraph rewritten, not yet checked in a link |
| lea | BuildAddr, AdrFoldLea, LoptBuildAddressModes | not proven; only as the lifter needs them |

**Which compiler (2026-12-17).** The decompiled c2.dll is 14.00.50727.762 (VS2005 SP1); Spore is mostly 15.00.30729.1
(VS2008 SP1). 2,202 of the 2,223 decision functions exist in 15.00 under the same name, their code 77% alike
(work/passwalk/cmp1500.py; 14.00 and 15.00 side by side: side1500.py). The 14.00 decompilation stays as the guide. The
functions of the table above are read and checked in 15.00 (docs/c2/crit1500-*.md), and a lifter rule is built only on what
15.00 does. **Result: 16 of the 17 decide the
same things in both compilers**; only LoptBuildAddressModes changed (three places, one of them seen to change the code:
an extra `lea` before a compare that cannot be re-based, LoptRewriteUnfoldableCmp). The reading found errors in our 14.00
C, confirmed against the binary: float compares turned round in OptPeeps, the store-to-load edge kind in
DagMakeTrueDeps, the volatile chain in DagBuildGraph, swapped arguments in SchmdDepIsBreakable (all fixed), and six in
BuildAddr (open, listed in crit1500-addresses.md).

**Which copies survive** (75 closest misses, work/passwalk/copyclass.py; the misses are of the 2026-12-12 lifter, so some are
already fixed): a call's result used once (9 functions), a load used several times (8), an address used several times (8).

- Fixed: `callfold.globals_read` took every assignment of a temporary for a store and did nothing in 15 of the 54 functions
  it should change. On / off over those 15: 5 -> 9 MATCH, none lost.
- Always compare on / off with today's lifter: against the old run, 2 functions looked like gains of a new rewrite and were not.

## Next

1. **Now (Write): keep fixing near misses, common causes first.** Best leads:
   - `volatile`: 18% of our texts use it to force a second read, and 4% of those match (14 of 347 checked; the rest do
     better than twice that). Some are really structure assignments (`key = *other`); the others are not understood.
   - Havok code, built with an older compiler (VC7.1): 9% of the benchmark, hardly looked at until tonight.
   - Functions written many times over (805 unsolved ones fall into 171 groups): one fix can settle a whole group.
   - SSE (float) registers: no model of how they are handed out.
   - Shift counts: we cast each to `unsigned char`, so cl moves one byte (`mov cl, bl`) where the original often moves four
     (`mov ecx, ebx`). 90 of 5,000 texts. Dropping the cast makes 2 of
     24 near misses match (0102f5a0, 006fa1b0: only link addresses differ); not yet checked for lost matches.
   - 25 unsolved functions are exactly one byte off.
2. **Then test a rebuilt C++ writer:** rewrite 20 solved functions nothing matches as ordinary C++, from our lift alone.
   Six or more match: rebuild the writer. Two or fewer: drop the idea.

Tested and dropped tonight: removing "found it" flags with `goto` (0 of 195), naming constants or not (0 of 600), calls
written inside the next statement (4 gained, 11 lost), breaking the register model's ties either way (more lost than
gained).

Tested and dropped: giving the lifter the real signatures of the functions a function calls (0 gained of 920).

- **Ends of a switch as variants** (from Mount & Blade, 2027-01-01; not built): how a switch ends decides which shared tail
  survives in its other cases (378 to 590 of 590 cases on one function). Write up to 6 ends, keep the nearest: lift2il.md, "Variants
  of a switch's end".

## Parked (real, but not on the critical path now)

- **Hidden temporaries / register rotation** (step 3): shown to work, fixed 3 of 459. An argument passed straight through
  shifts the first register from eax to ecx to edx.
- **Instruction order** (step 3): the whole problem in 8% of misses; 13 of 115 explained by the scheduler model alone.
- **Derive as a clue generator** (step 3): 27 of 92 matched with forced compiler choices.
- **More rewrites and search:** they find matches for Spore (30% of the last run's came from search), but do not raise
  the lift-alone score.

## Done

- 2026-12-24: calling conventions, x87 values across jumps and calls, system instructions, MMX and SSE2. Three tests, each
  lifts small functions and runs the IL, and the C++ compiled from it, beside the code: `tools/liftforms.py` (5,913
  instruction forms, all right), `tools/liftcalls.py` (808 callers with their callees, 803 right, the other 5 listed with
  the reason; through C++ 1,738 of 1,817 functions right, 73 without C++, 6 listed) and `tools/liftx87.py` (321, all right).
  On real functions (lifted IL run beside the code):

  | set | functions | first: agree | wrong | on 12-23: agree | wrong | now: agree | wrong | refused | not judged, in part or too long |
  |---|---|---|---|---|---|---|---|---|---|
  | Mount & Blade | 332 | 236 | 48 | 299 | 3 | 302 | 0 | 27 | 3 |
  | Spore | 543 | 458 | 55 | 522 | 13 | 534 | 0 | 1 | 8 |
  | Mount & Blade, kept aside until the last round | 400 | 323 | 39 | 362 | 9 | 368 | 3 | 22 | 7 |
  | Spore, kept aside until the last round | 400 | 368 | 18 | 387 | 6 | 394 | 0 | 1 | 5 |

  "First" is the lifter after the first instruction test, judged by the checker of then, which let more pass. The other two
  are judged by the strict checker of 2026-12-24 (lost arguments, exact pointers, runs with wild accesses).
  The last fixes come from failures in the kept-aside sets, so these two are no longer unseen. The 3 wrong ones are the
  checker's limit: an argument word that the function leaves unset and the callee does not read. "Agree" is for the made-up
  inputs tried, not a proof; what the checker cannot see is listed in docs/c2/lift2il.md. Most Mount & Blade refusals are
  pieces of functions that the function list has cut; a few of those agreed before.
  Next of the same kind: a result in ecx, a vector argument in xmm0, how many arguments a jump through a pointer passes on.
- 2026-12-10: lift-alone measured for the first time; held-out set chosen; every function Spore had not matched was run.
