# Address computations in cl 15.00: lea, add, or folded into the memory operand

Functions read: `BuildAddr`, `AdrFoldLea`, `LoptBuildAddressModes`, and the two 15.00-only helpers
`LoptRewriteAddAsLEA` and `LoptRewriteUnfoldableCmp`, in c2.dll 15.00.30729.1 (what Spore was built with), with our
14.00 C (`src/c2/addr.c`, `src/c2/globlopt.c`) as the guide. Addresses are 15.00 VAs at the preferred base
0x51030000 unless they start with `10`, which are 14.00.

Marks: **read** = read in the 15.00 machine code; **probed** = also seen in a 15.00 compile or trace on this Mac
(probe sources and kept listings are in `work/passwalk/c1500/addresses/`, flags `/O2 /MD /Gy /EHsc /TP`).

## 1. Result in short

| function | 14.00 → 15.00 | what it means for the lifter |
|---|---|---|
| `BuildAddr` 511da910 | same logic | every lea / add / sub / shl rule of 14.00 holds in 15.00 (section 3) |
| `AddrModes` 511da750, `LoadIndirs`, `AdrKilledBetween` | same logic | |
| `AdrFoldLea` 511dc1d0 | same logic | section 4 |
| `LoptBuildAddressModes` 51095470 | **changed in three places** | section 5; one of them makes an extra `lea` that 14.00 never makes |
| `LoptRewriteAddAsLEA` 51095360 | new name, old code | the block 14.00 has inline at 10b47e26..10b47e9e, moved into a function |
| `LoptRewriteUnfoldableCmp` 51095400 | **new** | section 5.1 |
| `LoptFoldIntoAddressMode`, `LoptGenAddressModeExpression`(`Common`), `LoptFoldToEa`, `LoptUndoOplea`, `LoptGetCanonIV`, `LoptCompareFoldable`, `LoptCompareFold`, `LoptUpdateUseInAddressMode` | same logic | |

So the 31% growth of `LoptBuildAddressModes` is mostly inlining (bit-vector tests, list allocation, `TupMakeUnary`,
and one inline copy of `LoptRewriteUnfoldableCmp`), plus three real changes.

## 2. How "same logic" was settled

The side-by-side listings align badly here: 15.00 keeps other values in registers (in `BuildAddr` the first collected
leaf moves from ebx to a stack slot and the "which slot is being filled" flag moves from a stack slot to ebx), and the
blocks are laid out and tail-merged differently, so "same" lines often compare different variables.

Instead both versions were walked **in step** (`work/passwalk/c1500/addresses/pwalk.py`): from the entry, each side runs
to its next decision (a call, a conditional branch with the constant it compares, a switch, an opcode constant stored
or pushed, a return); the two decisions must be equal, and the walk goes on down both outcomes. Block order, tail
merging and registers do not matter to it. Opcode numbers at or above 0x260 are 0x4b higher in 15.00 (OPADD 0x2a5 →
0x2f0, OPASSIGN 0x28d → 0x2d8, the address forms 0x27a..0x27f → 0x2c5..0x2ca); machine opcodes (mov 1, lea 0x12, shl
0x2a, add 0x2d, sub 0x32) did not move.

| function | pairs of states walked | instructions reached 14.00 / 15.00 | differences |
|---|---|---|---|
| `BuildAddr` | 517 | 1617 of 1760 / 1693 of 1749 (the rest are jumps the walk follows without counting, and the jump tables) | none: 8 reports, all `cmp slot, reg` (reg holds 1) against `cmp slot, 1`, or a flag kept across a `mov` |
| `AdrFoldLea` | 103 | 330 of 336 / 346 of 353 | none |
| `AddrModes` | 40 | 147 of 148 / 148 of 149 | none |
| `LoadIndirs`, `AdrKilledBetween` | 7, 17 | all | none |
| the eight `Lopt` helpers in the table above | 7 to 75 each | all but jumps | none (15.00 calls `GoptListAddUnique` where 14.00 calls `GoptAddUniqueUse`; a tail call became a call) |
| `LoptBuildAddressModes` | 291 | 1033 of 1154 / 1061 of 1496 | section 5; the 15.00 code not reached was read by hand |

Limit of the method: it compares the constant and the field offset of each test, not which variable a register holds.
A test of the right constant on the wrong variable would pass. Field offsets used in conditions are equal in both
versions (leaf kind +8, flags +0x14, sym +0x18, reg +0x1c, def at sym+0x14, uses at sym+0x5c, mem base/index/disp/sym
+0x2c/+0x30/+0x28/+0x24): **no struct offset these functions read has moved**.

## 3. BuildAddr: lea, add, sub, shl, or the memory operand (same as 14.00)

`AddrModes` walks the function backwards and calls `BuildAddr` for (a) every memory operand of size 1, 2, 4 or 8 whose
base is an expression temp (a temp with one definition), and (b) every 4-byte integer instruction whose destination is
a register leaf. `BuildAddr` follows the definitions of expression temps through assign, add, subtract-of-constant,
multiply by 1/2/4/8 and shift by 1..3 and collects a base, an index with a scale, a symbol and a displacement. When a
definition cannot be absorbed, it switches to the other collected leaf and tries that one's definition
(511daac4 `xor ebx, 1`); it stops when neither leaf's definition can be taken.

"Variable" below = a named local, parameter or multi-use temp that is a register candidate (its register symbol has
kind 2, tested at 511dbea5 / 511dbeb4). "Expression temp" = a temp with one definition (`sym+0x14` not 0).

### 3.1 A value (no memory operand): the decision at 511dbb19

| what was collected | result | 15.00 address | mark |
|---|---|---|---|
| base only, no symbol, no displacement | `mov` | 511dbcdf | read |
| base + displacement, destination is an expression temp, base is a **variable** in a register | `lea t, [B+d]` | 511dbd08..511dbd39, 511dbdfc | probed (`a - 5` → IL `lea [_a+-5]`, listing `add eax, -5`) |
| base + displacement, destination is an expression temp, base is **not** a variable (an expression temp, a loaded value, a product) | `add t, B, d` when d > 0, **`sub t, B, -d` when d <= 0** | 511dbd59, 511dbdd7..511dbdf7 | probed (`*p - 5`, `a*b - 5` → `sub eax, 5`; `*p + 5` → `add eax, 5`) |
| base + displacement, destination is a variable and the base is the **same** variable | `add` / `sub` in place | 511dbd3b..511dbd53 | probed (`a -= 5` in a loop → `sub esi, 5`) |
| base + displacement, destination is a variable, base another variable | `lea` | 511dbdfc | probed (`b = a - 5` → `lea edi, [ebx-5]`) |
| base + index, scale 1, no displacement, no symbol; destination an expression temp: both parts are variables in registers | `lea t, [B+I]` | 511dbe98..511dbebd | probed (`a + b` → IL `lea [_a+_b*1+0]`; `c = a + b` with all live → `lea esi, [ebx+ebp]`) |
| same, but a part is an expression temp or a memory operand | `add` (the memory operand folds into it) | 511dbebf | probed (`a + *p` → `add eax, [a]`; `*p + *q` → `add eax, [ecx]`) |
| same shape, destination is a variable equal to the base | `add` in place | 511dbe66..511dbe76 | probed (`a = a + b` → `add esi, ebx`) |
| same shape, destination is a variable different from the base | `lea` | 511dbe78 | probed (a15) |
| index × scale only: destination an expression temp and the index not a variable, or destination = index | `shl` by 1..3 | 511dbf25..511dbf9b | probed (`*p * 4` → `add eax, eax` twice, the final form of shl 2) |
| index × scale only, otherwise | `lea [I*s]` | 511dbfa0 | read |
| any scale > 1 with another part, or index with a displacement, or a symbol that cannot take the displacement | always `lea` | 511dbe34..511dbe46, 511dbe78 | probed (`a + b + 5` → `lea eax, [ecx+eax+5]`) |
| address of a local / of a global, with displacement | `lea` of the local (or a real add when the displacement leaves the object) / `mov` of the symbol address | 511dbb49, 511dbc44 | read |

When an `add` of base and index is made and the index is an expression temp defined by a plain `mov`, the mov's
source is used directly and the mov is deleted (511dbedd..511dbf17). read.

One more thing `BuildAddr` does on the way (511dabc0..511dac29): an add whose **first** operand is a memory operand,
whose result is an expression temp, and whose one use is a compare, an assign, opcode 0x2ec, or a store of a register,
gets its two operands **swapped**, so the memory operand comes second and can fold into `add r, [mem]`. probed
(`c = *p + b` reaches Lower as `add t <- _b, [_p]`).

### 3.2 A memory operand: the decision at 511db7a2

| what was collected | result | 15.00 address | mark |
|---|---|---|---|
| anything | the whole mode goes into the operand: `[B+I*s+d]`, `sym[I*s+d]`, `[local+I*s+d]` | 511db9a9, 511dba6e, 511dba94 | read (unchanged from 14.00; isel.md A3, A7) |
| base + index, scale 1, **neither is a register leaf** (both live in memory) | the two are added first (`add`), the operand keeps `[t+d]` | 511dba06..511dba5f | read |
| constant only | absolute address operand | 511db7a9 | read |

`BuildAddr` is only called for a memory operand whose base is an **expression temp**. A base that is a named variable
is never looked through. That is rule R5 below.

## 4. AdrFoldLea (called three times from Lower: 512145b3, 5121464d, 51214664; same as 14.00)

It folds the instruction that defines a memory operand's base register into the operand, when all of this holds:

| condition | 15.00 address |
|---|---|
| the base is a register leaf whose symbol is a **temp** (symbol kind 3) with one definition | 511dc1e2..511dc20a |
| the definition is a 4-byte `add` whose second operand is a constant (→ `[B+d]`) or a register (→ `[B+I]`), or a `lea` of an address (all its parts are taken; refused when both already have a symbol), or a `lea` of a data symbol when the operand has no index, scale or displacement (→ the symbol itself becomes the operand) | 511dc213..511dc36c |
| every later reader of that register, up to the one that does not redefine it, reads it as an address | 511dc38a..511dc3cc |
| the new base and index are not written between the definition and the last reader (not checked for a part that is itself a single-definition temp in a non-physical register) | 511dc3d0..511dc45d |

Then the operand is rewritten at each reader and the defining instruction is deleted (511dc462..511dc602). read.

In eight ordinary probe functions (`pe.cpp`: `p[i] += a`, member updates, an address in a local, volatile, char
indexing) it was entered 20 times and **never got as far as the rewrite** (probes on 511dc462 and 511dc2e9 never
fired). So in plain /O2 code the folding is done by `BuildAddr`; what makes `AdrFoldLea` fire is not settled.

## 5. LoptBuildAddressModes: the three changes in 15.00

What the pass does (unchanged): for each derived induction variable `iv = base op rc` (op is add or multiply, rc is
loop-invariant) it checks that every use can take the expression back (a memory operand, at most one copy-out, at most
one compare paired with that copy, compares against a constant that can be re-based), then rewrites the uses. When the
variable is `(i × {1,2,4,8}) + rc` and its base `i × k` is not itself alive (the "canonical" case, `a[i]`), the base is
put back on the work list and handled next, which turns `[p]` into `[rc + i*k]`. A use that cannot fold makes the
whole variable be given up (`LoptUndoOplea`), and the pointer keeps walking.

### 5.1 A compare that cannot be re-based no longer stops the fold (new)

A new flag (stack byte at esp+0xe; cleared at 510954b1, set at 510963f3) is true while the work list was last fed by
a canonical variable, in practice **while the re-queued base `i × k` is being handled**.

| step | 14.00 | 15.00 | address |
|---|---|---|---|
| a second compare on the variable that cannot be re-based | give up | flag set: call `LoptRewriteUnfoldableCmp` and go on | 51095802..5109581c |
| at the end, one such compare that is not "copy out, then compare the copy" | give up | flag set: the same rewrite, inline, then go on | 5109590a..51095b55 |
| flag clear | | as 14.00 | 51095826, 51095b64 |

The rewrite (51095400): make `t = iv + 0` just before the compare, let the compare read `t`, put the new add in the
variable's use list in place of the compare, and turn the add into the pass's own lea form (`LoptRewriteAddAsLEA`), so
it folds like any address use. The second phase then spells it out as `t = i * k` (plus the invariant part), and the
compare reads that. read and probed:

```c
extern int g[1000];
int q2(int n) { int i, s = 0;
    for (i = 0; i < n; i++) { if ((char *)&g[i] == (char *)g + 6) s ^= 1; s += g[i]; }  return s; }
```

15.00 (the inline rewrite at 51095934 fired once, right after the flag was set):

```
$LL4: lea  edx, DWORD PTR [ecx*4]
      cmp  edx, 6
      jne  SHORT $LN1
      xor  eax, 1
$LN1: add  eax, DWORD PTR _g[edx]      ; the load now rides on the lea, not on _g[ecx*4]
      inc  ecx
      cmp  ecx, esi
      jl   SHORT $LL4
```

14.00 on the same source emits `mov edx, DWORD PTR _g` before the loop and `add eax, edx / sub ecx, 1 / jne` in it:
no compare and `g[0]` added n times. That is not what the source says, so this 15.00 change looks like the repair of a
14.00 fault (seen in the listing `kb14/pb.asm`; the 14.00 cause was not traced).

When it fires: the compare has to arrive on the re-queued base and fail `LoptCompareFoldable`. The one shape found is an
**equality** compare whose constant, after the invariant part is taken off, is **not a multiple of the scale**.
Compares that did fold or never reached the test, on 15.00: `&g[i] >= &g[100]`, `(char*)&g[i] > (char*)g + 6`,
`i*4 + 12 == 30` with a global array. Compares on a variable that is not a re-queued base are treated as in 14.00:
`i*4 == k` gives up the fold in both versions (`LoptUndoOplea` fired for `pa.cpp` p1 and p2 in both), and `&a[i] == e`
gives it up on 15.00 (q5, q6, q7, q9). On 14.00 `pb.cpp` shows five give-ups against four on 15.00; the extra one was
not tied to a function, but it fits q2 being given up after its pointer had already been folded.

### 5.2 The variable's definition is kept when the loop's landing pad reads it (new)

Before `SduRemoveNoEffect(candidate, 1)` 15.00 scans the landing pad (strictly between its first and last tuple) for a
source operand that is the candidate's own symbol and is in the induction-variable set; if there is one, the removal is
skipped (5109604e..510960f0). 14.00 removes unconditionally (10b483c9). read; **not probed** (in every probe the
removal ran: 510960f0 was reached each time).

### 5.3 Second phase: a compare with a memory operand is rebuilt like a load (new)

In the second phase (the switch at 5109645b) the compare case went straight to the end in 14.00 (10b48897). In 15.00
it goes to 510965a8: if the compare's first source is a memory operand whose base or index is an induction variable,
the operand is rebuilt as `[t]` with `t` computed explicitly in front, exactly as for a load. read; **not probed**
(the IL here normally has the load as its own tuple, so a compare with a memory source is rare; it can come from the
"copy out, then compare the copy" case when the copy goes to memory).

## 6. The rules turned round (for the lifter)

| # | the machine code shows | the source was | not | mark |
|---|---|---|---|---|
| R1 | `sub r, K` (K > 0) computing a new value | `x - K` where x is a loaded value, a product, or another expression temp; or `v -= K` in place | `w = v - K` on a plain variable: that is `lea w, [v-K]`, or **`add r, -K`** when both land in one register | probed |
| R2 | `add r, -K` | `v - K` (or `v + (-K)`) on a plain variable or parameter, result in the same register | `*p - K`, `a*b - K`, `v -= K` | probed |
| R3 | both operands loaded into registers, then `add r1, r2` (no memory operand on the add) | `a + b` on two variables (an lea whose destination met a part) | a sum with a loaded value or sub-expression: that keeps `add r, [mem]` | probed |
| R4 | `lea r3, [r1+r2]` with r1 and r2 alive afterwards | `c = a + b`, three different variables | `a = a + b` / `a += b`, which is `add r1, r2` | probed |
| R5 | `add r, K` then `mov r, [r]` (the constant not folded into `[r+K]`) | the address was put in a **named local** first: `T **slot = &f()->m; T *c = *slot;` | `T *c = f()->m;` | probed on 15.00 (`pe.cpp` e3 / e4): the IL keeps `_slot = t; ret [_slot]`; `AddrModes` skips the operand because `_slot` has no single definition, and `AdrFoldLea` stops at 511dc1f5 because `_slot` is not a temp |
| R6 | in a loop, `lea r, [i*k]` followed by `cmp r, K`, and the array access is `sym[r]` instead of `sym[i*k]` | an equality compare of the element's address (or scaled index) with a constant that is not a multiple of k; 15.00 only | a compare on the index, or an ordered compare (those re-base to `cmp i, K/k` and leave `sym[i*k]`) | probed |
| R7 | `add r, r` twice (or `shl r, 2`) on a just-loaded value | `x * 4` on an expression temp | on a plain variable it starts as `lea [v*4]` (the final form then depends on registers) | probed for the temp case |
| R8 | `add r, [mem]` where the source has the memory term first (`*p + b`) | either order: BuildAddr swaps a leading memory operand to second place | | probed |

R1..R5, R7, R8 are the 14.00 rules; they are listed because they were re-read in the 15.00 code and re-run on the 15.00
compiler. R6 is the only new behaviour found.

## 7. Errors found in our 14.00 C (not fixed; reported)

`src/c2/addr.c`, `BuildAddr` (the function is not marked proven):

1. **Every `break` out of the opcode switch lacks the toggle.** In the binary a definition that cannot be absorbed
   goes to 10c0a481 `xor dword ptr [esp+0xc], 1` (38 jumps) or 10c0abb8 (same, `xor [esp+0xc], ecx` with ecx = 1) and
   then to 10c0abbc, so the walk switches to the other leaf. In the C, `break` lands on `L_abbc` with `inFirst`
   unchanged (only `L_a051` toggles). 15.00: 511daac4.
2. **`L_a22f`, `L_a1a0`, `L_caseD_4` are empty stubs** (`goto L_abbc`). 10c0a22f is real code (free the old first
   leaf, take the subtract's source as the first leaf, continue at 10c0a2e0), so `x - const` in the first slot is lost
   in the C.
3. **The operand swap is unreachable.** `bVar20 = 0;` is followed by `if (bVar20 && ...)`, and `case 6` sets it to 1 and
   jumps past the test. In the binary the test at 10c0a0f1 runs with the flag set when the add's first operand is a
   memory operand (10c0a0d3 `mov edx, 1`).
4. **Wrong condition in the lea form `case 0x27d`.** The C has `if (KIND(p16) != 1 || DEFOF(p16) != 0) goto L_b301;`
   under "destination is an expression temp". The binary jumps to 10c0b301 for every expression-temp destination
   (10c0b2e9 `jne`), with no test of the base. Effect: destination temp, base a variable register, index not a variable
   register → binary makes `add`, the C makes `lea`. (That test belongs to `case 0x27c` and `0x27f` only, where the
   binary has it.) 15.00: 511dbe64.
5. **Exit with only a second leaf and scale 1.** The binary moves it into the first slot (10c0ac63 `mov ebx, edi;
   xor edi, edi`, form 0x27c); the C sets form 0x27c and leaves `p16` null, which `case 0x27c` then reads.
6. Dead code after `goto L_abbc` at `L_a051` (the `if (sym != 0) break; ...` lines).

`AdrFoldLea` in addr.c agrees with the 15.00 code on every condition in section 4. `LoptBuildAddressModes` in
globlopt.c agrees with the 14.00 code at the places compared (the compare-use tests 10b47de8..10b47dfe, the end test
10b47f22..10b47f5e, the second-phase switch); no error found, not checked line by line.

## 8. Not settled

- What makes `AdrFoldLea` rewrite anything in ordinary code (20 entries, 0 rewrites in the probes).
- 5.2 and 5.3 were read but no source was found that takes the new path, so their effect on a listing is unknown.
- 5.1 was triggered only by a compare that is never true. Whether real Spore code reaches it (a struct-array field
  address compared for equality, say) is not known; no Spore function was checked.
- Why 14.00 emits the wrong loop for `q2` (the cause in the 14.00 code was not traced).
- The two globals tested before "add the two memory-resident parts first" (512543ac, 512543a8; 14.00 10d0ddb0,
  10d0ddac) have no name in the 15.00 index; our C calls them `FWvmManagedNative` and `Wvm_flag`.
- R5: why the optimizer leaves the copy into the named local in place is outside these functions.
- The walk compares constants and field offsets, not which variable a register holds (section 2).

## 9. Files

All under `work/passwalk/c1500/addresses/`:

- `pwalk.py` (the in-step walk; `pwalk.py Function [a14:a15 ...]` to resume past a known difference), `slots.json`,
  `c.py` and `lst.py` (listings of any function of either version), `tab.py` (switch tables), `callers.py`, `fn.py`
  (one function out of a `/FA` listing).
- Probes: `pa.cpp` (scaled index compared), `pb.cpp` (q2 is 5.1), `pc.cpp` (compare through a folded pointer),
  `pd.cpp` (section 3 and R1..R4, R7, R8), `pe.cpp` (AdrFoldLea, R5). Kept listings and trace logs: `kb14/`, `kb15/`,
  `kd15/`, `ke15/`, `k14.00/`, `k15.00.30729.1/`.
- To repeat 5.1: `C2_BUILD=15.00.30729.1 uv run python tools/c2trace.py work/passwalk/c1500/addresses/pb.cpp
  -H 0x51095934 -H 0x510963f3 -H '?LoptRewriteUnfoldableCmp@@YIXPAUtagTUPLE@@0PAUtagGOPTLIST@@@Z' -- /O2 /MD /Gy /EHsc /TP`
