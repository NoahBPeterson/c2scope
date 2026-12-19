# Copies in cl 15.00: which survive, and what that says about the source

Read on 2026-12-17 from c2.dll 15.00.30729.1 (Visual C++ 2008 SP1, the compiler Spore's game code is matched with),
with our 14.00 C (src/c2/globopt.c) as the guide. Functions: GoptSingleUseCopyProp, GoptSingleUseCpropUse,
GoptSingleUseCpropDef, GoptSingleUseCopyPropLegal, GoptFindCopyValue, GoptCopyPropagation.

Addresses are 15.00 VAs at the preferred base 0x51030000 unless a column says 14.00.
"read" = read in the 15.00 code. "probed" = also confirmed by a compile or trace with cl 15.00 on this Mac; the probe
is named. Probe sources, tools and listings are in work/passwalk/c1500/copies/ (section 9).
Probe flags are Spore's: `/O2 /MD /Gy /EHsc /TP /arch:SSE`.

## 1. Result

- **The logic of all six functions is the same in 15.00 as in 14.00.** Every difference between the two listings is
  compiler noise (section 2). So opt.md 3.9 and 3.10, written from 14.00, hold for Spore, with the three corrections
  of section 8.
- A single-use local `t = E; ... use(t)` is folded into its use only when a chain of tests passes. Three of them are
  decided by where the definition sits in the function, and they change the machine code:
  1. **a join between the definition and the use keeps `t`** (an `if` that falls back in, `&&`/`||`, a loop head);
  2. **an EH state change reachable after the definition keeps `t`** when E is an expression (a destructible object
     alive, a `try`, also `__assume`). This is the mechanism behind opt.md rule 4a, which was open;
  3. **a store or call lying between them in the code layout keeps `t`** when E reads memory, even when it is in an
     early-exit arm that the path from definition to use never runs.
- When `t` is kept, E is computed where the source wrote it and held in a register. When `t` is folded, E moves to the
  use: after calls, into the arm that uses it, into a memory operand. Section 7 turns this round for the lifter.
- Our 14.00 C of the six functions: no error of logic found by this reading. One misleading name (section 8).

## 2. 14.00 against 15.00

Method: the side-by-side listings (work/passwalk/c1500/*.txt), every `-`/`+` region read; then
copies/cfgcmp.py checked that every pair of aligned branches goes to aligned targets (the alignment hides branch
targets); the switch tables were compared byte by byte (copies/tables.py, tab2.py).

| function | 14.00 | 15.00 | instructions | verdict | what the `-`/`+` regions are |
|---|---|---|---|---|---|
| GoptSingleUseCpropUse | 10b4d9a0 | 5109bd50 | 168 → 177 | same | ebp frame; GoptAddUniqueUse became GoptListAddUnique (the caller stores the list head); opcode numbers |
| GoptSingleUseCpropDef | 10b4dbc0 | 5109bf90 | 100 → 100 | same | the symbol now comes in ebx (`ret 0xc`, was a stack argument, `ret 0x10`); GoptAddUniqueDef → GoptListAddUnique |
| GoptSingleUseCopyProp | 10b4e110 | 5109c510 | 1778 → 1764 | same | TupMakeUnary inlined 4 times (memset, TupUseLeaf, TupAppendSrcInstrMemRefRegs, GCSetPtrRefTuple); SymAlloc and the alignment arithmetic no longer inlined (SymMakeTmpReg called, 3 times); block layout; `inc`/`dec` |
| GoptSingleUseCopyPropLegal | 10b4f6e0 | 5109db30 | 269 → 271 | same | only constants and addresses |
| GoptFindCopyValue | 10b526e0 | 510a0b40 | 573 → 590 | same | ebp frame; the overlap block moved up (10b528a0 → 510a0c34); one shared `return 0` (510a0c99); managed-code intrinsic numbers |
| GoptCopyPropagation | 10b51e10 | 510a02a0 | 322 → 327 | same | ebp frame; a global no longer cached in ebp; opcode and intrinsic numbers |

Branch check: 0 differing targets in CpropUse, Legal and CopyPropagation; 1 in CpropDef, 12 in GoptSingleUseCopyProp
and 41 in GoptFindCopyValue, each read: all land on a reordered instruction or on the moved return block.
The opcode switch after the substitution (14.00 table at 10b4f654, 15.00 at 5109da94) has identical bytes: the
statement is not re-optimised when it is a return, compare, branch, switch or assume.

Callees that carry a decision, compared the same way (listings in copies/): GoptEquivable 10b52230 → 510a06c0,
GoptSummarizeExpression 10b4dd50 → 5109c120, ItfMovableInRange 10b72320 → 510b9690, GoptQuickInstrDominates
10b4cf00 → 5109b210, GoptFindTreeTop 10b4dfc0 → 5109c3a0 (the tail call became a call), TupQuerySideEffectHelper
10bf5630 → 511445c0 (same switch table), GoptSingleUseCpropAliasRefIndex 10b4dcd0 → 5109c0a0,
GoptSingleUseCopyPropOptimizeExprOk 10b4e0b0 → 5109c4b0, ItfTotalInterf 10b721a0 → 510b9510: all the same logic.
GlobalOptimize (10b49300 → 51097260) calls the same passes in the same order.

What moved between the versions, for anyone reading 15.00 with the 14.00 C:

| thing | 14.00 | 15.00 |
|---|---|---|
| IL opcode numbers | OPASSIGN 0x28d, OPLOAD 0x28f, OPCONVERT 0x291, OPARG 0x28a, OPCMP 0x2b6, OPCALL 0x2be, OPSIDEEFFECT 0x2d9, OPCATCHRET 0x2c1, OPPROBE 0x2f1, OPLOCAL 0x27a | each + 0x4b (0x2d8, 0x2da, 0x2dc, 0x2d5, 0x301, 0x309, 0x324, 0x30c, 0x33c, 0x2c5) |
| first real opcode (TupQuerySideEffectHelper) | 0x273 | 0x2be |
| FUNC flag word read by GlobalOptimize and TupQuerySideEffectHelper | +0xac | +0xb0 |
| intrinsic numbers in the managed-code tests | 0x6eb, 0x6ec, 0x6ed | 0x7cd, 0x7ce, 0x7cf |
| SYM, TUPLE, BLOCK, list-node offsets these functions read | | none moved (SYM +0x58 defs, +0x5c uses, +0x4c pairs, +0x36 flags, +0x30 work link, +0x28 candidate link; TUPLE +0x1d mark, +0x1c pending count, +0x24 block; BLOCK +0x178 number, +0x184 records, +0x188 pending, +0x30, +0x2c, +0x15c, +0x16c) |

## 3. GoptSingleUseCopyProp: the walk that picks the pairs (5109c510)

The pass wants pairs (one definition `t = E`, one use of `t`). It walks the blocks in layout order, keeps per variable a
list of pending definitions and uses, and hands the lists to the forward successors. A definition's mark (TUPLE +0x1d)
is 0 = pending, 0xa = paired with its one use, 0xb = out. Only a definition still marked 0xa at the end is tried.

| # | rule: what it decides | 15.00 | status |
|---|---|---|---|
| W1 | Candidates are the variables GoptCanonicalize put in the candidate set: every variable that is the destination of a plain assignment. The set is consumed and freed here, so **the second call in GlobalOptimize does nothing unless LurUnroll made a new set**. | 5109c518 to 5109c676 | read; probed: in 64 probe functions the second run never asked the legality test |
| W2 | A candidate in the address-taken set gets flag 0x10. | 5109c56e to 5109c5b0 | read |
| W3 | **Join.** At a block with two or more predecessors (and at the entry block), a variable that does not have exactly one definition and one use by then loses every definition not already paired. So a definition whose use comes after a join is out. A use in a block with one predecessor (the arm of an `if`, a `case`, the code after an early `return`) is fine. | 5109c98f to 5109c9e9 | read and probed: `b17` against `b17c`, `a7`, `a8`, `f20`, `b38b` against `b38`; fine cases `b16`, `f15`, `f16`, `f18`, `b39`, `b40` |
| W4 | **Barrier.** After any tuple of the EH kind (0x15) other than OPPROBE and a side-effect tuple with bit 1, after OPCATCHRET, and after a PGO-instrumented call, every pending or paired definition in the lists is out, except a paired one whose value is a plain leaf (a copy of a variable or constant). The EH kind holds OPPUSHSTATE, OPNEWSTATE, OPEHTRY and OPASSUME. The lists travel forward, so the barrier may come in any later block reachable by forward edges. | 5109caff to 5109cba1 | read and probed: `b18` (kept, barrier probe hit 3 times) against `b18c` (no object: folded) and `b18b` (object's life over before the definition: folded); `f25`, `f26` (`try`), `f27` (`__assume`) |
| W5 | A read or write through an alias set (an indirection, or a call's alias operand) takes out the pending definitions of every candidate in that set. | 5109ca25, 5109ca2f, 5109cac2, 5109cacc; the kill at 5109c0f6 | read |
| W6 | At the end of a block, a variable that is live out of it loses its paired definition (another use lies ahead). | 5109cea2 to 5109cef8 | read |
| W7 | At the end of a block, an address-taken candidate (W2) loses all definitions. Its definition can only be folded when the variable is assigned again in the same block. | 5109cefa to 5109cf68 | read and probed: `b19` kept; `f23` (assigned again) folded |
| W8 | A block that closes a loop takes out the definitions of every variable live into the loop head. | 5109cf70 to 5109cffb | read |
| W9 | Lists go only to forward successors; a block with none drops them. | 5109d009 to 5109d128 | read |
| W10 | A parameter gets an artificial `p = p` after OPENTRY, already marked out, so a parameter assigned once in the body is paired like a local. | 5109cbb0 to 5109ce2f | read and probed: `b35` |
| W11 | A use is not recorded at all for two kinds of symbol (SSR class 1 with attribute 0x2000; a symbol WpaSymCanBeRestrict accepts without attribute 0x800000). | 5109ca3c to 5109ca80 | read; what these symbols are in C: not settled |

GoptSingleUseCpropDef (5109bf90), called for each definition: earlier definitions the new one does not fully cover
are out (5109bfc0 to 5109bfda); both lists start again; a definition that is not a plain assignment is out
(5109c038 to 5109c041). Read. Probed with `b23`: two definitions with one use each are both folded.

GoptSingleUseCpropUse (5109bd50), called for each use. The pair is made only if all of these hold; otherwise every
definition of the variable is out (5109bf3a), and with more than one use the "last use" bit of every use leaf is
cleared (5109bf4e).

| # | test | 15.00 | status |
|---|---|---|---|
| U1 | exactly one definition and one use in the lists | 5109bdba to 5109bddc | read and probed: `a5`, `f34` |
| U2 | the definition is not already out | 5109bde5 | read |
| U3 | the use reads all the bytes the definition wrote, at the same offset | 5109bdf7 to 5109be13 | read |
| U4 | neither side is a block (struct) type | 5109be19 to 5109be51 | read |
| U5 | a float on either side: only while `fenv_access` is off (pragstat bit 7). **`/fp:precise` does not stop it.** | 5109be63 to 5109be74 | read and probed: `k2` (`#pragma fenv_access(on)`) kept; `k1`, `k3`, `f29`, `a6` folded under `/fp:precise`, `/fp:except` and `/fp:fast` |
| U6 | the types are equal, or the defined one is an integer at least as wide as the used integer or block | 5109bee1 to 5109beef (GoptEquivable 510a06c0) | read and probed: `a15`, `f31`, `f32` |
| U7 | writing the variable and reading it have no side effect | 5109bef1 to 5109bf06 | read |
| U8 | the definition comes first in the same block, or its block dominates the use's block and both blocks are in the same loop | 5109bf0f (GoptQuickInstrDominates 5109b210) | read |
| U9 | PGO only: not a function address used as the call target | 5109bebe to 5109bedf | read |

## 4. GoptSingleUseCopyPropLegal: may E move to the use (5109db30)

Asked once per surviving pair (5109d212), and only if the use leaf still has its "last use" bit (5109d180). E's whole
tree is summarised as what it reads and writes; so is the statement the use belongs to.

| # | no, when | 15.00 | status |
|---|---|---|---|
| L1 | the use is a `?:` node. In C a `c ? t : x` is branches by then, so this does not stop it. | 5109db3e | read and probed: `a9` folded |
| L2 | the definition, or any instruction in E's tree, has a side effect | 5109db62, 5109dc5b | read and probed: `f30` (volatile) |
| L3 | E holds a call and the use is in another block: the whole call is tested for side effects. In the same block only the callee operand is. | 5109dc1b to 5109dc59 | read |
| L4 | the rest of the use's own statement writes what E reads or touches what E writes. A call whose result is used is part of the statement and brings its "may write anything" set. | 5109dd77 to 5109ddaf | read and probed: `a12`, `b30`, `b43`, `b42` no; `a13` (call without result), `b29` (the use is a store) yes |
| L5 | any instruction lying between the definition and the use **in layout order** does the same. The walk follows the tuple list, not the control flow. | 5109ddb8 to 5109ddc8 (ItfMovableInRange 510b9690) | read and probed: `a2`, `a3`, `b26`, `b28`, `b41`, `f28`, `f33` no; `a4`, `b17c`, `b27` yes; `f18b` no because of a call in an arm the path does not run |

What interferes (ItfPartialInterf, read in 14.00 by opt.md 14.11, same code in 15.00): a load through a pointer or of a
global against any store through a pointer, any store to a global, any call; a local or parameter whose address is not
taken against nothing but a write to itself.

After a yes (5109d223 to 5109d8eb): the tree moves in front of the use; a type mismatch gets an OPCONVERT temp
(5109d27b); a value going into an address gets a register temp (5109d3bd); **a float value gets an OPPAREN temp unless
the use is an argument or a plain assignment to a variable** (5109d510 to 5109d6a5); the statement is handed to OptExpr
(5109d7da, 5109d965). Probed: `a6`, `f29` show the OPPAREN as an `fstp`/`fld` or `fstp`/`fmul` through a stack temp.

## 5. GoptFindCopyValue: which value may replace a read (510a0b40)

Same logic as opt.md 3.10, whose ten rules stand. 15.00 addresses for them:

| opt.md 3.10 rule | 15.00 | status |
|---|---|---|
| the read is a variable or an indirection; not in a side-effect tuple; no side effect; not flagged | 510a0b5f to 510a0bc6 | read |
| the value comes from an available assignment whose destination covers the read | 510a0bcc to 510a0c2b | read |
| 1 the value has a side effect | 510a0c34 to 510a0c47 | read |
| 2 the value overlaps the destination | 510a0c49 to 510a0c73 | read |
| 9 the value is an induction variable and the variable read is live around the loop | 510a0d03 to 510a0d49 | read and probed: `f35` (`j = i; i++; a[j] = i`: no value found by the first pass's test, `j` goes later) |
| 10 the value is a compiler temporary (with the exceptions listed there) | 510a0e54 to 510a0fed | read |
| 3, 4 size and class; a memory value only block to block | 510a0ff3 to 510a1050 | read and probed: `f33` |
| 5 a global into a named local | 510a105c to 510a10a4 | read and probed: `f34`, `a14` |
| 3 GoptEquivable(read, value) | 510a10aa to 510a10c0 | read |
| 6 an address component takes no constant or function address | 510a10c6 to 510a10e0 | read |
| 7 a constant into a block, or a wide integer constant into a float | 510a10e6 to 510a1116 | read |
| 8 a compare marked 2 that already has a constant | 510a111c to 510a115b | read |
| a part of a wider variable: the value is narrowed to a view, a constant shifted | 510a1198 to 510a12b1 | read |

## 6. GoptCopyPropagation: the replacement itself (510a02a0)

For each source operand of an instruction it asks GoptFindCopyValue (510a02c7) and replaces the operand. Read; no rule
of its own decides whether a copy survives, except:

| rule | 15.00 | status |
|---|---|---|
| an address register known to be the address of a variable is folded into the memory operand, which becomes the variable | 510a02d6 to 510a038d | read |
| a value that is an indirection through a single-definition temp is not taken | 510a039b to 510a03b6 | read |
| a load whose source became a plain variable or a constant turns into an assignment | 510a04bb to 510a04e4 | read |

## 7. For the lifter: from the machine code back to the source

"E" is an expression, `t` a local read once. Every row was seen in a 15.00 compile of the named probe pair.

| the machine code shows | the source was | not | probe |
|---|---|---|---|
| a load `mov r, [p+m]` before a store or call, the value used once after it | `t = p->m;` written before that statement | `p->m` written at the use (it would load after) | `a2`, `a3`, `b30` against `b30c` |
| a load folded into its use after a store or call (`add eax, [edx]`) | `p->m` written at the use, or `t = p->m` written after the store or call | a local set before it | `b30c` |
| arithmetic on locals or parameters done **before** a call or branch and held in a callee-saved register, used once | a local, and one of: a join between its definition and its use; an EH state change later in the function; a second use; address taken; defined outside the loop that uses it | a single-use local in straight-line code without EH (that one is computed after the call) | `b17`, `b18`, `f25`, `f27` against `b17c`, `b18c` |
| arithmetic done after a call although nothing stops it going first | says nothing: `t = a * b; f(); use(t)` and `f(); use(a * b)` give the same code when no join or EH state follows | | `a4`, `f10`, `f10c`, `b35` |
| in a function with EH states (a destructor to run, a `try`): a value computed at its use, after calls | written inline at the use, or the local is defined after the last state change | a local defined earlier while an object with a destructor is alive | `b18`, `f25`, `f26` against `b18b` |
| a load done before a test, used only in one arm, with a call or store in the other arm that comes first in layout | `t = p->m; if (!c) { f(); return ..; } use(t)` | | `f18b` |
| a load inside the arm that uses it (`cmp c, 0; je; mov eax, [p]`) | either `t = p->m; if (c) use(t)` with nothing interfering in between in layout, or the load written in the arm: no difference | | `b16`, `f18`, `f15`, `f16` |
| `c && p->m` shape (`cmp c; je; cmp [p], 0`) | also `t = p->m; if (c && t)`: no difference | | `b39`, `b40` |
| a load before `if (a && b)` or before an `if` without `else`, used after the `if` | `t = p->m;` before the `if` | the load written after the `if` | `f20`, `a7` |
| a load inside a loop body before an inner `if`, used after it | a local defined before the inner `if` | | `b38b` against `b38` |
| `push` of a loaded value where the call's result is used: the value is a variable (a Color candidate) | `t = p->m; r = f(t)` | no visible difference in these probes; only register choice can tell | `a12`, `b43` |
| x87, `/fp:precise`: `fstp tv; fld tv` (or `fmul tv`) between two operations | a float local assigned and read once (the OPPAREN of section 4), or a cast | one unbroken expression | `f29` against `f29c`, `a6` |
| x87: a float kept in a named stack slot across a call | `t = E;` before the call, E reading memory | E written after the call | `f28` against `f28c` |
| the same memory place loaded twice with a store or call between | the source read it twice | a local holding the first read (one load) | `f33` against `f33b` |
| a global read once into a callee-saved register and used on both sides of a call | `x = g;` then reads of `x` | reads of `g` (reloaded after the call) | `f34`, `a14` |
| the old value of a variable kept in a second register while the variable changes | `x = a; a += b;` with `x` read later | | `f13` |

Rules for emitting source, from the same facts:

1. To make E be computed at its use: write it inline, or as a local with no join, no layout-intervening store or call
   (when E reads memory) and no later EH state change.
2. To make E be computed early and held: a local is enough when any of the "kept" conditions holds; in straight-line
   non-EH code with pure arithmetic a single-use local is not enough (use it twice, or accept the late computation).
3. In an `/EHsc` function, a local defined while an object with a destructor is alive stays a variable. Inlining such
   a local into its use changes the code; so does introducing one.
4. The order of statements in early-exit arms matters for loads, because the legality walk is by layout.

## 8. Corrections to what we had, and errors in our C

Not edited here (this agent may only write this file); for whoever owns them.

| where | what it says | what the code and probes say |
|---|---|---|
| docs/c2/opt.md 3.9 condition 4 | a float is substituted only without /fp:precise's bit (pragstat bit 7) | bit 7 is `fenv_access`. Under `/fp:precise` the float is substituted, with an OPPAREN (probes `f29`, `a6`, `k1` to `k3`) |
| src/c2/globopt.c:1895 `FpFast()` and its comment "(fp:precise off)" | the name says /fp:fast | the test is right (`~(pragstat >> 7) & 1`, 14.00 10b4daa4, 15.00 5109be63); the name and comment are wrong: it is "fenv_access off" |
| docs/c2/opt.md 3 rule 4a | which test drops `t` in an EH function is [I] | the barrier, W4 (14.00 10b4e705 to 10b4e7ad, 15.00 5109caff to 5109cba1) |
| docs/c2/opt.md 3.9 condition 1 | "one definition and one use reach each other, also at every join" | sharper: a definition with no use seen yet is out at the first join (W3), which is why a use after an `if` keeps the local |
| docs/c2/opt.md 3.9 condition 9 | "nothing between the definition and the use" | between in layout order, not on the path (L5, probe `f18b`) |
| docs/c2/opt.md 3.9 condition 7 | "the use is not a `?:` node: `c ? t : x`" | the test exists (5109db3e) but `c ? t : 7` is folded (`a9`): the `?:` is branches by then |

Errors of logic in our 14.00 C of the six functions: none found. GoptSingleUseCopyProp (not proven equivalent) was read
against the 14.00 listing for the set-up, the predecessor merge, the join, both operand loops, the barrier (its opcode
tests are 0x2f1 OPPROBE and 0x2c1 OPCATCHRET, as the C has them), the block end, pass 2, the three temp makers and the
opcode switch. This is a reading, not a proof.

## 9. Not settled

- `/fp:strict`: the trace of the probe file came back empty under `/fp:strict`, so U5 is confirmed through
  `#pragma fenv_access(on)` only.
- W11: which C objects the two skipped symbol kinds are, and why skipping a use is safe.
- W6: that BLOCK +0x30 is the live-out set is taken from the 14.00 C's reading; the probe sees the test run, not a
  kill that only this test explains.
- W1's second run after loop unrolling was not probed with an unrolled loop.
- W5, W8, U3, U4, U7 to U9, L3 and FindCopyValue rules 1, 2, 6, 7, 8, 10 are read only.
- The aligned "same" lines were checked for branch targets and constants by script, and by eye only around the
  changed regions; a swapped stack slot or register inside a long aligned run would not have been noticed. The probes
  cover the rules that matter, not every line.
- Only 15.00.30729.1 (SP1) was read. Whether retail Spore used RTM 15.00.21022.08 is open (port-1500.md).
- PGO and managed-code (`Wvm`) branches were read as present and unchanged, not studied.

## 10. Files

All under work/passwalk/c1500/copies/.

| file | what |
|---|---|
| cfgcmp.py | aligned-branch check and callee likeness for any functions (`+NAME` lists callees) |
| side.py | side-by-side listing of any function into copies/NAME.txt |
| tables.py, tab2.py | switch tables of both versions |
| p/p1.cpp to p4.cpp | probe sources (`a*`, `b*`, `f*`, `k*`) |
| p/run.py | per function: is the local still in the IL at each pass; the legality test's answers |
| p/why.py | per function: which kill site of the walk ran (probes on 15.00 instructions) |
| p/cl.sh | compile a probe file with cl 15.00 and print the code |
| p/*.il, *.why, *.lst, *.asm | outputs |
