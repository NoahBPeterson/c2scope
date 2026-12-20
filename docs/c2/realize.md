# From an abstract edit to C++: the catalogue and `tools/realize.py`

The models answer in abstract edits: `rasim need` / `rasim want` say "one more reference to VAR in block B"
(`ref:VAR:B`), `symkeys levers` says "16 more frame keys before V" (`add:frame@V:16`). This page is the inverse
table: for each kind of edit, the C++ constructs that realise it, what else each one moves, and what it costs in
code. `tools/realize.py` applies the table to a function: it places every catalogued construct at the source
lines of the block the edit names, compiles and traces each variant, and says whether the edit happened.

Back ends: cl 14.00.50727.762 (default), 13.10.3077, 13.10.3052, 15.00.30729.1. **[C]** = measured here from two
traced compiles (probe file named); **[I]** = inferred. Probe sources: `work/scratch/realize/p1.cpp` .. `p10.cpp` (p5..p10: merges after Color, equal arms, statement order)
(recorded outputs `work/scratch/realize/out/<probe>_<build>.txt`), regression file `tests/data/realize.cpp`.
Every row below was measured on 14.00 and repeated on 13.10.3077 and 15.00 with the same result unless a build is
named; `tests/data/realize.cpp` also on 13.10.3052. The slot, scratch-pick and key constructs of rules 10 to 13 and
sections 2.5, 2.6 and 2.8 were measured on all four builds: probes `work/scratch/realize2/` (`s1.cpp`, `s2.cpp`,
`p1.cpp`, `k1.cpp`, `r1.cpp`, outputs `out/<probe>_<build>.txt`), regression file `tests/data/realize2.cpp`.

## 0. Summary for a decompiler

1. **A value that is never modified gets a no-code reference only through IL that is deleted after Color.**
   Eighteen do-nothing uses (`(void)V;`, `if (V) { }`, `__assume`, `__noop`, empty inline helpers by value and by
   reference, dead reads, dead compares, aliases, reference bindings without a use, dead stores to a local, a dead
   ternary, an empty if/else) leave nothing at Color in seven contexts on all three builds **[C: p1]**, and a copy
   with two definitions from the same value (`q = p;` again in an arm) is propagated away like one with one
   **[C: p5 cp2, cpl2]**. What works is code that reaches Color and is merged after it (rule 8). **[C: p5..p9]**
2. **A value that is modified later can.**2. **A value that is modified later can.** `T k = V;` written before V's next modification, with the later
   uses spelled `k`, reaches Color as a copy between two candidates and is coalesced away: the code is identical,
   and at allocation V has two more references in the block of the copy, that block has one more candidate, and
   V's range ends there. The block is the one the statement is in, so it can be chosen. The same thing happens
   when a loop is written in an inline helper that modifies its by-value parameter, and with
   `for (T k = V; ...)`. **[C: p2 cpmod/cpptr, p3 cpl/cpf/wk/lp, tests/data/realize.cpp]**
3. **A statement at the head of both arms of an if/else counts in the arms**, not in the block of the test:
   head merging runs after Color (il_fg.md rule 12). Same instructions; the references move. **[C: p2 hdup, p3 hds]**
   The same holds at the tail: the statement after an if written at the end of both arms (an `else` is made for
   it when there is none) is tail-merged after Color, and its references count in the arms instead of the join;
   with an implicit `this` (member reads and stores) as with a pointer. It stays code-neutral for arithmetic and
   stores; a call or a push in the copy keeps the arms apart (their stack offsets or scratch registers differ).
   **[C: p5 tdup/tdc/ta/td, p6 tst/tne/hs/hc/tl, p7]**
4. **`extend:V:B` on an address-taken local is a callee's body**, per parameter (callee.md). `realize.py` writes
   the stubs from the declarations in the unit; which pattern is true has to come from the original's callee
   (`calleesum.py`). It is code-neutral when the uses after the call read memory anyway. **[C: Fallout 3
   0x00a89680, 0x006dc990, 0x004da900 below]**
5. **One more candidate in a block (`P:B:+1`, `var:`)** without code: the copy of rule 2 (always), a narrow
   constant respelled to share a 32-bit constant (immcand.md A2), in a function with an EH frame a reference
   bound to `&p->m` (frontend.md). A named local or `hs_cp(x)` for a single-use value also adds a candidate with
   the same instructions, but it replaces a scratch pick, so that value's register and the later rotation move.
6. **Frame symbol keys**: +1 per unused local with an initialiser (also in a nested scope); +1 per expansion for
   an inline helper that names its result (`float r = E; return r;`); −1 for an unnamed temporary instead of a
   named struct local; 0 for `(void)c;`, an unused local without initialiser and assignment instead of
   initialisation. All with identical code in the probe on 14.00 and 15.00 (13.10: the unnamed temporary
   changed code). **[C: p4]** A reference or pointer local is +1 but changed the x87 code on 14.00 and 15.00.
   There is no construct for the optimiser's hash-class keys (2.6).
7. **What has no code-neutral realisation here**: a copy partner on its own, a register preference without the
   references of the statement that carries it (rule 8: equal arms around a fastcall call add one `pref:` event
   and S's references), a reference at a block that has no register-local assignment or call statement to wrap
   (and, on 13.10, where V is not in a register: the memory compare stays), and `unref:` of a value whose reads the
   original's code has. An interference or a defOrd tie alone: two independent statements of a block exchanged
   (rule 9), when the scheduler gives the old order back.
8. **Equal arms: `if ((int)V & 1) S; else S;`** around an existing statement S of block B. At Color the block is
   split in four (the test, two arms, the join): V has one more reference (the test), S's variables one more
   each (the arms), and P follows. In `dop2_FinalFlowOpts` (FgDoLateFlowOpts mode 2) the arms are head-merged,
   the jumps go and so does the test, so the code is that of the source without the if. This is a code-neutral
   `ref:V:B` (also `extend:V:B`) for `this` and for read-only parameters, the edit rule 1 had no spelling for.
   Conditions: S must reach Color, i.e. be an assignment to a register local that is not a single-definition copy,
   a call statement, or a store whose value comes from a call or `new` (a plain store or a single-definition copy
   is merged or propagated before Color and the construct vanishes); S must not be between a call and the next
   call of its block (the split keeps the first call's `add esp` apart: one instruction more); S must not need a
   scratch register (the two arms get different rotation picks and stop merging); the condition must set no
   equality fact S depends on (`if (s)` around `s ^= a` folds the else arm), and `if (this)` is folded before
   Color. 14.00 and 15.00 delete every test; 13.10 (3077 and 3052) deletes a register-only test (`test reg, imm`,
   `cmp reg, imm`) and keeps one that reads memory (one instruction). **[C: p8, p9, p10; tests/data/realize.cpp
   on all four builds]** It closed Mount & Blade `CharSheet::init_screen` (§4.2).
9. **Statement order inside a block** is an allocation input with no reference change: two independent
   statements exchanged flip the defOrd tie of equal-priority values (`tie:A>B` in the difference) and can drop an
   interference. The scheduler runs after Color but keeps source order for independent instructions in most
   probes, so the instructions are the same (bag 0) and their order usually differs. **[C: p6 sw/sst/sad/sgl, p10]**
10. **Stack slots are packed before the equal arms are merged.** StkStackAlloc runs in dop2_CodegenUpdate, after
    RegSimpleAssignBody and before dop2_FinalFlowOpts (il_pipeline.md 5c..5f), so the packer counts what rule 8's
    arms contain: a statement S written as `if (C) S; else S;` counts each of its slot references twice
    (`uses:X=+r`), and a test `(int)X & 1` of a stack local X is one more use of X and keeps X live up to the
    test (`conf+:X,B` for a B defined before it: **[I]**, the probes' pairs conflicted already). After packing the arms are merged and the test deleted: the
    instructions are the source's, only frame offsets move. The test on a stack local is deleted on 14.00 / 15.00
    and kept on 13.10 (both builds: a memory test, one instruction); S duplicated with the test on a value in a
    register works on every build when S merges (rule 8's conditions). **[C: realize2/s1 sc eqa, sp eqb, all four
    builds; tests/data/realize2.cpp]**
11. **A pick hidden by a merge.** Head and tail merges run after RegSimpleAssignBody too: a statement written at
    the end of both arms of an if (taildup) or at their head (headdup) whose two copies get the same scratch
    registers is merged, and the copy that goes still moved the rotation cursor. That is `ins:N`: one rotating pick
    more before the first pick of the arm laid out second, no instruction more; the later picks rotate as `rasim
    scratch SNAP ins:N` predicts. Whether the copies get the same registers depends on the picks between them (one
    rotation cycle is three picks): realize.py tries every placement near pick N and keeps the ones whose every
    pick comes out as predicted. **[C: realize2/p1 pt, ph; all four builds identical]** In a function without
    an EH frame on 14.00 / 15.00 these merges are the only code-neutral source of a hidden pick found (§2.5.1);
    the copy can sit far from pick N: a call before `if (C) { ..; return; }` written at the head of that arm and
    again after the if (`headret`) hides a pick before the first pick after the if (Fallout 3 0x00783280, §2.5.1).
12. **A frame key moves to the first IL mention of its symbol**, not to the declaration (a bare `T m;` earlier
    moves nothing): `T m = 0;` some statements earlier in the block, the original declaration made an assignment,
    puts m's key before the keys of those statements (`sub:frame@m:n`, the dead store is removed: code 0 on all
    four builds; Spore 00bc9980's hand fix, now generated). Many keys at one statement: n unused initialised locals
    (+n frame), an empty inline helper with n by-value parameters (+n frame and +n tmp keys), an initialised
    array of n ints (+3 frame, +n tmp). **[C: realize2/k1 kd, kp, all four builds]**
13. **Two or more edits.** An answer of several edits is realised edit by edit and then as products of the best
    three realisations of each, ranked by their summed scores; when no answer matches, the closest variants
    measured so far are combined in pairs. The model ranks the candidates where it can: the slot model replays
    every pair of single what-ifs (a few ms each), the scratch model rescans on top of each good single edit.

## 1. How a construct is measured

`realize.py pairs probes.cpp -- FLAGS` compiles the file once with the `regs` trace and compares every function
named `X__base` with each `X__<variant>`:

```text
## cpl: 7 blocks, 38 instructions; P per block 1:4 2:2 3:2 4:1 5:4 6:0 7:2
  c2    code 0 (bag 0, regs 0, +0 instr)  var:k:1:2,5:6 ref:n:1:+2 drop:n:5 P:1:+1 interf:a:k interf:k:p interf:k:s copy:k:n
  c3    code 0 (bag 0, regs 0, +0 instr)  var:k:3:2,5:6 ref:n:3:+2 drop:n:5 P:3:+1 interf:k:p interf:k:s copy:k:n
```

The list after the counts is the difference of the two traces in the models' own vocabulary, read from the
first integer Spillcosts pass (blocks numbered as `regs --why` numbers them) and from what ChoosePhysReg saw:

| Item | Meaning |
|---|---|
| `ref:V:B:+2` / `ref:V:B:-2` | V's reference cost in block B changed (2 per reference at /O2) |
| `unref:V:B` | V was referenced in B and is only live through it now |
| `extend:V:B` / `drop:V:B` | V is referenced in B and was absent there / the reverse |
| `var:NAME:B:c,..` / `gone:NAME:B,..` | a new named candidate with its blocks and costs / one that no longer exists |
| `imm+:imm=K:B` / `imm-:imm=K:B` | a constant candidate appeared / disappeared (immcand.md) |
| `tmp:B:+n` | n more anonymous candidates (compiler temporaries) referenced in B |
| `P:B:+n` | the block's pressure changed |
| `blocks:-a+b` | the block list changed; blocks are then aligned on weight and source lines (`nK` = a new block) |
| `interf:A:B`, `copy:A:B`, `pref:A:REG:+n` | relations among named values: neighbours and copy partners as ChoosePhysReg listed them (symmetric closure), register preferences Spillcosts recorded |
| `tie:A>B` | A and B have equal priority in both traces and their defOrd order flipped: A now pops first (the order-only change of a statement exchange) |

Code cost, three numbers: `code` = aligned diff of the two listings with registers masked and operands kept
(labels, `$T` names, block-scoped suffixes and the printed form of narrow immediates normalised); `bag` = the
same as a multiset with frame displacements dropped, so 0 means "the same instructions, possibly in another order";
`regs` = the diff with registers. `code 0` is code-neutral in the strict sense. `bag 0` with `code > 0` is what a
construct looks like when it changed registers and the prolog or the scheduler then ordered things differently;
against an original only the regdiff decides. `--keys` adds the symbol-key difference (allocations per pool
class, named keys that moved, operand orders that flipped) from a second compile with the `symkeys` trace.

`realize.py measure base.cpp variant.cpp --func F` does the same for two files.

## 2. The catalogue

Columns: *realises* = the abstract edit, exactly (`=`) or with the side effects listed; *code* on 14.00 (other
builds the same unless said); *limits*; probe. "B" is the block the statement is in.

### 2.1 References: `ref:V:B`, `unref:V:B`

| Construct | Realises | Side effects | Code | Limits | Probe |
|---|---|---|---|---|---|
| `T k = V;` before V's next modification, later uses spelled `k` (construct `copy`) | `ref:V:B:+2` | `P:B:+1` (k is a new candidate defined in B), `drop:V:` every later block, `var:k:` with V's later references, `copy:k:V`, k interferes with what V met later | 0 (regs 0) | V must be modified after the copy, else the copy is propagated away (`cp2`: nothing; `cpl c1`: only the name changes). Not for `this`. Copying a stack parameter before a call that precedes its first use moves the parameter's load (`cpmod early`: 2 instructions reordered). Not inside a loop | p2 cpmod, cpptr; p3 cpl c2/c3, cpf; tests |
| `for (T k = V; ..; k = ..)` instead of stepping V | the same | the same | 0 | | p2 cpptr for, p3 lp forc |
| the loop in an inline helper that modifies its by-value parameter (`walk(p)`) | the same (the copy is the helper's parameter: an anonymous temporary) | the same, `tmp:` instead of `var:` | 0 for a list walk; a clamp helper (`if (v < 0) v = 0;`) keeps the instructions and reorders two (`bag 0`, code 2) | | p3 wk, clh |
| statement before `if/else` written at the head of both arms (`headdup`) | `ref:V:arm:+2` in each arm, `drop:V:B` or `ref:V:B:-2` in the block of the test | P of the three blocks follows; the registers moved in the probes (the arms' P rose) | bag 0 (the read is merged back above the branch after Color); with the registers the prolog order changed (code 4) | the statement must not feed the condition; both copies must get the same registers to merge | p2 hdup, p3 hds; tests |
| the reverse (`headhoist`) | the reverse | | | | |
| `g = V;` (a store; `rz_keep(V)` in the tool) | `ref:V:B:+2` = | none (a preference can go: `pref:this:ecx:-1` in 0x00a89680) | +1 instruction | always available: it shows what the reference would do | p1 store |
| `if ((int)V & 1) S; else S;` around a statement S of B (construct `eqif`; §0 rule 8) | `ref:V:B:+2` (the test; B is split, so the difference shows `extend:V:nK` on the new blocks or B's number lost) | S's variables +2 each in the arms, P of the new blocks, `blocks:-1+4` or `-0+3` | 0 on 14.00 / 15.00; 13.10 0 when V is in a register, +1 (`cmp` with memory) otherwise | S: register-local assignment (not a single-definition copy), call statement, or store of a call / `new` result; not between two calls of the block; no scratch pick in S; `if (this)` folds | p8, p9, p10; tests eqt; §4.2 init_screen |
| the statement after an if written at the end of both arms (`taildup`; an `else` is made when there is none) | `ref:V:arm:+2` in each arm, `ref:V:join:-2` | S's other variables the same way; P of the arms +1; with a new else arm `blocks:-0+1` | 0 for arithmetic and stores (`s += p->a`, `p->c = s`, a member store with implicit this: registers move, bag 0); a call in the copy: not merged (+8: stack offsets differ) | statement must not leave; no call or push | p5 tdup/tdc/ta/td, p6 tst/tne/tl, p7 tn; tests tdup |
| the reverse (`tailhoist`) | the reverse | | as taildup read backwards (p5 tdh: the hoisted call merged differently, code 26) | | p5 tdh |
| the statement before an if without else written into both arms (`headdup` making an else) | `ref:V:then:+2`, a new else block with the copy | `blocks:-0+1` | 0 (registers move) | as headdup | p7 hne, hn |
| headdup with a call (`s += g(p->a)` into both arms) | the references move | | **not neutral** (+4: the pushes' scratch registers differ per arm) | | p6 hc |
| headdup into the cases of a switch (jump table or compare chain) | the references move to every case | | **not neutral** (+4, −2) | | p6 swc, sws |
| `S* q = p;` with a second `q = p;` in an arm, in both arms, after the join, in a redundant `if`, in a loop | nothing (the copy is propagated: all reaching definitions are the same copy) | | 0 | | p5 cp2, cpl2, cp |
| `if (C) S; else S;` with S a plain store (`p->c = s`, `gi = s`) or a single-definition copy | nothing (merged before Color) | | 0 | | p7 rif/rnf/rin, p8 st/gl |
| 18 do-nothing uses of V | nothing | | 0 | 7 contexts, 3 builds. `__assume(p != 0)` inside an inline helper is not harmless: it changes the helper's code (p1 inl/ehinl) | p1 |
| `int x = V->m;` used by both arms, written once before the test instead (`hcmp`) | `ref:V:B` moves, a named value appears | | code changes (a reload) | not neutral | p2 hcmp |
| `int* pc = &V->m;` before a loop with a call, the loop reading `*pc` | `extend:V:preheader`, `P:+1` there | block list changes | bag 0, code 6 | not neutral | p2 lea |
| re-reading `V->m` instead of keeping it in a local across a call | V takes the local's place | | code changes | | p2 rd2 |

`unref:V:B` and `drop:V:B` are the same rows read backwards: remove a copy (`uncopy`: `T k = V;` deleted, `k`
spelled `V`), hoist a common head statement. A reference that the original's instructions need cannot be removed.

### 2.2 Ranges: `extend:V:B`, `drop:V:B`

| Construct | Realises | Side effects | Code | Limits | Probe |
|---|---|---|---|---|---|
| a body for a same-unit callee that only **reads** through the parameter receiving `&V` (construct `callee`) | `extend:V:` from the call back to V's definition: one web across the call, no reload after it | V interferes with everything live across the call | 0 when V's uses after the call are memory operands (0x00a89680: regdiff 16 → 0); otherwise V moves into a register (probe: −5 instructions, a callee-saved register more) | the callee must really be in the unit and really only read (callee.md; `calleesum.py` reads it from the executable). A body for a callee of another file breaks a match | p2 ext; tests; §4 |
| bodies for **all** callees that receive `&V`, each writing through it but not keeping the pointer | V does not escape: loads before and after later external calls become one value | several values merge | 0 in 0x004da900 (regdiff 31 → 0) | every callee that gets the address needs its body; one alone changes nothing | §4 |
| a real use of V at B | `extend:V:B` = | | the use | | tracer.md int_ext, iv_ext |
| equal arms on V at B (`eqif`) | `extend:V:B` when V was dead there | V interferes with what is live at B; S's references as in 2.1 | 0 in the probes where V stays in its register; where the longer range costs V its register the code changes (p10 ex: +2) | | p9, p10 ex |
| the copy of 2.1 | `drop:V:` after the copy | see 2.1 | 0 | | |

### 2.3 Candidates: `var:NAME:B`, `P:B:+1`, `P:B:-1`

| Construct | Realises | Side effects | Code | Limits | Probe |
|---|---|---|---|---|---|
| the copy of 2.1 | `P:B:+1` | `ref:V:B:+2`; if V was only live through B, P rises by 2 | 0 | as 2.1 | p3 cpl |
| `char`/`short` store of −1.. (128.., 32768..) through the other signedness (immcand.md R2/A2; `const`) | `P:B:-1` or `+1` = (one constant candidate) | none | 0 while the candidate is not coloured | needs a narrow store and another use of the 32-bit value | p2 imm, imm2; tests |
| in a function with an EH frame: `T& r = p->m; f(&r);` or `T* r = &p->m; f(r);`, in the function or in an inline helper (`helperbind`, `wrap`) | `var:r:B`, `P:B:+1` | r interferes with the values live there | bag 0. In the probe the address was a rotation pick, so its register changed (ecx → eax, code 2); where the address already had a copy hint it is pick-neutral (0x008e7d40, frontend.md) | nothing without an EH frame (p2 neb) | p2 ehb, ehs, neb |
| a named local for a single-use value (`int t = p->a; g(t);`), or `g(hs_cp(p->a))` | `var:t:B`, `P:B:+1` | the value is coloured by Color instead of taking a scratch pick: a scratch `drop:N` | bag 0, code 2 (its register changed, one `mov` moved) | with and without an EH frame | p2 nm, nmeh; p3 hcp |
| `delete p; p = 0;` guarded or not (`guard`) | the reset store's references change block | | same code when the delete runs a destructor | frontend.md | work/scratch/guard |
| for-init hoisted over statements | the definition of `i` and the reference to 0 change block | | 0 only when `i` is in a register; in the probe two instructions changed order (bag 0) | immcand.md | p2 fori |
| ternary as an argument instead of a named result | the named value becomes an anonymous one | none (no P change) | 0 | | p2 tern |
| a named `bool` for a condition; `x = 0; x = E;`; split declaration; `&&` as nested ifs; `while` / `for` / `if + do-while` | nothing | | 0 | | p2 boolm, dinit, nest; p3 lp |
| a second variable instead of reusing one after its last use | nothing but the name (one candidate per lifetime either way) | | 0, same registers | | p2 web |
| equal arms around a statement of B (`eqif`, 2.1) | the block split: `P` of the test, the arms and the join, one more reference to each of S's variables | as 2.1 | 0 (14.00, 15.00) | as 2.1 | p8, p9 |

### 2.4 Order, interference, preference, copy partners

`canreg:` / `noreg:` / `interf:` answers about a parameter that lives across a `mul` / `div` / call: section 2.4a
(statement moves, equal arms, a hoisted read, and `tools/regroles.py`'s explicit induction pointer defined before the clobber,
docs/c2/regroles.md; Spore 0x009e0b90).

`before:A:B` / `after:A:B` are priority edits: ask `rasim need SNAP 'A>B'` for the `ref:` / `unref:` form and take
it to 2.1 or 2.3. A tie (equal priorities, decided by defOrd) is also an order of statements:

| Edit | What realises it | Code |
|---|---|---|
| `tie:A>B`, `nointerf:A:B` | two adjacent independent statements of one block exchanged (`swap`, rwsweep's family): no reference moves, defOrd and the overlap at that point do | bag 0; code 0 in p6 sad / p10 sw (14.00, 15.00; 13.10 the order of two instructions changed), otherwise the scheduler keeps the new order (p6 sw, sst, sgl: code 2..6) |
| `copy:A:B` | the copy of 2.1 makes k and V partners (and it is what makes k take V's register) | 0, but it is a side effect |
| `interf:A:B` / `nointerf:A:B` | `extend:` / `drop:` of one of them (2.2, including equal arms on V); a callee body; the exchange above | as 2.2 |
| `pref:A:REG:+1` | equal arms around a statement that copies A to or from a fixed register: a fastcall argument (`s += gf(n, s)`: `pref:s:edx:+1`, code 0 on all three builds). The same around a cdecl call result or a thiscall `this` did not merge (the arms' argument loads took different scratch registers: +5, +13) | 0 for the fastcall probe; S's references come with it |
| `pref:A:REG` otherwise | a copy with a fixed register: return value, fastcall or thiscall argument, call result | changes code (tracer.md pairs fc_pref, h_ret) |
| `noreg:A:REG` / `canreg:A:REG` | A lives (no longer lives) across a call, shift, division | changes code, or 2.2 |

### 2.4a Register-role answers: `interf:` `nointerf:` `copy:` `nocopy:` `pref:` `noreg:` `canreg:`

The table is a set of rules (source construct -> effect on the allocator's input), each measured on 14.00, 15.00 and
13.10.3077 and pinned by `tests/probes/realize_rel.py`. The generators that apply them are conveniences, not the claim.

These answers describe Color's input, not the IL (regalloc.md 3.3, 4): who interferes, who is a copy partner, which
copies with a fixed register a web has, which of eax / ecx / edx a web may not have (it lives across a call, a shift
count, a division). `realize.py edit` / `--from-rasim` (also `auto`, which appends the per-register answers of
`rasim need reg:V=R` when no answer gives every wanted register; `--no-partial` skips them) generate the constructs
below at the statements that mention the named variables (or, for a compiler value such as `local23`, at the statements
of the blocks it is referenced in), compile each, and the Delta of the two traces is the verdict: the pair has to
appear (or go), the preference has to change (summed over every web: a rename is 0), the register has to leave (join)
the web's initial avail set (`noreg:V:R` / `canreg:V:R` are printed in the difference since this section). A rewrite that
introduces a variable (`rz_c`, `rz_r`, `rz_h`) cannot make the relation with a name it does not have: it counts when the
other end is one of the wanted names and the wanted variable still exists (a plain rename does not count). Measured on
14.00, 15.00 and 13.10.3077 with the same relation changes (probes `work/rgk/p1.cpp`, `p2.cpp`, `p4.cpp`; regression
`tests/data/realize_rel.cpp`, `tests/probes/realize_rel.py`; the instruction counts differ by one on 13.10, the edits do not).

| Answer | Construct (family) | State change measured | Code |
|---|---|---|---|
| `copy:k:V` (add) | `T k = V;` before V's next modification, later uses spelled k (`copy`; a parameter copied into the variable a loop steps is the common case) | `copy:k:V`, `interf:k:..`, `ref:V:B:+2`, `P:B:+1`; V gains eax/ecx/edx (`canreg:V:..`: it no longer lives across the loop's calls), k has none | 0 (cp__copy) |
| `copy` that does nothing | the same copy when V is not modified afterwards, a `const` copy, `y2 = y` where y dies at the copy, reusing a variable for the second phase (`a = ..` instead of a new `b`), a scoping block | no change in c2's state except names: webs are one per lifetime (CreateGlobregs), so splitting or merging variables and scopes renames, it does not move a relation; cl propagates a copy whose source is not live afterwards | 0 |
| `copy` that costs | `{ int y2 = y; y2 += ..; y = y2; }`, a copy whose source is used after the loop (`cpp__copyuse`) | `interf:y:y2` appears and V's range grows | 1 to 9 |
| `nocopy:k:V` | the copy removed, uses spelled V (`uncopy`; `subst` for a single-use local) | `nocopy:k:V`, `nointerf:k:..`, `ref:V:-2`, V loses eax/ecx/edx again (`noreg:V:..`) | 0 (cp__copy) |
| `interf:A:B` | the statement that defines B written before the last use of A, i.e. a `move` of one simple statement past up to 3 independent neighbours (regroles' `move`; itf__late: `t = a + 1` after `s = g(p->a)`); equal arms on A at a statement inside B's range (`eqif`, rule 8); `ptrfield` for a stepped pointer (regroles.md) | `interf:a:s` (a now lives across the call: `noreg:a:eax/ecx/edx`), `nointerf:s:t` | same instructions (bag 0), registers move (code 8) |
| `nointerf:A:B` | the same moves the other way; `uneqif` (nr__eqif: `nointerf:n:p`, `nointerf:n:s` came back, code 14 bag 2: n is out of its register again); `subst`, `reread`, `recompute` (rwsweep); `ptrfield` | the reverse | bag 0 for the moves |
| `noreg:V:R` | V used after the clobber: equal arms on a statement after the calls (`eqif`, V a value with a web of its own or a parameter that was left in memory), or a `move` down | V's initial avail loses eax, ecx, edx; `interf:V:` the values live across the calls | eqif: bag 2 for a parameter (it needs a register now: one load) |
| `canreg:V:R` | V's last use ahead of the clobber: `T rz_h = V->m;` written a few statements up (`hoist`, only with `--hoist-mem`: it assumes nothing in between writes V->m), `move` up, `subst` / `reread` / `recompute` (rwsweep), `uneqif` | V gains eax, ecx, edx; `interf:V:rz_h`, `nointerf:V:s` | hoist: one more instruction (the member read earlier is held in a register) |
| `pref:V:R:+1` | the call result in its own web: `X op= f(..);` -> `T rz_r = f(..); X op= rz_r;` (`callsplit`) | `pref:rz_r:eax:+1` (one `mov web, eax`, regalloc.md 4.1), `ref:X:-2` | +1 instruction |
| `pref:V:R:-1` | `T t = f(..); X op= t;` folded (`uncallsplit`; `subst` when the initialiser has no call) | the web and its preference go | +1 instruction (3 bytes) |
| `pref` on a thiscall `this` / fastcall argument | none found that is code-neutral | the preference comes with the copy `mov ecx, V`, which is the call's own argument load | |

What does not realise any of these: a use that leaves no code (`(void)V;`, `if (V) {}`, `__assume`, the `touch` family: all vanish before Color,
rule 1), so `interf:` / `noreg:` need an eqif-type reference or a moved statement; a copy preference without the
references of the statement that carries it (rule 7); a rename.

Spore rows tried with the generators (15.00; closest diffs, none matched): 0x00902950 245 -> 200..219 bytes (equal arms on A; 19 registers wanted at once, no single or pair answer gives them), 0x00fe0f40 247 -> 200 (equal arms), 0x0057f6c0 405 (no improvement), 0x009a9c00 586 (skeleton source, base far off), 0x00b56fe0 51 (mb/local185 eax-ecx swap; the answers `nointerf:local185:mb`, `pref:mb:eax` have no construct that moves it), 0x00d247f0 47 (pm/keyA/keyB; the answer is an order gap of 2, `after:pm:keyB`, which needs a statement move the run did not reach), 0x00826290 not run (function-name lookup failed), 0x00f986f0 already matches in the corpus. No row matched.

`regroles.py --rel` adds these constructs for the relation answers of its diagnosis to its own `move` / `ptrfield` pool.

### 2.5 Scratch picks: `rasim scratch SSNAP drop:N` / `ins:N`

`drop:N`: give the value of pick N a name (a named local, `hs_cp`, in EH functions a by-value getter or a bound
reference): it becomes a Color variable, the pick disappears, the instructions stay (bag 0). `ins:N`: the reverse,
write the named single-use value back into its expression. Both also change P of the block (2.3). **[C: p2 nm,
nmeh, ehb; p3 hcp]**

Measured with `realize.py pairs --scratch` (picks of the two traces aligned by instruction; `ins:N` = a pick
inserted before base pick N, `(gone)` = it left no instruction) on `work/scratch/realize2/p1.cpp`; the same on
14.00, 15.00, 13.10.3077 and 13.10.3052:

| Construct | Picks | Code | Probe |
|---|---|---|---|
| the statement after an if (one pick) written at the end of both arms (`taildup`), the arm laid out second has 2 picks | `ins:3(gone)`, the next two picks rotate one step (as `rasim scratch ins:3` predicts: verdict `exact`) | 0 (registers 8) | p1 pt; tests/data/realize2.cpp |
| the same, second arm with 1 pick | `ins:4(gone)`, nothing rotates (the later picks are forced) | 0 | p1 pt1 |
| the statement before an if written at the head of both arms (`headdup`) | one pick more (`ins:5`, `ins:4`), no register moved | 0 | p1 ph, ph1 |
| a single-use value named (`int t = p->a + q->b; gi = t;`) | nothing (the copy is propagated before Color) | 0 | p1 pn |
| equal arms whose condition needs a scratch register (`if ((p->a + q->c) & 1)`) | the condition's load stays: not a hidden pick | +5 instructions | sc1 eq1, eq2 |
| `hs_cp(x)` around a call argument (`wrap`) | depends; Spore 00a12c90 `hs_cp((int*)mpEnd)` gave the original's picks (the model's answer was `drop:14`) | 0 | §4.4 |

`realize.py edit SRC --func F ins:N` / `drop:N` generates headdup, taildup, equal arms (with the test on a
register value) and the reverse rewrites within a line of the picks N-1..N+1, plus `hs_cp` for `drop:`. For `ins:N`
it also takes the statement right before every if whose second arm (the else arm, or the code after an if whose
then-arm leaves) starts with pick N, wherever it is, and tries `headret` there first (§2.5.1). The verdict
traces the variant's picks: `exact` = the inserted and removed picks are the ones asked for and every aligned pick
has the register `rasim scratch BASE EDITS` predicts; `yes` = the registers are as predicted with other picks, or
every pick as predicted and the same instructions in another order (`bag 0`: the scheduler's ties follow the new
registers); `no` otherwise or when an instruction changed (registers masked).

#### 2.5.1 The `ins` family: which natural shapes hide a pick (14.00, no EH frame)

A hidden pick is a RegAssign rotation pick whose instruction is deleted after RegSimpleAssignBody. The passes that
delete instructions there are the late flow opts (head and tail merging, FgDoLateFlowOpts in dop2_PostCodegenFlowOpts
and dop2_FinalFlowOpts), LateGlobalOptimize (redundant copies and loads, dead definitions; isel.md §11.2) and
MscClean (a `mov` between registers known equal; isel.md §11.3). For the last two the rotated register would have to
hold the value already and the temp's uses would have to vanish with it; no natural shape probed does that. Probes:
`work/f3_783280/probe/q1.cpp` .. `q5.cpp` (`gone.py` lists every pick whose instruction is gone), regression file
`tests/data/realize_ins.cpp`.

| Shape | Picks | Code | Builds | Probe |
|---|---|---|---|---|
| `S; if (C) { A; return; } R` written `if (C) { S; A; return; } S; R` (`headret`; also with `else S;`, the same IL), S a call such as a log call made on both paths | the copy after the if hidden (`ins:N(gone)` before the first pick after the if); the later picks rotate one step as `rasim scratch` predicts | 0 (registers move) | 14.00, 15.00; 13.10 keeps both copies (+3 instructions) | q3 hr, hc; q4; tests/data/realize_ins.cpp hr |
| the same with 3 rotation picks in the arm after S | the copies get different registers: not merged | +5 instructions | all | q3 h3; realize_ins.cpp h3 |
| the same when one arm defers S's `add esp` into a later cdecl call's cleanup (or pushes a callee-saved register only in one arm) | S's load merged, its call not | changes (7, 16) | 14.00 | q4 first drafts, q5 |
| statement before an if/else at the head of both arms (`headdup`), after it at the end of both (`taildup`) | §0 rule 11 | 0 | all four | realize2/p1 ph, pt |
| a short statement after a switch (no edit: the compiler's own tail duplication) | the join statement is in the cases at RegSimpleAssignBody (duplicated before Color **[I]**), two copies with the same register merged back: one hidden pick in the draft as written | 0 | 14.00 | q2 md__sw |

Which copy goes: the one in the arm laid out second, so the hidden pick sits just before that arm's first pick,
however far the statement is from pick N. The copies merge only when they get the same registers: the picks in the
first arm after S must leave the cursor where S's copy in the second arm starts (k + m = 0 mod 3 for k picks in S and
m rotation picks in the arm, unless forced picks realign it), and the stack depth must match at both copies.

No hidden pick, same probe conditions (q1, q2; cl 14.00 /O2): a bool getter result in an `int`; `unsigned char`
returned and widened; `(flags & 0x100) != 0`, `!!x`, `x ? 1 : 0` into a global; in the flag test, `(flags & 0x100)`,
a bit field, the flag through a ternary into a `bool` or `int` (`test mem, imm` or a Color variable: a pick fewer,
`drop:`); a pointer cast to `int` and back, `(Act*)` of a base or `void*` return, `static_cast` at offset 0, an
inline wrapper around the call; a named `bool` for an `&&` condition, the flag through a ternary or an
early-assigned bool; a reload of a member after a store to it, a twice-read member across a call, a store and reload
through another pointer; a struct copied through a local or in a chain; `(void)p->b`, a dead local, a dead copy
around a call; `&p->arr[i]` and `&p->arr[3]` through a pointer local, a member address as an argument; `x = y = 0`,
a `char c = 0` stored twice; `gj = p->b` at the head of both arms before a call that differs per arm (q2 ma__head).

**Fallout 3 0x00783280** (`work/f3_783280/`; cl 14.00 `/O2 /GS /EHsc /Gy`, no EH frame). The draft had every
instruction but the flag test in eax (`test al, 1`) where the original has ecx; `scratch --phase` said `ins:15`
(one hidden pick between the last Point copy of the arg branch's 0x39 case and the flag load), and no construct
was generated there: the copy that hides it is the call `FUN_0061b850(DAT_00f6552c, 0, "", 0, DAT_00dbcbd0);`
twelve lines earlier, before `if (arg) { ...; return; }`. Written at the head of the arg branch and again after it,
the copies are head-merged above `cmp [esp+34h], bl` and the second one's `mov eax, [DAT_00f6552c]` pick is gone:
all 8 pick groups exact, and the byte compare against the executable is **0 real differences** of 612 bytes (17
relocation-only), which also fixes the x/y argument-load order (the scheduler follows the registers). The call
with an empty string at both entries of the branch is most likely a debug-log macro with a different message per
branch whose text is compiled out in release. `realize.py edit ins:15` now lists it first (`headret`, verdict
`yes`: every pick as predicted, the same instructions in another order; bdiff 2 = the two TLS fields the stand-in
`g_tls` relocates, regdiff 0). **[C]**

### 2.6 Symbol keys: `add:frame@V:n`, `sub:frame@V:n`

Measured with `pairs --keys` on p4 (an x87 function with two inline helpers). 14.00 and 15.00 give the same
numbers and the same code cost in every row; 13.10 gives the same frame numbers for the rows marked *, and its
code cost differs where said (its operand sort sees memory leaves, symkeys.md section 7).

| Construct | frame | temp | Code | Probe |
|---|---|---|---|---|
| unused local with an initialiser `int u = 0;` * | +1 each | 0 | 0 | ky dead1, dead3 |
| the same in a nested scope `{ int u = 0; }` * | +1 | 0 | 0 | ky scope |
| unused local without initialiser *; `(void)c;` before c's first use *; `V d; d = f();` instead of `V d = f();` * | 0, no key moves | 0 | 0 | ky dead0, void, voidd, assign |
| inline helper that names its result: `float r = E; return r;` * | +1 per expansion | 0 | 0 | ky dotl |
| reference or pointer local `const V& rc = *c;` * | +1 | 0 | 14.00, 15.00: **changed** (8 instructions: an operand order flips); 13.10: 0 | ky ref, ptr |
| unnamed temporary instead of a named struct local: `dot(sub(a, b), c)` * | −1 | 0 | 14.00, 15.00: 0; 13.10: changed (12) | ky argtmp |
| result used directly instead of through a named `float t` * | −1 | 0 | 14.00, 15.00: changed (6); 13.10: 0 | ky noname |
| `hs_id(expr)` / `hs_cp(expr)` around a float expression | +1 / +2 | +2 | 0 | ky hsid, hscp |
| three named products in the helper | +3 per expansion | +6 (13.10: 0) | changed (16: evaluation order; 13.10: the same instructions reordered) | ky dot3 |
| a struct copied to a local, fields read into locals | +4, +3 | +1, −5 | changed | ky copyc, fields |
| constructing in place `W d(a, b, c);` instead of through a helper that returns `W(a, b, c)` | −3 (13.10: −2) | −4 | 0 | kw ctor, ctmp |

**Negative results on Fallout 3 0x00806ab0** (measured by the key-wall agent, `work/scratch/f3/keywall/RESULTS.md`,
`probe/pec.cpp`; cl 14.00; not re-run here):

| Construct | Keys | Result there |
|---|---|---|
| dead expression statements `(void)(a + b);` | no hash-class temp (removed before value numbering), no frame key | nothing moves (regdiff 45 to 48 against 45) |
| a by-value struct operand in the cross helper | +6 frame per expansion (both operands by value, free function: +12) | changes the code from the first products on |
| `P v = f();` instead of `P v; v = f();` for the cross results | | changes the code (177 to 265) |
| the cross returned through a constructor (`return P(..)`) instead of a named result | −3 frame per expansion; a named copy before the return −2 | same code as the named form at one site, worse at another |
| three float locals in the helper; `const P& a = *this;` | +3; +1 per expansion | no form gives exactly +8 per expansion with the code kept |

**Hash class** (`add:hash@V:n`): the optimiser's value-numbering temporaries (`$o..`, made by `HshInsertEntry`)
have their own key class, and for an operand reached through one only `key & 3` enters the sort weight. Two
sources are known. Code the compiler itself generates at a point: the constructor loop (`??_H`) of a class array
declared there made the 3 temps the matching draft has. And **equal arms** (§0 rule 8): the condition's
operators are value-numbered before Color and the arms leave no code, so `if (E) S; else S;` adds hash temps at
S's position; the number follows the operators of E. Measured on Fallout 3 0x00806ab0 (`jp18.cpp`, regdiff 44,
of which 28 are the four `$o`-sorted crosses vC10, vC11, vC20, vC21 and the rest the jump table's data), one
`if (E) hitEdge = 0; else hitEdge = 0;` anywhere between vC00 and vC10 (36 sites, same result at each):
`(int)pExtents & 1` 48, `& 3) == 1` 48, two operators (`((int)pExtents ^ 5) & 1`, `* 3`, `^ (int)axes`, ..: 18
spellings) 32, three with a constant (`(((int)pExtents ^ 5) * 3) & 1`) **28**, four 44 (the base: mod 4),
three with two pointers 78 (`work/scratch/realize/e/806/`, `results*.txt`). At 28 all four hash sites come out as in
the original; three x87 sites earlier in the function (listing lines 329, 910, 2352, operand order of `$T`/`tv`
temporaries) flip, so the condition also adds keys of another class. Not a match, and jp18 keeps its 18 padding
locals. **[C: plain compiles, regdiff only; the key classes are inferred]** `realize.py` still generates nothing
for `add:hash@..`; the equal-arms spelling has to be chosen by hand (the operator count).

Hash-class constructs measured per temp (symkeys.md section 8; probes `work/scratch/hashkeys/p1.cpp`..`p4.cpp`
with `pr.py`, regression `tests/data/symkeys_hash.cpp`). "walk" = numbered at that statement in HshBuildTable's
walk, "tail" = an assignment entry numbered after the whole walk, "later" = after HshBuildTable. Every row is
code-neutral where it says 0; the counts are exact:

| Construct | hash temps | Code | Builds | Probe |
|---|---|---|---|---|
| one more pair of parentheses around a float subexpression that is not a bare variable or load (`((A) + (B))`, `d + (m * v)`) | walk +1 at that statement; `((e))` +2, `(((e)))` +3 | 0 | all four | hk p2 b1_v2/v3, p4 c1_v1..v3 |
| one pair fewer around a product in a sum (`(a * b) + c` → `a * b + c`) | walk −1 per pair | 0 (13.10: shape 2 in one probe) | all four | hk p2 b1_v4, p4 c1_v4/v5 |
| `(float)` cast of a float expression | walk +1 | 0 | all four | hk p4 c1_v6 |
| a float sum through a `double` local | walk +1 (13.10: +3) | 0 | all four | hk p4 c1_v11 |
| inline `float(fabs(x))` helper instead of `(float)fabs(x)` | walk +2..+3 per use (13.10: +1) | 0 | all four | hk p2 b1_v6/v7, p4 c1_v8 |
| a `bool` flag for a float compare | walk +1, tail +2, later +1 | 0 | all four | hk p1 a1_v4, p4 c1_v10 |
| a reference / pointer alias or a copy of a float parameter used in the compares | tail +1, later +15..+34 (13.10: +9..+26) | 0 on 14.00/15.00 | all four | hk p1 a1_v1/v2/v8/v11 |
| parentheses around variables or loads, int parentheses, dead expressions, a repeated spelling | 0 | 0 | all four | hk p2 b1_v1/v11, p3 |
| Fallout 3 0x00806ab0 (jp18): one more pair around the radius sums of C00, C01, C02; none around C22's two radius products and its four `(maxTime) * (fC22Vel)` | walk +3 in the window (vC00 to the vC10 cross), −3 after it | regdiff 45 → 17, byte compare **0 of 4406** differ | 14.00 | symkeys.md 8.4 |

A hash edit has to be compensated **exactly** after the range it should move (net 0, not 0 mod 4): the later
temps and the pass-2 temporaries that reuse freed hash keys see the whole count (symkeys.md 8.1). The three
x87 flips of the equal-arms spelling above are probably that, +3 without the −3 **[I]** (measured: +3 in the
window with +1 after it, net +4, leaves two radius products different; +3 / −3 leaves none).

**An anchor inside an inline expansion** (`add:frame@_r@Cls::Helper#2:n`) has no statement of its own. The tool
offers two different placements and names them: n locals at the call site of the k-th `Helper(` (reader-phase
keys: they are allocated before every expansion, so they also move what lies between the site and the anchor),
and locals in the helper's body (every expansion gets them, so expansion #k sees k times the count; offered as
n / k when that divides, and as n). A copy of the helper used at one site only, which is what the padded draft
does, has to be written by hand.

Two things from Fallout 3 0x00806ab0 (§4) that a key edit has to respect: the keys must arrive **at one point**
(the same total spread over eight expansions fixed the target site and flipped two others), and a temp-class
side effect can move a whole block of 32.

**Moving a key earlier, and many keys at one point** (`work/scratch/realize2/k1.cpp`, `pairs --keys`; the same
counts and code 0 on all four builds):

| Construct | Keys | Code | Probe |
|---|---|---|---|
| `unsigned m = 0;` two statements earlier in the loop body, `unsigned m = e;` made `m = e;` (`early`) | 3 named keys move (m before the two statements' symbols), counts unchanged | 0 | k1 kd; Spore 00bc9980 |
| the same one statement earlier | 0 moved there (nothing is allocated in between) | 0 | Spore 00bc9980 |
| an empty `__forceinline` helper with 4 by-value parameters called once (`helperparams`) | frame+4, tmp+4, at that statement | 0 | k1 kp h4, h4u (unnamed parameters the same) |
| 4 unused initialised locals (`pad`) | frame+4 | 0 | k1 kp pad4 |
| `int a[4] = {0};` unused | frame+3 (the array and two field views), tmp+4 | 0 | k1 kp arr |

`sub:CLS@V:n` is realised by `early` at each of the 8 statements before V's declaration in its block; the verdict
is the operand-order replay (symkeys `sort_sig`: every order as `whatif` predicts and at least one flipped), since
the replay's `sub:` deletes symbols where the source moves V. Spore 00bc9980: `sub:frame@_m:2` gives two `yes`
variants (2 and 3 statements earlier), bdiff 28 to 24 (regdiff 6 to 2): the hand fix of the benchmark. A natural
spelling of +17..+44 frame keys at one point was not found: the single-statement constructs above add tmp keys as
well (helper) or are padding (`pad`).

### 2.8 Stack slots: `uses:X=N`, `pos:X=P`, `conf+:A,B`, `conf-:A,B`

The slot model's what-ifs (`c2slots.py what`, `slots --search`; slots.md section 3). Measured with `realize.py
pairs --slots` (the packer traced in both functions, elements matched by name, temporaries by size and line):

| Construct | Packer | Code | Builds | Probe |
|---|---|---|---|---|
| `if ((int)a & 1) S; else S;` with a a stack local, S any statement that merges (rule 8) | `uses:_a +1`; a live up to the test, so `conf+` with what is defined before it **[I]** (in the probe a and b conflict already) | 0 | 14.00, 15.00; 13.10 keeps the memory test (+2 instructions) | realize2 sc eqa |
| `if ((int)s & 1) S; else S;`, s in a register, S reads the stack local a | `uses:_a +1` per mention in S | 0 on 13.10; 14.00 / 15.00 selected `add r, [a]` instead of a load here (+3) | all four (packer) | realize2 sp eqb |
| the same around `s ^= b` | `uses:_b +1`, b and a exchange slots | 0, s in another register (Color sees the split block) | all four | s1 sc eqs |
| a statement that reads b written at the head of both arms of an existing if (`headdup`) | `uses:_b +1` | the read is not merged back here (+2 instructions) | all four | s1 sh hdup |
| two statements exchanged (`swap`) | `pos` of the two | the scheduler keeps the new order (code 3; 13.10 bag 0) | all four | s1 sp swap |
| a block scope `{ }` around an address-taken local, or the declaration moved to the function's scope | no conflict changes: the packer's liveness is dataflow, not scope | Color sees another candidate (code 3..7) | all four | s2 scb, scn |

`uses:X=N` above X's count is generated as the first two rows (every statement that mentions X, with the test on
each value Color keeps in a callee-saved register; and the test on X itself), headdup and taildup of X's
statements; below it, the reverse rewrites (equal arms or duplicated heads and tails written once). `pos:X=P`:
exchanges of X's statements and the equal-arms forms. `conf+:A,B`: the test of A after B's first mention.
`conf-:A,B`: only the reverse rewrites; nothing shortens a range without code. Temporaries (`tv`, `$T`) are placed by
their listing line. The verdict: `exact` = the asked change, nothing else in the packer's input, and every offset
where the replay of the edit puts it; `yes` = the asked change with side effects; `no` when an instruction changed.
With `--asm-vs` each row also says how many elements sit at the original's offset (c2slots' map).

### 2.9 References for values eqif cannot test

| Construct | Realises | Code | Builds | Probe |
|---|---|---|---|---|
| `if ((int)W & 1) S; else S;` with W a value in a callee-saved register and S a statement of B that mentions V (`eqif2`) | one more reference to each of S's variables in B's arms, V included; W +1 | 0 (regs 4) where `if ((int)m & 1)` on the stack parameter m costs +1 instruction | all four | realize2/r1 rp eqs / eqm |
| equal arms already in the source written once (`uneqif`) | `unref:` / `uses:` the reverse of eqif | 0 when the source's arms merged | | |

### 2.10 Loads: `alias2:CHAIN`, `ptrlocal:CHAIN`, `subobj:CHAIN` (docs/c2/loadcse.md)

The load-reuse rules of loadcse.md as edits; unlike the rest of this page they change code on purpose (one load
more or fewer, an `op [m], y`), so the verdict is only "the instructions changed" and the score against the
original decides. The member's type is taken from its declaration in the unit (a wrong guess does not compile and
is dropped). Counts are loads / stores / read-modify-writes of the member in the generated variant
(`work/scratch/realize2/lc1.cpp`, `lccount.py`, `out/lc1_realize.txt`; the same as loadcse's own probes
`work/scratch/loadcse/cons/table.txt` A15, B1, C2):

| Edit | Rewrite | 14.00 | 15.00 | 13.10.3077 | 13.10.3052 |
|---|---|---|---|---|---|
| `alias2:p->m` (three reads) | `int& rz_r = p->m;` before the first, the 2nd and 3rd read through it (R3) | L1 → L3 | L1 → L3 | L1 → L3 | L1 → L3 |
| `ptrlocal:p->q` (`p->q->m` tested and updated) | `Q* rz_q = p->q;` before the statement, the block's uses through it (R2) | L2 S1 → L1 S1 | same | same | same |
| `subobj:w->e` (`x = w->e[-1]; --w->e;`) | every use (or two adjacent ones) through `((rz_sub<E**>*)&w->e)->get()` (C1 → C2) | L1 S1 → RMW1 | → RMW1 | → L2 S1 | → L2 S1 |
| `alias2:p->m` (two reads, `m` a pointer) | `Q*& rz_r = p->m;` before the first, the second read (in a later block) through it: one use | L1 → L2 | L1 → L2 | L1 (substituted) | L1 (substituted) |
| `byval:find` (`m.find(&k).node`, find returning a class by value) | `rz_bv_find1(m, &k)`, a generic by-value inline forwarding template at file scope before the target (rwsweep `byval`) | the result read from the wrapper's return temporary, not through `[eax]` | same | same | same |

Two reads: a chain read only twice has no pair of later reads, so `alias2:` offers each later read alone through the
reference. A single use of the reference is substituted back (GoptSingleUseCopyProp) for an **int** member: no
change (probes `work/scratch/a2probe` lb, ld). A **pointer** member read through a reference bound in an earlier
block is reloaded even with that one use (lc__c, lc__g; Spore 009d3410 `Limb* const& lb`: bdiff 32 → 25 on x2.cpp).
On 13.10 (both builds) that single use is substituted too: no reload. A dead mention `(void)rz_r;` adds no
use. **[C]** (14.00, 15.00 probes; the test records all four builds:
`tests/data/toolgaps.cpp` lt__base.)

`byval:NAME` (`*`: every such call) takes the return type from the unit's declarations (a nested type is spelled
`typename M::T`, a typedef of a class counts) and places the template before the target's outermost namespace or
class. Spore 005f0a60 by machine: `byval` 20 → 10, then `rwsweep --families alias` on that variant (`iterator&
rw_a = it`) → 0, the hand-found MATCH. Spore 006b19e0 (r2_b / r2_c): the node is then read from the temporary as in
the original, but into eax and copied to ebp: bdiff 25 → 32, 21 → 28; rwsweep on that variant then finds
`hs_bind(node)` (or `ref node`): 22 and 18, below the drafts' 25 and 21 (no match; work/bench/spore/006b19e0/r3_*). Overloads of one name with different return
types (`iterator erase(iterator)`, `unsigned erase(const K&)`) are not told apart: the wrong one does not compile.

`rz_sub` is a one-member template with an inline `get()` that the tool's prelude defines. Through the accessor at
one use only (the read) nothing changes (lc1 `A92_subobj1`). Regression: `tests/data/realize2.cpp` la/lp/lw.

### 2.7 x87 live ranges ("V must not be one range across the calls")

x87.md §10 is the catalogue: assigning the value again per row, a variable per row or a block-scoped variable
gives one web per row (different code); storage whose address escapes cuts the range at every call (same size,
other frame); a parameter, a named constant or an inline spelling are one web. `rwsweep --families recompute`
generates the first form. Nothing was added here; Spore's RotateSH needs several values changed together
(x87.md §10.1).

### 2.11 A store the original keeps: `keep:VAR[@LINE]` (T37, opt.md §6)

`realize.py edit tu.cpp --func F keep:b [--asm-vs orig.s]` (or `keep:p->m@9`: the store on line 9 of the TU; without
`@LINE` every store to VAR in the body is tried, the last first). First it names the pass that removed the store:
the IL is dumped at the entry of `dop2_*`, `GdfRemoveDeadStores`, the copy propagations (`GoptSingleUseCopyProp`,
`GoptCopyPropagation`, `GoptLocalCopyPropagation`, `GoptReverseCopyProp`, `LoptSimpleCopyPropagate`), `Color`,
`FPColor` (13.10) and `EncEmitFunc`, the IL instructions with `_VAR` as a destination are counted in each dump, and
the pass at whose entry the count was higher than at the next dump is printed (`removed by GdfRemoveDeadStores (2
store(s) to b at its entry, 1 at the entry of GoptSingleUseCopyProp), then by GoptSingleUseCopyProp (1 -> 0)`). A
store still in the IL at `EncEmitFunc` is dropped at code generation (an x87 value kept on the stack). A VAR that is
not a plain local (`p->m`) is not named (opt.md §6 rules 4 to 6). Then the rows below are compiled, those of the
removing pass's family first; the verdict counts our listing's stores to `_VAR$` (for `p->m`: every memory store):
`exact` = one store more and no other instruction changed, `yes` = the store and other changes, `no`.

| row | construct | opt.md §6 | cost measured (tests/data/keepstore.cpp, the same on all four builds) |
|---|---|---|---|
| `keep-addr` | `rz_esc(&V);` after V's declaration (V's address escapes) | 7: a store before a later call is live | `ks_addr`: no (no call after the store); `ks_x87` b: yes, code 8 (14.00/15.00) / 10 (13.10) |
| `keep-addrcall` | `rz_esc(&V);` right after the store | 4, 7 | `ks_addr` x: yes, code 11; `ks_ptr` p->m: yes, code 13 |
| `keep-dtor` | `rz_esc(&V); rz_dtor rz_d;` after the declaration (a destructible local's implicit destructor call follows the store) | 7 (`ds8_e`) | `ks_addr` x: yes, code 15 |
| `keep-volatile` | `volatile` on V's declaration | volatile | `ks_x87` b: yes, code 11 / 7 (both stores, and every load) |
| `keep-use` | `rz_keep(V);` after the store (the value used: one store to a global) | 1 | the first store of `ks_x87` b: yes, code 5 / 6; a dead overwritten store: no |
| `keep-reuse` | a later copy of the stored expression spelled V | 1 | (generated when the text repeats) |
| `keep-block` | `if (p) S` for a store through p (its own block) | 6: not across blocks | `ks_ptr` p->m@9: yes, code 5 (test and branch) |

None is code-neutral: each adds a call, a store, a test or the volatile loads. They say which rule the original's
source satisfied; the source then needs that use or scope with the original's own code (a call the original
makes after the store, a variable whose address the original passes, a read on another path). Probe
`tests/data/keepstore.cpp`, regression `realize_keep_tests` on all four builds.

**Mount & Blade rows (13.10.3052, 2026-11-30).**
- 0x43bdb0 `Agent::update_aim_error`, the original's `fst [esp+0x3c]` of b (line 957 `b = (float)fabs(..)`):
  `keep:b@957` names **GoptSingleUseCopyProp** (2 stores to b in the IL at its entry, 1 at the next dump: b's
  definition is propagated into its only use `b * mn` and deleted). The original kept the definition as a store and
  still used the register value, i.e. there b was not single-use: something read b later (another path, a next
  iteration). The catalogue rows bring the store back only with more code (addrcall code 32, volatile 56, dtor 534;
  bdiff 17 -> 165 or worse): no spelling found; the next step is the source's later use of b.
- 0x445ea0 / 0x44614e `vector<PhysRec>::_Insert_n`: **the reverse**. At +0x31d ours has `xor ecx, ecx` and three
  stores zeroing `_Tmp.bodies` (vector::_Tidy's `_Myfirst = 0, _Mylast = 0, _Myend = 0` after its `operator delete`),
  the original has none (the 29 bytes). Ours keeps them because `_Tmp`'s address is passed to calls (`fill`,
  `_Ufill`, the vector copy constructors) and another call follows (`_Tmp.bones`' `operator delete`), opt.md 6.7;
  the second vector's zeroing, after the last call, is removed in both. In the original no later call could read
  `_Tmp`: its callees' summaries said the address is not kept (callee.md). Not a `keep:` row; next:
  `calleesum.py` on the original's callees that receive `&_Tmp` (0x440dc0 `fill`, `_Ufill`, the copy constructors).
- 0x4b2c00 `Party::tick_stats`: not a dead store of a source variable. The original stores `this` to a stack home
  in the prologue (`mov [esp+0x14], ebp`) and reloads it before the stack loop (`mov ebp, [esp+0x10]; add ebp, 0xb8`);
  ours keeps `this` in edx (`lea ebp, [edx+0xb8]`). That is a spill of `this` (regs / slots: `c2trace.py regs`,
  c2force `spill`), not something `keep:` can realise.

## 3. The tool

```sh
# one edit, in the syntax rasim prints
uv run tools/realize.py edit tu.cpp --func F ref:n:3 [extend:p0:1 ..] [--want-regs this=esi,center=ebp] \
    [--asm-vs orig.s] [--constructs copy,callee] [--list] -- /TP /MT /GS /EHsc /Gy
# a store the original keeps and ours removes as dead (2.11): the removing pass, then opt.md 6's constructs
uv run tools/realize.py edit tu.cpp --func F keep:b@957 --asm-vs orig.s -- /TP /MT /GS /EHsc /Gy
# the pipeline: regmap against the original, rasim want, then the rewrites
uv run tools/realize.py --from-rasim auto tu.cpp --func F --asm-vs orig.s -- /TP /MT /GS /EHsc /Gy
# or with an answer list you already have
rasim need snap.json reg:this=esi reg:center=ebp | uv run tools/realize.py --from-rasim - tu.cpp --func F ...
# what did my own change do, in abstract edits
uv run tools/realize.py measure base.cpp variant.cpp --func F [--keys] -- FLAGS
uv run tools/realize.py pairs probes.cpp [--keys] [--diff] -- FLAGS
```

**`edit`.** The base is compiled with the `regs` trace. Block B is mapped to source lines through the trace's
line numbers (the `src` column of `regs --why`), and to the statement boundaries on those lines. For the edit's
kind the constructs of section 2 are generated there (`--list` prints them without compiling): `copy`,
`uncopy`, `headdup` (also into an if without else, with `this` used implicitly through members), `headhoist`,
`taildup`, `tailhoist`, `eqif` (for `ref:` / `extend:`; the statements of the block's line range are tried, a
declaration `T x = e;` is split into `T x;` and the assignment), `callee`, `store`, and from `rwsweep` the `const`,
`guard` and `wrap` families restricted to those lines. Rewrites add no line, so line numbers stay comparable. Every variant is compiled and
traced once (`--jobs`), compared with the base as in section 1, and gets a verdict:

```text
## ref:n:3   (block 3 = source lines +6, P=2)
  1 candidates, 1 compiled; 1 realise the edit, 1 of them with the same instructions
  yes   copy      code 0 bag 0 regs 0  int rz_c = n; at line +6, 3 later uses renamed
        also: drop:n:5 var:rz_c:3:2,5:6 interf:p:rz_c interf:rz_c:s copy:n:rz_c
        registers: rz_c:-->esi
        work/realize/realize/e0_000/e0_000.cpp
```

`exact` = the edit and nothing else (the block's own P change is implied), `yes` = the edit and the side effects
on the `also:` line, `no` = it did something else (`did:`). With `--want-regs` each row says whether those
registers came out; with `--asm-vs` it carries the regdiff against the original. Several edits are realised one
by one and then together. `add:frame@V:n` is realised at V's first reference (the line comes from a `symkeys`
trace) by n unused initialised locals, plain or in a nested scope, and by n call arguments through `hs_cp`; the
verdict is `exact` when symkeys' replay of the base plus the edit gives every key and operand order of the
variant.

**`--from-rasim`.** Reads `rasim need` / `rasim want` output (the wanted registers from its header lines, the
answers in the order printed), or with `auto` makes it: `regmap --all` against `--asm-vs`, then `rasim want`.
Three stages, stopping at the first variant that matches (regdiff 0 with `--asm-vs`; otherwise the wanted
registers with `bag 0`):

1. each answer made only of source-level edits, each edit through its code-neutral constructs (a store is tried
   only with `--with-store`: it costs an instruction and can only confirm the model). `ref:this:B` and the
   references of read-only parameters now have one (`eqif`), so these answers are tried instead of skipped;
2. every structural code-neutral construct that touches a block any answer names (`guard`, `const`, `headdup`,
   `headhoist`, `taildup`, `tailhoist`, `swap`, `uncopy`, `copy` of every variable, `eqif` for the `ref:` /
   `extend:` targets that `rasim need 'A>B'` names for an order answer, and `helperbind`: `&p->m` in the inline
   helpers through a bound reference), singly; then those that changed the allocation's inputs without changing
   an instruction together, per family and all at once (priorities add);
3. stub bodies for every bodiless callee that receives the address of a local: per parameter "only reads", for
   all callees "reads and writes, keeps nothing", and "reads only everywhere".

**Edits of the other models** (`edit`, and as answers): `uses:X=N[^]`, `pos:X=P`, `conf+:A,B`, `conf-:A,B` (names as
`c2slots.py what` takes them: `_ny$`, `#4`, `tv310`; section 2.8), `ins:N[:k]`, `drop:N` (`rasim scratch`; 2.5),
`add:CLS@V:n` / `sub:CLS@V:n` (2.6). For these the variant is traced a second time with that model's hooks (the
base once, in `base/slots/` or `base/scratch/`) and the verdict is the model's own: the packer's input and the
replayed offsets, or the picks against `rasim scratch BASE EDITS`.

**Answers from the slot and scratch models**: `realize.py --from slots|scratch SRC --func F --asm-vs ORIG.s`.
`slots`: c2slots' map of the original against our listing, every single what-if (uses ±3, visiting positions,
the refused conflicts and the colour mates), and every pair of the 40 best singles with any single, replayed and
ranked by elements at the original's offset; `scratch`: `c2trace.py scratch --phase ORIG.s --by block`, rasim's
re-alignment scan of single `ins:` / `drop:`, and the scan again on top of each of the 8 best and of every single
at the first wrong pick (pairs), ranked by known picks on the original's register. The 12 best answers are realised
as below. A pick's register in the original is read from all of its temp's aligned instructions (regmap's vote,
`c2scratch.temp_votes`), not from the pick's instruction alone: when the original issues two loads the other way
round, each load aligns with the other value's load, which has the same register (Mount & Blade 0x406e50 on 13.10:
"18 of 18" before, 16 of 18 with picks 6 and 7 wrong as regmap says; `ins:6 + ins:8` re-aligns all 18, and no
construct realises it). Test: `realize_scratch_swap_tests` (offline, tests/data/scratchswap).

**Answers of two edits, and pair search.** Every answer is realised edit by edit (each construct measured once per
run, whatever answer names it); an answer of two or more edits then as the products of the best three
realisations of each, ranked by summed score, until `--max-compiles`. An order edit (`before:A:B`) inside an
answer becomes the source-level edits `rasim need 'A>B'` names (the first three, as alternatives); an edit with no
construct (`canreg:`, `noreg:`, `pref:`, `interf:`, ..) is left out and the rest is still realised, with a note
(Fallout 3 0x008d5510's `ref:this:N + canreg:input:ebx` used to be skipped whole). When no answer matched,
`--pairs 1` (default; 2 adds triples, 0 off) combines the closest variants measured so far (each changed the
allocation's input, changed at most `--pair-code` instructions, was no worse than the base) in pairs, ranked by
how much each lowered the score alone. In `edit` mode several edits are combined the same way.

**Swaps.** In `auto` mode the `swap: A (r1, wants r2) <-> B ..` lines of regmap are turned into `rasim need 'A>B'`
(the violated direction); its source-level answers follow rasim want's (Fallout 3 0x004ddab0: `ref:j:12:2`,
`unref:pb:12`, ..). regmap's `WANTS` rows also fill the wanted registers.

The score against the original is `tsweep.bdiff` (byte-faithful: the listing's bytes decoded and compared with
`orig.s`, relocations and branch targets masked); rows print the old `regdiff` next to it.

A stub found in stage 3 is a hypothesis about the original's callee: check it with `calleesum.py EXE VA` or
replace it by the decompiled body.

Files: variants and traces in `work/realize/<tu>-<dirhash>[@build]/` (or `--keep DIR`), with `base.json` (the snapshot),
`regmap.txt` and `answers.txt` in pipeline mode. Limits of the rewriter: it works on the target's own body with
`rwsweep`'s tokenizer (a function template or `template <> R f<T>(..)` specialisation is found by its `??$name@` decorated name; macros that hide statements are not seen); `copy` refuses loops and
address-of-uninitialised cases by simple rules, a wrong rewrite fails to compile or shows up as changed code.

## 4. Validation

### 4.1 The three dead ends (local copies only)

**Fallout 3 0x00a89680** (`work/scratch/f3/rw/e2.cpp`; the original has `this` esi, `center` ebp, the draft the
reverse; regdiff 16). The edit nobody could spell was `ref:this:12`, "a reference to `this` after the loop with
no code". Result: **there is none** (section 0 rule 1: `this` is never modified, and every dead use is gone
before Color). What the tool shows instead, `realize.py edit e2.cpp --func FUN_00e0a0b0 ref:this:12 extend:p0:1
--asm-vs a89680_orig.s`:

| Edit | Construct | Verdict | Registers | regdiff |
|---|---|---|---|---|
| `ref:this:12` | `rz_keep(this);` at line +38 (a store) | yes (`pref:this:ecx:-1` also) | this esi, center ebp | 2 (the store) |
| `ref:this:1`, `ref:this:4` | the same store at lines +2 / +24 | exact | this esi, center ebp | 3, 4 |
| `extend:p0:1` | body for `FUN_00e0acb0` that only reads through `p0` | yes | this esi, center ebp | **0** |
| `extend:p0:1` | body that reads and writes every pointee | no (nothing changes: it is what the `noalias` declaration says) | unchanged | 16 |
| `extend:p0:1` | body that reads every pointee, writes none | yes, and four more ranges grow | wrong | 74 |

So each of the model's `ref:this:B` answers is right (a real reference there gives the registers, at the price
of its instruction), and the only code-neutral answer on the list is the `extend:`, which the stub generator
realises. The pipeline (`--from-rasim auto`) finds it by itself: 55 answers read, the `ref:` / `unref:` answers
have no code-neutral construct here and are skipped, the first answer that has one is `extend:p0:9`, and its
first stub is the match: `FOUND after 1 answers, 3 compiles ... body for FUN_00e0acb0: only reads through p0`,
regdiff 0 (`work/scratch/realize/out/pipe_a89680.txt`). **[C]**

**Fallout 3 0x00806ab0** (`work/scratch/symkeys/f3/806ab0/ba0.cpp`, regdiff 28; `best1.cpp`, padded with 16 dead
locals in a copy of `EdgeCross`, regdiff 17 = the jump table). The edit: 16 more frame keys between the first
reference of `center` and the read of the second `EdgeCross` expansion. Work files: `work/scratch/realize/f806/`
(`gen.py`, `gen2.py`, `run.sh`, `*_results.txt`; untraced compiles scored by regdiff).

- The stream of the unpadded draft (from `ba0.keys.json`): before `EdgeCross#2` the inliner makes 49 expansions,
  among them all 8 of `ReworkPoint::Dot`, 4 of 8 `operator-`, 12 of 29 constructors, 4 of 12 `ReworkAbs`.
- **A natural construct that puts 16 keys there exists: `Dot` with two extra frame symbols**, which is 2 × 8
  expansions. `float f = x*o.x + y*o.y + z*o.z; float r = f; return r;` (`dC`), a block-scoped second local
  (`dR2`) and a result local plus one unused initialised `int` (`dU2`) all give **regdiff 25**: the dead-end
  site (+0xa9b..+0xacf, the x products of `fC01Dot` / `fC01Vel`) comes out as in the original, the code has
  best1's 4406 instructions, and two other operand orders flip (+0xafe in line 1044, +0x1bd6 in line 1487).
- Why it is not a match: the padding arrives in steps of 2 at eight places, so every symbol allocated between
  the first and the last `Dot` moves by 2, 4, .. 14, and member operands hash by `key(pointer) & 7` (symkeys.md
  rule 2). The padded draft moves nothing before `EdgeCross#2`. **[I for the cause; C for the three results]**
- Tried without success: one, three, four and eight locals in `Dot` (56, 36, 90, 90), `Dot` taking its argument
  by value (146 and worse), 35 spellings of `EdgeCross` or of a copy used at the second site only (by-value
  parameter, copies of `*this` / `o`, reference locals, six float locals, products named first, result copied:
  the closest are identical to the draft, 28; the rest 63 and worse), 16 combinations of result locals in `Dot`,
  `ReworkAbs`, `FUN_00475250` and two spellings of `operator-` (35 and worse).
- So: **no natural match**; the nearest natural spelling is 3 better than the draft and 8 worse than the padding.
  What a match needs is now narrower: the 16 keys at a single point (one expansion or one statement), or in
  multiples of 8 at each point. Not searched: constructs in the switch cases (reader phase), and rewriting the
  draft's nine edge blocks with one `Dot` / `Cross` pair as the original presumably had (the draft uses
  `Dot`, `FUN_00475250`, `ProjectionR2`, `Projection16` for the same product).

**Spore RotateSH** (`work/scratch/x87life/spore/`): not re-run. The edit ("the coefficient must not be one live
range across the band") has the realisations of section 2.7, each already measured on the function in x87.md
§10.1 with the result that it has to change together with the float temporaries and the shared square roots.
This work added no x87 construct, and a traced compile of that unit on cl 15.00 takes longer than was available.

### 4.2 The pipeline on functions that are already matched

`realize.py --from-rasim auto DRAFT --func F --asm-vs orig.s`: the unmatched draft and the original's listing in,
nothing else. "Found" = a variant with regdiff 0 against the original.

| Function | Draft | Base regdiff | Model's answers | Result | Compiles |
|---|---|---|---|---|---|
| Fallout 3 0x00a89680 (14.00) | `work/scratch/f3/rw/e2.cpp` | 16 | 55 (`ref:this:B`, `unref:center:B`, `extend:p0:B`, ..) | **found**, stage 1, first answer with a construct (`extend:p0:9`): body for `FUN_00e0acb0` that only reads through `p0`; regdiff 0 | 3 |
| Fallout 3 0x006dc990 (14.00) | `work/scratch/f3/callee/006dc990/nobody.cpp` | 27 | none at source level (order, interference and preference answers only) | **found**, stage 3: any body for the list's `FUN_0049fac0` (the three stubs all give regdiff 0) | 3 |
| Fallout 3 0x004da900 (14.00), draft with the merged early return | `.../004da900/s_none.cpp` | 31 | none at source level | the stage-3 variant "bodies for `FUN_005c8b00`, `FUN_008e9650`: each reads and writes every pointee, keeps none" has **regdiff 0** (`work/realize/pipe_4da900/cb_006/cb_006.cpp`, checked with a plain compile); the single-callee stubs stay at 31. The pipeline run itself was stopped before it printed: the two traced two-stub compiles of that 26,000-line unit had not finished after 30 minutes on the loaded machine | 8 generated |
| the same function, earlier draft (two separate early returns) | `.../004da900/draft.cpp` | 49 | none at source level | **not found** (49): only one of the two callees is recognised in this spelling, and the match also needs the merged return, which is not an allocation edit | 3 |
| Mount & Blade `Game::load_game_data` (13.10), the four resets written unguarded | `work/scratch/realize/mb/lgd_nat.cpp` (made from the matched copy) | 106 | `unref:this:3`; order answers `after:t969:t1644` (gap 3), ..: turned into blocks by `rasim need` | **not found**: 106 → 46 with the four guards (see below) | 6 (guard family only) |

Mount & Blade in detail (`work/scratch/realize/out/pipe_lgd.txt`, local compiles, `C2TRACE_REMOTE=0 CCACHE=0`,
guard family only): the model's cheapest answer is the order `after:t969:t1644` with a gap of 3, which is the
47-against-44 pair frontend.md describes. Stage 2 generates the four `guard` rewrites (they need the cast-aware
pattern, `delete[] (T*)p; p = 0;`). Singly: `factions` 106 → 56, `parties` 96, `troops` and `quests` 106, each
with changed instructions (the store moves, as frontend.md says). Together, all four: **regdiff 46, not 0**, and
the two that helped alone give the same 46. So the pipeline prints `NOT FOUND` with that variant as the closest.
(Corrected in 4.3: with the regdiff fixed, the four guards give 0, so the 46 was the comparer.) Not established then: whether the reference copy this draft was made from (`work/scratch/immcand/mb/game_2.cpp`)
compiles to regdiff 0 with the flags and include directories used here; they were taken from the neighbouring
`cs.sh`, not from the Mount & Blade build, and the reference was not compiled in this run. Until that is checked,
46 can be the tool's shortfall or the setup's.

Count: 2 of 5 runs printed `FOUND` (0x00a89680, 0x006dc990); in a third (0x004da900 with the merged return) the
matching variant was generated and confirmed by a plain compile; 1 is out of the tool's reach by construction;
1 (Mount & Blade) improved from 106 to 46 without matching. All three successes are callee bodies (one as the
realisation of an `extend:` answer, two from stage 3). No run was closed by realising one of the model's `ref:` /
`unref:` answers code-neutrally: on these drafts the values the model wants referenced are never modified
(`this`, compiler temporaries), which is the case section 0 rule 1 excludes.

### 4.3 The pipeline again, with equal arms, tail duplication and the exchange (2026-11-12)

The same drafts and originals, the new constructs in stages 1 and 2, and the regdiff without printing noise
(tracer.md: symbol names, three-operand `imul`, alignment padding), so some base numbers are lower than in 4.2.
Outputs: `work/scratch/realize/out/pipe2_*.txt`, variants in `work/realize/pipe2_*/`.

| Function | Base regdiff | Result | Compiles |
|---|---|---|---|
| Fallout 3 0x00a89680 (14.00) | 16 | **found**, stage 1, answer 4 (`extend:p0:9`, the callee body, as before). The first three answers (`ref:this:1`, `ref:this:10:4`, `ref:this:8:4`) are now tried: `eqif` at block 1 wraps `end = in->m_elements + ..` and changes code (36: a scratch pick in S), `taildup` of the `FUN_00e0a950` call does not merge (40). Blocks 12 and 4 offer no S that works: `pMid = mid` is a single-definition copy (the arms vanish), `int quadrant = 0` changed the loop (20) | 6 |
| Fallout 3 0x006dc990 (14.00) | 27 | **found**, stage 3 (callee body, as before), after 4 stage-2 rewrites | 7 |
| Mount & Blade `CharSheet::init_screen` (13.10.3077) | 5 (102 with the old regdiff) | **found**, stage 1, first answer `ref:this:28`: `if ((int)this & 1) skills = new text_box; else skills = new text_box;`. regdiff 0: the joined `new` result comes out in esi (`jmp; xor esi, esi; mov ebx, esi`), one `mov eax, esi` fewer, nothing else changes | 1 |
| Fallout 3 0x004da900, merged return (14.00) | 31 | **found**, stage 3 (the two-callee stub `cb_006`, as 4.2 confirmed by hand; this time the run finished: traced compiles on the compile server). Stages 1 and 2 had nothing to try (3 answers, none at source level) | 8 |
| Mount & Blade `Game::load_game_data` (13.10.3077) | 60 (106 before) | **found**, stage 2: the four `guard` rewrites together (`guard_every`), regdiff 0; the two that helped alone (`factions`, `parties`) also give 0. Nothing new was needed: the 46 that 4.2 reported for the same variant was the comparer's padding and symbol-name noise. The new constructs (`swap`, `taildup`, ..) generated 56 of the 62 compiles and none of them helped | 62 |

load_game_data was compiled against the Mount & Blade headers of commit a0f446b4 (2026-11-11 23:00, extracted
with `git archive` outside the tree): `lgd_nat.cpp` no longer compiles against the current headers (`NavData::verts`
is a vector now).

init_screen in detail (`work/scratch/realize/out/pipe2_csn.txt`; the variant also by hand in
`work/scratch/realize/e/cs/v_new.cpp`): RESULTS2.md's model answer was "a reference to `this` inside the new
expression that leaves no code"; rasim's first answer is exactly that, and the equal-arms construct around the
statement that holds the `new` realises it on 13.10 because `this` is in a register (`test ebx, 1`, deleted in
FinalFlowOpts). The arms each hold the allocation, the constructor call and the null arm; head and tail merging
after Color fold them back into one. It is a decompiler's spelling, not the original programmer's; the code is
the original's (regdiff 0; not byte-compared). Two other spellings around the neighbouring statements changed
code (`float skills_x` / `skills_y` assigned in equal arms: 175 and 145 with the old regdiff: an x87 value or a
ternary in S does not merge).

Fallout 3 0x00806ab0 (§2.6): no pipeline run (a key-class edit, not an allocation edit). By hand, equal arms
supply the missing hash-class temps of jp18 (all four `$o` sites right) but move three tmp-class sites: 44 → 28.
j1 (no padding) was not tried with them; it still lacks the 17/18 frame keys, which no construct supplies.

Count, the same five functions as 4.2 plus init_screen and 0x00806ab0: **5 of 7 printed `FOUND`** (before: 2 of 5
printed it, 1 more confirmed by hand; init_screen had no run). Found: 0x00a89680, 0x006dc990, 0x004da900 (callee
bodies, as before), load_game_data (guards, which 4.2 had already generated: the fix was the comparer), init_screen
(equal arms, new). Not found: 0x004da900's earlier draft (out of reach by construction, not re-run) and
0x00806ab0 (key classes; 44 → 28 by hand). init_screen is the first function closed by realising a `ref:` answer
for a never-modified value (`this`) code-neutrally.

Not run: Fallout 3 0x008e7d40 (its draft unit did not compile here on its own); the cl.exe functions of `src/cl/`
(looked up in the git history: their fixes are block-layout and tail-merge spellings, e.g. `get_message`,
`do_rm_il`, not allocation edits, so there is no model answer to start from).


### 4.4 The benchmark's stalled register, slot, scratch and operand-order functions (2026-11-12)

The functions of `work/bench/{spore,mb,f3}/RESULTS.md` in those classes, re-run with the constructs of 2.5, 2.6,
2.8, 2.9, the two-edit answers, the swap answers and the pair search. Each from the benchmark's working draft, with
`--max-compiles 40 --max-answers 12`; `auto` = `--from-rasim auto`, `slots` / `scratch` = `--from slots|scratch`.
Score: bdiff (tsweep's byte-faithful default since this run), regdiff in brackets. Driver
`work/scratch/realize2/bench/run.py`, outputs `bench/<proj>_<va>_<mode>.txt`, variants `work/realize2b/<job>/`.
"Before" is the benchmark's recorded outcome.

| Function | Class | Before | Mode | After | What happened |
|---|---|---|---|---|---|
| Spore 00a12c90 | scratch | STALLED (12) | scratch | **MATCH** (Spore's fingerprint check), bdiff 13 → 0 | answer 1 `drop:14` (12 of 12 picks); its `hs_cp` construct `FUN_00a11310((int*)pos, hs_cp((int*)mpEnd), ..)`; 3 compiles |
| Fallout 3 0x008d5510 | registers | STALLED (40) | auto | **BYTE-EXACT** (bench.py cmp --local: real 0, reloc 13), bdiff 41 → 1 (regdiff 0) | stage 2: `self->Attach(created);` written at the end of both arms (taildup); 37 compiles. bdiff's 1 is the EH handler's `push OFFSET` (an unresolved relocation in our object), reported to the score's owner. The pair answers `ref:this:N + canreg:input:ebx` are now read whole; the canreg half has no construct |
| Spore 00bc9980 | operand order | IMPROVED (6 → 2, by hand) | edit `sub:frame@_m:2` | bdiff 17 → 13 (6 → 2), not a match | the hand fix, now generated (`early`, 2.6); the IV base and the comiss order remain |
| Fallout 3 0x00a520c0 | registers | IMPROVED (66 → 17, by hand) | auto | bdiff 68 → 19 (66 → 17) | the same swap the benchmark found, now by stage 2 alone |
| Fallout 3 0x00694950 | registers | STALLED (44) | auto | bdiff 58 → 55 (regdiff 44 → 46) | a callee stub (hypothesis); the constant-0 candidate is not modelled |
| Mount & Blade 0048be00 | registers | IMPROVED (59 → 30, rwsweep) | auto | bdiff 59 → 36 | equal arms on n around `d = ..` (code 12): worse than the benchmark's `hs_cp(this)` |
| Spore 005ec030 | registers | STALLED (46) | auto | 46 | 13 answers (`unref:local4`, order answers): a compiler local and a 6-statement body; 2 compiles |
| Spore 0073afb0 | registers | STALLED (94) | auto | 94 | 40 answers, 8 compiles, nothing moved |
| Mount & Blade 005325b0 | registers | STALLED (13) | auto | 14 (13) | the answers now carry their halves (`.. + noreg:mainp:eax`, `+ pref:mainp:ecx`: no construct); `ref:g:2`: eqif keeps the memory test (+29); eqif2 needs a statement of blocks 2-3 that mentions g, there is none |
| Fallout 3 0x004ddab0 | registers | STALLED (14) | auto | 14 | the swap answers are now asked (`ref:j:12:2`, `unref:pb:12`, ..): 37 compiles, none moves j/pb without code |
| Fallout 3 0x00984d00 | registers | STALLED (12) | auto | 12 | post-call reloads into callee-saved registers: outside the models |
| Fallout 3 0x0053dd40 | registers | STALLED (10) | auto | **BYTE-EXACT** (bench.py cmp --local: real 0, reloc 22), bdiff 12 → 1 (regdiff 0) | stage 2 after the swap answer `rasim need 'eventList>scriptObj'` named blocks 1-16: `DAT_00f50b78 = 255` stored as `(signed char)-1` (`const`, immcand.md): eventList edi, scriptObj ebp. bdiff's 1 is the EH handler's `push OFFSET` again. Before, the run never compiled: the callee-stub generator re-read the 40k-line unit per declaration (13 min); fixed (12 s) |
| Mount & Blade 004785e0 | slots | STALLED (42 B) | slots | 42 | slot model: best single 14 of 17, and no pair does better (316 singles x 40); every construct changes code on 13.10 (memory test, Color) |
| Mount & Blade 0042a480 | slots | STALLED (rd 0) | slots | 20 | pairs reach 12 of 15 (single 11): `conf-:_tmp,_t + uses:_t=3`, a removed conflict and a lower count: no construct |
| Mount & Blade 004b3ce0 | slots | STALLED (16 B) | slots | 16 | 17 of 23; no single or pair improves the model's match |
| Fallout 3 0x009c7730, 0x0054d850, 0x008ec700 | slots | STALLED | slots | unchanged | no improving answer (009c7730: the slot map of an aligned frame is off by 4, slots.md bug) |
| Fallout 3 0x00aab4a0, 0x007bc740 | slots | STALLED / IMPROVED | slots | unchanged | answers are `pos:` / `conf-:` only; swaps and equal arms gave nothing or code |
| Spore 006b19e0 | slots / scratch | IMPROVED (57 → 35, by hand) | both | 97 (57) on the draft | the slots already agree (2 of 2); the scratch model reads 2 of 10 picks: no realisable answer |
| Mount & Blade 0051ee80 | scratch | STALLED (10) | scratch | 12 (10) | pairs reach 82 of 82 known picks (`drop:3 drop:5`, ..; singles 81): no construct near picks 3-6 (hs_cp leaves the picks, equal arms around calls change code) |
| Mount & Blade 0044be50, 0051c5a0 | scratch | IMPROVED / STALLED | scratch | 32, 25 | `drop:6` (66 of 67; hs_cp moved picks elsewhere, 32 → 40), `drop:9`..`ins:13` (8 of 8): the one taildup site stores a constant (`g_map_flags.f2 = 0`), no pick to hide: same picks |
| Fallout 3 0x00aa3000 | scratch | STALLED (16) | scratch | 20 (16) | `drop:8` (19 of 20): hs_cp around the CopyMem arguments leaves the picks |
| Spore 0068c6d0; M&B 00412150, 004e6a70, 004952f0, 00432860; Fallout 3 0x00a72450, 0x009c57b0, 0x005c50a0, 0x009c80e0, 0x00806ab0 | operand order | STALLED | not re-run | - | no model answer to realise: levers find no key edit (n-ary sorts by weight, SU decisions, unnamed operands, x87 stack residency); 0x00806ab0's +17 frame keys: the single-statement constructs of 2.6 add tmp keys too |

Count: 3 new matches (Spore 00a12c90, Fallout 3 0x008d5510 and 0x0053dd40, all byte-checked), 1 hand fix reproduced by the
tool (00bc9980), 1 benchmark improvement reproduced without the hand step (0x00a520c0).

## 5. Not verified, and what would help

- The slot and scratch models often name what no construct can do: lower use counts (`uses:X=N` below the
  count), removed conflicts (`conf-:`) and dropped picks (`drop:N`) have no code-neutral spelling except undoing
  a duplication that is already in the source. Every stall of 4.4 in these classes is of that kind.
- `ins:N` through taildup needs the two copies to get the same registers (rule 11); only probes and the
  benchmark's candidates were measured. eqif around a statement with picks breaks the merge (2.1).
- The pair search ranks by the model only for slots and scratch; for rasim answers and the closest-variant pairs
  it ranks by each member's own score.

- Everything in section 2 is from small probes plus the functions of section 4. A construct that is
  code-neutral in a probe can still move a scratch pick or a scheduling decision in a large function; the tool
  measures it per function, the table does not promise it.
- `headdup` was only seen merging back when both copies got the same registers; when they do not, the code
  differs (not probed separately).
- `copy` on 13.10.3052 and the key table on 13.10.3052: only `tests/data/realize.cpp` was run there.
- 13.10 compiles: the 13.10 numbers in this file were first obtained on a remote compile server
  (`~/.config/c2trace-remote`) and then repeated locally with `C2TRACE_REMOTE=0 CCACHE=0` (p1 to p4 and
  `tests/data/realize.cpp`: the same edit lists and key counts; `out/*_local.txt`).
- The x87 class: `Delta` reads the first integer Spillcosts pass. x87 and XMM candidates are not compared, and
  13.10's FPColor is outside it.
- Splits: an edit is matched block by block against the first pass; a construct that changes which webs are
  split is reported as extra `gone:` / `var:` items of the same name, not as a split.
- `helperbind` (stage 2) has not closed a function yet: 0x008e7d40, where it is the known answer
  (`helpersweep.py` found it), could not be run.
- Stage 2's combination rules have produced an improvement (Mount & Blade, 106 → 46) but no match yet.
- Equal arms (`eqif`): measured in small probes and in init_screen. Which pass deletes the dead test was read in
  the IL only to the phase (`dop2_FinalFlowOpts`, both 14.00 and 13.10); that 13.10 keeps a test with a memory
  operand is from three probe shapes. The rule "S must not need a scratch register" comes from two failures (p10
  pr, pt) and the a89680 block-1 site; a three-pick S might merge again (tailmerge.c r2), not tried.
- `taildup` / `headdup` making an else arm, and `swap`, have not closed a function; in load_game_data the 56
  candidates they added changed nothing that mattered.
- The `tie:` item reports only flips among named values of equal priority in both traces.
- rasim features (JSON answers, `--only`, `var:new` in `need reg:`) were not added: with `eqif` the pipeline
  tries the `ref:this` answers it used to skip, and its text parsing was enough for these runs. The list below is
  unchanged.
- rasim features that would shorten the loop, described for whoever owns `tools/c2rs/crates/rasim/src/`:
  1. `want` / `need reg:` printing, for each `before:` / `after:` answer, the cheapest `ref:` / `unref:` /
     `var:new` realisations inline (today realize.py runs `need 'A>B'` again for the first three);
  2. a machine-readable answer list (`--json`): edit strings, cost, registers moved;
  3. `var:new:B` and `P:B:±1` as first-class answers of `need reg:` (they exist only in `need 'A>B'`), since the
     copy construct and the constant respelling realise exactly those;
  4. answers restricted to edits a given construct list can realise (`--only ref,extend,P`), so that the search
     depth goes to pairs of realisable edits instead of pairs with `before:`.


## Statement-shape levers (2026-12-18)

Four constructs that decomp sessions tried by hand, now generated and measured like the rest (`--constructs
condsplit,ordercalls,scopeend,singleexit` to try only them). They change the shape of a statement, so the measure's
`code` / `bag` columns say whether the instructions stayed the same:

| construct | rewrite | for edits | note |
|---|---|---|---|
| `condsplit` | `if (f(..) op E)` -> `auto rz_r = f(..); if (rz_r op E)` | ref / extend / var (up) | a named result of an intrinsic or helper (a reference count's decrement); only a call the condition always evaluates first; not in a `while` condition |
| `ordercalls` | `x = f(..) op g(..)` -> `auto rz_a = f(..); auto rz_b = g(..); x = rz_a op rz_b;`, and with the two exchanged | both | the exchanged form changes the evaluation order: the same program only when the calls are independent |
| `scopeend` | a local's declaration through the statement of its last use wrapped in `{ }` | unref / drop (down) | the same range for a scalar; it matters with a destructor or an EH frame |
| `singleexit` | every `return E;` -> `{ rz_ret = E; goto rz_exit; }`, the body in an inner block, `rz_exit: return rz_ret;` | up | uses goto (projects that bar it: write the if/else form by hand) |

Not generated: a shared operation against its components (`a.Dot(a)` against `a.x*a.x + ...`), which needs the
types' meaning; write it by hand and use `realize.py measure`.

On cl 17.00 x64 (`--c2 17.00 edit`) the same four come from `X64Ctx.shape_levers` and are selected per NColor edit like
the other families: for `+app`/`-app V B` when V is on the source line they rewrite, for `before:A:B` in the statement
order list (ordercalls after swap, condsplit after alias, scopeend and singleexit last). Measured on
`tests/data/levers17/rel.cpp` (probe `levers17`): `before:s:t` offers both ordercalls, scopeend and singleexit;
scopeend compiled `exact` (code and registers unchanged), singleexit moved two lifetimes (`live:4:+1 live:5:+1`).

## cl 17.00 x64

On a build table with `"arch": "x64"` (cl 17.00 x86_amd64) the allocator is NColor, and realize.py, rwsweep.py and
helpersweep.py predict with ncolsim instead of rasim / c2regs: the edits are `+app:V:B[:N]` / `-app:V:B[:N]`
(appearances per block), `before:A:B` (lifetime index, the tie-break), measured `live:B:+K`; `realize.py edit` and
`--from-ncol --want-regs`, rwsweep and helpersweep with `--want-regs`. The lever classes, the measured numbers and
what is not covered are in docs/c2/ncolor.md section 10 (shared by the three tools).

**A temporary as the want** (`--want-regs tN=REG`, 2026-12-01; ncolor.md 10.5): realize prints what decided the
temporary's register (`ncolsim.explain`: per register of the walk, held by whom or inside whose preference window,
and the levers), then searches need()'s edits as for a variable; variants are compared under the base's temporary
names (`ncolsim.regs_as`: a temporary is matched by its defining tuple). need() proposes `before:A:B` for two
lifetimes tied to one register with preference windows (the index orders that register's window list), and
predict rebuilds the lists for index edits. tests/data/ncol_temp/late.cpp: FOUND by a declaration swap, bdiff 0.

### `--from-c2force FILE`: a forced derive back to source (2026-12-20)

`realize.py edit SRC --func F --from-c2force F.c2force --asm-vs ORIG.s --c2 17.00 -- FLAGS` reads a c2force /
derive17 directive file and runs the `--from-ncol` pipeline on it: `reg FUNC VAR[#k] REG` lines are the wanted
registers (`ptr$1` is the source's `ptr`; a second web of one name wanting another register is listed and left out),
`prio FUNC V before:W` / `after:W` lines a lifetime-index answer `before:V:W` tried before need()'s, and the other
kinds are listed with the tool that explains them (`order`: schedwant, `swap`: symkeys levers / addrwhy, `slot`:
slotwant). `--want-regs` adds to or overrides the file's wants.

Fallout 4 (cl 17.00 x64): the eight smallest records of f4decomp's c2force-equivalent set with `reg` lines (2 or 3
each), against the game's code, 30 compiles each at most: 2 FOUND, stock matches checked with f4check (match):
0x140f6b920 and 0x140b32870, each by `bucket:V=aggr` realised as `box`: the variable held in a one-member struct
(`struct { unsigned int v; } value3;`), which NColor colours as an aggregate. 6 not found: need()'s answers were
`prio:V=N` (no construct realises a priority directly: a local's priority is its range length, a global's its
weighted appearances) or `+app` units none of the constructs realised. tests: `realize --from-c2force x64`
(realize17/pert.c2force: the pair search finds both declaration swaps, bdiff 0).

### `pairs` and the pair search on x64 (2026-11-22)

`realize.py pairs PROBES.cpp -- FLAGS` works on x64: one compile of the probe file with ncolsim's hooks (every
function; c2ncol --export plus the IL at NColor's entry), and every `X__base` against each `X__<variant>`: the NColor
inputs moved (`ncolsim.run_delta`: `+app` / `-app` / `index:` / `live:` / `bucket:`, flags blocks / ranges / live /
new / gone), the registers, `pred ok|MISS` (ncolsim's registers from those edits = traced) and the code cost (`code`
masked, `regs` with registers). tests/data/realize17/probes.cpp: three declaration exchanges are lifetime-index edits
only, predicted 3 of 3:

```text
## pr2: 8 candidates, 45 instructions; registers a=rcx m=r8 n=rbx p=rdi s=rsi q=r14 t=r15
  qt         code 2 (regs 14, +0 instr)  inputs index:t=7 index:q=9  [ranges]  pred ok    q:r14->r15 t:r15->r14
  ps         code 0 (regs 24, +0 instr)  inputs index:s=4 index:p=6  [-]  pred ok    p:rdi->rsi s:rsi->rdi
  both       code 2 (regs 32, +0 instr)  inputs index:s=4 index:p=6 index:t=7 index:q=9  [ranges]  pred ok    ...
```

**Pair search** (`x64_pair_search`, the x86 `--pairs` / `--pair-code` / `--pair-slack`, plus `--pair-compiles N`, its
own budget, default 8, and `--pair-top N`, default 10): pairs (`--pairs 2`: and triples) of the variants measured so
far. A member that kept the block structure contributes the NColor edits it measurably made, and the pair's
registers are *predicted* by adding them up and simulating from the base (`ncolsim.predict`); members that changed the
blocks (eqif, cflow) are ranked by what they did alone. Pool: variants that moved an input or a register, changed at
most `--pair-code` instructions with `--asm-vs` (none without: the target is then a code-neutral variant) and were no
worse than the base by rdiff (+ `--pair-slack`); members realising the same requested edit are alternatives and are
not paired. Ranking: wanted registers (predicted, else measured), summed rdiff gain, fewest other registers moved.
FOUND: a code-neutral variant with `--want-regs`, or bdiff 0 against `--asm-vs`. It runs in `edit` with two or more
edits (their realisations combined) and in `--from-ncol` when no answer matched.

Also changed in the x64 pipeline: (1) need()'s answers are re-ranked, order-only answers (`before:` / `index:`)
first, since a declaration or statement order realises them code-neutrally and exactly predicted, while `+app` had no
code-neutral construct in the lever benchmarks (ncolor.md 10.3); before, 12 `+app:p ..` pairs filled `--max-answers`
on realize17/pert.cpp; (2) for `before:A:B` the swap / split constructs are tried first; (3) a unit stops being
realised once it has an exact code-neutral realisation or three realisations (the budget went to one unit's ~100
wrappers before); (4) the combination of an answer's realisations and the pair compiles are outside
`--max-compiles`; (5) with `--asm-vs` a variant with bdiff 0 is FOUND too (it may change code against the perturbed
base).

**Recovery tests** (our own compile as the original, a perturbed source, the tool must get back to bdiff 0):
tests/data/realize17/pert.cpp is orig.cpp with both declaration pairs (p / s, q / t: equal priorities, the lifetime
index decides) exchanged: each exchange back fixes two of the four registers, only both give the original.
`edit pert.cpp before:p:s before:q:t --constructs swap,split --want-regs p=rdi,s=rsi,q=r14,t=r15 --asm-vs orig.s`:
10 compiles, the pair search's first combination is both swaps, predicted `ok`, rdiff 0 bdiff 0 (FOUND).
`--from-ncol` with the same wants: answer 0 `before:p:s before:q:t`, realised and combined, bdiff 0 (FOUND, 99
compiles). zlib 1.2.1 trees.c (tests/data/zlib17/trees.c, /TP /O2): scan_tree with `max_count` / `min_count`
declared the other way round (index tie: their registers rax / r11 exchange, 4 instructions): `edit
before:max_count:min_count --constructs swap,split` finds the swap back, bdiff 0 (ncolsim's registers for it: MISS
on this function, a model gap); `--from-ncol` there: need() has no answer (its prediction of scan_tree is off). The
seven zlib perturbations of effectmine.md 8 (equal arms, head / tail duplication, aliases) through `--from-ncol`: 0
of 6 with a register change (5: no need() answer, 1: 12 answers, 60 compiles, none realised), against 7 of 7 for
effectmine: the x64 constructs have no inverse families (uneqif, headhoist, tailhoist, unalias is there but need()
never asks for it).

## Xbox 360 (PowerPC): `tools/realize_ppc.py` (2026-12-20)

A separate tool for the two Xbox 360 compilers (`--c2 6251`, XDK 6274's 14.00.6251; `--c2 xbox360`, 15.00.8153);
`realize.py` is unchanged. It imports realize.py's catalogue, edit syntax, verdicts, `cmd_edit` and the pipeline,
and replaces three things:

- the compile: each variant is compiled and traced with the Xbox cl (`c2trace.py regs`'s hooks on that build);
- the code columns (`code`, `bag`, `regs`): read from the traced compile's object (the function's words
  disassembled), PowerPC registers (r, fp, cr, vr) masked;
- the score: with `--image GAME.pe --va VA --size N`, x360check.py's word compare against the game (instruction words,
  relocations by kind). `bdiff` is the number of differing words, 0 = MATCH; `rdiff` is the same count (there is no
  register-insensitive PowerPC score yet); `regdiff` in brackets counts the words that differ in registers only.

Blocks map to source lines through the PowerPC compile's IL: Spillcosts' block probe logs the BB on both Xbox builds
(port-x360-6251.md 5.0). The IL's lines count from 1 at the function's first line; the catalogue's statement offsets
(`Ctx.lineoff`) from 0, so realize_ppc subtracts 1 (0x828E9068: IL line 6 is `int v = other->Vf1();`, offset 5).
**[C]** The x86 builds' IL counts the same way (the same source on 14.00: block 11 = line 18 = the final `return`),
and realize.py uses the IL lines as offsets unchanged: its statements are one line late on x86 too (left as it is
here; see the report of 2026-12-20).

    uv run tools/realize_ppc.py --c2 6251 edit SRC --func F ref:i:8 extend:v:9 \
        --image work/xdk/gta4/gta4_tu8.pe --va 828E9068 --size 244 -- /O2
    uv run tools/realize_ppc.py --c2 6251 --from-rasim auto SRC --func F --image ... --va ... --size ... -- /O2

`--from-rasim auto` needs no listing of the original: every differing word that is the game's instruction up to
registers votes ours -> the game's register; a named variable with that register wants the game's (`--want-regs`
overrides), then `rasim need SNAP reg:V=R ..` on the base compile's snapshot gives the answers and realize.py's
pipeline realises them. Wanted float registers (fp..) are printed with their `rasim need --class 1` command and not
realised (the catalogue maps the integer pass's blocks).

Measured on GTA IV 0x828E9068 (6 of 61 words differ, i and v in each other's r26 / r27): auto read `i=r27 v=r26`
off the compare, rasim answered 16 answers (`ref:i:8`, `extend:v:9`, `pref:i:r27`, `before:i:v` ..), and 44
compiles realised none: block 8 (the latch) has no statement of its own (`++i` is in the `for` header), and `eqif`
(`if ((int)v & 1) S; else S;`) is not merged back on 6251 (code 6, 24 words differ). NOT FOUND, as every hand search
before it (port-x360-6251.md 8). **[C]**

Constructs that are neutral on this build (LSC4's research, alliebyte/c2scope docs/c2/research-6251/markers.md, 75
constructs on 6251): `(void)x;`, `if (1) { }`, empty inline calls, dead locals and stores give the same code, and so
the same allocation; they are no lever. An unused label leaves an OPUSERLABEL (0x314: no code, no predecessor, an
issue slot) that changes instruction order only, and `__annotation` makes the same opcode with edges: scheduling
levers (c2sched names the node), not allocation ones. `_ReadWriteBarrier()` and `__assume` change operations and
flow. **[I: their measurements]**
