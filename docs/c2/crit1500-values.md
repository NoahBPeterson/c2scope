# Value merging in cl 15.00: GoptCanonicalize, HshBuildTable, HshFindEntry, GoptCommonSubExpression, GoptCheckTooCheapCse

Read on 2026-12-17 from c2.dll 15.00.30729.1 (the compiler Spore uses) against c2.dll 14.00.50727.762 and our 14.00
C (src/c2/globopt.c, src/c2/hash.c). Every "-" and "+" region of the five side by side listings in
work/passwalk/c1500/ was read. Probes are single compiles and traces with the 15.00 compiler
(`C2_BUILD=15.00.30729.1`); sources and kept listings are in work/passwalk/c1500/values/.

Marks: **read** = read from the 15.00 machine code. **probed** = also confirmed by a 15.00 compile or trace named in
the row.

## 1. Answer in short

1. **The five functions decide the same things in 15.00 as in 14.00.** No rule was added, removed or changed.
2. **GoptCanonicalize gained no rule.** Its 712 extra bytes are inlining: `TupMakeUnary` is a call in 14.00 and is
   expanded in place at six of its seven call sites in 15.00, while three other helpers went the other way (table in section 3). All 17 rules of opt.md 3.11 are present (table in section 4).
3. **The pass that turns a lone `/fp:fast` reciprocal back into `fdiv` is the second `OptFuncExpr`** (pass 2, after
   GlobalOptimize), in `OptPeeps` at 15.00 5110005b to 5110015a. Probed at the instruction (section 5).
4. Two errors were found in our 14.00 C, both in `OptPeeps` (src/c2/optimize.c), section 8. None in the five functions.

## 2. What moved between the versions (settle this before reading a listing)

| item | 14.00 | 15.00 |
|---|---|---|
| IL opcode numbers | `OPASSIGN` 0x28d, `OPLOAD` 0x28f, `OPCONVERT` 0x291, `OPPAREN` 0x294, `OPADD` 0x2a5, `OPDIV` 0x2ad, `OPCMP` 0x2b6, `OPQUESTION` 0x2cb | all + 0x4b: 0x2d8, 0x2da, 0x2dc, 0x2df, 0x2f0, 0x2f8, 0x301, 0x316 |
| intrinsic numbers | 0x6eb | 0x7cd. 0xa7, 0xac, 0xad, 0xd8, 0x140 and 0x34f are unchanged |
| FUNC fields | +0xac, +0xb0 | +0xb0, +0xb4. `pragstat` stays at +0x1c |
| Module fields | +0x44c, +0x450 (`/arch`), +0x454 | +0xd20, +0xd24, +0xd28 |
| TUPLE, SYM, HSH fields used here | | unchanged |
| globals | `CurFunc` 10d123ac, `Module` 10d195cc, `HshTable` 10d11fc0, `HshSrcArray` 10d11798, `GoptAvail` 10d0d7a0, `OptPass` 10d11004 | 51258400, 5125f5d4, 51258010, 512577f0, 51253d94, 51257050 |
| sign-sensitive opcodes (`TupIsOpcodeSignSensitive`) | convert, div, rem, divrem, shr, cmp, lt, gt, le, ge | the same ten (table read from both images, optab.py) |
| commutative opcodes (`TupIsOpcodeCommutative`) | add, mul, and, or, xor, eq, ne | the same seven |
| assertion tables (`HshGetTrueAssertionOpcodeTable`, `...False...`) | | identical (asserttab.py) |

`pragstat` bits (opt.md 9): bit 7 (0x80) is set only under `/fp:strict`; bit 12 (0x1000) is set under `/fp:precise`
and `/fp:strict` and clear under `/fp:fast`.

## 3. The "-" and "+" regions, function by function

| function | 14.00 | 15.00 | what differs | verdict |
|---|---|---|---|---|
| GoptCheckTooCheapCse | 10b4a6d0 | 51098640 | frame pointer, opcode numbers, Module offset | same logic |
| GoptCommonSubExpression | 10b515e0 | 5109fa10 | frame pointer; the block argument of `GoptRemoveRedundantCmp` is pushed instead of passed in ecx | same logic |
| HshFindEntry | 10b5fa00 | 510ae630 | 14.00 expands `HshCmpLeafs` inside the loop for sign-insensitive opcodes (4 `TupCmpLeafs`, 2 `FMexact_match`); 15.00 calls `HshCmpLeafs` 510af4f0, whose body is the same test | same logic |
| HshBuildTable | 10b5eb30 | 510ad6a0 | registers, frame pointer, 16-bit immediates loaded through a register | same logic |
| GoptCanonicalize | 10b4a920 | 510988b0 | see below | same logic |

GoptCanonicalize, 14.00 2,144 instructions, 15.00 2,311:

| region (15.00) | what it is |
|---|---|
| 51098cb3 to 51098d60, 51098fd6 to 51099081, 51099823 to 510998cc, 51099b37 to 51099ba6, 51099db8 to 51099e61, 5109a567 to 5109a617 | `TupMakeUnary` expanded in place (allocate a tuple, two `TupUseLeaf`, `TupAppendSrcInstrMemRefRegs`, link before or after, line number, `GCSetPtrRefTuple`). 14.00 calls it at these six places; the seventh call (5109999c, rule 6) is a call in both. The six regions are 999 bytes against about 170 for the calls they replace; the three rows below give back roughly 330 |
| 51098b14 to 51098b37 | `TupMakeFloatConst` is called; 14.00 builds the 1.0 constant in place |
| 51099d4d | `SymMakeTmpReg` is called; 14.00 expands `SymAlloc` and the size computation in place (10b4bb57 to 10b4bc02) |
| 5109a291 | one `TupUnlinkSrc` call; 14.00 expands it in place (10b4c080 to 10b4c106) |
| 51098e3b, 5109a16b | a shared tail (`GoptTrackInitializerReferenced`, delete the `OPASSUME`) is duplicated |
| 510994c9 to 510994f8, 51098ddb to 51098e2f, 510991fc to 5109929d | loop heads copied and blocks moved; the block-local-temp code for destinations sits at 510991fc |
| the rest | registers, `inc` for `add 1`, the free-list global kept in a register |

## 4. GoptCanonicalize: the 17 rules of opt.md 3.11 in 15.00

All conditions were compared instruction by instruction with 14.00. "Probed" rows were traced at the entries of
GoptCanonicalize and GoptReverseCopyProp (canon.cpp, recip2.cpp).

| # | rule (opt.md 3.11) | 14.00 | 15.00 | status |
|---|---|---|---|---|
| 1 | float `x / y` becomes `k = 1.0 / y; x * k` | 10b4aaaa | 51098a3a to 51098b63 | read and probed (`q1`, `q5`, `q7`: `/fp:fast`; nothing at `/fp:precise`) |
| 2 | constant-address memory operand gets an address temp | 10b4ac16, 10b4ae86 | 51098b68 (sources), 51098ddb (destinations) | read |
| 3 | `x % c` becomes `x - (x / c) * c` when x is a variable | 10b4b0a0 | 510990fc to 51099419 | read and probed (`m1` to `m7`) |
| 4 | `OPMBASSIGN` becomes a plain assign (`GoptCanonMbAssign` 5109a860) | 10b4b395 | 51099495 | read |
| 5 | volatile source, plain destination: `OPLOAD` | 10b4b3a5 | 510994ab to 510997c8 | read and probed (`m10`) |
| 5b | volatile on both sides: a volatile load first | 10b4b614 | 5109951c to 5109990a | read |
| 6 | operation into a multi-def temp gets a temp of its own | 10b4b754 | 5109990f to 510999c3 | read |
| 7 | multi-def temp read as an operand gets a copy | 10b4b81b | 510999c7 to 51099c61 | read and probed (`m8`) |
| 8 | `s = [mem]` becomes `OPLOAD` | 10b4ba65 | 51099c67 to 51099ca5 | read |
| 9 | any other memory-reference source is loaded into a temp first | 10b4baa8 | 51099caa to 51099ea4 | read and probed (`m5`, `m9`) |
| 10 | a call without side effect is deleted or made intrinsic 0x7cd (0x6eb in 14.00) | 10b4bcd4 | 51099eaa to 5109a06f | read |
| 11 | `OPASSUME` expression moved in front and kept out of CSE (mark 0x12) | 10b4bea8 | 5109a092 to 5109a2b6 | read (15.00 trace in opt.md) |
| 12 | `OPSIDEEFFECT` of a compare: the compare becomes a subtract | 10b4c26f | 5109a401 to 5109a441 | read |
| 13 | intrinsic 0xd8 of constant 0 | 10b4c399 | 5109a536 to 5109a69a; flag clear 5109a742 | read |
| 14 | `strlen` 0xa7 / `wcslen` 0x34f of a known initializer | 10b4c36b, 10b4c456 | 5109a506, 5109a6a6 | read |
| 15 | intrinsics 0xac, 0xad get the constant 0x2001 | 10b4c2eb | 5109a481 to 5109a501 | read |
| 16 | `OPQUESTION`: its compare is moved next to it | 10b4c12c | 5109a2ba to 5109a303 | read |
| 17 | block-typed `s = E; V = s` becomes `V = E` | 10b4c173 | 5109a305 to 5109a3fc, 5109a6e0 | read (15.00 trace in opt.md) |

Also unchanged: `OPLOAD` tuples and non-instructions are skipped (510989d8); rules 6 to 10 are skipped for block
types (51099590); the three recorded sets (block-local temps 51098e47 and 510991fc, the reverse-copy queue 510995ac
to 51099784, the single-use candidates 5109941e); the calls to `GoptCheckTooCheapCse` (51099905, 51099e93, 5109a06f).

**New rules in 15.00: none.**

## 5. The lone reciprocal: which pass undoes rule 1

Rule 1 splits every qualifying float division at `/fp:fast`. The division comes back in the expression optimizer:

| step | where | evidence |
|---|---|---|
| after GlobalOptimize the IL is still `t = 1.0 / y; r = x * t` | entry of `GoptTermFunc`, `SymGarbageCollection` and the second `OptFuncExpr` | trace of `r1`, recip.cpp |
| the second `OptFuncExpr` (pass 2) rewrites it to `r = x / y` | `OptFuncExpr` 510fc5f0 calling `OptPeeps` 510ffb90, multiply case, test at 5110005b to 51100104, rewrite at 51100106 to 5110015a (14.00 10bb2eab to 10bb2f9a) | the IL is `OPDIV x y` at the next pass entry (`MscUpdateSeenDynInitializers`); a probe on 511000fe fires once, after the pass-2 entry of `OptFuncExpr`, for `x / y` and does not fire for `x * (1.0f / y)` or `a / d + b / d` |

The rule, as read at 5110005b:

| condition | address |
|---|---|
| `OptPass` is not 0 (it runs in pass 1 and in pass 2) | 5110005b |
| an operand of the multiply is itself a float `OPDIV` tuple with exactly two sources, the first the constant 1.0 | 51100068 to 511000ba |
| and either the multiply's second operand is a power-of-two constant and the function is not `/fp:strict`, or the function is `/fp:fast` | 511000c0 to 511000f8 |
| then: the operand before the reciprocal (the one after it when it is first) becomes the dividend, `m * (1 / y)` is `m / y`; a multiply left with one operand disappears | 511000fe to 5110015a |

"An operand that is an `OPDIV` tuple" is what makes the reciprocal "lone": the optimizer sees a division as an
operand only when its temp has one definition and one use. So the division does **not** come back when:

| what blocks it | why | probe (15.00, `/O2 /fp:fast`) |
|---|---|---|
| two or more divisions by the same value | CSE gave the two `1.0 / d` one temp with two uses | `q5` `a / d + b / d`: `fld1; fdiv d; fld a; fadd b; fmulp` |
| a written reciprocal in parentheses, or kept in a local | an `OPPAREN` sits between the multiply and the division (copy propagation wraps a float local's value in one) | `q2` `x * (1.0f / y)`, `q3` `float r = 1.0f / y; x * r`: both `fld1; fdiv y; fmul x` |
| the division is inside a loop and the divisor does not change there | the reciprocal is moved out of the loop, so it is no longer an operand tree | `s8`: `fld1; fdiv` before the loop, `fmul` inside |

The same rule also fires in pass 1 on what the programmer wrote: `1.0f / y * x` (no parentheses) is `x / y` before
GoptCanonicalize runs (`q4`: the probe fires in pass 1 and again in pass 2). At `/fp:precise` only the
power-of-two arm can fire: `1.0 / y * 4.0` is `fld 4.0; fdiv y` (`p1`, probe fires in pass 1), `1.0 / y * 3.0` and
`1.0 / y * x` stay `fld1; fdiv y; fmul` (`p8`, `p7`).

## 6. Value numbers: HshBuildTable 510ad6a0 and HshFindEntry 510ae630

HshBuildTable walks the function once and gives each computation a hash variable; HshFindEntry decides whether an
existing variable is "the same expression". GoptCommonSubExpression can only merge what got the same variable.

**What gets a variable (HshBuildTable, read):**

| tuple | what is entered | 15.00 |
|---|---|---|
| every memory operand, source or destination | `OPBASED(base leaf, alias-set number)` with the operand's type | 510ad6f1 to 510ad80c |
| `OPARG` | nothing | 510ada7c |
| `t = src` with t a single-def temp | t is replaced, at its definition and its one use, by the variable of the source | 510ada88 to 510adb16 |
| `OPCMP` whose result feeds a branch | the assertion `a EQ/NE/LT/GT/LE/GE b` of the branch's condition (`HshCompareAssertion`) | 510adb1b |
| signed (class 1) `x - constant` | rewritten to `x + (-constant)` first, so both spellings are one entry | 510adb2f to 510adb71 |
| any other instruction without side effect | `(opcode, type, first two source operands)` | 510adb74 on |
| `OPQUESTION` | the compare's two operands, the two values, the condition code and the compare's type | 510ad93d to 510ada74 |
| intrinsic with attribute 0x20 (and 0x140 without fibers), result without side effect | opcode and argument list | 510ad82f to 510ad8f0 |
| calls and everything else | no variable | 510ad8f6 |
| every `OPASSIGN`, in a second walk | `HshEnterAssign` | 510adbcc |

**When two computations are the same entry (HshFindEntry, read; rows marked probed):**

| # | decides | rule | 15.00 | status |
|---|---|---|---|---|
| H1 | operands | every source leaf equal by `HshCmpLeafs`, same count | 510ae694 to 510ae6c5 | read |
| H2 | operand order | for add, mul, and, or, xor, eq, ne the first two sources may be swapped | 510ae6cb to 510ae6fb, 510ae8dd to 510ae90d | read and probed (`c2` `a * b`, `b * a`: one `imul`; `c15` `a - b`, `b - a`: two `sub`) |
| H3 | type, sign-insensitive opcodes (add, sub, mul, shl, and, or, xor, neg, not, eq, ne, memory `OPBASED`) | `TyCompatible` 51146cf0: equal type words, or both integer-like (classes 1 to 4: int, unsigned, pointer) of one size, or integer-like against a block type of that size. Float only with the identical type | 510ae88c | read and probed (`c1` `a * b` and `(unsigned)a * (unsigned)b`: one `imul`; `c5` shifts left: one `shl`) |
| H4 | type, sign-sensitive opcodes (div, rem, shr, cmp, lt, gt, le, ge) | opcode and type word identical | 510ae673 to 510ae684 | read and probed (`c3`, `e16`: `idiv` and `div`; `c4`: `sar` and `shr`; `k6`) |
| H5 | `OPCONVERT` | result types compatible by H3's test, same source leaf, same source type. A float source converted to a 4-byte integer must also agree on signed against not signed | 510ae7a1 to 510ae858 | read and probed (`e1` `(int)s`, `(unsigned)s` of a short: one `movsx`; `e2` `(int)f`, `(unsigned)f`: two conversions; `e3` `(int)f` twice: one) |
| H6 | `OPCONVERT` when Module +0xd20 bit 0x2000000 is set (our C calls it `/QIfist`) | type word identical | 510ae716 to 510ae78c | read |
| H7 | float constants (`HshCmpLeafs` 510af4f0) | under `/fp:precise` and `/fp:strict` two float constants must also match bit for bit (`FMexact_match`); under `/fp:fast` the ordinary leaf compare is enough | 510af4f5 to 510af52e | read |
| H8 | different opcodes | never the same entry, even when the code is the same | | probed (`m11` `g1 = a * 8; g2 = a << 3`: `lea ecx,[eax*8]; lea edx,[eax*8]`) |

H8 has an exception that is not this function's doing: a shift that is an operand of a sum or difference is already
a multiply when GoptCanonicalize starts (`m12` `(a * 8 + b) ^ ((a << 3) - b)`: one value), so there the two
spellings are one entry.

## 7. Merging and "too cheap": GoptCommonSubExpression 5109fa10, GoptCheckTooCheapCse 51098640

**GoptCommonSubExpression, per tuple, in the order tested (read):**

| # | tuple | outcome | 15.00 | status |
|---|---|---|---|---|
| C1 | float-typed, function is `/fp:strict` | left alone: no float merging at all | 5109fa1c to 5109fa42 | read (probe in opt.md 9) |
| C2 | `OPASSIGN` to memory of a value that was loaded from that same place and is still available (`GoptIsRedundantStore` 5109f820), no side effect | the store is deleted. Kept when block-typed with a temp destination | 5109fa58 to 5109faa9 | read |
| C3 | any other instruction, not a compare or `?:`: destination is a hash variable that is available (`GoptIsSymAvail` 510a28c0), no side effect and one destination (`GoptCantCse` 5109fd50) | deleted; the users read the earlier value | 5109fac1 to 5109fb00, 5109faa2 | read and probed (`e4`: computed before the `if`, reused in the arm; `e5`: computed only in the arm, computed again after: no hoisting) |
| C4 | as C3 but marked too cheap (tuple +0x1d = 3) | kept, flagged 0x10 in +9: computed again | 5109fb06 to 5109fb11 | read and probed (`e6`, `e7` below) |
| C5 | `OPQUESTION` with an available variable | deleted (no too-cheap test) | 5109fb26 to 5109fb51 | read |
| C6 | `OPCMP`, or a `?:` not covered by C5, that carries an assertion variable | `GoptDetermineCondition` 5109f890: known true, known false or unknown. Known: `GoptRemoveRedundantCmp` folds the branch or the `?:` | 5109fb61 to 5109fbd3 | read and probed (`k1` to `k7`) |

C6's "known" (tables read from the image, identical in both versions): a condition on `(a, b)` is known **true**
when an assertion from its true list is available for the same operands, **false** when one from its false list is.

| asked | true if available | false if available |
|---|---|---|
| `a == b` | `==` | `!=`, `>`, `<` |
| `a != b` | `!=`, `>`, `<` | `==` |
| `a < b` | `<` | `>=`, `>`, `==` |
| `a > b` | `>` | `<=`, `<`, `==` |
| `a <= b` | `<=`, `<`, `==` | `>` |
| `a >= b` | `>=`, `>`, `==` | `<` |

The lookups go through HshFindEntry, so `==` and `!=` match with the operands swapped and across signed and unsigned
(`k3`, `k5`: folded), and the four orderings need the identical type (`k6`, unsigned `a < b` then signed
`(int)a < (int)b`: two `cmp`).

**GoptCheckTooCheapCse: what is marked (read; 14.00 and 15.00 the same):**

| # | tuple | marked too cheap when | 15.00 | status |
|---|---|---|---|---|
| T0 | `OPASSIGN`, or already marked 0x12 (an `__assume` expression) | never looked at | 5109864a to 5109865a | read |
| T1 | `OPPAREN` (0x2df) | always | 51098660 | read |
| T2 | `OPCONVERT` float to float | the result is at least as wide as the source | 51098678 to 510986ba | read |
| T3 | `OPCONVERT` of a variable (leaf kind 2) | its SSR has bit 0x1000000 at +0x20 | 5109870f to 5109872b | read; meaning of the bit not settled |
| T4 | float `OPLOAD` (0x2da) | `/fp:strict`; or `/arch` is neither SSE nor SSE2; or `/arch:SSE` and the load is not 4 bytes | 51098733 to 51098785 | read and probed (below) |
| T5 | `OPADD` making an interior pointer (`GCAddIsInteriorPointer`), opcode 0x2e4 | managed code only | 5109878d to 510987b6 | read |

T4 probed with `(p->f + a) * (p->f - a)` (`e6`, float) and the same on a double member (`e7`), `/O2 /fp:fast`:

| `/arch` | float member | double member |
|---|---|---|
| default (x87) | read twice: `fld [eax+4] ... fadd [eax+4]` | read twice |
| `/arch:SSE` | read once: `fld [eax+4]; fld ST(0)` | read twice |
| `/arch:SSE2` | read once | read once |

An integer member in the same shape is read once at every setting (`e8`).

## 8. Errors found in our 14.00 C

None in GoptCanonicalize's neighbours that were compared against the 14.00 listing here (GoptCheckTooCheapCse,
GoptCommonSubExpression, GoptDetermineCondition, HshBuildTable, HshFindEntry, HshCmpLeafs). GoptCanonicalize's C was
not re-read against 14.00 (that was done on 2026-12-16); only 14.00 against 15.00.

Two in `OptPeeps` (src/c2/optimize.c; the function is listed as not matching), found while settling section 5:

| line | our C | the binary (14.00 / 15.00) |
|---|---|---|
| 2176 | `if (_FMcompare(rd->u.fcon.value, 1, &Flzero) == 0) goto mulcase;` | 10bb2e0b to 10bb2e15 / 510fffb7 to 510fffc1: `test eax, eax; jne mulcase`. The rule is skipped when the compare is **not** 0, that is when the divisor is the constant zero (`_FMcompare(a, 1, b)` is non-zero for equal, as globopt.c line 969 uses it). As written our C would never turn `x / 4.0` into `x * 0.25`; 15.00 does (`p3`) |
| 2209 to 2213 | `T_KIND(T_SRC(t)) == TK_FCONST && ((not strict && FPMIsPowTwo(T_SRC(t))) \|\| not precise)` | 10bb2f08 to 10bb2f40 / 511000c0 to 511000f8: the leaf tested and passed to `FPMIsPowTwo` is `T_NEXT(T_SRC(t))`, the multiply's **second** source; and a second source that is not a constant does not fail the rule, it goes on to the `/fp:fast` test: `(kind == FCONST && not strict && FPMIsPowTwo(second)) \|\| fast`. As written our C would never fold `x * (1 / y)` with a variable x; 15.00 does (`q1`). The comment "c * (1 / y) => c / y" should read "m * (1 / y) => m / y" |

## 9. Rules turned round, for the lifter

All probed with 15.00 at `/O2`; float rows at `/fp:fast` unless said.

| # | when the machine code shows | the source was | not |
|---|---|---|---|
| L1 | `fld x; fdiv y` | `x / y`, or `1.0f / y * x` without parentheses | `x * (1.0f / y)`; `float r = 1.0f / y; x * r` (both keep `fld1; fdiv y; fmul x`) |
| L2 | `fld1; fdiv y; fmul x`, the reciprocal used once, no loop | `x * (1.0f / y)` with the parentheses, or the reciprocal in a local | `x / y` |
| L3 | `fld1; fdiv d` then a sum and one `fmulp`, or several `fmul` | two or more divisions by `d` (`a / d + b / d`); a written `1.0f / d` beside a division by `d` joins them (`a / y + 1.0f / y`: `fld1; fdivr; fadd; fmul`) | one division |
| L4 | `fld1; fdiv ST, ST(n)` before a loop and `fmul` by it inside | a plain division by a loop-invariant inside the loop (`s += (a + i) / y`) | a reciprocal written before the loop is possible too; try the division first |
| L5 | `fld a; fdiv y; fmul b` | `a * b / y`, `a / y * b` or `b * (a / y)`: one code, try one | `(a * b) / y` or `float t = a * b; t / y`, which are `fld a; fmul b; fdiv y` |
| L6 | `fld a; fmul b; fdiv y` | the product in parentheses or in a local | `a * b / y` |
| L7 | `fld1; fdiv y; fmul ST(0), ST(0); fmul a` | `a / y / y` | |
| L8 | `fld1; fdiv z; fdiv y; fmul a` | `a / y / z` | `a / (y * z)`, which is `fld y; fmul z; fdivr a` |
| L9 | `fld x; fdiv y; fadd ST(0), ST(0)` | `2.0f / y * x` or `x * 2.0f / y` | |
| L10 | at `/fp:precise`: `fld c; fdiv y` with c a power of two | `c / y` or `1.0 / y * c` | for other constants `1.0 / y * 3.0` keeps `fld1; fdiv; fmul` |
| L11 | at `/fp:precise`: `fmul` by 0.25, 0.5, ... | `x / 4.0` or `x * 0.25`; other divisors keep `fdiv` (`x / 3.0`). At `/fp:fast` every constant divisor is a multiply | |
| L12 | a float or double member read twice with nothing written in between (x87) | the ordinary spelling: x87 float loads are never merged. Do not add a local to explain it, and do not expect one read from spelling it once | |
| L13 | the same member read once and duplicated (`fld; fld ST(0)`), or one `movss`, in SSE code | `/arch:SSE2`, or `/arch:SSE` for a float: loads are merged there | |
| L14 | one `imul` feeding both a signed and an unsigned use | the same product written with and without the cast; casts between int, unsigned and pointer do not split add, sub, mul, shl, and, or, xor, `==`, `!=` | |
| L15 | `idiv` and `div`, or `sar` and `shr`, or two `cmp` of the same operands | signed and unsigned versions of the same operation: division, remainder, right shift and ordered compares never merge across sign | |
| L16 | one `movsx` of a `short` feeding an `int` and an `unsigned` | `(int)s` and `(unsigned)s`: one value | |
| L17 | two float-to-integer conversions of the same value | one `(int)f` and one `(unsigned)f`; two `(int)f` are one conversion | |
| L18 | the same `lea r,[x*8]` twice into two registers | one use written `x * 8`, the other `x << 3`, each stored directly: different opcodes are never one value | the same spelling twice (that is one `lea`) |
| L19 | an expression computed in an `if` arm and again after the join | written in both places; nothing is hoisted above the branch | |
| L20 | a second test on the same two operands is missing after a branch | it was implied (table in section 7): `a < b` then `a <= b`, `a != b`, `b > a`; `a == b` then `b == a`, also across a signed/unsigned cast | an ordered compare repeated with the other signedness stays as a second `cmp` |
| L21 | `idiv` by a constant that is not a power of two | the dividend was an expression, a call result or a memory read when the pass ran: `(a + b) % 10`, `*p % 10` | a local holding it: `int s = a + b; s % 10` is the multiply by 0x66666667 |
| L22 | multiply by the magic constant, multiply back and subtract | `v % c` on a parameter or local, or the written `v - v / c * c`: one IL, try one | |

## 10. Not settled

- T3: what SSR +0x20 bit 0x1000000 means, so which variable's conversion is too cheap. Not probed.
- H6: that Module +0xd20 bit 0x2000000 is `/QIfist` is our C's name for it; not probed in 15.00.
- H8's exception: which pass-1 rule turns `(a << 3) - b` into a multiply before GoptCanonicalize was not read. Only
  the IL at GoptCanonicalize's entry was seen (`m12`).
- Which factor of a longer product receives the division (L5) is probed for two and three factors (`a * b / y`,
  `a * b * c / y`: the first written factor) and read as "the operand before the reciprocal, else the one after".
  The order the product's operands have at that point was not read.
- `OptPeeps` as a whole was not compared between the versions (178 differing regions); only its float divide and
  multiply cases at 510fff88 to 5110015a were read.
- Rules 2, 4, 5b, 6, 8, 10 and 12 to 16 of GoptCanonicalize are read only. No 15.00 probe isolates them here.
- L4: only one loop shape was compiled.
- Float (not double) forms of L10 and L11 at `/fp:precise` were not compiled; there every float operand is first
  converted to double, so the same rule is expected but not shown.
- `HshEnterAssign`, `HshFixDst`, `HshEnterArgList`, `HshBuildKillLists` and `GoptRemoveRedundantCmp` differ between the versions
  in many small regions (side.py output); they were not read.

## 11. Files

| file | what |
|---|---|
| work/passwalk/c1500/values/side.py | `side.py NAME...`: 14.00 and 15.00 side by side for any named function, compact form |
| work/passwalk/c1500/values/canon.txt | GoptCanonicalize in that form |
| work/passwalk/c1500/values/optab.py, asserttab.py | the opcode sets and the assertion tables read from both images |
| work/passwalk/c1500/values/asmf.py | one line of code per function of a listing |
| work/passwalk/c1500/values/recip.cpp, recip2.cpp, recip3.cpp, cmp.cpp | reciprocal probes (`r`, `q`, `s`, `p`, `t` functions) and compare probes (`k`) |
| work/passwalk/c1500/values/cse.cpp, cse2.cpp, canon.cpp | merging probes (`c`, `e`) and GoptCanonicalize probes (`m`) |
| work/passwalk/c1500/values/k*/ | kept listings of each compile |

To repeat a trace: `C2_BUILD=15.00.30729.1 uv run tools/c2trace.py il work/passwalk/c1500/values/recip2.cpp --func q1
--at @GoptTermFunc@4,@OptFuncExpr@8,@MscUpdateSeenDynInitializers@4 -- /O2 /fp:fast`. The instruction probe:
`C2_BUILD=15.00.30729.1 uv run tools/c2trace.py -H 511000fe -H 510fc5f0=eax --func "?q1@" FILE -- /O2 /fp:fast`.
