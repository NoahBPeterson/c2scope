# Load reuse across blocks and read-modify-write: who decides, the rules, and the source constructs that flip them

Scope: why c2 keeps a memory value in a register and reuses it in a later block (or the same block), why it reloads
it instead, and when `x op= y` on memory becomes one `op [m], y` instead of load / op / store. All four builds:
14.00.50727.762 (default), 15.00.30729.1, 13.10.3077, 13.10.3052; cl 17.00 x64 (VS2012) in section 8, where two
rules differ (R2 is undone by sweep 1; `(m & c) | y` becomes two RMWs). Read opt.md §4 and §5 first (CSE and the kill
table); this page is the part they did not cover: **which reads have the same value number at all**.

**Tags.** **[C]** seen in the code (address given), in a trace or in a probe compile (probe named); **[I]** inferred; **[M]** measured: a probe in `tests/data/rules/RX_*.cpp` decides it on all four builds (checks in `tests/probes/misc.py`).
Probes: `work/scratch/loadcse/` (`p1.cpp` .. `p8.cpp`; `run.sh FILE` compiles with chosen builds, `lc.sh FILE FUNC`
runs the tool), the construct table `work/scratch/loadcse/cons/cons.cpp` + `cons.py` (all four builds, counts loads,
stores and RMWs of `[reg+92]` per function; result in `cons/table.txt`). Regression tests: `tests/data/loadcse.cpp`.

## 0. Summary for decompilers

1. **The decision is GlobalOptimize's CSE (sweep 2), not register allocation.** Two reads of one location become one
   load only if HshBuildTable gave them the same hash temp and the value is available on every path into the later
   read (opt.md §4). Color never rematerialises a CSE'd load from memory (a CSE temp it cannot keep goes to a `tv`
   slot), and the post-allocation passes only remove reloads of values still sitting in a register. **[C]**
2. **Same location is not same value number.** HshFindEntry (14.00 10b5fa00) compares operands with TupCmpLeafs, and
   during GlobalOptimize that includes the INDIR leaf's **points-at-set (PAS) index** (`_FTupCmpIndirPasIndex`,
   TupCmpMemRefFields 10bf6f70). Three source patterns give the same address another value number (§2): an **alias
   variable** (`T& r = p->m`, `T* q = &p->m`, an inline method's `this` on a sub-object) used twice or more (R3); a
   **dereference of a pointer loaded from memory** (`p->q->m`, `(*pp)->m`, `gq->m`, `*pf` with `int*& pf`) in the
   block that also stores through it (R2); and everything built on such a value (R4). The IL type does **not** split
   values (`:2004` and `:1004` reads share a hash temp: TyCompatible). **[C]**
3. **Kills and paths are opt.md §5**: calls, stores through other pointers, variable-index stores. No partial
   redundancy: a read on one arm only is not available after the join (R6). **[C]**
4. **RMW is Opeq (14.00 10c715f0 / opeq_tuple 10c71660), phase 3.** It needs: the stored value computed by the tuple
   just before the store, by add/sub/and/or/xor/shl/shr/sar, from an operand that is **a memory leaf equal to the
   destination** (directly, or through a chain of the *same* operator: deep_opeq 10c71950). A CSE'd read of the
   location is a temp, not a memory leaf, so **any earlier reuse of the old value blocks the RMW** (M1). `(x & ~1) | 2`
   is a mixed chain and never an RMW (M6). **[C]**
5. **13.10 forms the same RMWs in the IL but many come out as load / op / store**: `Riscify` (regalloc.md, 13.10
   only) splits every RMW after allocation and `Riscify_undo` (dop2_PreEncode, after `Schedule`) puts it back only
   when the load, op and store are still adjacent. So the split survives exactly where the scheduler moved
   something into it: a register source loaded just before (`p->m += a`), a constant kept in a register, an
   `add esp` after a call before it. `volatile` is never an RMW on 13.10 (Opeq does not form it). 14.00/15.00 keep
   them (and reload the value if it is used again). **[C trace, M: `tests/data/rules/RX_rmw13.cpp`, §3]**
6. **Fixes, by the rule** (table §4): to make a reload, read through an alias variable with two or more uses, or
   through an inline method of a sub-object that touches the member twice; to make one load, copy a loaded pointer
   into a local (`Q* q = p->q;`) or drop the reference/pointer alias (`rwsweep --families unalias`). To get
   `op [m], y` where ours has load/op/store: make the old value's other read go through another spelling (R3) so it
   is not CSE'd with the RMW's read.
7. **One field compared several times in memory with nothing in between (`cmp [eax+32], 112`, then 127, 144, 351), or a
   whole chain `t->src->next->sym->num` walked again for each compare, is an accessor function with an `__assume` in
   it** (an assertion macro in a release build), called once per read. No `volatile`, no profile, no size rule: §9.

## 1. Where it is decided

| step | pass (14.00) | 15.00 | 13.10.3077 | 13.10.3052 | role |
|---|---|---|---|---|---|
| alias classes | ComputePointsAtSets 10b79740 (in ItfBuildInterference) | 510c0e90 | 107661c6 | 107a1e60 | gives every INDIR leaf its PAS index |
| single-use substitution | GoptSingleUseCopyProp 10b4e110 | 5109c510 | 107633b7 | 107a568b | removes alias variables with one use (R3 does not apply then) |
| value numbers | HshBuildTable 10b5eb30, HshFindEntry 10b5fa00 | 510ad6a0, 510ae630 | 107637f3, 10761176 | 107a556f, 1076eb09 | one hash temp per (opcode, compatible type, operand leaves) |
| leaf compare | TupCmpLeafs 10bf6d20 / TupCmpMemRefFields 10bf6f70 | 51145e10 / 51146050 | 1075a137 / 1079a06f | 1076be90 / 1076e554 | base, displacement, scale, index, align, **PAS** |
| availability | GdfCalcAvail 10b394c0 | 51086370 | 10768a0b | 10796d13 | intersection over predecessors |
| CSE | GoptCommonSubExpression 10b515e0 (sweep 2) | 5109fa10 | 10762b53 | 10797064 | deletes a read whose temp is available |
| RMW | Opeq 10c715f0, opeq_tuple 10c71660, deep_opeq 10c71950 | 511d9490, 511d9500, 511d9820 | 107815f0, 10781845, 10788c9f | 10798f77, 10798ea2, 1079a068 | `t = X op y; X = t` → `X op= y` |
| after allocation | LateGlobalOptimize 10cc9e20, MscClean 10b9f040 | 511b19c0 | (13.10: RMW split in `dop2_CodegenUpdate`..`dop2_CodegenFinish`) | same | remove reloads of a value still in a register (isel.md §11.2, §11.3) |

Addresses of 13.10 and 15.00 are from `work/index/<build>/c2.dll.csv` (carried names, tools/c2port.py). **[C]** for
the 14.00 code read below (HshBuildTable, HshFindEntry, Opeq); for the other builds **[C]** that the same functions are
the deciders by trace (the `loadcse.py` reports of `tests/data/loadcse.cpp` agree on all four builds, §5), **[I]** that
their code is the same.

**How it was found.** `c2trace.py il --diff` between `@HshBuildTable@4`, `@GdfInsertArtificialAssigns@4` (first
entry: right after the hash table), `@GoptRemoveAssumes@4` (after sweep 1), `@GoptLocalCopyPropagation@4` (after
sweep 2), `@Opeq@4`, `@AddrModes@4`, `@Color@4`, `@EncEmitFunc@4`. In every probe the load count at Color entry is
fixed by sweep 2; nothing between Color and encoding adds a load. **[C]** The PAS index is not in the normal dump;
`C2TRACE_ILPAS=1` makes the tracer print it after every memory operand (`[t128+0]@7:1004`), at leaf +0x1c on 14.00 and
15.00, +0x24 on 13.10 (build tables `dll.ilpas_off`). The 13.10 offset is **[I]** from behaviour: its value differs
exactly where the hash temps differ (p4 `c`: 5/5 against 0x1d/0x1e).

## 2. The rule: when two reads of one location are one load

A later read R2 of location L reuses an earlier read R1 (one load) **iff all of**:

1. **Same hash temp** (HshFindEntry). Opcode the same, types compatible, and every operand leaf equal by
   TupCmpLeafs. For a memory operand that is: the same base *as written after copy propagation* (a symbol, or a hash
   temp of the address), the same displacement / index / scale, and the **same PAS index**. **[C]** (code; traces)
2. **R1 dominates R2 and nothing on any path between them may write L** (opt.md §5 table; GdfCalcAvail's
   intersection). **[C]**
3. R1 is not volatile; `volatile` reads are never joined (cons `A7`, `C7`). **[C]**

The reasons a read is reloaded, as `loadcse.py` names them:

**R1 type: not a reason.** The IL types `:2004` (unsigned; compares) and `:1004` (pointer) of one location get the
same hash temp (TyCompatible): p1 `f1`, the loop guard `[t129]:2004` and the body `[t129]:1004` are both `t133`. **[C]**
(opt.md §4 rule 8's null-test pair differs by more than the type; not re-examined here.)

**R2 pas: a dereference through a pointer loaded from memory, in the block that stores through it.** When the
pointer is a value read from memory (a member `p->q`, `*pp`, a global pointer with an offset added, `*pf` where `pf`
is a reference to the pointer parameter), the dereferences in the block that stores through it get PAS indices of
their own (0x1f/0x20/0x21 on 14.00, 0x1c/0x1d/0x1e on 13.10), different from those of the same dereferences
elsewhere (7/6). So the test `if (!(p->q->m & 3))` and the update `p->q->m = (p->q->m & ~1) | 2` in the arm are
different values: `test byte [ecx+92],3` and then `mov edx,[eax+92]` again. **[C]** (p4 `c`, p6, p7, p8; cons `B0`
`B2` `B3` `B4` `B6` two loads on all four builds; `B1` `B7` `B12` one load). Which dereferences share the store's
class, in the probes **[C]**:

| construct (test in block 1, update in the arm) | loads of `m` | probe |
|---|---|---|
| `p->q->m` everywhere | 2 | cons `B0`, p4 `c` |
| the arm splits it into `int v = p->q->m; p->q->m = (v & ~1) \| 2;` | 2 | cons `B4` |
| `Q*& rq = p->q;` then `rq->m` | 2 | cons `B2` |
| `Q*& q` parameter, `(*pp)->m`, `gq->m` (global, offset 92) | 2 | cons `B6`, p8 `B11`, cons `B3` |
| `Q* q = p->q;` / `Q* q = *pp;` (a local copy of the pointer) | 1 | cons `B1`, p8 `B12` |
| `Q* q` parameter, `int* p` parameter | 1 | cons `B7`, p3 `a` |
| global pointer used at offset 0 (`gq0->m`, `*gp`) | 1 | p8 `B8`, p4 `f` |
| `int& r = p->q->m;` and every use through `r` | 1 | cons `B5` |

A plain store in the arm (`p->q->m = 2`), or a call between the read and the store (p6 `c3`), keeps one class
(p6 `c6`, `c3`: the PAS stays 7/6). Why ComputePointsAtSets splits exactly these is **[I]** (presumably a points-at
set per stored-through pointer *value*, and a loaded pointer is a new value in every block). The dependent loads
built on a renumbered pointer get new numbers too (**R4 dependent**: `[t136+0]` after `t136 = [p+4]` was renumbered).

**R3 base: an alias variable.** A pointer or reference variable whose definition is an address expression is not
copy-propagated by GoptCopyPropagation (only copies of a variable or constant are), so a read through it has the base
`_r` and its own hash, never equal to the direct read's `[t128]` with `t128 = p + off`. Color folds the variable back
(`mov eax,[eax+4]`), so the listing shows no trace of it, only the extra load. **Condition: two or more uses.** With
one use GoptSingleUseCopyProp substitutes `p + off` into it first (`il --count _r:` on cons `A1_ref`: 2 before the first
GoptSingleUseCopyProp, 0 after; `A15_ref_two_uses` keeps 3 to Color) and the read joins the others. **[C]**

| alias | uses | result (all four builds) | probe |
|---|---|---|---|
| `int& r = p->m;`, `int* q = &p->m;`, `int const& r = x.m` | 1 | substituted: one load | cons `A1`, `A2` |
| the same | 2 or more | separate value: 3 loads (block 1 + each arm) | cons `A15`, `A17`, `A21`; p2 `d`, `i` |
| an inline method on a sub-object (`p->s.get()`, `this` = `p+4`), each call | 1 per call | substituted: one load | cons `A19`, `A20` |
| an inline method whose body reads **and** writes through `this` (`pop_back() { --e; }`), or two reads | 2 in one call | separate: reloads, and the write can be an RMW | p1 `f4`, Spore 00b8de60 |
| `V& r = *(V*)&b;` defined before a loop and used inside it | 1 in the loop | kept (not substituted into the loop) | p1 `f1` |
| `P* p2 = p;` (a copy of a pointer variable) | any | propagated: one load | cons `A13` |
| inline getter by value / returning a const reference | any | one load | cons `A4`; p2 `b`, `c` |

**R5 kill** and **R6 path**: opt.md §5 and §4 rule 2. In the probes **[C]**, all four builds: a call (cons `A10`), a store
through an `int*` or `char*` (`A8`, `A11`), a store to another member of the same base (`A9`: no kill, one load), a
read on one arm only and again after the join (`A14`: 2 loads).

**After allocation** the count can only go down: LateGlobalOptimize (14.00 10cc9e20) turns a reload of a value still in
a register into a copy (p4 `c`: `mov eax, ecx` where the IL had a second `[p+4]` load), and 13.10 removes more of
them (`tests/data/loadcse.cpp` `twolevel`: 2 loads of `m` at Color, 1 in the 13.10 code). `loadcse.py` prints both
counts. **[C]**

## 3. The rule: when `x op= y` on memory is one instruction

Opeq walks every `OPASSIGN` (0x28d) / `OPVOLATILEASSIGN` (0x28e) whose destination is not a register temp
and, in opeq_tuple, requires **[C: decompile of Opeq, opeq_tuple, deep_opeq, opeq_tryToCreateOpeq; probes]**:

1. the stored value is a temp defined by the tuple **immediately before** the store (the store's `+0x10` back link)
   (else **M4 not-adjacent**);
2. that tuple's operator is add/sub (0x2a5/0x2a6: `x - y` only with x the memory), and/or/xor (0x2aa/0x2ab/0x2ac,
   either operand), or a shift (left operand); multiply, divide, neg, not, `y - x` have no form (**M3 operator**;
   isel.md §7.2);
3. an operand is a memory leaf TupCmpLeafs-equal to the destination, directly or through a chain of the **same**
   operator (deep_opeq recurses only while the opcode equals the first one) (else **M6 mixed-chain**, e.g.
   `(x & ~1) | 2`; same chain `(x | a) | 2` is one `or [m], ..`). At Opeq time the PAS index is not compared any more
   (`_FTupCmpIndirPasIndex` is cleared in GoptTermFunc), so two spellings of one address match here;
4. the old value is that memory leaf, i.e. OptFuncExpr folded a **single-use** load into the operand. If sweep 2 made
   the read a CSE temp (shared with another read: a test, an address computation, the value read into a local), it is
   not a memory leaf and nothing happens (**M1 shared-load**);
5. on 14.00 and 15.00 a result used again (`p->m += 4; return p->m;`) still gives the RMW, followed by a reload (opeq_tuple
   makes a new temp and re-reads it: `TupReplaceDstMemOpt` is called from opeq_tuple (return address 14.00 10c7186c,
   15.00 511d9722) in `RX_rmw13.cpp` `r_imm_result` and not in `r_imm` **[C trace]**); on 13.10 that is load / add / store with the register reused (cons
   `C11`, `C14`) (**M2 shared-result** is reported where the temp has several uses before Opeq).

| construct (cons.cpp) | 14.00 | 15.00 | 13.10 / 13.10.3052 |
|---|---|---|---|
| `p->m += 4;` `p->m <<= 2;` `p->m += 4; p->m += 8;` (C0, C10, C12) | RMW | RMW | RMW |
| `E* x = w->e[-1]; --w->e;` (C1: the end pointer read once for both) | load/op/store | same | same |
| the same through `((V2*)&w->e)->back()/pop()` or `E**& r = w->e` (C2, C2b) | **RMW** | **RMW** | load/op/store (split after allocation) |
| `p->m = (p->m & ~1) \| 2;` (C3, mixed chain) | load/op/store | same | same |
| `p->m = (p->m \| a) \| 2;` (C4) | RMW `or [m], reg` | RMW | split after allocation |
| `p->m = p->m * 3;` `p->m = 5 - p->m;` (C5, C6) | load/op/store | same | same |
| `p->vm += 4;` volatile (C7) | RMW | RMW | split |
| `if (p->m & 1) p->m += 4;` (C8: the test's read is CSE'd) | load/op/store | same | same |
| `if (p->m & 1) { int& r = p->m; r += 4; }` (C9) | **RMW** | **RMW** | **RMW** |
| `p->m = p->m + 4; return p->m;` (C11) | RMW + reload | RMW + reload | load/op/store, register reused |
| `h(p->m); p->m += 4;` (C13: read before, a call between) | RMW | RMW | split |
| `p->m += 4; h(p->m);` (C14) | RMW + reload | same | load/op/store |

The 13.10 split **[C trace]**: on `C4` the tuple `or [t128] <- [t128] t64` is at `@Color@4` and `@dop2_CodegenUpdate@4`;
at `@dop2_CodegenFinish@4` it is `or edx, ecx` between a new load and store (the tuple keeps its address). The pass
is `Riscify` (regalloc.md "Riscify"): `il --count` on `RX_rmw13.cpp` gives the RMW tuple at `@Riscify@4` and none at
`@StkSetStackAlignment@4` or `@Schedule@8`, for `r_imm` (`p->m += 4` alone) as well; it is back at `@MdmSuperHack@4`
(after `Riscify_undo`) for `r_imm`, not for `r_imm_call0_before` (`h(0); p->m += 4;`: `add esp, 4` was scheduled
between the op and the store) **[C trace]**. **Correction**: the earlier guess "kept for immediate operands with no
other use of the location" is only what the probes happened to show. Measured on both 13.10 builds (14.00/15.00 form
the RMW in all of these) **[M]**: kept `p->m += 4`, `&= 0xff00`, `-= 4`, `<<= 2`, `g += 4`, `*q += 4`, `p->m += 4;
return p->n;`, `p->m += 4; p->n += 8;`, `p->m += 4; h(0);`, a loop of `q->n = i; p->m += 4`; split `p->m += a`,
`|= a`, `<<= a`, `g += a`, `*q += a`, `p->m += p->n`, `p->n = a; p->m += a`, `h(..); p->m += 4` (any call before it,
also `h(0); g += 4`), `p->m += 4; q->m += 4` (4 shared in a register), `p->vm += 4` (volatile: no RMW formed).

## 4. Source constructs that flip a decision (measured on all four builds)

`cons.py` result, loads (L), stores (S) and RMW instructions on the probe location; identical on the four builds except
where noted. Full table: `work/scratch/loadcse/cons/table.txt`.

| want | construct | before → after | probes |
|---|---|---|---|
| one load instead of two (cross-block) | copy a loaded pointer into a local: `Q* q = p->q;` | L2 → L1 | B0 → B1, p8 B11 → B12 |
| | drop a reference to a pointer parameter (`int*& pf = flags;` → use `flags` or `int* pf = flags;`) | L2 → L1 | B6 → B7; F3 0x006bd9c0 |
| | drop an alias used twice (`int& r = p->m;` → `p->m`), rwsweep family `unalias` | L3 → L1 | A15 → A0 |
| | read the value into a local once (`int v = p->m;`) | (L1, keeps it a variable) | A3 |
| two loads instead of one | read the later one through a reference/pointer variable used twice or more | L1 → L2/L3 | A0 → A15, A16, A17, A21 |
| | through an inline method of a sub-object that reads and writes the member | L1 → L2 + RMW | p1 f0 → f4; Spore 00b8de60 |
| | `volatile` (also no CSE of the two reads among themselves) | L1 → L2 | A7 |
| | a store through a pointer, a call, between | L1 → L2 | A8, A10, A11 |
| **no** change (front-end identical or substituted) | single-use reference/pointer alias, inline getter by value or by const reference, pointer copy `P* p2 = p`, reference parameter | — | A1, A2, A4, A12, A13, A19, A20; p2 b, c |
| `op [m], y` instead of load/op/store (14.00, 15.00) | make the earlier read of the old value another spelling (R3), e.g. `back()`/`pop_back()` through a sub-object accessor, or the update through `int& r = p->m` | S1 → RMW1 | C1 → C2, C2b; C8 → C9 |
| | one operator chain instead of a mixed one | S1 → RMW1 (not 13.10) | C3 vs C4 |
| load/op/store instead of `op [m], y` | read the old value first through the same spelling (`x = p->e[-1]; --p->e;`) | RMW → S1 | C2 → C1 |

For `realize.py` (another agent owns it): constructs that need a type, not catalogued by rwsweep:
`alias2:CHAIN` (a reference `T& r = CHAIN;` used twice; the read through it reloads), `ptrlocal:CHAIN` (a loaded
pointer chain into `T* q = CHAIN;` before the block; one load instead of the per-block alias class),
`subobj:MEMBER` (a member accessed through an inline method of a sub-object struct, as in Spore 00b8de60).

## 5. The tool: `tools/loadcse.py`

```sh
uv run tools/loadcse.py SRC --func F [--c2 BUILD] [--loc REGEX] [--all] [--json OUT] -- /TP /MT /O2 /GS /EHsc /Gy
```

One traced compile (C2TRACE_ILPAS=1) dumps the function at `@GdfInsertArtificialAssigns@4`,
`@GoptLocalCopyPropagation@4`, `@Opeq@4`, `@Color@4` (x64: `@NColor@4`) and `@EncEmitFunc@4`. V is the last
GdfInsertArtificialAssigns entry before S2 (14.00 enters it twice with the same IL; 17.00 runs sweep 1 in between,
section 8), V1 its first entry, S2 the first GoptLocalCopyPropagation entry after V1 (17.00 also enters it before
the hash table), each later pass the first entry after the previous one. For each location read more than once
(addresses resolved through address temps: `[t128+0]` with `t128 = _this + 352` prints as `[_this+352]`, a loaded
pointer as `{[_p+4]}`) it lists every read: FIRST, REUSED (deleted by sweep 2), or RELOADED with the rule (R2 pas, R3
base with the alias variable's name, R4 dependent, R5 kill with the call or store, R6 path), its block, hash temp, PAS
index and the spelling, then the number of reads at Color entry and in the final code. For each store of `X op y`
it prints FORMED, FORMED + SPLIT after allocation (13.10), or NOT FORMED with M1..M6. Since 2026-11-22 (all builds):
a memory-writing intrinsic (memcpy as OPINTRINSIC 172 with a points-at-set destination) is a kill; an assignment
to a variable of the address between two reads (`*++s`) is reported as R5 "the address moved" (zlib longest_match:
16 former R6 lines); a kill in the later read's own block before it (a call at an arm's head) is found; within one
block the path between two reads is the tuples between them, not the way around a loop; with branch targets an
unexplained reload is "R? kept" instead of R6 (zlib updatewindow, on 14.00 and 17.00: a read at the join after an
if-converted arm); a location read more often in the final code than at Color entry gets a note (a register copy
folded back into a memory operand, `cmova r, [m]`). Pairs use dominators when the dump
has branch targets (the extended dump, on all four builds since 2026-11-19); with a plain dump (`il --plain`, or a
compile server with an older c2trace.dll) they are paired in stream order and the output says so, so a read in a
sibling arm can be shown as R5/R6 where it is simply on another path.

Example (14.00, p4 `c`; F3 0x006bd9c0's shape):

```
[_p+4]   loads at Color entry: 2, in the final code: 1
  FIRST                  blk 2   t130   pas 7   :1004  [t128+0]
  RELOADED R2 pas        blk 3   t136   pas 20  :1004  [t128+0]   alias class (PAS index) 7 / 20, nothing in between
[{[_p+4]}+0]   loads at Color entry: 2, in the final code: 2
  FIRST                  blk 2   t132   pas 6   :1004  [t130+0]
  RELOADED R4 dependent  blk 3   t138   pas 21  :1004  [t136+0]   its base t136 is a reload of [_p+4] ...
read-modify-write:
  store 15c1f44 [{[_p+4]}+0]: NOT FORMED M6 mixed-chain   OPOR over OPAND of ...
```

`rwsweep.py --families unalias` (in the default set) removes each reference or pointer alias of a member chain and
spells its uses as the chain; `realize.py` constructs for the other direction are listed in §4.

## 6. Benchmark functions (before → after; bdiff = tsweep.bdiff, regdiff as before)

| function | rule | change | before | after |
|---|---|---|---|---|
| Spore 00b8de60 (15.00) | R3 + Opeq: the original reaches the vector at +0x15c through inline methods, so `back()` and `pop_back()` read the end pointer separately and `pop_back()` is `add [esi+0x160],-4`; the loop head pad comes with it | `empty()/back()/pop_back()` through `((OwnedVec*)&mField15C)->` (v5.cpp) | regdiff 13, bdiff 13 | **MATCH** (Spore fingerprint: byte-identical modulo relocations); bdiff 1 (padding mask, see below) |
| Spore 00c94c30 (15.00) | R3: `x.mpEnd` and `this->mpBegin` reloaded per arm, `x.mpBegin` kept | per-arm reference bindings (v4.cpp) | shape 28, regdiff 64, bdiff 65 | shape 11, regdiff 63, bdiff 64; the rest is allocation (x/x.mpBegin swap ebp/ebx, `x.mpEnd` in a stack temp) |
| F3 0x006bd9c0 (14.00) | R2: `unsigned*& pf = flags;` makes `*pf` a dereference of a loaded pointer, so the else arm's test and update are two loads | `unsigned* pf = flags;` (lc1.cpp; also rwsweep `unalias` v0000) | regdiff 14, bdiff 16 | the load decision flips as the original (one load, `test cl,3`), but both arms then pick ecx and their heads and tails merge: regdiff 18, bdiff 19. Open: the original's arm 1 is in edx (scratch rotation) |
| F3 0x00ab47e0 (14.00) | not load CSE: `cmp [eax+8],esi` against `lea edx,[eax+8]; cmp [edx],esi` is the fold of an address temp into the compare at allocation (regalloc.md FoldTooCheapDefs/CmdSubstDef) | — | regdiff 2 | open |
| M&B 0051d7c0 (13.10) | not CSE: the guard `cmp [eax],0` against `mov ecx,[eax+edx]; test ecx,ecx` is load folding into the compare (the value is single-use in both) | — | regdiff 17 | open |

**bdiff and the byte check disagree on 00b8de60 v5**: Spore's fingerprint says byte-identical, bdiff says 1. The only
difference is the loop-alignment pad: the original's 14 pad bytes decode as `jmp +0xc; lea esp,[esp]; jmp +3;
lea ecx,[ecx]`, our listing has `npad 14`, and bdiff keeps the first `jmp` as an instruction.

## 7. Open

- (17.00) Why sweep 1 rejoins the dereferences ComputePointsAtSets split (section 8.2) when 14.00's does not, and
  the exact OpeqTryBitAssignRewrite conditions (measured in 8.3, not read).
- zlib updatewindow `state->write` (14.00 and 17.00): a read dominated by an equal one with nothing in between is
  kept at the join after an if-converted `if (dist > copy) dist = copy;` ("R? kept").

- Why ComputePointsAtSets splits the alias class of a loaded pointer's dereferences per storing block (R2 mechanism),
  and the exceptions (p6 `c3`: a call between read and store keeps one class).
- (Settled: the 13.10 RMW split is Riscify + Riscify_undo, §3.)
- Address-temp folding into a compare (F3 0x00ab47e0) and load folding of a single-use guard (M&B 0051d7c0) are
  allocation/lowering decisions not covered here.

## 8. cl 17.00 x64 (VS2012, `--c2 17.00`) **[C: traces and /FAsc listings]**

Checked 2026-11-22: tests/data/loadcse.cpp and loadcse17.cpp (every verdict against the listing),
work/scratch/loadcse/cons/cons.cpp (counts from the listing, `g17cse/cons17.py` in the session scratch), and ten
zlib 1.2.1 functions at /O2 (flush_pending, fill_window, read_buf, deflateSetDictionary, longest_match_fast,
updatewindow, inflateReset, _tr_align, pqdownheap, compress_block, _tr_stored_block: 105 FIRST, 74 REUSED, 117 R5,
1 R3, 1 R? kept; 62 RMWs FORMED, 31 not; spot-checked against the listings: flush_pending, _tr_stored_block,
updatewindow, longest_match_fast; every load count of those equals the listing's).

### 8.1 What the tool needed

| | 14.00 | 17.00 x64 | fix |
|---|---|---|---|
| pass order | GdfInsertArtificialAssigns twice (same IL), GoptLocalCopyPropagation after sweep 2 | GoptLocalCopyPropagation **before** HshBuildTable too; GdfInsertArtificialAssigns twice with **sweep 1 in between** (GoptRemoveAssumes between the two entries) | S2 = the first GoptLocalCopyPropagation entry after the first V entry (the old "first entry" was the pre-hash one: killcall said REUSED because the "S2" stage had t71/t72, not the hash temps); V = the last V entry before S2 |
| memory leaf | `[t128:1004+0]` (the symbol is the address temp) | `[t129+t128:1008+0]`: the leaf's +0x24 symbol, printed untyped first, is the **location's own hash temp**; the base follows | the untyped temp is dropped from the address |
| variables | `_p` | `p`, allocated `rsi=p$1` | any non-register name is a variable; `$N` dropped |
| incoming registers after lowering | (on the stack) | `rcx=t135 <-` (entry pseudo-op 0x577), `p <- rcx=t135` | such a temp resolves to the parameter it is copied to |
| folded load in an add at Opeq | — | `t131 <- [rq+0] + 92` | resolved as `{[..]}+92` |

### 8.2 R2 does not survive on 17.00

ComputePointsAtSets splits the arm's dereferences as on 14.00: at the first GdfInsertArtificialAssigns entry
twolevel's arm has `[p+8]@20` / `@21` with hash temps t136 / t138 (14.00: `@1f` / `@20`). But 17.00's sweep 1
rewrites them, one GoptOptimizeInstr at a time (hooked: `?GoptOptimizeInstr@@YIXPAVTuple@@PAUtagBLOCK@@PAUtagFUNC@@@Z`,
`?GoptRehashMemRefs@@YIXPAVTuple@@@Z`), to the dominating read's class: `t136 <- [p+8]@20` becomes
`t130 <- [p+8]@8; t136 <- t130`, and GoptRehashMemRefs rehashes the dependent `[t136+0]@21` as `[t130+0]@7`. At the
second entry every read has the first read's PAS and hash temp, and sweep 2 deletes them: **one load** where 14.00
has two. cons.cpp on 17.00, the rows that differ from 14.00 (L loads, S stores, RMW of `[reg+92]`):

| probe | 14.00 | 17.00 | why |
|---|---|---|---|
| B0 twolevel, B2 `Q*& rq`, B3 global pointer, B4 split statement, B6 `int*& pf` | L2 S1 | **L1 S1** | sweep 1 rejoins the class (8.2) |
| C2 sub-object accessor, C2b `E**& r` | L1 RMW1 | **L1 S1** | the same: `back()`'s and `pop()`'s reads are one value again (at the first hash t135 PAS 29 / 26), so `--e` shares the read (M4/M2) |
| C3 `(m & ~1) \| 2` | L1 S1 | **RMW2** (`and [m], -2; or [m], 2`) | 8.3 |

All other 38 rows are as on 14.00 (A0..A21 including the R3 aliases A15/A17/A21, the kills A8/A10/A11, A14's
path, B1/B5/B7, C0/C4..C14). What still reloads on 17.00 is R3 (refmember: `x.e` through `re` in both arms, three
`[r9+8]` loads), the kills R5 (a call at the arm's head, loadcse17.cpp call_arm: the reads after it have PAS 20 /
21 and are reloads by the call, not by the class), and R6-type paths.

### 8.3 OpeqBitAssigns: `[m] = ([m] & c) | y` is two RMWs **[C trace, M]**

17.00 has `OpeqBitAssigns` (0x1009a970) / `OpeqTryBitAssignRewrite` (0x101a45b0) / `OpeqSearchForAndOfOpr`, which
14.00 lacks. Between GoptLocalCopyPropagation and Opeq the AND becomes `and [m] <- [m] -2` in place and the OR reads
the memory again (`t64 <- [m] | 2; [m] <- t64`), which Opeq then makes `or [m], 2`. Measured (listing, `bit.cpp`
probes in the session scratch):

| `p->m = ...` | 17.00 |
|---|---|
| `(m & ~1) \| 2`, `(m & ~1) \| a` (variable), `(m \| 2) & ~1`, `((m & ~1) \| 2) & ~8` (folded to `& -10`), `(m & ~0xf0) \| 0x30`, `*p` of `unsigned char*`, `a[i]` | `and [m], c` + `or [m], y` |
| `(m & a) \| 2` (variable mask), `(m ^ 1) \| 2`, `(m + 1) \| 2`, `(m << 1) \| 1`, `(m & ~1) + 2` | load / op / store |
| the old value shared with a test (`if (!(m & 3)) m = (m & ~1) \| 2`) | load / op / store (M1) |
| through a loaded pointer (`p->q->m`, also after a call) or a global `g` | load / op / store |
| the value used again (`...; return p->m;`) | two RMWs + reload |

`loadcse.py` reports the split as `FORMED (and -2, then or 2; bit-assign split by OpeqBitAssigns before Opeq)`.
For a decompiler: two RMW instructions on one location with a constant AND mask are one source statement
`m = (m & c) | y` on 17.00, and on 17.00 a `p->q->m` update after a test of it is one load (no need for the 14.00
local-pointer spelling).

## 9. Accessors with `__assume`, or with the kind checked again: reads that stay apart

Asked by MSVC-2012-Decomp (2026-12-21): c2.dll 17.00 compares one register number four times in memory where every
plain spelling gives one load, in functions built for speed and for size, trained and untrained, hot and cold. Probe:
tests/data/assumecse/assume.cpp, tests/probes/assumecse.py (17.00 x86 code, 15.00, 14.00; /O2 and /O1). Addresses are
the x86-code c2 17.00.61030's (base 50d60000). **[M]** measured, **[C]** code or trace, **[I]** inferred.

```cpp
static __forceinline SYM* Sym(T* p) { __assume(p != 0); return p->sym; }
if (d->kind == 1 && ((Sym(d)->num >= 0x70 && Sym(d)->num <= 0x7f) || (Sym(d)->num >= 0x90 && Sym(d)->num <= 0x15f)))
//  mov eax,[d+40] / cmp [eax+32],112 / cmp [eax+32],127 / cmp [eax+32],144 / cmp [eax+32],351
```

| how the field is read (four compares) | compares in memory / loads of `sym`, argument a variable | argument itself a load (`t->src->next`) |
|---|---|---|
| `x->sym->num`, a macro; an accessor without `__assume`; `if (!p) __assume(0);` | 0 / 1 (one load of `num`) | 0 / 1 |
| **accessor with `__assume(p != 0)`** | **4 / 1** | **4 / 4, and `next` loaded for every read** |
| accessor `return p->kind == 1 ? p->sym : 0;` | 4 / 1 (14.00 and 15.00 at /O1: 0) | 4 / 3 to 4, the kind tested again |
| `volatile` field | 4 / 4 | 4 / 4 |

17.00 x64 code gives the first two rows as well (argument a variable; /O2); on 13.10 the accessor gives two loads of `num`, not four. **[M]**

**"The first load is shared, the deeper ones are not" is not a CSE rule. [M]** With every `cse` site of the plain spelling
forced off, `d->sym->num` still loads `sym` once: the reload into the register that still holds it is deleted after
allocation. In a longer chain the register is overwritten (`mov eax,[eax+4]; mov eax,[eax+40]`), so nothing can be
deleted. GlobalOptimize merged none of these reads, in either shape.

**Why (1): an `__assume` ends the single-use copies before it. [C trace, patch]** The inlined accessor's result is a
named variable, one per call (`s2 <- [d+40]`, `s3 <- [d+40]`). GoptSingleUseCopyProp (50e11d10) folds each into its one
use; then all addresses are the same expression and get one value number. Its loop at 50e12697 marks every pending copy whose source is a
single-definition temp as staying (+0x25 = 0xb), also one already marked to fold (0xa). It runs for tuples of kind
0x14 except opcodes 0x5c0 and 0x5a8 (test at 50e1267d), and OPASSUME, 0x5be, is not excepted. So each `__assume` keeps
all accessor results before it as variables, and only those after the last one fold. In sweep 2 the addresses are
`s2 + 32` and `t131 + 32`; c2 does not put a hash temp in a named variable's place (GoptFindCopyValue, read in 14.00), so CSE never
sees two equal loads. The `__assume` may be about anything (`z2_other`), and one after the last read is enough.
*Proof:* with that one byte changed in a private copy of c2 (0x5c0 to 0x5be), every case above whose argument is a variable is one load again.

**Why (2): the accessor's parameter. [C trace]** When the argument is a load, the parameter is used twice, by the
`__assume` and by the read, so it is never a single-use copy: each call keeps its own `s <- t130`, and everything read
through it hangs on another name. The change above does not merge these. An argument that is a variable is copied through.

**Why (3), the `? :` form: a copy that is entered but not recorded. [C trace, patch]** `p = kind == 1 ? sym : 0` is a
variable with two definitions until sweep 2 removes the second kind test. At `t78 <- t134` GoptRehashValue (50dfc0a0)
notes that what was computed from t134 is available from t78 and enters `t139 <- t152` with HshEnterAssign(t, **0**)
(50dfc2e0). The real copy, made one instruction later, calls HshEnterAssign(t, 1), which finds the entry and so never
puts it on t139's list of copies (that happens only when an entry is made). GoptFindCopyValue walks that list, finds nothing,
and the load through t139 keeps its own number. *Proof:* `mov dl, 1` at 50dfc2e0 gives one load. The first level above
the copy does merge, so a field at offset 0 (no address add) is one load. **[M]** 14.00 has the same code (hash.c
HshEnterAssign, globopt.c GoptRehashValue).

**What the profile does. [M]** Nothing to the reads. A real /LTCG:PGO build with the `__assume` accessor gives the
original's hot shape: `mov eax,[ecx+40]; cmp [eax+32],127; jbe far; cmp 144; jb; cmp 351; ja`, with the 112 test in the far
block. The compares are reordered because the reads are not volatile; with `volatile` they are not.

**On the two functions of c2.dll. [M]**

- LgoMakeFullRegMov (0x101a7da0, 156 + 126 bytes, 85% before): **byte-exact** with accessors for `->next`, `->sym` and
  the kind (`unsigned char kind = t->kind; if (kind != 1) return 0; return kind;` gives `mov al / cmp al, 1`), and
  `RemoveSrc(t, t->src)` in `case 0x33f` and `default` (the draft had `->next` there). Forced: the block order, one
  register, and Remove's unread argument (`conv`). No `cse` line. Unforced it is 96%.
- LgoEvaluateZero (0x1006d150): with `IS_XMM` reading through one such accessor and only the `counts` and `frame` lines, the
  code is **the same bytes** as with the 184 `cse` lines; the project's closeness goes from 91 to 96%. No directive is
  needed, so none was added.

**Ruled out as causes. [M]** Cold blocks and cold-block splitting (hot tests have it too, and so do untrained functions); a
limit on function size (282 bytes is enough); NColor's size or speed flag; `volatile` in the source; the profile. Not
examined: a plain `inline` accessor inlined by the /LTCG inliner instead of `__forceinline`. That c2's own source has
such accessors is **[I]**: only the code they give is known.

**How far it may reach. [M]** A scan of c2.dll finds 3,165 loads that repeat an earlier load of the same block with no store or
call in between, in 1,398 of its functions and cold parts, trained or not. Only 160 of them are in the 4,669 functions the project has
exact, forced or layout. The scan does not say why each is there, but in an open function a repeated load is worth
an accessor with `__assume` before `volatile`, `_ReadWriteBarrier()` or `cse .. off`.

## 10. A test of a value that is already known: one spelling folds, two do not (13.10, 14.00, 15.00)

**Symptom.** The original loads a field once, keeps it in a register and tests it again where the answer is already known
(`test eax, eax / jne L / .. / L: test eax, eax`). Ours drops the second test, or merges two arms.

**Rule. [M: `tests/data/mixread.cpp`, same on 13.10.3052, 14.00.50727.762 and 15.00.30729.1]** For
`if (V == 0 && a) .. else if (V == 0 && b) ..`:

| the two reads of V | second test |
|---|---|
| both a local (`int k = p->kind;`) | dropped |
| both `g.kind`, a global's member, with no call between | dropped |
| both `g.kind`, a call between | kept, loaded again |
| both `p->kind`, through a pointer | kept, one load |
| one the local, one the member (either order) | kept; one load where no call lies between |

**Why. [C trace, 14.00]** A jump whose target tests the same condition again is sent past that test before
FgCoalesceLabels, at the start of the pipeline (`c2trace.py il SRC --func F --count cc=`: four branches, then three). At
that point the local and the member are still two values. The CSE that makes them one load comes later (section 0, 1), and
nothing looks at the jumps' conditions in that way again.

**Tool.** `rwsweep.py SRC --func F --families mix --asm-vs orig.s` finds the values that are tested and read again and compiles
every mix. It keeps the meaning only if nothing writes the member between the reads; it says where a call lies between.
On three Mount & Blade functions solved by hand before (bdiff before and after):

| function | variants | before | after |
|---|---|---|---|
| `GameApp::FrameMove` 0x50ec40 | 23 | 13 | 0 |
| `Party::update_nav` 0x4b7460 | 24 | 74 | 25 |
| `GameData::pick_random_item` 0x48ca30 | 23 | 36 | 14 |

The idea and the three functions are from the Mount & Blade decompilation.

### 10.1 An ordered compare repeated behind another branch: put the constant first (13.10.3052, 14.00, 15.00)

**Symptom.** `test edi, edi / jl` twice on one register with no write between, the second usually inside an inlined helper;
ours has it once. Found by the Mount & Blade project on `build_appearance` 0x482240 (edit distance 13 to 8).

**Rule. [M]** In `if (T1) { if (other) ..; if (T2) .. }`, where T2 is the same test on the same local and there is a branch
between the two:

| T1 written | T2, written `x >= 0` |
|---|---|
| `x >= 0` | dropped |
| `0 <= x` | **kept** |

The same for `x < 5`, `x > 7` and an unsigned `x >= 9u`, each against its mirror, on all three builds. It makes **no** difference
for `==` and `!=`, nor when only a store or nothing stands between the tests (then the second test is dropped either way), nor for the
helper's form (if, ?:, early return, by value or by reference) or a loop around it. With nothing between, `x > -1` against
`x >= 0` keeps both tests (two different constants).
On `build_appearance`: `0L <= x`, `!(0L > x)` keep it too; `!(x < 0)`, `(long)x >= 0`, `x >= 0L` do not; mirroring the helper's
test instead changes its other uses (measured there). Why is not traced; the two outcomes with and without a branch
suggest two different passes. `rwsweep --families cmp` writes the mirrored compare. Test: `tests/probes/repeated_test.py`.
