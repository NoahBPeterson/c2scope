# c2 stack frame layout: slots, packing order, /GS cookie and parameter shadow copies

Scope: how c2.dll (cl 14.00.50727.762) gives frame slots to locals, temporaries and parameters, in what order,
which ones share a slot, where the /GS cookie goes, and which parameters get a `$GSCopy$` shadow. Module
`stack.obj` (`@StkStackAlloc@4` 0x10be8640 and below) plus the /GS code in `misc.obj` (`MscGS*`) and `mdmisc.obj`.

Every claim is tagged **[C]** (read in the code at the cited address, or seen in a traced/probed compile) or
**[I]** (inferred) or **[M]** (measured with a probe unit `tests/data/rules/RF_*.cpp` on all four builds, 14.00,
15.00, 13.10.3077 and 13.10.3052; checks in `tests/probes/frame.py`). "Probe" means a small function compiled with `tools/msvc.py /O2 /FAsc` (sources and listings in
`work/scratch/glass_frame_gs/`, `glass_frame_pk/`, `glass_frame_cl/`, traces in `glass_frame_tr/`).
"Trace" means `tools/c2trace.py` with hooks at the addresses named.

Read with `docs/c2/il.md` and `src/c2/il.h` (SYM, SSR, FUNC, TUPLE, BLOCK layouts). Field names below follow il.h.

---

## 0. Summary for matchers (the rules that predict a listing)

1. **Only memory-resident values get slots.** Stack packing runs after register allocation
   (`dop2_CodegenUpdate` 0x10c07400 calls `StkStackAlloc` after `MdmSaveAndRestoreCallees`). An *element* is the
   base SYM (kind 3 temp, 4 auto, 5 param) of every frame operand left in the code. [C]
2. **Use count** of an element = number of operand occurrences (sources, then destinations, of every instruction
   except `OPSIDEEFFECT`) in the final code, plus members of points-at sets on memory/symset operands. Deleted
   code doesn't count, and neither does an operand folded into a register. [C] `CollectStackElements` 0x10be8f10.
3. **Base order** (one sorted list): size ascending; equal size: use count descending; equal count: whoever reached
   that count first in a forward walk over blocks in layout order and tuples in stream order. [C]
   `AddStackElement` 0x10be9190, probes T1/T2/T2r/T3.
4. **Colors (slots)** are made by walking that list once. Each element joins the **newest** existing slot it is
   compatible with: its size ≤ 2 × the slot's current size, and no conflict. Otherwise it opens a new slot. [C]
   `colorElemental` 0x10beb760. So a char never shares with an int (4 > 2·1), a short and an int can, and an int
   and a double can, but not an int and a 12-byte struct (probes T5c..T5f).
5. **Conflict** = one is live at a definition of the other. Liveness = backward liveness ∧ forward "has been
   defined" (so nothing is live before its first definition). [C] `ComputeLocalLiveness` 0x10be9390,
   `ComputeLiveOnDef` 0x10be9ed0.
6. **Slot order.** If the locals' slot total ("T", sum of rounded slot sizes) is > 128 bytes, or the function has
   a /GS buffer or GS copies, quicksort the slots (K&R, middle pivot, strict) by GS level, then by
   `1000*uses/size` descending (integer division), uses and size being the slot's summed uses and max member size.
   Otherwise keep the creation order. [C] `ColorStackElements` 0x10beb341, `QSortColors` 0x10bebbb0,
   `StkColorCmp` 0x10bebb30; probes T4a/b/c.
7. **Addresses.** In an ESP (FPO) frame, slot 0 ends up nearest esp (lowest address) and the last slot nearest the
   top. In an EBP frame it's the reverse: slot 0 is nearest ebp (highest address). Either way the head of the
   order is nearest the frame register. [C] 0x10beb36e..0x10beb3d8; probe E1 with `/Oy-`.
8. **/GS buffers go next to the cookie.** That means char/short arrays over 4 bytes (level 3), aggregates with
   such a buffer (level 2), and then everything else (level 1). The cookie `__$ArrayPad$` sits at the top of the
   locals, directly below the EH registration node if there is one. [C] `StkGSBufferLevel` 0x10beb730,
   `StkAllocateSecurityCookie` 0x10be8880; probes G1..G3.
9. **Dead parameter homes** take a local only when all of these hold [C] 0x10beb0de..0x10beb24d; probes V*, W*, H1:
   - the function has no /GS buffer and no GS copies;
   - the local's size ≤ the param's (rounded) size;
   - no conflict;
   - the param is "safe": a **cdecl** param counts as safe only if it is read by something other than a plain call
     argument (OPARG/OPMBARG) in a block that dominates the exit (`MdmFlagUnsafeForStackPackParams` 0x10c5ad30);
   - after packing, the slot total of locals not in param homes is < 112 bytes. At 112 or more, all of it is
     undone and redone without param homes.

   13.10 (both builds) differs in the first condition: a /GS function still puts a local in a dead param home
   (`RF_parhome.cpp` buf: `_x$ = 8`, 14.00/15.00 `_x$ = -16`) [M].
10. **/O1 only:** FPO is dropped for an EBP frame when the function has more than 4 frame operands (no locals) or
    more than 1 (with locals). [C] `WorthitFPO` 0x10c56260, called from `StackPacking` 0x10be8bf8 only when
    `_Speed == 0`; probe F4/F5/L1/L2 under `/O1`.
11. **GS parameter shadowing lives in c2, not c1xx.** `MscGSShadowPtrParams` 0x10b9b620 runs right after inlining
    in `dop2_InitialOptsAndSetup`. A pointer-like parameter gets `name$GSCopy` iff the function has a GS buffer and
    something derived from the parameter is stored through, used as an address of a store, or passed to a call
    whose callee is not known (from a bottom-up-compiled callee's mask) to be safe for that argument. [C]
    Section 3.
12. **cl.exe `compile()` 0x407d96:** the original almost certainly also shadows `cx`. Its callee
    `limit_batch_files` (0x406082) writes through a pointer loaded from `cx` (0x4060fa), and that alone forces a
    copy (Section 3.6). The original keeps the copy in ebx for the whole function. Ours spills ebx inside the loop,
    and the spill needs a new 4-byte slot (`_cx$GSCopy$`), where a spilled non-copied parameter would just reload
    from its home. The difference is register allocation, not the /GS decision. [C for the rule, I for the original's
    internal state]

---

## 1. Where it runs, and the three allocation paths

`dop2_CodegenUpdate` 0x10c07400 (excerpt, [C] 0x10c00000.c:6660-6690):

```
StkSetStackAlignment();      // 0x10bed0a0: FUNC+0x48 = required stack alignment (0 = default 4)
MdmInitFrameInfo();
MdmSaveAndRestoreCallees();  // callee-saved pushes chosen BEFORE slots
StkStackAlloc();             // 0x10be8640
SSR_FUNC.frameSize(+0x60) = FUNC.frameExtra(+0x74) + align4(-_Alloc_local)
MdmInsertEntryExit();
```

`StkStackAlloc` 0x10be8640 [C]:

1. If `FUNC+0x5c` (the `__$ArrayPad$` SSR) is set, re-scan the live SYMs. If no surviving local or param SSR is a GS
   buffer (`MdmGSBufferCandidate`, Section 2.1) and `FUNC.flags & 0x200` (an alloca-like intrinsic forced a cookie,
   `RdrGetTuples` 0x10bce2a0) is clear, the cookie symbol is freed (`SymFree`, `FUNC+0x5c = 0`). So **a buffer
   that is optimized away takes the cookie with it**. If a buffer survives and globopt is off, warning 0x2ec (C4748)
   is issued. [C 0x10be8658..0x10be8756]
2. `_FNeedFreshStack = _RTC_StackVerify || _EnC_rebuild || _EnC_build` (/RTCs, Edit and Continue). Then:
   - fresh stack: `StkBuildFreshStack` 0x10becfb0, with no sharing [C, not detailed];
   - `_Globopt_flag && !_FWvmSafe` (normal /O1 /O2): `_StkDontPack = 0; StackPacking(FUNC)` 0x10be8b80,
     then `EhCatchObjectAlloc` if `FUNC.flags & 0x100000`;
   - otherwise (/Od): `StkAllocateLocals` 0x10be88e0. This allocates in first-reference order in the tuple stream,
     and temporaries are released at each `OPUSERSTATEMENT` (0x303) and reused (`_Alloc_local` reset to the
     statement start, maximum kept) [C 0x10be8955]. Under /Od the automatics are allocated by
     `AllocateAutomatics` 0x10becf60 in `_LocalSyms` order, downward from ebp, each with its own slot (disjoint
     block locals don't share). That order is **neither declaration order nor first use: it follows the names**
     (`RF_odorder.cpp`: `y w z x` and `x z w y` declared, `z x w y` first used, give `w x y z` and `w y x z` from
     ebp-4 down — x before y in the first, y before x in the second: the pair collides and the one declared
     LATER wins). 16 one-letter names in three shuffled declaration orders keep one fixed order except within
     the hash-collision classes, whose internal order is REVERSED declaration order — later-declared first
     (`RF_oddecl.cpp`, the de-confounded battery, 15.00: reversing ALL declarations flips exactly the colliding
     classes `{g b}`, `{r d c}`, `{n2 e}`, `{o m j}` and nothing else; exchanging `c`<->`r` in the declarations
     flips exactly `{c d r}`; reversing the statements moves nothing — statement order has no effect; and in the
     real-word set, moving `fillPair`'s declaration across `dst`/`i` moves nothing while crossing `sum2`'s
     declaration swaps `{fillPair sum2}`): a hash table) [M, same on all four builds; the hash itself was not
     read].
3. `EhFuncletStackAlloc` when `FUNC.flags & 0x40000`.

**Tooling note (the /Od boundary, verified live on 15.00.30729.1).** `StackPacking` runs only on the
globopt branch (`_Globopt_flag && !_FWvmSafe`), so `c2slots.py`'s what-if and `--search` have no /Od
application: their hooks (`ColorStackElements` 0x51139920 on 15.00) fire 7x at /O2 and 0x at /Od on the
same source. The /Od instrument is the `allotemp` hook instead — `0x51228020=eax,edx/xeax` (entry
eax = align, ecx = size, exit eax = the offset; the raw `E`/`X` line carries all eight registers) —
wrapped by `tools/odslots.py`: it prints every automatic in the walk order (size x align, offset)
and, with `--orig FILE`, matches the live frame against a retail map (`offset refs` lines or
`[ebp-N]` listing operands) slot by slot. The walk the probe shows agrees with the /Od rules above:
named automatics land in name order (first-reference order for temporaries, per-statement release),
a 0xf0-byte struct sorts inline with int locals by name order and only stretches the offsets below it.

`StkInitAllocation` 0x10becc50 (called from `Init` 0x10be8e10 and from the /Od path) [C]:

```
_Alloc_local = 0
if (_CanonLocal)                       // EH registration node (0x10d0d730)
    _CanonLocal.offset = allotemp(_CanonLocal.size); mark allocated
    (+4 extra pad under SEH / FUNC+0x52 bit 0 with a non-EBP param frame)
StkAllocateSecurityCookie()            // 0x10be8880
```

`StkAllocateSecurityCookie` 0x10be8880 [C]: if `/GS` (`_Module+0x44c & 0x20000`) and `FUNC+0x5c` is set:
`off = -align4down_from(_Alloc_local - arrayPad.size)`, i.e. `_Alloc_local = -((3 - (_Alloc_local - size)) & ~3)`.
It sets `SSR.offset = off`, `SSR.flags |= 0x800` (allocated) and `SYM.fl5 |= 0x20` (homed). **The cookie is the
first thing below the EH node, so it is the highest local** (`__$ArrayPad$ = -4` in every FPO probe). [C]

`allotemp(size, align)` 0x10c515c0 [C]: `align = min(align, FUNC+0x48 ? FUNC+0x48 : 4)` (`align == 0` is
treated as 4), `size = roundup(size, align)`, then `_Alloc_local = -roundup(-_Alloc_local + size, align)`. It
returns the new `_Alloc_local`, so the frame grows downward and each call returns the slot's base (lowest address).

---

## 2. The /GS buffer test and the cookie symbol

### 2.1 What is a "GS buffer"

`MdmGSBufferCandidate(FUNC, ssr)` 0x10c511f0 [C]:

```
if (FUNC.entry.flags50 & 0x200000)              // #pragma strict_gs_check(on) [M]
    return (ssr.flags & 0x2100) == 0x2100;      // any address-taken local [M; bit names not read]
return ( ((ssr.attr & 0x40000) && ssr.elemSize(+0x63) <= 2)   // array of 1- or 2-byte elements [I names]
         || (ssr.flags & 0x4000000) )                         // aggregate containing such an array [I]
       && ssr.size > 4;
```

`StkGSBufferLevel(ssr)` 0x10beb730 [C]: 3 for the array case (`attr & 0x40000`, `+0x63 <= 2`, size > 4),
otherwise `1 + (ssr.flags & 0x4000000 != 0)`, so 2 for a buffer-holding aggregate and 1 for anything else.

Probes [C]: `char b[4]` gives no cookie; `char b[5]` and `short b[3]` give one; `int b[2]` gives none. A
`struct { char b[16]; }` local gets a cookie, and `struct { int a; int b[8]; }` does not
(`glass_frame_gs/b.c`: Q4, Q5, Qs3, Qi2, P_struct, P_structint). The same six on all four builds (13.10 with `/GS`):
`RF_gsbuf.cpp` q_* [M].

Under `#pragma strict_gs_check(on)` an `int x[4]` and even an address-taken `int x` get a cookie; a function with
no address-taken local gets none (`RF_gsbuf.cpp` strict_*) [M, 14.00 and 15.00]. 13.10 does not know the pragma
(C4068) and gives no cookie. Note that 13.10 has /GS off by default; every 13.10 GS row here is with `/GS`.

### 2.2 Making the cookie

`MscGSMakeArrayPadIfNeeded` 0x10b9c4c0 runs while local SSRs are read (callers at 0x10bb8270 and 0x10c50695). If
the SSR is class 1 (data), has sclass 1 (auto) or 3 (param), /GS is on, `FUNC+0x5c == 0`,
`entry.flags & 0x480 == 0` and the SSR is a GS buffer, it calls `MscMakeArrayPad` 0x10b9c480. That makes a
4-byte int local named `__$ArrayPad`, sets `SYM.fl6 |= 4` (never packed), `FUNC.flags |= 2` and
`FUNC+0x5c = ssr` [C]. A by-value struct parameter that holds a buffer therefore also gets a cookie (sclass 3)
[C code]. Measured (`RF_gsbuf.cpp` sp_buf, sp_bufread: `struct { char b[8]; int n; }` by value) [M]: 14.00 and
15.00 give it a cookie **and** a `_s$GSCopy$` of the whole struct below the cookie, even when the buffer is only
read; 13.10 (with `/GS`) gives neither.

---

## 3. GS parameter shadow copies (`$GSCopy$`)

**Where:** entirely in c2. `dop2_InitialOptsAndSetup` 0x10c06890 calls `MscGSShadowPtrParams(FUNC)` 0x10b9b620
right after `Inline()` and before the global optimizer, when `_Module+0x44c & 0x20000` [C 0x10c06083]. c1xx only
supplies the type bits it reads. The only string `GSCopy` in all of Bin/ is in c2.dll at 0x10cf9e14, used by
`MscGSMakeProtectedCopy` 0x10b9baa0 [C, `rg -a`]. 13.10's c2.dll (3077 and 3052) has no `GSCopy` string and
makes no copies: no `$GSCopy$` in any `RF_gsbuf.cpp` function under `/GS` [M].

### 3.1 Data

During this phase the SYM tail (`SYM.rest`, il.h) holds [C, `MscGSInitShadowParams` 0x10b9b820]:

```c
/* SYM fields while MscGS* runs (dop2_InitialOptsAndSetup). Overlaps the stack-packing use of the same bytes. */
struct SYM_GS {
    /* 0x34 */ struct SYM* gsCopy;     /* the $GSCopy local made for this param (MscGSMakeProtectedCopy 0x10b9bc3e) */
    /* 0x38 */ int   vulnerable;       /* 1 = needs a copy (MscGSPropagateVulnerable 0x10b9ba60, MarkParamCands) */
    /* 0x3c */ int   notAddrTaken;     /* init 1; cleared on the equiv chain when a TK_DATAADDR of it is seen */
    /* 0x40 */ SBV*  derived;          /* keys of SYMs whose value derives from this param (ptr params only) */
};
/* globals */
SYMLIST* _MscGSPtrParamSymList;   /* 0x10d11054: candidate params (list nodes {next, SYM*}) */
SBV*     _MscGSVulnerableSymKeysBv;/* 0x10d11050: base keys used "vulnerably" anywhere in the function */
int      _MscGSHasUnsafeBuffers;  /* 0x10d11034 */
/* per callee, in its call-graph node: CGNODE+0x6c = mask of NOT-vulnerable argument positions (bit i = arg i) */
```

### 3.2 Gate (`MscGSIsPtrParamCandidateFunction` 0x10b9be40) [C]

Shadowing is considered only if all of these hold:
- `_Globopt_flag && !_FWvmSafe`;
- `FUNC.flags & 0x10000` (a POGO bit) is clear, `_Wvm_flag == 0`, and `entry.flags & 0x400` is clear;
- `MscInlineAsmAssumesCallingConvention` returns 0;
- some SYM'd local or param SSR (class 1, sclass 1 or 3) is a GS buffer (`MscGSLookForUnsafeBuffersHelper`
  0x10b9be90).

Probe [C]: `H_nobuf` (an `int x[4]` buffer) gets no copy even though it writes through `p`.

### 3.3 Candidates

First, every SYM with `fl7 & 0x20` (pointer-typed) gets `fl6 |= 8` [C 0x10b9b673]. Walk the formals list of the
`TK_ENTRY` tuple. A formal is a candidate if its base SYM has `fl6 & 8`, or its SSR's FE basetype is 3, 4 or 0xc
(pointer, unsigned pointer, ...; il_sym 7) [C 0x10b9b8a0]. **For a varargs function (`entry.flags & 0x40`), the last
named formal is skipped** [C 0x10b9b880; probe Va2 vs NoVa2: `f$GSCopy` disappears]. Each candidate's `derived`
set starts as {itself}.

Probe [C]: an `int` parameter that is later cast to a pointer and passed on also gets a copy (`IntCast`:
`_n$GSCopy$`), while one only passed as `int` does not (`IntPlain`). So pointer-ness comes from any pointer-typed
SYM in the parameter's equivalence chain [I for the exact chain rule: a copy kept in a register leaves no trace
in the listing, so deciding it needs a trace of `MscGSMakeProtectedCopy`].

### 3.4 One forward pass: `MscGSVisitAllAppearancesFwd` 0x10b9bf70 + `MscGSMarkParamCands` 0x10b9c250

The pass visits every instruction once, in tuple-stream order. It recurses into `OPPUSHSTATE` bodies, `OPTUPLIST`
(0x2ce) sublists and `OPASSUME`, and runs these steps in order [C]:

1. For each operand of kind `TK_DATAADDR`, clear `notAddrTaken` on the whole equivalence chain.
2. **Derivation** (`MscGSPropagatePtrUse` 0x10b9c080): for every destination D, every source S and every
   candidate P, if `S.base ∈ P.derived` then add `D.base` to `P.derived`. Memory operands contribute their
   symbol (`TMEM+0x24`), and base and index registers are in the source list. So taint flows through copies,
   arithmetic, **loads through the pointer** and call results. It is one pass with no fixpoint, so a value
   defined later in the stream than its use (a loop back edge) is missed [C, structural].
3. Marking `vulnerable` (adds base keys to `_MscGSVulnerableSymKeysBv`):
   - a machine opcode (`0 < op < 0x273`, inline asm and so on): every operand;
   - `OPASSIGN` (0x28d) or `OPMBASSIGN` (0x29e) whose destination is a `TK_INDIR`, i.e. a store through memory:
     the memref's base and index registers. If its symbol is itself a candidate param, that param is marked
     directly (`+0x38 = 1`);
   - a call (`TK_CALL`): the target operand (a function pointer variable), plus argument *i* (0-based) when
     `MscGSCallArgIsVulnerable(call, i)`;
   - an intrinsic (`TK_INTRINSIC`) whose descriptor has flags `0xc800`: every source;
   - any operand naming a by-value struct param (basetype 6, `ssr.flags & 0x40000000`): marked if
     `ssr.flags & 0x4000000`, or if any member of its chain has `fl6 & 8`. **`0x40000000` is not "the declared
     type has a pointer member"** (the earlier guess): `struct SI { int a, n; }` gets `_s$GSCopy$` when `s.a` is
     cast to a pointer and stored through (cp_int), and `struct SP { int* p; int n; }` gets none when only `s.n`
     is read (cp_ptrnouse). What decides is the member used: any use of a pointer member (written through, read
     through into a global, passed to a call) gives the whole struct a copy (cp_ptr, cp_ptrread, cp_ptrpass), a
     use of an int member alone does not (cp_intplain). Unlike a pointer param (B3_loadglob), **a read through a
     struct's pointer member counts** (`RF_gsbuf.cpp`) [M, 14.00 and 15.00; 13.10 makes no copies]. In those
     probes the copy shows as a dead store `mov _s$GSCopy$[esp+N], eax` of the first member, in a slot shared
     with the buffer `_b$` (same offset); the uses read the parameter home.
4. After the pass (`MscGSPropagateVulnerable` 0x10b9ba60): **P is vulnerable iff `P.derived ∩ vulnerable ≠ ∅`.**
   Then a basetype-6 param without `0x40000000`, and the varargs last formal, are reset to 0.

`MscGSCallArgIsVulnerable(call, i)` 0x10b9c5f0 [C]:

```
if (i > 31) return true
t = call.src[0]                                  // target
if (t.kind == TK_CODEADDR) callee = t.ssr
else if (t.kind in 1..4 && t.sym.base.ssr && (ssr.attr & 0x400 /*dllimport*/)) callee = that ssr
else return true                                  // indirect call: always vulnerable
if (callee.cls == 4 && (callee.attr & 0x4000 /*has body here*/) && _BottomOpt
    && callee.cg && (callee.cg.entry == callee || POGO alias) && callee.cg.mask(+0x6c) != 0)
    return (callee.cg.mask >> i & 1) == 0
return true                                       // unknown callee, or mask == 0
```

The mask is written by **`MscGSRecordVulnerableParameters`** 0x10b9c520. It runs for every function compiled with
global optimization, cookie or not, late in `dop2_Codegen` (0x10c07230, after optimization). It runs the same
analysis on the optimized IL and sets bit *k* for each formal that is **not** vulnerable. Bit 0 is the hidden
struct-return pointer when there is one, and the formals follow it [C]. Because c2 compiles bottom-up
(il_pipeline), a callee defined **anywhere** in the same compilation (even after the caller) usually has its mask
ready. Probes [C, `glass_frame_gs/b.c`]: `D2_rdg` (the callee only reads `*p` into a global) gets no copy;
`K2_later` (the same, but the callee is defined after the caller) gets no copy; `D5_wrg` (the callee writes `*p`)
and `D4_taint` (the callee passes `*p` to an external function) get copies.

Consequences:
- A mask of 0 means "unknown", so **a one-parameter callee whose parameter is vulnerable, or any callee all of
  whose params are vulnerable, makes the argument vulnerable in every caller**, whatever the mask says. [C]
- Reading through the param and storing to a global or a local is not vulnerable (`B3_loadglob`,
  `B4_cmp` [C]). Passing a value *loaded through* it to an unknown call is vulnerable (`B2_loadext`, `G_int` [C]).
- A dllimport or external callee is unknown (no body), so it is always vulnerable (`C_ext` [C]).

### 3.5 The copy

`MscGSMakeProtectedCopy` 0x10b9baa0 [C]: it sets `FUNC.flags |= 1` and creates a local named `"%s$%s"`, i.e.
`p$GSCopy` (the listing appends `$`). Its type and size are the param's; for a struct, `size = ssr.size`. It
inserts `copy = param` (an `OPASSIGN`, or a block copy via intrinsic 0xac for a large struct) **before the first
instruction of the function**. A copy is made the same way for the hidden return pointer (`FUNC.retSym`, a fresh
user var). Then `MscGSReplaceVulnerableAppearances` 0x10b9bed0 rewrites every use of the param into the copy
(`SymMakeEquiv` on `SYM+0x34`).

The copy is an ordinary local from then on. **If the register allocator keeps it in a register for its whole life
it leaves no trace in the frame**, apart from the early `mov reg, [param]` at entry (probes `A_write`, `C_ext`:
`mov esi, _p$` before the first call, same `sub esp` as the uncopied `B_read`) [C]. Only a spill gives it a slot
(`Many`: `_e$GSCopy$`, `_f$GSCopy$` at the lowest addresses) [C]. It is a GS level 1 element, so it is sorted away
from the buffers, towards esp in an FPO frame.

### 3.6 The cl.exe `compile()` case (0x407d96)

Our `compile(context_s* cx)` (src/cl/compile.cpp, `/O1 /MD /Gy /TP /Zc:wchar_t-`) has `wchar_t buf[0x400]`, a
level 3 GS buffer. One-callee probes (`glass_frame_cl/probe.cpp`, appended to a copy of compile.cpp) show that
passing `cx` to `limit_batch_files`, `mr_prepare`, `mr_next`, `compile_batch` or `post_compile` makes it vulnerable.
`build_full_worklist` is the only callee that leaves it alone, and reading `cx->uptodate` doesn't count [C]. The
original's `limit_batch_files` (0x406082) loads `[cx+0x20]` and stores through the derived pointer
(`and word ptr [esi], 0` at 0x4060fa). Its only parameter is therefore vulnerable, its mask is 0, and by 3.4
**any caller passing `cx` to it must shadow `cx`** [C for the rule and the original's bytes].

The original compile() holds `cx` in ebx from 0x407db6 to the end and never reloads `[ebp+0x7ac]`. That fits a
copy living in ebx throughout [I: the original's IL cannot be observed]. Ours copies it into ebx too, spills ebx in the loop and reloads from
`_cx$GSCopy$` at +0xa8. A spilled non-copied param would reload from its home and need no extra slot, which
explains our extra 4 bytes (0x828 vs 0x824) [C our listing]. **The lever to look for is what takes ebx in our loop
(register pressure or priority), not anything that removes the copy.** That also explains why "a local copy of the
parameter" and "moving buf into the inner block" were neutral: neither changes vulnerability.

---

## 4. Stack packing (`StackPacking` 0x10be8b80)

### 4.1 Data

```c
/* SYM fields during StackPacking (they reuse SYM.rest; il.h's hshIndirNext at +0x30 is dead by now) [C] */
struct SYM_STK {
    /* 0x30 */ struct SYM* elemNext;  /* _symStackElements list (AddStackElement 0x10be9190); also _symParams chain */
    /* 0x34 */ struct SYM* elemPrev;
    /* 0x38 */ int   uses;            /* reference count (AddStackElement) */
    /* 0x3c */ int   index;           /* element number = bit index in every SBV below (EnumerateStackElements) */
    /* 0x40 */ u8    stkflags;        /* bit 0 cleared in Init; must be set to escape _StkDontPack [C 0x10be9445] */
};
/* SYM.fl6 & 4: "never share" (SbvSetAll on its conflict set). Set by MdmFlagUnsafeForStackPackParams
   (cdecl params, 4.5), MscMakeArrayPad (the cookie), AddStackElement (FE basetype 0xc, fl6 & 0x40),
   double-align decisions (CgNewDoubleAlignDecision 0x10b06f90), EH/SEH helpers, _StkDontPack. [C] */

typedef struct STKCOLOR {          /* _Colort 0x10d0fa9c, getmem(7, n*0x1c) in ColorStackElements [C] */
    /* 0x00 */ SBV*  members;      /* element indices in this slot */
    /* 0x04 */ SBV*  interf;       /* union of LiveOnDef[m] over members */
    /* 0x08 */ int   size;         /* params: align4(ssr.size); locals: max member SYM.size (not rounded) */
    /* 0x0c */ int   uses;         /* sum of member uses */
    /* 0x10 */ int   paramOff;     /* params: ssr.offset (the home) */
    /* 0x14 */ int   align;        /* max over members of min(1 << (SYM.alignCode-1), cap) */
    /* 0x18 */ u8    gsLevel;      /* StkGSBufferLevel of a GS-buffer member, else 0 (set only in GS functions) */
    u8 pad[3];
} STKCOLOR;                        /* 0x1c */

typedef struct OVERLAY { int off; int size; SYMLIST* syms; SBV* keys; struct OVERLAY* next; } OVERLAY;
/* 0x14 bytes, one per color, list _OverlayList 0x10d0dd38 (debug info / EnC; keys only under POGO) [C 0x10beb3e3] */

/* globals [C, PDB publics] */
SYM*  _symStackElements;  /* 0x10d0fab0 */   int _numOfStackElements; /* 0x10d0faac */
int   _numOfParameters;   /* 0x10d0faa8 */   SYM** _symNumToSym;      /* 0x10d0faa4 */
SBV** _bvLiveOnDef;       /* 0x10d0faa0 */   STKCOLOR* _Colort;       /* 0x10d0fa9c */
int   _numOfColors;       /* 0x10d0fa98 */   int _EbpAdj;             /* 0x10d0fa94 */
int   _AlignPad;          /* 0x10d0fa90 */   SYM* _symParams;         /* 0x10d0fa8c */
int   _StkDontPack;       /* 0x10d0fa88 */   SBV* _bvParameters;      /* 0x10d0fa84 */
SSR*  _CanonLocal;        /* 0x10d0d730 */   int _Alloc_local;        /* 0x10d0d728 */
SBV*  _BvCantPackInScope; /* 0x10d11698 */   int _PostStackPack;      /* 0x10d0d894 */
/* FUNC: +0x48 stack alignment (0 = 4), +0x4c EBP adjustment, +0x5c __$ArrayPad SSR, +0x60/+0x64 frame
   register SYMs for params/locals (&_RegSym[5]=esp 0x10d0a150, [6]=ebp 0x10d0a1b0, [4]=ebx 0x10d0a0f0),
   flags +0xac: 0x1 GS copies made, 0x2 has ArrayPad, 0x40 FPO, 0x100 alloca/setjmp-like intrinsic,
   0x200 cookie forced. [C: MdmSetFramePointerRegs 0x10c51f30, RdrGetTuples 0x10bce2a0, MscMakeArrayPad] */
```

### 4.2 Steps, in order [C]

1. `Init` 0x10be8e10: zero the globals, `unalloc` every SYM, `StkInitAllocation` (EH node, cookie), and chain all
   kind-5 SYMs on `_symParams`.
2. `CollectStackElements` 0x10be8f10: walk **blocks in list order, tuples in stream order**, instructions only,
   skipping `OPSIDEEFFECT` (0x2d9; the scope-entry kills of 4.4 are side effects and don't count). For each
   instruction take **sources first, then destinations**. Each `TK_SYM`/`TK_DATAADDR` operand whose base is kind 3,
   4 or 5 counts once, and so does each `TK_EA`/`TK_INDIR` with a symbol. A `TK_SYMSET` inside an `OPTUPLIST`
   (0x2ce) counts every member of its points-at set. Each count calls `AddStackElement(base)` (except
   `_CanonLocal`).
3. `AddStackElement` 0x10be9190 keeps the list sorted:
   - a new element goes at the **end of its equal-size run** with `uses = 1`;
   - an existing one does `uses++` and moves backwards past predecessors of the same size with **strictly smaller**
     `uses`.
   The result is size ascending, uses descending, and among equal uses the element that reached the count first
   ahead.
4. `EnumerateStackElements` 0x10be92d0: index elements in list order (`SYM+0x3c`) and put params in `_bvParameters`.
5. FPO check (/Os only): if `FUNC.flags & 0x40` and `!DAT_10d40c58 && _Speed == 0 && !_fEBPisParam`, and
   `WorthitFPO(nLocalElems + (_CanonLocal != 0))` 0x10c56260 is false, then clear 0x40 and switch to an EBP frame
   (`MdmSetFramePointerRegs`). `WorthitFPO` counts `OPLOCAL`/`OPLOCALSCALED` operands among dst[0], src[0] and
   src[1] of every instruction in the function, and fails once the count exceeds **4 with no local elements, or 1
   with any**. Probes under `/O1` [C]: 4 param reads stay FPO and 5 get `push ebp; mov ebp, esp`; a local with 1
   reference stays FPO and one with 2 does not. Under `/O2` (`_Speed = 1`) this check never runs.
6. If there are no local elements, stop here (params only).
7. `ComputeLocalLiveness` 0x10be9390 and `ComputeLiveOnDef` 0x10be9ed0 (4.3).
8. `ColorStackElements(FUNC, nonPacked)` 0x10beaef0 (4.5 to 4.8), then free the sets and set `_PostStackPack = 1`.

### 4.3 Liveness and conflicts [C]

Per block (`BLOCK` +0x24..+0x3c, seven SBVs over element indices):
- `use` (+0x24): upward-exposed reads. Direct `TK_SYM` reads not yet killed in the block, plus points-at-set (PAS)
  members of `TK_INDIR`/`TK_SYMSET` sources (the PAS comes from `_PointsAtSets`, i.e. interf.obj).
- `defd` (+0x28): defined in the block: direct writes plus PAS members of memory/symset destinations, which are
  **may-defs**.
- `kill` (+0x2c): direct whole-variable writes only (the leaf's SYM is the base itself, the leaf flag `0x08` at +0x15
  is clear, and the element is not in `_BvCantPackInScope`, which is EH try-scope aliasing from
  `ProcessEhAliasing` 0x10b7e9f0).
- Backward fixpoint over blocks in reverse list order: `out = ∪ succ.in; in = (out − kill) ∪ use`.
- Forward fixpoint: `dIn = ∪ pred.dOut; dOut = dIn ∪ defd`. In the entry block params are defined.
- Finally `in &= …`, `out &= …` (`SbvAnd` 0x10be9e30): **an element is live only where it is live and has been
  defined**.

`ComputeLiveOnDef` walks each block backwards from its live-out. It first seeds `LiveOnDef[e] |= liveIn(entry) −
{e}` for the entry live set [C 0x10be9f84]. Then at each definition of element e (direct, or a PAS member of a
destination) it does `LiveOnDef[e] |= live` (0x10bea6bc and 0x10bea457). A whole definition, or the first
definition in the block (leaf flag 0x80 from the first pass), removes e from `live`. For calls (`TK_CALL`,
`OPTUPLIST` 0x2ce, opcode 0x1bf) the sources are made live before the destinations are processed, so call
arguments conflict with whatever the call defines. One special case: an `lea` (machine op 0x12) of a local whose
single-definition result feeds a push-type op (0x2f, 0x30 or 0x33) makes everything live there conflict with that
local (0x10bea7ec..0x10bea821).

**conflict(a, b) ⟺ a ∈ LiveOnDef[b] ∨ b ∈ LiveOnDef[a]**: a coloring tests both (`E ∈ c.interf`, then
`SbvAnyCommon(LiveOnDef[E], c.members)`, at 0x10beb180..0x10beb1b7 and in `colorElemental`).

### 4.4 Address-taken locals, scopes, "escape" [C behaviour, I mechanism]

The stack packer never sees C scopes. It sees (a) PAS membership on memory and call operands and (b) the
**scope-entry kills**:
- `ItfRemoveScopes` 0x10b77c10 deletes the front end's `OPBLKSTART`/`OPBLKEND` pragmas (0x2fa/0x2fb). At a
  block's start it inserts an `OPSIDEEFFECT` that fully defines each declared local meeting all of: kind 4,
  address-taken (`fl5 & 2`), **size > 16**, and a membership bit at `ssr+0x5f`. It then sets
  `FUNC.flags |= 0x4000000`.
- `MscRemoveAcyclicScopeEntryKills` 0x10ba2540 deletes those kills again in blocks with `BLOCK+0x16c == 0` (not in
  a loop [M]).
- So only large address-taken block locals inside loops get a lifetime start at each scope entry. Everywhere else
  the forward "defined" set does that job.

Measured (`RF_scopekill.cpp`: `{ B a; ext(&a); } { B b; ext(&b); }`, B an int struct or array of N bytes) [M]:

| N | in a loop, 14.00 / 15.00 | in a loop, 13.10 (both) | not in a loop (all four) |
|---|---|---|---|
| 4 .. 16 | two slots (one may be a dead param home) | two slots | one slot |
| 20, 24, 32, 64 | **one slot** | two slots | one slot |

So in a loop the first local stays live around the back edge unless the kill restarts it, and the kill exists
only above 16 bytes. 13.10 never shares them in a loop. For a decomp: two same-size block-scoped buffers in a
loop body that share a slot are > 16 bytes on 14.00/15.00; a 16-byte pair never shares there. (Aside: two
8-byte address-taken locals in a loop also make the frame 8-aligned, `and esp, -8`; one does not, `RF_align.cpp`.)

What decides whether an address-taken local stays live after its scope is the PAS of later operations, and that
PAS is computed in interf.obj (`ItfRepairScopes` 0x10b74320 records each local's scope at `SYM+0x34`) [I]. Observed
[C, probes and a trace]:
- `{ int a; ext(&a); } { int b; ext(&b); }` share a slot (T5a, R2). The trace shows `a` only in the first call's
  PAS and `b` only in the second's (two PAS definition events at 0x10bea457).
- `{ int a; ext(&a); g = a; } { int b; ext(&b); g = b; }` do **not** share (R1). Six PAS definition events: both
  locals are in every call's PAS, so `a` stays live through the second block. **A local that escapes and is also
  referenced directly afterwards joins the PAS of every later opaque memory operation, whatever its scope.**
- Function-scope `int a, b; ext(&a); ext(&b);` don't share (T5b).
- A visible `static __declspec(noinline)` callee that only reads `*p` did not make R1's shape share (R3).

### 4.5 Parameter homes (only before 4.6) [C 0x10beaf50..0x10beb24d]

Each parameter element becomes its own color first, in list order: `size = align4(ssr.size)`, `uses = uses`,
`paramOff = ssr.offset`, `members = {p}`, `interf = LiveOnDef[p]`, or *all* if `fl6 & 4`. `nParamColors` is the
number of params, forced to 0 if `FUNC.flags & 0x100` (alloca/setjmp-like intrinsic) or `FUNC+0x52 & 1`.

Then for every non-param element E in list order, try each param color c in order:
- skip c if `E.size > c.size`, or if the function has a cookie (`/GS && FUNC+0x5c`) or GS copies
  (`FUNC.flags & 1`). So **a function with a /GS buffer never reuses a param home** (H1 with and without `/GS-`;
  13.10 does reuse one, rule 9 [M]);
- skip c on a conflict;
- otherwise E joins c (`members += E; interf |= LiveOnDef[E]; uses += E.uses`) and E is done.

If no param color takes E, E goes to `colorElemental` (4.6).

**Undo rule** [C 0x10beb25e..0x10beb30d]: in an ESP frame, if at least one local went into a param home and
the slot total T of the local colors is ≥ 0x70 (112), every color is freed and `colorElemental` is rerun on all
non-param elements with `_numOfParameters = 0`. Probes W1/W2/W3 [C]: a 104- or 108-byte struct leaves `x` in
`p`'s home, a 112-byte one moves `x` into the frame. EBP frames never undo.

**cdecl "unsafe" params** (`MdmFlagUnsafeForStackPackParams` 0x10c5ad30, called in `dop2_InitialOptsAndSetup`
at 0x10c06208 on unoptimized IL) [C]: only when `entry.flags & 0x1c == 0` (cdecl; stdcall and fastcall are exempt).
A parameter stays packable iff some instruction **other than `OPARG` (0x28a) / `OPMBARG` (0x29d)** reads it in a
block that dominates the exit (`BLOCK+0x178` tested against the exit block's dominator set at `+0x15c`). Every other
cdecl param gets `fl6 |= 4`, so its home is never shared. Probes [C]:

| function | param read as | home reused |
|---|---|---|
| `V1(int p){int x; ext2(p); ext(&x); return x;}` | call argument only | no |
| `V9` = the same with `ext2(p + 1)` | an add | **yes** (`_x$ = 8`) |
| `V5`: `ext2(p + 1); ext2(p);` | add + argument | yes |
| `V10(int p,int n){int x; ext3(p,&x); return x==n;}` (cdecl) | argument | no |
| `V6`: the same body, `__stdcall` | argument | **yes** |

(The trace of V1 at 0x10beaf5a shows `p.fl6 = 0x06` vs `0x02` in V9, and the param color's interference test
fails at 0x10beb18d.)

### 4.6 Local colors: `colorElemental(E, T)` 0x10beb760 [C]

```
for c = numColors-1 downto numParams:            // newest first
    if E.size <= 2*c.size and !conflict(E, c):
        c.members += E; c.interf |= LiveOnDef[E]; c.uses += E.uses
        if c.size < E.size: T += align4(E.size) - c.size; c.size = E.size
        if GS function and E is a GS buffer: c.gsLevel = StkGSBufferLevel(E)
        c.align = max(c.align, min(1 << (E.alignCode-1), cap))
        return T
new color: members={E}, interf=copy(LiveOnDef[E]), size=E.size, uses=E.uses,
           align=min(1<<(E.alignCode-1), cap), gsLevel as above
return T + align4(E.size)
```

`cap = FUNC+0x48 ? FUNC+0x48 : 4`. Observed alignments [C]: char 1 (`_c$ = -5`), short 4, int and double 4.
Note that T adds `align4(new) − old_raw`, so a slot grown from 1 byte to 2 counts 3 extra bytes. T can therefore
exceed the real frame slightly, and that can move the 112 and 128 thresholds [C arithmetic, not probed].

### 4.7 Ordering [C]

(All four builds, their differences, the `slots` report and the replay model: docs/c2/slots.md.)

`bEbp = (FUNC+0x64 == &_RegSym[ebp])`, i.e. locals addressed from ebp.

```
if (T > 0x80 || (/GS && FUNC+0x5c) || (FUNC.flags & 1))
    QSortColors(numParams, numColors-1, dir = bEbp)          // params are never moved
```

`QSortColors` 0x10bebbb0 is K&R's: `swap(lo, (lo+hi)/2); last = lo; for i in lo+1..hi: if cmp(a[lo], a[i]) < 0:
swap(++last, i); swap(lo, last); recurse(lo, last-1); loop on (last+1, hi)`. `StkColorCmp(pivot, x)` 0x10bebb30:

```
if pivot.gsLevel != x.gsLevel:
    return (pivot.gsLevel > x.gsLevel) == dir ? +1 : -1      // ESP: lower levels move left; EBP: higher levels left
kp = 1000*pivot.uses / pivot.size;  kx = 1000*x.uses / x.size  // signed int division
return kp == kx ? 0 : (kp > kx ? +1 : -1)                     // x moves left iff kx > kp (strict)
```

So after the sort, index order is GS level (ESP: ascending; EBP: descending), then key descending. Equal keys keep
whatever order partitioning leaves them in (unstable). Probes [C]: T4a/T4b (T = 124, 128) keep the base order
(`_a$` nearest esp); T4c (T = 132) sorts the 128-byte struct with 40 uses (key 312) below the int (key 250). G3:
with /GS the 8-byte buffer goes next to the cookie although the struct has fewer uses; with `/GS-` the base order
puts the buffer lower.

### 4.8 Offsets [C 0x10beb36e..0x10beb6ef]

```
order = bEbp ? 0, 1, ..., n-1 : n-1, ..., 1, 0
for c in order:
    base = (c < numParams) ? c.paramOff : allotemp(c.size, c.align)
    for m in c.members:
        off = bEbp ? -roundup(-base - (c.size - m.size), align(m))  // smaller member at the TOP end of the slot
                   : base                                            // every member at the slot base
        auto: ssr.offset = off, ssr.flags |= 0x800;  temp: SYM+0x28 = off;  SYM.fl5 |= 0x20
if (_EbpAdj) FixOffsetsForEbpAdj()
```

So in an ESP frame the last color is allocated first (highest address, just below the cookie) and color 0 last
(nearest esp). In an EBP frame color 0 is allocated first (nearest ebp). Probe E1 (`int a,b,c`, uses 1/3/2)
[C]: `/O2` gives b -12, c -8, a -4, and `/O2 /Oy-` gives a -12, c -8, b -4.

### 4.9 EBP adjustment (`lea ebp, [esp-N]`) [C code; modelled: `c2slots.py ebp_adjust`, 840 of 840 traced]

After the colours are sorted and before the offset loop, ColorStackElements calls `TryEbpAdjust` 0x10bebd40
(15.00 0x5113a720) when T > 0x80. Its result `_EbpAdj` 0x10d0fa94 goes to `FUNC+0x4c`; `FixOffsetsForEbpAdj`
0x10bec220 adds it to every frame offset after the loop. The rule below is read from the 14.00 code. 15.00 has the
same code, with `FUNC.flags` at +0xb0 and the /GS option at `Module+0xd20`. E = `entry+0x44` is the size of the
parameter area (4 per int parameter, 0 with none). `CanonLocal` 0x10d0d730 is the EH registration node (12 bytes
with C++ EH, 24 with SEH; null otherwise), and `cols` are the colours in their final order, parameter homes first.

```
TryEbpAdjust(T):
    EbpAdj = 0x78 - E
    if EbpAdj > 0 and Legal() and Worthit(): return EbpAdj               // first candidate: the last param at ebp+0x7c
    if not ((GS on and FUNC+0x5c) or FUNC.flags & 1) or not Legal(): return 0
    gsb = 0; for c in cols[npar:]: gsb += roundup4(c.size); if not c.gsLevel: break   // GS buffers + the next colour
    EbpAdj = roundup4(min(gsb - Alloc_local + 0x80, T - Alloc_local - 0x80))
    return EbpAdj if gsb and Worthit() else 0
Legal(): PogoFlag != 1, Fpo_flag (/Oy), !FASMEBPMod, !(FUNC.flags & 0x20000000), !(entry+0x20 & 0x400),
         FUNC+0x60 == FUNC+0x64 == &RegSym[ebp], FUNC+0x48 == 0
Worthit():                                                             // WorthitEbpAdj 0x10bebeb0
    AlignPad = MDCanonLocalPad
    if CanonLocal:                                                     // EbpAdj moved to a colour boundary
        if FUNC+0x52 & 1 and FUNC+0x60 != &RegSym[ebp] and (entry+0x20 & 0x1000 or FUNC.flags & 0x140000): AlignPad += 4
        b = (GS on and FUNC+0x5c) ? cookie.size : 0;  p = -Alloc_local;  first = 1
        for c in cols[npar:]:
            if (dummy ? 4 : 0) + c.size + b > EbpAdj:
                EbpAdj = b  (+4 after StkInsertDummyColor when dummy)
                if not c.gsLevel: break
            p = roundup(p + roundup(c.size, c.align), c.align);  b = roundup(b + roundup(c.size, c.align), c.align)
            if p - b != CanonLocal.size + AlignPad:
                if not first: return 0
                AlignPad = p - CanonLocal.size - b;  if AlignPad < 0: return 0
            first = 0
        if EbpAdj % 4: return 0
    end = 0;  w0 = w = 0
    for c in cols: end += c.size;  w0 += Weight(c, end, 0);  w += Weight(c, end, EbpAdj)
    if Globopt and !FWvmSafe and entry+0x20 & 0x1000 and !Speed and !(FUNC+0x52 & 1) and !StackCheck
       and entry+0x60 < StackThreshold and FUNC+0x4c == 0: w0 += 15            // /Os with SEH: harder to win
    return w >= w0 + 3
Weight(c, end, adj):                                                   // StkColorWeightForEBPAdj 0x10bec120
    lo = E + adj - 0x80;  hi = E + adj + 0x80 - (CanonLocal ? CanonLocal.size + AlignPad : 0)
    start = end - c.size                                               // distance from the top of the params
    if start >= hi or end <= lo: return 0
    if start < lo: return (end - lo) * c.uses / c.size                  // straddles the near (param) side
    if end > hi: return 3/4 * sum over members m without SYM+0x37 & 0x40000 of (m.size - end + hi) * m.uses / m.size
    return c.uses                                                       // (all divisions truncate toward zero)
FixOffsetsForEbpAdj: off += EbpAdj, except a local with off <= 0 and EbpAdj + off >= CanonLocal.off - AlignPad:
    off += CanonLocal.size + EbpAdj + AlignPad (slots that would land on the EH node go above it); CanonLocal is left
```

`StkCheckIfDummyColorNeeded` (only when `FUNC.flags & 0x100000`) is not modelled: the model assumes no dummy
colour, and no traced function had that flag. `FUNC+0x4c == 0` in the +15 test is assumed: the hook sees the value
TryEbpAdjust has just written there, not its input.

**Model and check** [M]. `c2slots.py` computes this from the replayed colours and TryEbpAdjust's other inputs, which
the slots trace now records on 14.00 and 15.00 (extra fields of the `sorted` and `elem` hooks; `ADJ_HOOKS`). It
compares the result with the traced `_EbpAdj`. `--ebpadj model` builds the final `[ebp+N]` offsets from the
model's value, and `c2slots.py ebpadj SNAP...` scores snapshots. Probes: `RF_ebpadj.cpp`, `RA_ebpadj.cpp` (NB = 200,
512, 4000, 600 + NI = 100, 512 /GS-), `RA_ebpadj2.cpp` (NP = 0, 1, 5, 20, 31), and two new files.
`RF_ebpadj3.cpp` has T just above 128, straddling arrays, hot parameters, two GS buffers, SEH, C++ EH, and EH with
GS. `RF_ebpadj4.cpp` has 82 variants chosen so the decision depends on the finer terms. The probes were compiled
under /O1 /GS, /O1 /GS-, /O2 /GS, and /O2 /GS- (RF_ebpadj3), giving 420 functions per build.
- The computed EbpAdj equals the traced one in 420 of 420 functions on 14.00 and 420 of 420 on 15.00.
  - 184 of the 420 are adjusted (116 ×138, 180, 188, 288, 488, 100, 108, 120, 204, 284, 400, 736, 3888).
  - 122 are ESP frames, and 30 have T ≤ 128.
- The final offsets, with the model's value and checked against the listing, are right for 2,772 of 2,772
  elements in 297 of 297 EBP-frame functions on each build.
- The 11 older snapshots (13.10 / 13.00, all `ebpadj` 0) come out 0 from the gates alone: 8 ESP frames and
  3 with T ≤ 128. 13.10 has no ADJ_HOOKS entry, so an adjusted 13.10 EBP frame reports "inputs not traced".

Ablations on the 840 traces show which terms decide a case (counts of cases that would come out wrong):
- Dropping the +15: 8 wrong, the /O1 `sehl34`/`sehl35` cases. /O2 adjusts those, /O1 does not.
- Dropping the CanonLocal term from `hi`: 22 wrong.
- Dropping the CanonLocal boundary loop: 2 wrong (`ehgs`, 204 rather than 116).
- Scoring a near-side straddler as 0: 26 wrong.
- Scoring a far-side straddler as its whole `uses`: 194 wrong. Prorating it by `hi - start`: 112 wrong.

Some terms are not pinned. The 3/4 factor and the per-member form both hold on every probe, but scoring far-side
straddlers as 0 also matches every probe, as does the near side's proration against whole `uses`. AlignPad
corrections (`MDCanonLocalPad` ≠ 0, the +4) and the dummy colour never occurred.

Earlier measurements, which the model reproduces:
- cl.exe's `compile()` (`lea ebp, [esp−0x7a8]`) is the GS case.
- `RF_ebpadj` `gs` gives 288. `big` (no GS buffer) and `small` (T ≤ 128) are not adjusted.
- `RA_ebpadj2` gives 120 / 116 / 100 for 0 / 1 / 5 parameters, and nothing at 20 (a first candidate of 40 that is not worth it) or 31 (0x78 − 124 < 0).
- `RA_ebpadj`:
  - The 200-byte buffer is 108 (first candidate, 3 parameters).
  - 512 and 4000 give the GS candidate's second term, T − Alloc_local − 0x80 = 400 / 3888.
  - 600 + 400 gives 736, which leaves the scalar just below the buffer at `[ebp+0x80]`.
- 13.10 makes no adjustment for the 512 and 4000 cases (it puts two scalars in parameter homes) [M, all four builds].

---

## 5. Worked prediction recipe

1. Take the final instruction stream, after register allocation, with the blocks in layout order. List every
   operand that is a stack slot (`_x$`, `$T`, spilled `tv`), with its size and SYM alignment.
2. Count references per slot (sources then destinations, per instruction). Sort by size ascending, then count
   descending, then first to reach the count (rule 3).
3. Work out the conflicts: liveness from the first definition to the last use. An escaped local that is also
   referenced directly stays live through every later opaque call (4.4).
4. If there is no /GS buffer, try param homes first (4.5, including the cdecl rule). Then color: each element
   joins the newest compatible slot under the 2× rule. Compute T. In an ESP frame with T ≥ 112 and any param-home
   use, redo without param homes.
5. If T > 128 or the function has GS, sort by (GS level, `1000*uses/size`) with the K&R partition.
6. Lay out: ESP frame from the last slot down to slot 0 (slot 0 nearest esp); EBP frame from slot 0 down. The
   cookie (and the EH node, if any) are above all slots.

---

## 6. How this maps to the empirical levers

M&B `docs/codegen.md` §7 and vs2005 `docs/codegen.md` §2.

**Explained (and now exact):**
- "/O2 homes come from a conflict graph over lifetimes, ordered by increasing size then decreasing use count;
  parameters are scanned separately": rule 3, 4.5 and 4.6. "Declaration order is irrelevant": no input of
  StackPacking depends on it.
- "Ties go to the local whose *last* reference comes earliest in evaluation order": AddStackElement's
  strict-`<` promotion. The element whose n-th (last) reference comes first reaches n first. "Call arguments
  evaluate right to left" is the IL's push order.
- "Large frames: K&R quicksort, middle pivot, strict `>`, key `1000*uses/size`, seeded from the base order": exact.
  The seed is the color creation order, the key uses the slot's summed uses over its max member size, and the
  division is signed integer (floored for these positive values, which is why floored and exact ratios matched).
- "The switch is in the 128..143 bucket": it is `T > 128`, where T is the rounded slot total (cookie, EH node,
  callee-saved registers and param homes excluded). The 128 bucket "fit both models" because T = 128 does not sort.
- "Each local joins the newest compatible group" (start_setup refinement): `colorElemental` scans newest first.
  The untested "disjoint locals merge with the largest member's size" is right, with one extra condition: a member
  can be at most twice the slot's current size.
- "Slots order by the total uses of the merged group" (rule 5): true **only for sorted frames** (T > 128 or GS).
  Below that, slots keep creation order, i.e. the position of their first member.
- "Dead incoming-argument slots hold locals", "a dead parameter's home is overlaid by a block-scoped copy, first
  free home wins", "dead parameter homes hold address-taken locals" (`WriteFile(..., &written)`): 4.5. Params are
  tried in list order (size, then uses), not by stack position. It never happens with a GS buffer, nor for cdecl
  params that are only forwarded as call arguments, nor when the other locals total ≥ 112 bytes.
- "...that can force an ebp frame" (vs2005, `/O1`): reusing a param home puts more frame operands into the code,
  and `WorthitFPO` gives up FPO beyond 1 (with locals) or 4 (without) frame operands under /Os.
- "Block-scoped locals share stack slots; function-scoped ones don't" (vs2005 `start_setup`, M&B rule 3/4):
  liveness ∧ defined, plus 4.4. "Address-taken and read after the escape never packs; address-taken but never read
  after the escaping call packs" (M&B 600-case probes): exactly R1 vs R2 (4.4).
- "A spilled variable keeps one slot for all its webs": elements are base SYMs. Several webs of one variable are
  one element with one slot. Separate variables are separate elements and may or may not share.
- "Dead references don't count; folded references add no use; use counts are taken before tails are duplicated":
  counts come from the final post-RA instruction stream. Tail duplication happens later in this phase order [I: not
  probed; it needs the counts traced against the final listing].
- "An output dword local must be `uint32_t`, not a 12-byte struct" (size decides the run and the 2× rule);
  "a dword flag must be `int`, not `bool`": a bool/char element is 1-byte aligned and can't share with a 4-byte
  slot (4 > 2·1).
- `16-byte alignment, and esp,-16`: `FUNC+0x48` caps and raises slot alignment (`allotemp`, `colorElemental`).
  `StkSetStackAlignment` 0x10bed0a0 sets it [I: not read in detail]. The effect is measured (`RF_align.cpp`,
  same on all four builds) [M]: with a `__declspec(align(16))` local (`and esp, -16`) a `double` beside a 12-byte
  struct lands at -40 (8-aligned); without it at -20 (4-aligned). A single address-taken double in a loop does not
  raise the alignment; two 8-byte locals (doubles or int pairs) in a loop give `and esp, -8`; the same two outside
  a loop do not.
- A 16-byte-aligned local also changes **other** functions: on 14.00 and 15.00 one such function anywhere in the
  unit (or /arch:SSE2) sets the module flag `_FHasMustAlign`, and then no `static` helper gets a register parameter
  in ebx; on 13.10 only the callees of the aligned-local function lose it (f3decomp R850, ltcg.md 2.5) **[C, M]**.
- vs2005 "compile: the /GS parameter shadow copy": Section 3.6. The copy is (almost certainly) present in the
  original too; the mismatch is ebx being spilled in our loop.

**Contradicted or refined:**
- vs2005 "**Stack-slot order in a big function follows the declaration order of hoisted locals**"
  (`handlematch`): declaration order is not an input to the packer [C]. What hoisting changes is liveness
  (scope-entry kills, 4.4) and therefore the colors. Declaration order can still matter indirectly through the
  register allocator, whose SYM keys follow `getsym` order and decide which variables spill [I]. Permuting
  hoisted declarations among themselves is neutral in the probes: `RF_declorder.cpp`, three orders of eight
  spilling ints in a loop and of four address-taken locals of mixed size, identical code on all four builds [M].
- M&B "escape is interprocedural: a callee defined in the TU lets the temporaries pack": with a local that is read
  after the call, a visible `static __declspec(noinline)` callee did **not** let two block locals share (R3).
  Interprocedural escape may matter only for locals with no later direct reference (as in M&B's `$T` probe), or
  through PAS details in interf.obj that weren't read here. Open.
- M&B "the order did not depend on declaration order in 24 shuffles": consistent.

---

## 7. Open questions

- The exact PAS rule (interf.obj): when exactly an escaped local enters the points-at set of later calls (direct
  reference after the escape? scope via `SYM+0x34`?), and why the visible callee in R3 didn't help.
- `SSR+0x63` (element size?) and the meaning of `ssr.flags & 0x4000000` / `0x40000000` / `0x2100`. Their effects
  are pinned by probes, their names are inferred. `entry.flags50 & 0x200000` (strict GS?) and `entry.flags & 0x400`
  / `0x480` are unknown.
- Why short locals get 4-byte alignment (`alignCode` set where?). Read `SymMakeUserVar` / `StkSetStackAlignment`.
- TryEbpAdjust (4.9) is resolved: `entry+0x44` is the parameter area's size, and the GS window is modelled and
  traced. Still open there: StkCheckIfDummyColorNeeded (`FUNC.flags & 0x100000`), the SYM+0x37 & 0x40000 member
  flag, and whether far-side straddlers really count 3/4 of their prorated uses (no probe separates that from 0).
- `StkBuildFreshStack` (/RTCs, EnC) and the /Od `AllocateAutomatics` order weren't read in detail.
- Whether `MscGSRecordVulnerableParameters`' bit numbering matches the caller's argument index for
  `__thiscall`/`__fastcall` callees whose first args travel in registers. If the call's source list holds only the
  pushed args, the bits are shifted. Untested.
