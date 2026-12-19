# c2 under link /LTCG: what a caller's code depends on, and how to reproduce it without the whole binary

With `/GL`, cl writes IL objects and generates no code; `link /LTCG` loads c2.dll and runs the back end over all
/GL objects as one unit. This file states which facts about other functions an LTCG function's code depends on,
where c2 decides each, and how to supply them with stubs so that a target can be matched alone. Primary build:
**cl 13.10.3077** (the RenderWare 4 core of Spore); 14.00.50727.762 and 15.00.30729.1 compared in section 8.

**[C]** = seen in a compile, a trace or the code at the cited address. **[I]** = inferred. Addresses are 14.00
(`Bin/c2.dll`, PDB names) unless marked 13.10 (c2 13.10.3077, names carried over from 13.10.6030, port-1310.md
section 3; decompile `work/decomp/c2-13.10.3077`). Probes: `work/scratch/ltcg/pN/` (git-ignored), each an `a.c`
(callers) and a `b.c` (callees), built with `uv run tools/c2ltcg.py --c2 13.10 asm work/scratch/ltcg/pN/a.c --with
work/scratch/ltcg/pN/b.c`.

## 0. Summary for decompilers

An LTCG function's code is a function of (a) its own body, (b) the bodies of the callees that get inlined, and
(c) for each callee that stays a call, three facts only:

1. **Memory summary** (callee.md): which pointer parameters it reads / writes / lets escape, which globals it
   reads / writes. Under LTCG every function with a body in any /GL object has one. **[C]** p6
2. **Kill set**: the volatile registers (eax, ecx, edx; xmm0-7) its final code writes, through its own calls. A
   caller keeps a value in a register its callee does not write. A callee without a body kills them all. **[C]** p3, p4
3. **Calling convention**: the declared one, unless nothing outside the /GL set can reach the callee (not
   exported, not referenced by a non-/GL object, address not taken, not virtual, not varargs, not recursive):
   then each parameter its entry block loads into a register **arrives in that register**, unused parameters are
   **removed**, and (14.00/15.00 only) a parameter every caller passes the same constant is **folded** into the
   callee. **[C]** p2, p7, p9

The hypothesis holds on the tested functions: a target plus generated stubs, linked with /LTCG on 13.10.3077,
gives the same code as with the real callee bodies (section 7). The "original reads ecx/eax at entry, our decl
passes nothing" pattern is rule 3: the reading function is itself a custom-convention callee, and compiling it
under /LTCG with only /GL callers reproduces the register argument (FUN_011f3540: `test eax, 0x800000` at entry).

## 1. Tools

```sh
# listing of an LTCG build: map file + per-function disassembly of the output image (capstone, /FAsc line format)
uv run tools/c2ltcg.py --c2 13.10 asm a.c --with b.c [--export SYM] [--func NAME] [--out DIR] -- /MD /Gy /TP
# the trace reports, and the tools that need a listing, on an LTCG build (the template / TU is a.c)
uv run tools/c2ltcg.py --c2 13.10 regs|scratch|il|regmap|tsweep|rwsweep|helpersweep a.c --with b.c ... -- <cl args>
# callee facts from the original executable, stubs, and the comparison (section 6)
uv run tools/ltcgstub.py facts|callees|stub|stubs|cmp EXE ...
```

`c2ltcg.py` links with `/MAP` and `/OPT:NOICF` (identical stubs would otherwise share an address) and writes
`ltcg.map`, `ltcg.asm` (every function of the map, publics and statics, `NAME PROC` .. `NAME ENDP`, lines
`  OOOOO<tab>bytes<tab> mnemonic<tab> operands`, offsets from the function start, so they equal the IL's encoded
offsets) and, under `--out`, one `NAME.s` per function in the `VA mnemonic operands` format that `--asm-vs` takes.
In the traced subcommands the listing is also copied to the `.asm` path a traced compile would have written,
which is what `tsweep.listing_instrs`, `listing_offsets` and `regmap` read; their non-LTCG behaviour is unchanged.
Function extents come from the map (up to the next symbol, int3/zero padding after the last instruction dropped).
Without `--export` nothing is exported and every function is internal (all may get custom conventions). The
wrapper always compiles and links locally: it sets `C2TRACE_REMOTE=0` and disables `c2trace.run_remote`, because
a traced compile sent to the remote compile server is one ordinary object compile, which bypasses the /GL + /LTCG
step (the listing is then cl's own and the code is not the LTCG code).

**cl 17.00 x64** (`--c2 17.00`). `il`, `raw` and `asm` run as on x86 (link /LTCG needs `msobj110.dll`, staged
from `Common7/IDE`; port-1700.md 7). `regs` and `scratch` go to **c2ncol.py** (NColor, docs/c2/ncolor.md): x64
has one allocator for every register, so both print NColor's per-candidate report (`--func F`, required; `--why`
adds the priority terms), traced inside link.exe. c2ncol's own `--export` is not reachable through the wrapper
(`--export` names the DLL's exports). `regmap` is not routed (it refuses on x64 and points at c2ncol). Checked
**[C]** on tests/data/ltcg_a.c + ltcg_b.c (`helper`: s r9d, t r10d, a rcx, the loop counter r11, k r8d, n edx: the
image listing's registers) and on ltcg_kill_a.c + ltcg_kill_b.c: in `c_eax` a, b, p stay in edx, r8d, r9 across
the call (k_eax was compiled first and writes only rax: a callee of the unit compiled before clobbers only what it uses, ncolor.md),
in `c_std` (k_std is exported) and `c_ext` (k_ext calls a function without a body) they are in esi, edi, rbx.
k_eax still takes its argument in ecx: no custom argument convention on x64 (run_tests x64_compile_tests).

## 2. Custom calling conventions **[C]**

### 2.1 Which functions get one

| callee (probe) | convention under /LTCG on 13.10 |
|---|---|
| extern, called only from /GL code (p2 `f1`, p1 `callee_ext`) | custom: `a` in eax, nothing on the stack |
| `static` (p1 `s_leaf`) | custom |
| address taken anywhere, also in another object (p2 `f3`, p8 `e3`, member pointer `m`) | standard |
| `__declspec(dllexport)`, `/EXPORT`, or `#pragma comment(linker, "/EXPORT:" __FUNCDNAME__)` in its body (p2 `f4`, p8 `e2`) | standard |
| also called from a non-/GL object (p2 `f9` from `c.obj`) | standard |
| virtual (p7 `vf`), even for a direct call on a local object | standard thiscall |
| varargs (p2 `f7`) | standard |
| self-recursive (p2 `f8`) | standard |
| `__stdcall` (p2 `f5`, p7 `s3`), `__fastcall` (p2 `f6`), thiscall member (p7 `get`, `st3`), static member (p7 `sm`) | custom: the declared convention does not protect it |
| inline asm that does not touch the parameters (p8 `e4`) | custom (MscInlineAsmAssumesCallingConvention is false) |

The gate is **`MscAllowCallingConventionChange`** 10b98b90 (the same test is inlined in **`MdmAllowFlexParams`**
10c59420, called from `MscProcessParams` 10b99100 after Lower): global optimisation on, not WVM, **SSR+0x20 &
0x2400 == 0**, SSR+0x50 & 4 == 0, and no inline asm that assumes the convention. MdmAllowFlexParams then sets
SSR+0xb4 = 1 ("may be flexible"). Bit **0x2000** of SSR+0x20 is "referenced from outside the /GL set": the linker
hands c2 the list of such symbols in `CC2::XObjHandler2::CodeGen` 10cc3400, and `LtcgMarkExtRefSyms` 10b8c510 /
`LtcgMarkExtRef_OneSym` 10b8c4c0 set it (13.10: `@LtcgMarkExtRef_OneSym@4` 1070bf50). Exports and references
from non-/GL objects arrive that way. **Bit 0x400 is address-taken [I: the probes show address-taken functions
stay standard; the bit's writer was not read]**; SSR+0x50 & 4 is presumably recursion **[I]** (`f8`).

### 2.2 Which registers

`MdmFlexParams` 10c59460 (in `dop2_CodegenUpdate`, i.e. after register allocation of the callee itself; 13.10:
107863a3) walks the callee's entry block from the top, at most 4 parameters, stopping at a label or call: an
instruction `mov reg, [param]` (also movzx/movsx-class opcodes 0x38, 0xc2..0xc5, 0xd0) that loads a parameter
which is not referenced anywhere else as memory becomes "parameter arrives in reg"; the load is deleted
(`MdmAllocateFlexParam` 10c5a010 writes reg << (3k+1) into SSR+0xb4; XMM parameters 4 bits each in SSR+0xb8).
eax, ecx, edx, ebx count against a budget of 3 (2 when ebx is needed for alignment); esi, edi do not (p6
`medium` got its two parameters in edi and esi). A parameter whose entry-block register is already taken is given
another free volatile register. Callers read the map in `MdmAlloRegParams` 10c563b0 (`_MdmFlexParamMap`) and
load the argument into that register instead of pushing it. 13.10 keeps the map at **SSR+0xe1** (MdmFlexParams
107863a3 tests it first) **[C from the 13.10 decompile]**.

So **the convention is a function of the callee's own allocation**: a parameter used only as a memory operand
stays on the stack (p2 `f2`: `a` eax, `b` ecx, `c d e` on the stack; p2 `f10`: the doubles stay, `char c` eax,
`short s` ecx; p7 `wide`: imul with a memory operand, stays), and the order is the order of first use (p2 `f13`:
`b` eax, `a` ecx). `this` can move off ecx (p7 `get`: this eax, k ecx). A hidden struct-return pointer can be a
register argument (p7 `mk`: eax = return buffer, ecx = x).

**Return and callee-pop.** The return register is unchanged. The stack part keeps the declared cleanup: cdecl
callers pop what is left (p2 `f2`: `add esp, 0xc`), stdcall / fastcall / thiscall callees `ret N` for the stack
part only (p2 `f6` `ret 4`, p7 `st3` and `s3` `ret 8`); a function with no stack parameters left returns with
`ret` whatever it was declared (p2 `f5` stdcall).

### 2.3 Dead parameters **[C]**

`MscSetDeadParamMap` 10b98c20 (dop2_PreLowerGlobalOpts; 13.10 1077d00c) runs behind the same gate and writes
SSR+0xbc: bit 0 = valid, bit k clear = parameter k is never used; the parameter is deleted from the callee, and
`MscRemoveDeadArguments` 10b98da0 (13.10 107708a3) deletes the argument, and its computation, at every caller
(`MscParamIsDead` 10b99080 answers the same for the inliner). p2 `f12(int unused, int b)`: the caller passes only
`b`, in eax. p9 `dm(a, dead, c)` with `dm(x, y * 3, y)`: `y * 3` is gone. An exported function keeps its dead
parameter (p9 `dx`).

### 2.4 Constant arguments: 14.00 and 15.00 only **[C]**

On 14.00 and 15.00, WPA (`WpaCollectCallConstParamInfo` 10c00080, `WpaGenConstParamInfoUse` 10c03a20, which
also calls MscAllowCallingConventionChange) folds a parameter that every caller passes as the same constant into
the callee and drops it from the calls: p9 `kc(a, 5)` from two callers becomes `a * 5 + g` with one argument;
`kb(a, 3)` loses its `k == 3` test. `kv` (called with 5 and 7) is left alone. **13.10 does neither**: p9 `kc`
still multiplies by its stack argument and the callers push 5, and the 6030 PDB has no `Wpa*` names. A
"FoldCmpSpeedWeight" inliner bonus for compares against constant arguments is reported elsewhere; no symbol of
that name is in our 14.00 index and it was not examined **[not verified]**.

**Which callers count (14.00, measured 2026-12-16 with small /GL + /LTCG DLLs, `work/passwalk/cprobe.py`).**

- The constant is seen through `static inline`, `__forceinline` and automatically inlined forwarders, and through a local
  that holds it.
- A function that nothing references does not count, whether it is static or extern, called only by other dead functions,
  self-recursive or part of a dead cycle. A dead function whose address is in a data table does count (and is linked).
- **A call in a branch that is removed later counts**: `int z = 0; if (z) f(a, 6);` keeps the argument of every other
  `f(a, 5)`, although no such call is in the output. The branch may call a second function that makes the call
  (`if (z) other();`); `other` is not linked either. A value that folds to the same constant only later (`a == a + 1 ? 6 : 5`)
  keeps the argument too.
- A recursive function keeps the standard convention (ecx, edx) and its callers pass the constant, though the constant is
  folded inside it. A function whose address is taken keeps the standard convention.
- **A global passed directly is treated like a constant**: for `f(gv, p)` as the only call, the parameter is dropped and
  `f` reads `gv` itself. c2.dll: `IMetaSigCompressData(LocalsCount, buf)` has only `buf` (ecx) and reads `_LocalsCount`.
  A local copy of the global keeps the argument.

**Reading a binary with these rules.** In c2.dll 517 of 4,453 fastcall functions have fewer arguments than their decorated
name says (`@name@N`): those were constant, unused or one fixed global. About 50 functions receive the same constant from
every call and still take it as an argument (`TupMakeExit(0)`, `MscPow(n, 5)`, `GoptSingleUseCpropUse(.., 0)`): there the
source has another call that the optimizer removed. So a constant argument in an LTCG binary is evidence of a call that is
no longer there, and a helper that reads a global in place of a missing parameter was called with that global.
`src/c2/hidden.c` holds these calls for our build, behind one removed branch in `InvokeCompilerPassW`.

### 2.5 Static helpers without /GL: ebx, struct parameters, entry loads (f3decomp R850, R860, R865) **[C, M on all four builds]**

The private convention of 2.2 is not an LTCG feature only: in a plain /O2 compile a `static` function whose
address is not taken (with a caller in the unit, `__declspec(noinline)` so it is not inlined) gets it on 14.00,
15.00, 13.10.3077 and 13.10.3052 alike (`tests/data/rules/R850_mustalign.cpp`: `; _m$ = ebx` on every build).
Three rules decide which parameters arrive in registers. Checks: `rules_calls_tests()` in tests/run_tests.py;
rows in rules_xref.md.

**ebx and must-align (R850).** MdmFlexParams lowers the budget to 2 and excludes ebx when
`MdmWillUseEbxConservative` is true (this function needs ebx for an aligned frame) or when a second test says so;
the second test is per build:

| build | second test | set by | so |
|---|---|---|---|
| 14.00 | global `_FHasMustAlign` (10d08fe0), tested at MdmFlexParams+0x372 10c597d2 | `CgBottomUpOrder` 10b05c05: any function of the unit's entry list with SSR+0x50 & 0x40000 (has a 16-byte-aligned local, also one from an inlined callee); `CgBuildCallGraph` 10b056f4: Module+0x450 > 2 (/arch:SSE2); WPA's `WpaBUEnterTupList` (an SSE instruction that faults unaligned, LTCG) | **module-wide**: one aligned-local function before or after the helper takes ebx from every static helper; so does /arch:SSE2 with no aligned local at all |
| 15.00 | global `?FHasMustAlign@@3HA` (512470d8), MdmFlexParams+0x377 51230a47 | CgBottomUpOrder 51058235, CgBuildCallGraph 51057d05 (the same two tests) | the same as 14.00 |
| 13.10.3077 / 3052 | CGNODE+0x50 bit 0x1000 of the helper (`[[FUNC]+0x99]+0x50`, tested at 1074b26e / 1074c0cd) | `CgSetCallerHasMustAlign` 1070c93e: for each function with the must-align bit 0x40000 (13.10's SSR+0x69), its callees and theirs (`CgPropagateHasMustAlign`) | **per call graph**: only a helper called (directly or through other functions) from an aligned-local function loses ebx; an unrelated aligned function and /arch:SSE2 change nothing |

Traced (`C2TRACE_FUNC='?helper@@'`): 14.00 `-H '@MdmFlexParams@4=g10d08fe0>0'` gives 0 with the aligned type only
declared, 1 with an aligned-local function after the helper; 13.10 `-H '1074b268=eax>0x99>0x50'` gives 0x11
without and 0x1011 with the aligned function as the helper's caller. An aligned type that is only declared, or a
`static` / `inline` function with an aligned local that is never compiled, does not set the flag (measured on 14.00
and 13.10). Consequence for 14.00 / 15.00 matching: a static helper that matches alone and differs in its file
(an ebx entry load in one, a stack parameter in the other) depends on whether **any** function in the file has an
aligned local or the file is built with /arch:SSE2. On 13.10 look at the helper's callers instead.

**Struct parameters (R860).** A by-value struct parameter, even one holding a single pointer, is never a register
parameter. Two type gates, both the TyGetIndex list {1, 2, 4, 7, 8, 10}: `ReachingOccurGenKill` inserts the entry
enter-load only for parameters of those types (below), and MdmFlexParams marks a parameter fixed (SYM+0x35) when
`MdmCanAlloRegType` 10c56370 rejects its type (traced: type 0x6004 on 14.00, 0x5004 on 13.10 -> 0; the pointer
0x1004 -> 1). The placement of the load is not what decides: with the struct read in the entry block
(`R860_structparam.cpp /DENTRY`) its load is the function's first instruction and it still stays on the stack, on
all four builds. 15.00 does not keep the struct in a register at all (no MdmCanAlloRegType call for it [I]: rejected
by the SYM test before it).

**Entry loads (R865).** `ReachingOccurGenKill` 10b56f20 (Globregs' data flow), when SSR+0xb4 ("may be flexible",
set by MdmAllowFlexParams) is nonzero, calls `CmdInsertEnter` for every register-typed parameter, at the top of the
entry block (call site 14.00 10b56fb0, 15.00 510a55ae, 13.10.3077 1077e8e7, 13.10.3052 10782217). So in a function
that may get a private convention every register parameter's load is in the entry block before the prologue end,
where MdmFlexParams then finds it; in an ordinary function the load goes where its register range starts (the
loop preheader in `R865_enterload.cpp`: `mov ecx, [info]` after three calls). Probe on the call site: extern
`late` 0 hits, static 2. A parameter loaded at the top that cannot become a register parameter (ebp, an x87 load,
a parameter also used as memory, ebx under R850) stays an early `mov reg, [esp+N]`: the static `late` on 15.00
unrolls its loop and loads `info` into ebp as its third instruction. In a listing, an early load of a parameter that
is first used much later means a static function.

## 3. Kill sets **[C]**

**Recording.** `MscCollectUsedRegs` 10ba2030 walks the callee's final instruction list and collects every register
that appears as a **destination** operand, plus the kill-set operands of the calls it contains (so the set is
transitive). `MscRecordInterProcRegInfo` 10ba2290 (dop2_EncodeAndRelated, under `_BottomOpt`) stores it on the
call-graph node, **CGNODE+0x60**. 13.10: the same pair at 107b9f14 / 107b61d6 stores it on the symbol,
**SSR+0xad**, with no `_BottomOpt` condition.

**Use.** `LoAddCallScratchRegs` 10c3f5f0 (lowering of each call; 13.10 10778a6d) builds the call's kill operand
(kind 0xb): every register 1..8 whose `_RegAttrib & 0xb` is 0 (eax, ecx, edx), XMM 0x4c..0x53 and 0x54..0x5b,
**if the callee has no recorded set or the set contains it**, minus the call's own destinations (the return
register). The recorded set is used when the call target is a direct function symbol with SSR+0x37 & 0x4000
(13.10: & 0x2000) whose node is its own. Color then removes the kill set from the avail set of every value live
across the call (regalloc.md 3.3.2). Only writes count: a callee that reads ecx but never writes it leaves ecx to
the caller (p3 `c_ecx`).

Trace (14.00, p4): `-H '@MscCollectUsedRegs@8=g10d123ac>0>0>4$/xeax>0#3'` gives k_div 0xa = {eax, edx}, k_stk 6 =
{eax, ecx}; `-H '@LoAddCallScratchRegs@4=...,s1>0x28>0x18>4$/xa1>0x2c>0>0x18>0#3'` gives the kill operand of the
call in c_div = {edx} (eax is the call's destination), in c_stk = {ecx}, in c_edx2 = {ecx, edx}. `regs` then
shows the candidates: c_eax's `a` keeps edx; c_edx's `a` gets esi because edx is killed and ecx went to `p`.

| caller keeps `a` across (p3, p4) | callee writes | `a` gets |
|---|---|---|
| `k_eax` (`lea eax,[eax+eax*4]`) | eax | edx |
| `k_ecx` (`shl eax, cl`, a in ecx) | eax | ecx (the argument register itself) |
| `k_stk` | eax, ecx | edx |
| `k_tr` (calls k_eax) | eax | edx |
| `k_div` / `k_edx` | eax, edx | esi (ecx taken by `p`) |
| `k_ext` (calls a bodiless `ext`) | all | esi |

Exported and address-taken callees keep their recorded set (p8 `e2`, `e3`, `m`: `a` stays in edx), so a
standard convention and a small kill set go together, as in Spore (FormatGetDepth). **Outside LTCG the same rule
holds inside one translation unit** (p5, 13.10 and 14.00: an extern same-TU callee writing only eax leaves edx to
the caller), which answers il.md's open question about `MscRecordInterProcRegInfo`.

## 4. Cross-module summaries and order **[C]**

The callee-body memory summary applies across objects (p6, callers in a.c, callees in b.c): `rd(&x)` (reads `*p`)
→ `mov eax, 5` after the call; `wr(&x)` → reload; `gw()` (writes only g2) → `g` known and the call becomes a tail
jump. Code generation is bottom-up over the whole call graph, not per object: the `regs` order for p3 is every
`k_*` of b.c, then the `c_*` of a.c that call them, then `k_tr` and `c_tr` (il_pipeline.md 4.2 applied to all
modules).

## 5. Cross-module inlining **[C for the probes, I for the rule]**

Small and loop functions from another object are inlined as within one unit (p6 `small`, `medium` into a.c
callers); two larger loop functions (p10 `big`, `big2`) stay calls under LTCG and in one TU alike. No LTCG-only
limit was seen. The LTCG-specific inliner paths (`LtcgInlClassify`, `PtInl*`, inline.md "not covered") were not
read.

## 6. The stub generator: `tools/ltcgstub.py`

```sh
IMG=../spore-decomp/work/SporeApp.analysis.bin
uv run tools/ltcgstub.py callees $IMG 011efeb0        # each call: what the caller keeps across it, callee facts
#   011efedf call 011ef910  keeps edx   | 011ef910  conv cdecl  ret 0  entry regs -  kill eax,ecx
uv run tools/ltcgstub.py stubs $IMG --protos init.protos --prelude prelude.h --out init_stubs.cpp
uv run tools/ltcgstub.py --c2 13.10 cmp $IMG 011efeb0 init.cpp --with init_stubs.cpp --func Initialize \
    --export '?Initialize@Raster@graphics@rw@@SAPAV123@ABUMemoryResource@23@GGEHI@Z' --check-stubs init.protos -- /MD /Gy /TP
```

`facts` reads from the original: the kill set (every destination register of the reachable code, through direct
calls and tail jumps; an indirect call, an import or a recursion cycle means all volatile registers; jump tables
followed), the entry registers (read before written on some path; `push` of a callee-saved register and `xor r, r`
are not reads), `ret N`, and a convention label (`custom` when eax, ebx, esi or edi are read at entry). `--protos`
lines are `VA  DECLARATION  [regs=eax,ecx] [std|custom]`. `cmp` builds the target with the stubs (`--no-gl`: the
same sources as ordinary objects, for a baseline), compares the function with the original (in-image absolute
operands and rel32 targets leaving the function masked on both sides; bytes, positional instructions, and
tsweep's `regdiff`), lists each call's callee facts on both sides, and with `--check-stubs` checks each stub's
kill set, entry registers and `ret N` against its original.

| stub property | what c2 reads | how the stub gets it |
|---|---|---|
| stays a call | Inline | `__declspec(noinline)` |
| memory summary | ItfSummarizeFuncInterf, callee.md | calleesum's lines; under LTCG every direct callee with a body is summarised, so calleesum runs with the whole image as `--tu` (`--tu LO-HI` narrows it) |
| kill set | MscCollectUsedRegs → CGNODE+0x60 / SSR+0xad | destination registers of the stub's own code: a returned value writes eax; `<< ltcgstub_k[1]` adds ecx (`shl r, cl`), `/ ltcgstub_k[1]` adds edx (`idiv`), folded into the returned value or applied to a volatile local at the top, where the scheduler cannot move another value into those registers first. No global is written (that would change the memory summary) |
| standard convention | SSR+0x20 & 0x2000 → MscAllowCallingConventionChange false | `#pragma comment(linker, "/EXPORT:" __FUNCDNAME__)` in the body (works for members, where `dllexport` on the definition is C2375) |
| custom convention | MdmFlexParams on the stub's own entry block | not exported; the register parameters are stored to a volatile local first, in the order eax, ecx, edx (the scratch rotation), so the stub's entry block loads them into those registers |
| live / dead parameters | MscSetDeadParamMap | in a custom stub every parameter the original reads is used; one the original never reads is left unused (and c2 removes it, as in the original) |
| no constant folding (14.00/15.00) | WPA | `--vary`: an exported second caller with unknown arguments (free functions with scalar parameters) |
| getter result | constant propagation of the return | a callee that returns a global's value returns `ltcgstub_gread`, not the constant 0 |

xmm kill sets are reported, not generated. A stub is compile-only: its `calleesum_*` / `ltcgstub_*` externs are
unresolved, and the link runs with `/FORCE:UNRESOLVED`.

## 7. Validation on Spore's RenderWare 4 core (cl 13.10.3077) **[C]**

Sources copied to `work/scratch/ltcg/spore/` from spore-decomp (read-only): `init.cpp` (Raster::Initialize
0x011efeb0, s011efb60), `pitch.cpp` (Raster::D3D9GetStreamedMipLevelPitch 0x011efe30), `t3540.cpp`
(FUN_011f3540, s011f3130, with a stand-in caller), `real.cpp` (FormatGetDepth's decompiled body from s011eec00).
Original bytes from `spore-decomp/work/SporeApp.analysis.bin`. Flags `/O2 /MD /Gy /TP`.

| target | one object, no LTCG | LTCG, callees only declared | LTCG, real callee body | LTCG, generated stubs |
|---|---|---|---|---|
| Raster::Initialize 0x011efeb0 (167 B) | regdiff 25, 117 bytes | regdiff 25 | **regdiff 2**, 1 instruction | **regdiff 2**, the same instruction |
| D3D9GetStreamedMipLevelPitch 0x011efe30 (116 B), spore source | regdiff 44 | 44 | 28 | 28 |
| the same, `blocks` folded into `width` (found with `regmap` and `tsweep` through c2ltcg) | 28 | 28 | | **regdiff 2**, 116 bytes, 5 differ |
| FUN_011f3540 0x011f3540 (58 B) | regdiff 11, entry `mov eax, [esp+4]` | 10, entry `test eax, 0x800000` as the original | | 10, the same |

- Initialize keeps `edx = 0` across FormatGetDepth only when the callee's kill set is {eax, ecx}. Ablations of the
  stub (`abl_*.cpp`): kill set {eax, edx} → regdiff 18; {eax} → 31. **[C]**
- Remaining difference in Initialize: `test ebx, 0x40` in the original, `test bl, 0x40` in ours (the two earlier
  tests, `& 8` and `& 0x200`, are shrunk to byte tests in both). Not an LTCG effect: 13.10.3052 and 13.10.6030 give
  the same, and 11 source respellings tried with `c2ltcg.py tsweep` did not change it. **[unexplained]**
- Pitch: the last two instructions are in the other order (`shl edx, 4; mov eax, edx` against `mov eax, edx; shl
  eax, 4`); 4 respellings of the return did not change it. **[unexplained, copy/coalescing]**
- FUN_011f3540: the register argument ("reads eax at entry") is reproduced; the rest is the body's shape (the
  original computes `!x` through `sete`), not LTCG. The stand-in caller passes `obj[4]` in eax, as the original's
  call site 0x011f3828.
- FormatGetDepth's real body, linked without an export, becomes a custom-convention function (argument in eax), so
  in the original it is referenced from outside the /GL set or has its address taken **[C for the prediction, I
  for which]**. Initialize itself must be exported for the same reason.
- Provenance: with the real callee body, Initialize gives regdiff 2 on 13.10.3077, 3052 and 6030, 6 on 14.00 and
  10 on 15.00, which supports spore-decomp's "RW4 core = cl 13.10 + LTCG".

## 8. Parity

| | 13.10.3077 / 3052 | 14.00 | 15.00 |
|---|---|---|---|
| c2ltcg listing, `asm`, `regmap` through c2ltcg | works (tests) | works (tests) | works (tests) |
| `tsweep` / `rwsweep` through c2ltcg | run on 3077 (section 7; rwsweep on p11 `W::run`) | not run | not run |
| custom convention, kill set (tests/data/ltcg_kill_*.c) | same code | same code | same code |
| recorded used-register set | SSR+0xad, flag SSR+0x37 & 0x2000 | CGNODE+0x60, SSR+0x37 & 0x4000 | not read (same behaviour) |
| flex map | SSR+0xe1 | SSR+0xb4 / +0xb8 | not read |
| dead parameters | removed | removed | removed |
| constant arguments folded into the callee (WPA) | **no** | yes | yes |

cl 17.00 x64: no custom conventions, an exported callee's kill set unused, dead parameters and WPA as 14.00, the
Win64 kill sets; `ltcgstub.py` works on x64 images (section 12).

## 9. Workflow for a decompiler agent (an LTCG caller)

1. `ltcgstub.py callees EXE VA`: the calls, what the caller keeps across each (`keeps edx`), and each callee's
   convention and kill set. A callee labelled `custom` takes register arguments; the target itself, if `custom`,
   must stay internal in the probe build (no `--export`), and if standard must be exported (`cmp --export`).
2. Write a protos file with the declarations as the slice has them; `ltcgstub.py stubs EXE --protos F --prelude
   H --out stubs.cpp` (H: the slice's type declarations). For a callee that is already decompiled, use its real
   body instead (add the export pragma when the original is standard).
3. `ltcgstub.py --c2 13.10 cmp EXE VA target.cpp --with stubs.cpp --func NAME --export SYM --check-stubs F`:
   `regdiff` against the original; every stub line must say `ok`.
4. Remaining register differences are the target's own source: `c2ltcg.py --c2 13.10 regmap target.cpp --with
   stubs.cpp --export SYM --func NAME --asm-vs orig.s --asm-func NAME`, then `tsweep` / `rwsweep` the same way.
5. For hooking (spore-decomp's hybrid): a replacement may not write a register outside the original's kill set,
   and an LTCG caller of a custom-convention function passes arguments in registers no C declaration names.

## 10. Not verified

- The writer of SSR+0x20 bit 0x400 (address taken) and the meaning of SSR+0x50 & 4 (recursion) were not read.
- x87 / MMX parts of the kill set (LoAddCallScratchRegs adds x87 registers only under a module flag) and the XMM
  flex parameters (SSR+0xb8) were not probed; ltcgstub does not generate xmm writes.
- The second MdmFlexParams loop (parameters whose register is taken get another free one) was read, not probed.
- 15.00's addresses for these functions were not looked up; only behaviour was compared.
- Cross-module inlining limits beyond four probe functions; the LTCG inliner paths.
- Spore: which external reference keeps FormatGetDepth and Initialize standard.
- `rwsweep` / `helpersweep` find the target's definition by `?name@Class@@`, so a member of a namespaced class
  (`rw::graphics::Raster`) is not found (a limit of those tools, LTCG or not); helpersweep through c2ltcg was not run.

## 11. `__usercall` / `__spoils` without LTCG: widberg/msvc8.0_patcher on cl 14.00.50727.42 (RTM) **[C]**

[widberg/msvc8.0_patcher](https://github.com/widberg/msvc8.0_patcher) patches cl/c1/c1xx/c2 of VS2005 **RTM
(14.00.50727.42)** so that IDA-style `__usercall`/`__userpurge` declarations state a function's register
parameters and `__spoils` its kill set, i.e. the facts 2 and 3 of section 0 that LTCG derives from the callee's
body. The front ends encode such a function as `__fastcall` plus a REGS_DATA blob (register list, flags, spoils
mask in c2 register numbers: bit 1 eax .. bit 8 edi) whose pointer travels through the IL as one integer
(c1's `lowrite`, c2's `loread`, same process). This section says where c2 implements the three facts for real
flex params and how the patch reaches the same places; the patch changes are on a local branch
`usercall-flex-spoils` of `work/scratch/widberg/msvc8.0_patcher`.

**RTM symbols.** RTM's c2.dll has a public PDB: `c2.pdb/28855879633F4DE1A76943DE89CE3D1F1` (961,536 bytes, in
`work/pdb/14.00.50727.42/`, git-ignored); `tools/pdbindex.py work/scratch/widberg/rtm/orig/c2.dll --pdb ... --out
work/index/14.00.50727.42/c2.dll.csv` names every function, so nothing had to be matched. RTM was **not** added
as a tracer build: the ground truth needs only untraced /GL compiles, and `c2ltcg.py asm` runs any toolchain
directory through `VS8_ROOT` (`work/toolchain/rtm` = widberg/msvc8.0 `main` bin/ + our VS2005 headers and libs).
Differences from SP1 that matter for patching: the pseudo-opcodes are SP1's minus 9 (OPREG 0x270 / 0x279,
OPENTERLOAD 0x28c / 0x295, OPASM 0x2c5 / 0x2ce, OPSIDEEFFECT 0x2d0 / 0x2d9; RTM's name table is 0x10ce3fd8);
RTM's sparse bit vectors have 32-bit chunks (node {base, bits, next}) where SP1's have 64 ({base, lo, hi, next});
the structure offsets used below are the same.

| what | RTM 14.00.50727.42 | SP1 14.00.50727.762 |
|---|---|---|
| `readsym`: fastcall SSR read, extra word (`loread`) | readsym+0x66c 10bb829c | readsym+0x696 10bbb536 |
| `MdmAlloRegParams`: fastcall register table picked (callee params and call args) | +0x191 10c513b1 (table 10cdb930) | +0x1a2 10c56552 (10ce2b60) |
| `MdmGenEpilog`: `ret N` byte count from SSR+0x44 | +0x70c 10c4e81c | +0x704 10c53974 |
| `LoAddCallScratchRegs` 10c3a7a0 / 10c3f5f0: recorded set (local_14) taken, GPR loop starts | +0x155 10c3a8f5 (local_14 [esp+0x10], callee SSR [esp+0x18]) | +0x161 10c3f751 (local_14 in ebx, [esp+0x14]) |
| the same, per-register test the published patch hooked | +0x1a5 10c3a945 | +0x186 10c3f776 |
| `MdmFlexParams` entry (FUNC* at [esp+4]) | 10c54090 | 10c59460 |
| `MdmAllocateFlexParam`: flex register's `_RegUsed` cleared | +0x1c5 10c54e05 | +0x1c5 10c5a1d5 |
| `SaveCallees` (pushes `(RegAttrib & 3) == 1 && _RegUsed[r]`) | 10c504d0 | 10c55660 |
| `_RegAttrib`, `_RegUsed` (dword arrays), `_fEBPisParam` | 10ce5598, 10d38a00, 10d077d8 | 10cec9c0, 10d40c40, 10d0f8f0 |

**Item 1, register parameters treated as written.** Callers were already right (tests below: a caller keeps its
values in ebx/esi/edi across a call that receives them, as under LTCG). The callee was wrong: a `__usercall`
function saves every callee-saved register it receives a parameter in. The parameter's entry definition (an
OPSIDEEFFECT with the register as destination) and the copy `mov r, r` that coalescing leaves make register
allocation mark `_RegUsed[r]`, and SaveCallees pushes it. For a real flex param the same mark comes from the
entry load, and `MdmAllocateFlexParam` clears `_RegUsed[r]` for a callee-saved register after MdmFlexParams has
checked that nothing else in the function writes it (a destination seen twice puts it into its "multi-def" set).
MdmFlexParams runs in `dop2_CodegenUpdate` after register allocation and before StkSetStackAlignment /
MdmSaveAndRestoreCallees / MdmInsertEntryExit, only under `_Globopt_flag` (so not at /Od), and returns at once
unless SSR+0xb4 is set (LTCG only). The fix hooks its entry: for a usercall function, each declared callee-saved
register that no instruction writes except the first OPSIDEEFFECT and self-copies gets `_RegUsed[r] = 0`. Inline
asm writes are not tuple destinations (a callee with `__asm mov esi, 1` lost its `push esi` until OPASM tuples
were made to count as writing everything).

**Item 2, `__spoils`.** LoAddCallScratchRegs takes the callee's recorded used set (CGNODE+0x60) only for a callee
compiled earlier in the same module; otherwise local_14 = 0 and every volatile GPR, XMM and (with the default
x87 mapping) GF register is killed. The published patch skipped GPRs in the first loop only, so x87/XMM values
were still killed. The fix stores, per usercall function, a one-node bit vector of its spoils mask and hands it
to LoAddCallScratchRegs as local_14 (both the [esp+0x10] slot the XMM and x87 loops read and the register the GPR
loop uses). SP1 trace of the LTCG probe (`c2ltcg.py raw ... -H '@MscCollectUsedRegs@8=g10d123ac>0>0>4$/xeax>0#3'`):
k_eaxecx's recorded set is `[0 6 0]` = {eax, ecx}, no FP register, which is exactly the synthetic set.

**Item 3, out of band.** The published patch stored the REGS_DATA pointer at SSR+0x10, which is `SSR.sym`, the
link to the current function's SYM (il_sym.md section 1): `SymMakeUserVar` creates a SYM only when that field is 0
and SymReset/SymTerm write it. The fix keeps a table keyed by the SSR pointer (open addressing, 16384 entries,
in the patch section), filled at the readsym hook for every fastcall SSR (so a stale entry at a reused address is
overwritten) and read with a fastcall-cc check; the call side takes the callee SSR only for a direct call (target
leaf kind 4). An indirect call through a `__usercall` pointer type used to ICE inside the patch (it read the
target leaf's SYM as an SSR); it now compiles with the plain fastcall registers (the convention is not carried by
the type: open). No miscompile caused by the SSR+0x10 overlap was reproduced (same-TU callee bodies, address
taken, recursion, inline asm `call`).

**Tests** (`tests/data/usercall/`, `uv run tools/usercall_check.py rtm-p0 --nospoils`, `... rtm-before
rtm-after`; toolchains from `tools/wpatch.py`). Ground truth: the same callers with plain prototypes and the
callee bodies, /GL + link /LTCG on RTM. Patched: the callers with `__usercall`/`__spoils` declarations, and the
callee bodies with them, without /GL. Instructions compared with call targets and addresses masked.

| function | what it checks | published msvc8.0p (no `__spoils`) | master 71bd7c2 | branch |
|---|---|---|---|---|
| c_ebx, c_ediesi, c_ebxesiedi | caller keeps args in ebx/esi/edi across the call | same | same | same |
| c_eaxecx | caller keeps `a` in edx across a callee killing {eax, ecx} | different | same | same |
| c_eax | caller keeps `b` in ecx across a callee killing {eax} | different | same | same |
| c_ecx | caller keeps eax, edx across a void callee killing {ecx} | different | same | same |
| c_x87 | caller keeps a double on the x87 stack across a callee killing {eax, ecx} | different | **different** (fstp/fld around the call) | same |
| k_ebx, k_ediesi, k_ebxesiedi | callee receiving in ebx / edi, esi / ebx, esi, edi does not save them | different | **different** (push/pop) | same |

`tests/data/usercall/edge_uc.c` (no ground truth) checks the saves that must stay: esi reused after the call
(kept), `__asm mov esi, 1` (kept), a recursive callee that decrements its ebx parameter (ebx kept, esi dropped),
an ebp parameter (no `push ebp`). The 40 compiles of `tests/data/*.c*` at /O2 and /Od give the same listings with
the branch's compiler as with the original RTM one.

**Not reproduced / open.** No LTCG probe gave a flex parameter in ebp (with five live values the parameter stays
on the stack), so the README's ebp item has no ground truth here. A call to a `__usercall`/`__userpurge`
**member** function ICEs in MdmAlloRegParams+0x380 (10c515a0, the sub-register search) with /Zi or /Z7, in the
published binaries, master and the branch alike; a free function or the member's definition does not. Not
analysed. `__spoils` of a callee-saved register has no effect (the kill operand holds volatile registers only).
**Stack arguments of `__usercall` are not popped by anyone**: the epilog hook makes a `__usercall` callee return
with `ret` (IDA's meaning: the caller cleans; the README's examples say the opposite), but the caller is still
generated as for `__fastcall` and does not pop either (`int __usercall __ebx f(int a, int b)` called with b on the
stack: `push; call f` and no `add esp, 4`; the same in the published binaries, master and the branch).
`__userpurge` (`ret N`) is consistent.

## 12. cl 17.00 x64 (VS2012, `--c2 17.00`) and `ltcgstub.py` on x64 images **[C]**

Probes (2026-11-22): tests/data/ltcg17_a.cpp + ltcg17_b.cpp (the regression test `ltcgstub17_tests`),
tests/data/ltcg_kill_a.c + ltcg_kill_b.c, and two in the session scratch (`lp/`: dead / constant / stack / double
parameters and kill sets of div, shl, loops, SSE; `ks/`: stub bodies), each built with
`uv run tools/c2ltcg.py --c2 17.00 asm a --with b --out DIR` (link /LTCG works on 17.00: section 1, port-1700.md).

| fact (section 0) | 13.10 / 14.00 / 15.00 | 17.00 x64 | evidence |
|---|---|---|---|
| memory summary | yes | yes (calleesum's Win64 summaries) | — |
| kill set of a callee | the volatile registers its code writes (eax ecx edx, xmm0-7) | the same rule on **rax rcx rdx r8 r9 r10 r11, xmm0-5**: `cdiv` keeps a, b, c in r11, r10, r9 across `fdiv` (writes rax rdx r8), `cshl` keeps r8..r11 across `fshl` (rax rcx), `cd` keeps x in **xmm2** across `fd` (xmm0 xmm1); a callee writing all of them (`fx`) makes the caller use rbx/rsi/rdi | lp, ltcg17 |
| exported callee | keeps its recorded set (p8 `e2`) | **all volatile killed**: `c_std` keeps a, b, p in rbx, rsi, rdi across `k_std` (writes only rax), `c_eax` keeps them in r8, rdx, r9 across the identical unexported `k_eax` | ltcg_kill |
| custom convention | MdmFlexParams (register arguments in the entry block's registers) | **none**: arguments stay in rcx rdx r8 r9 / xmm0-3 in declaration order (`f13(a, b)` reading b first still takes a in rcx), the 5th and 6th stay at [rsp+0x28] / [rsp+0x30] (`f2`); `k_eax` takes a in rcx. 17.00's c2.dll has no MdmFlexParams / MscAllowCallingConventionChange (PDB names), while MscSetDeadParamMap, WpaGenConstParamInfoUse, MscCollectUsedRegs, MscRecordInterProcRegInfo, LoAddCallScratchRegs and LtcgMarkExtRefSyms exist | lp, `work/index/17.00.61030-x64` |
| dead parameters | removed at callers | removed: `c12(x, y)` is `jmp f12` with y in edx and no `x * 3` (the register of the dead first parameter is simply not loaded) | lp |
| constant arguments (WPA) | 14.00 / 15.00 | yes: `kc(x, 5)` from every caller becomes `kc` computing `a * 5`, the callers pass only ecx; `kv` (5 and 7) keeps edx | lp |

**`ltcgstub.py` on x64 images** (the build table's `arch` no longer makes it refuse; the image's PE32+ header picks
the x64 path): `facts` / `callees` decode 64-bit, take function extents from .pdata (a `jmp` past the next .pdata
start is a tail jump; leaf functions have none), follow `jmp reg` jump tables (`mov r32, [base + idx*4 + rva]`,
RVAs), and report the Win64 kill set and entry registers (`conv win64`; a direct call or tail jump counts as reading
the argument registers its target reads, and writes only the target's kill set, so `cxm` reads y in xmm2 at entry;
`or r, -1` is not a read). `stub` / `stubs` keep every parameter the original reads (calleesum's `quick64`: dead
parameters stay unused, so callers drop them as for the original), do not export (an exported stub would make its
callers assume every volatile register killed; `--std` / `std` does it on purpose), and make the kill set from
values live at the same time: n ints read from a volatile array and stored back take the first n free registers of
rax rcx rdx r8 r9 r10 r11 (measured with `ks/`: 1..6 values → rax; rax,rcx; ... rax..r10; with x, y held in rcx,
rdx: rax, r8), n doubles xmm0, xmm1 ... A parameter whose register the original overwrites is stored first (its
register is then free), the others last (their registers stay taken). `cmp` masks rip-relative displacements and
RVA jump-table runs. --regs / custom conventions do not apply on x64.

Validation (ltcg17, the regression test): the callees' facts are as listed above; stubs generated from the image
for the 7 callees, with the callers rebuilt against them: `cdiv`, `cx`, `cxm`, `ck1` (and in `lp/` also `cshl`,
`ck2`, `c2`, `c13`, `c12`) **byte-exact** (relocations masked); `cmp --check-stubs`: 5 of 7 stubs have the
original's kill set and entry registers. The two that differ are the scheme's limits: `f12` (original rax, rdx;
the stub rax, rcx, rdx: registers are taken in order, so rdx cannot be written without rcx when no parameter holds
rcx) and `fxmm` (calleesum's pointer reads add rcx, r10). In `lp/` `fd` (xmm0, xmm1) gets xmm0 only or xmm0..2: the
double result's `xorps xmm0, xmm0` is scheduled before or after the kill block depending on its size, so its caller
`cd` (keeps x in xmm2) is the one caller that differs (regdiff 4). Not done on x64: stubs for members with hidden
return buffers, stack-parameter reads beyond calleesum's count, xmm6-15 (callee-saved, never in a kill set).
