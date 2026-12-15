# Source shapes and the code they give: VS2005 cl 14.00 `/O2 /Gr`, `/GL` + `/LTCG`

Lessons from decompiling c2.dll (cl 14.00.50727.762) until its functions match byte for byte, or until the judge
proves them equivalent (tools/judge.py, docs/c2/judge.md). They apply to any binary built with this compiler at these
flags; addresses are c2.dll's. Found 2026-12-14 and later.


Each entry: a source shape, the code cl gives for it, then the c2.dll function where it was found.

- **A switch whose lowest case is 1 (no `case 0`)** with a byte index table: the index load reads at `table - 1`
  (`movzx edx, byte ptr [ecx + table-1]`) and a dead `sub ecx, 1` follows it. Writing `case 0` with the case-1
  bodies moves the table base and drops the `sub`. CmdSetNextPos 0x10c23520.
- **A case that falls through** into the next (`case 5: A = p; /* no break */ case 0xc: B = p; break;`) gives one
  jump-table target that stores A and runs on into B's store; a `break` there gives a separate `ret`. Same function.
  Fixing both also made its neighbours CmdGetStartPos and CmdGetNextPos match (their tables and alignment moved).
- **Store order is the scheduler's, not the source's**, for stores that cannot alias (a global's counter against a
  fresh `getmem` block's fields): the original runs `NumBlocks++` before the block's field stores. Not a source
  lever; tools/judge.py now accepts either order. CreateBlockBvs 0x10b0d990.
- **Unsigned `op <= 0` / `op > 0` against `op == 0` / `op != 0`**: the same test, a different branch: `test eax, eax;
  jbe` against `je`. A range check written `op > 0 && op < 0x273` becomes one compare (`lea edi, [eax-1]; cmp edi,
  0x271; ja`). CmdCanChangeSymToReg 0x10c264a0 matched only with `(op = OP(t)) <= 0 ? 0 : (op < 0x273 && ...)` (DeepSeek).
- **A 16-bit field decrement**: `field--` gives `or edx, -1; add word ptr [...], dx`; `field += 0xffff` gives
  `mov edx, 0xffff; add word ptr [...], dx`. DagRemoveDep 0x10b1c790 (DeepSeek; the function is still open).
- **Do not swap call arguments to line up registers.** With a custom /LTCG convention the callee's parameter-to-
  register map is the original's; read it off the callee (fppFPXchToTop 0x10c2ca20 takes `t` in ecx, `n` in eax) and
  keep the source's argument order. A swapped pair can look "equivalent" when the callee's own build differs.
  CheckFPStack 0x10c2cc20.
- **Operand order of an `==`** picks the registers: `T_REG(T_DST(t)) == T_REG(r)` against `T_REG(r) == T_REG(T_DST(t))`
  swaps which of ecx/edx holds which value, and so which one is still live at the next call. LoFinalLEAtoMOV
  0x10c2a6e0 (DeepSeek; still open).
- **A call's result kept in a local, the comparand loaded after the call**: `x = f(); if (x == T_SRC(t))` gives
  `mov ecx, eax; mov eax, [esi+0x28]; cmp ecx, eax`; writing the field first caches it before the call.
  LoMovSrc1ToEnd 0x10c3ffe0 (DeepSeek).
- **A field hoisted into a local before a loop** is loaded once into a callee-saved register (esi) and kept live
  across the loop's calls; an /LTCG callee then receives it there (custom args eax/esi). LoFindTmpRegUse 0x10c41a90
  (DeepSeek).
- **Re-reading a field in each condition, not caching it in a local `u8`**, stops cl from threading a later
  `kind == TK_SYM` test past an earlier block, giving the original's shared `cmp dl, 2` / `test dl, al`.
  LoptRegionConstRequiresReg 0x10b3b0e0 MATCH (DeepSeek).
- **A variadic callee under /LTCG** can get a custom "first argument in ecx, the rest pushed, caller cleans"
  convention (`warning`: `mov ecx, [esi+4]; push; push; call; add esp, 8`). Source can't request it: `__fastcall`
  with `...` compiles as cdecl, a non-variadic `__fastcall` pointer uses ecx/edx, and a convention cast on a known
  function keeps the cast's placement. Store order follows source order. InlEmitAllWarnings 0x10b686a0 (DeepSeek; EQUIVALENT since the warning() fix).
- **`warning` takes a level first**: `void __cdecl warning(unsigned level, int code, ...)` (error.c, 0x10b01ab0).
  Under /LTCG its level arrives in **ecx** and the code and the rest are pushed, caller cleans (`lea ecx, [edx-1];
  push 0x2e2; call; add esp, 4` is `warning(3, 0x2e2)`; cl rematerialises the constant 3 from a register holding 4).
  c2.h declared it `warning(int code, ...)`, so 66 call sites omit the level: no single-function edit can match them.
  FPMNeedToStoreToRound 0x10b32c90, InlEmitAllWarnings 0x10b686a0. tools/judge.py pairs a probe's cdecl call with it.
- **Small register-only shapes**: a `do { t = t->next; if (!t) return 0; } while (...)` loop puts the back edge
  on the load; the same test before and inside a `while` puts it on the test (GdfFindNextLabelOrRealInstr
  0x10b38270). `t = l->pad->first; t = t->u.h.next;` reuses one register where the chained form uses two
  (GdfQueryCodeMotionInNestedLoops 0x10b39690). `unsigned char r = x & 1; return r;` gives `and al, 1`, a direct
  `return x & 1;` gives `and eax, 1`; `return f() & 1;` adds an `and` the original lacks (FPMNeedToStoreToRound,
  ItfPartialInterfSymLeaf 0x10b71ee0). All DeepSeek notes.
- **Condition shape decides branches and loop rotation** (DeepSeek notes, functions still open):
  - one `&&` chain `(k != A || op != B) && k != C` merges two failure tests into one shared `je`; separate
    `if (...) return 0;` statements give two `je`s (LurWorthMoving 0x10b8ed80);
  - `if (!InlinedBool(...))` can lower a sign test as `jge`; the positive form gives `jns` (FLDCost 0x10c386b0);
  - a combined `while (!A && B && !C) q = q->next;` is rotated (the load moves into the header); a `for (;;)` with
    separate `if (...) break;` lines keeps the test at the top and the step at the bottom (MoveEndPoints 0x10c38d40);
  - `for (p = e, n = 0; p; ...)` tests the copy in eax and keeps a later redundant test of `e`
    (LurPreProcessDoWhile 0x10b8f290);
  - an explicit `!= 0` on a mask test, or `(void*)` casts, can make cl hoist a compared constant into a register
    across a call (`mov bl, 5` instead of `cmp byte ptr [ecx+4], 5`) (RewriteFormals 0x10b6f320).
- **What stays in a register across a call depends on the callee's /LTCG convention**: a value passed to a later
  call in the register that an earlier internal callee preserves stays there (WvmInit 0x10c74f10 keeps `m->name` in
  edx); a local copy live across a call goes to a callee-saved register and adds `push`/`pop` at entry and exit.
  A single-argument internal callee's convention decides `mov eax, 8` against `mov ecx, 8` at the call, and a
  callee taking its argument in edi makes the caller colour its live-across local to edi (MdFuncEnd 0x10c4ff30).
  Store order around calls follows the source (LoptAddDeleteList 0x10b3d530). Under a per-module probe the callees
  of other modules have no custom convention, so these shapes only appear in the whole-c2 link.
- **Never make a function `static` if another file calls it** (check with `python3 tools/static_xref.py NAME`):
  the module probe still builds and may even score better, but the whole-c2 link loses the symbol. On 2026-12-15 this
  had slipped into LgBuildLoopGraphMinimal, LgInvertBreak (called from inline.c, fg.c, ...) and was proposed for
  OptNodeComplexity, SseExprFloatToXmm and allotemp. /LTCG already gives a non-static internal function its custom
  convention in the whole link; only the module probe needs `static` to show it.
- **`static` turns on the custom /LTCG convention for a probe**: an internal function is only given register
  parameters (first in eax, second in ecx, ...) and no `ret N` when cl sees every caller, so in a per-module probe it
  must be `static` (InsertRestrictUserVarEntryDefs 0x10b84590 EQUIVALENT; OptPopOpr 0x10bb1380 takes parent/old/nw in
  esi/edx/ebx; WvmMdPrintCallsig 0x10c80f50; MoveBlkends 0x10b70240). A `u8` parameter stays on the stack where a
  `u16` one goes in eax (CCPChangeCC 0x10c5c980). Callees in other modules keep their whole-c2 conventions, which the
  probe cannot see: TupMakeIntConst takes its first argument in edi (DisamFinalValue 0x10b93140), TupMakeInstr its
  third in edi and the first two on the stack in source order (WvmMakeInstr 0x10c7eb80).
- **Byte complements**: `(u8)~(u8)f->flags` gives `movzx eax, byte [..]; not al`; `b = f->flags; b = ~b;` with a `u8`
  `b` gives `mov al, [..]; not al; movzx eax, al` (MdmMustUseEbpForLocalReg 0x10c51fe0).
- **Signed modulo by a constant**: `h %= 0x1ff` gives `mov eax, 0x7fbfdfef; imul; sub edx, n; ...; add`, while
  `h - (h / 0x1ff) * 0x1ff` gives `mov eax, 0x80402011; imul; add edx, n; ...; sub` (MsLookup 0x10ba9a60).
- **64-bit compares**: signed `__int64 >= K` gives `cmp hi, 0; jl; jg; cmp lo, K; jb`; unsigned drops the `jl`
  (PtInlFindInlineeTail 0x10bc3a10).
- **Returns and exits**: `if (x == 0) return 1; ... return 0;` inside a switch shares one `jne default; mov eax, 1;
  ret` block, `return x == 0;` gives `sete` (MdmOpcodeFaultsIfNot16ByteAligned 0x10c53c20 EQUIVALENT); `if (i) {...}
  return i;` shares the `mov eax, esi` exit, `if (i) {... return i;} return 0;` adds an `xor eax, eax` one
  (ItfCSEGetSymVal 0x10b84ec0 EQUIVALENT).
- **Loops**: a `goto` loop tested at the top keeps the unconditional back edge; `while`/`for (;;)` with `break` are
  rotated to a bottom test (LoptUndoOplea 0x10b48a10). `for (; *pp && *pp != x; ...)` loads `*pp` once, a `while (*pp)
  { if (*pp == x) break; ...}` loads it twice (SchRemoveDag 0x10c726b0 MATCH). A loop-invariant load kept in a local
  takes the register a hoisted constant would otherwise get, so the compare keeps its immediate
  (GoptSimpleConstantFoldFunc 0x10b530a0); re-reading a field instead of a saved local changes which value gets the
  callee-saved register (MoveBlkends).
- **`field += 0xffff`** on a signed `short` still gives `or ebp, -1; add word ptr [..], bp`; only an unsigned 16-bit
  lvalue keeps `mov ebp, 0xffff` (SchRemoveDag).
- **More shapes from the DeepSeek pass (2026-12-15)**:
  - `if (d != 0 && op == X) return l;` falls through on null (`test ecx, ecx; je next`); `if (d == 0 || op == X)
    return l;` sends null to the return block. These differ in meaning: pick the one the original does
    (SsaDeriveLvalDef 0x10be3d50 EQUIVALENT).
  - `a[k - 1]++` folds the -1 into the displacement: `add dword ptr [eax*4 + _a - 4], ebx` (Sizeext 0x10c65000).
  - `x = f; x++;` keeps a second load and a shared `add esi, 1`; `x = f + 1` folds to `lea` (OptNodeComplexity).
  - a loop that counts a parameter down (`for (; idx; idx--)`) makes /LTCG pass it in edx and copy it; a separate
    counter (`int i = idx; while (i--)`) leaves the parameter in ebx (SsaOptRenamePhiArg 0x10be6120).
  - `n = a - b; n = 3 - n;` keeps the sub/sub order that one expression `3 - (a - b)` reassociates away
    (StkAllocateSecurityCookie 0x10be8880); `v = n; v -= d * 8;` gives `lea [eax*8]`, `n - d * 8` three `add eax,
    eax` (SzoSetHiZero 0x10be16e0); a ternary stored straight to a `u8` field is done in 8 bits, through an `int`
    local in 32 (`setle al; sub eax, 1; and`).
  - an `int` boolean temporary is materialised (`setg dl; mov eax, edx; test`), a `char` one folds into `jg`
    (SchmdGetP6FuncUnit 0x10c5f710); `if (a) return 0; if (b) return 0; return 1;` keeps no call result live
    (OptAreEqualTrees 0x10bb7240); a single result variable shares the failure block, early returns split it
    (PpSsaLeafIsImm8 0x10ccf250); separate `if (k == TK_REG) {...goto}` and `if (k != TK_SYM)` keep a test cl would
    otherwise fold (LurDeriveTestFromSsa 0x10b97b10).
  - /LTCG argument registers seen at call sites: TupMakeBranch takes target in eax and pushes cc, then opcode
    (WvmMakeBranch 0x10c7ebc0); TupMakeCall(0, target, flags, ty, opcode, ...) gives `xor eax, eax` and that stack
    order (WvmMakeCall 0x10c7ebf0); RestoreCalleesManaged takes where/f/skip in eax/edx/ebx (0x10c55600).
- **Tricks agents found that do not count as decompilation** (they force bytes, the source no longer reads like
  the original's): casting a `__fastcall` callee to `__stdcall` or to a made-up function-pointer type at the call
  (MdmMakePopReg 0x10c55530, PpSsaLeafIsImm8), an unused `volatile int` local to force a frame slot and stop a tail
  `jmp` (WvmGetTypeSigSymSrc 0x10c7f000), passing an unused value as an extra argument (WvmMdPrintInitSymName
  0x10c814c0), swapping arguments against the prototype (TupFixIval in PpSsaLeafIsImm8, as fppFPXchToTop earlier),
  and `static` on a function other files call. The fixer's gate rejects the last; reject the others by hand.
- Open: **an unused 4-byte frame slot** (`push ecx` at entry, `pop ecx` at exit, never stored to) with callee-saved
  pushes before the first branch: no source shape or c2force `spill` line found reproduces it. CheckFPStack,
  InsertNewGlobregs 0x10b133e0, CreateBlockBvs.
- Open: SsaEditEdge 0x10be71f0 keeps `w & 3` in ecx, compares it with 1, then stores `ecx & ~3` (not folded to 0). A
  local `k = SSA_WORD(l) & 3` reused for the store folds to a constant store; the source shape is not yet known.
- **Check argument order against the callee's register pairing, not the byte diff.** Under `/LTCG` a call passes
  its arguments in the callee's custom registers, so swapped arguments can cost few bytes, or even save some.
  The judge pairs each register with the parameter that the callee's own proof gave it (work/c2judge/argmap.json).
  "argument order unproven" means the callee has no proof yet, so a swap would go unnoticed. Example:
  `SbvCopy(SBV* src, SBV* dst)` gets src in eax and dst in ecx. Three globlopt landing-pad calls had them swapped;
  the fix took LoptOptimizeLandingPadPhase1 0x10b48cc0 from 65 to 107 aligned bytes and made it provably right.
