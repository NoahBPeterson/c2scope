# Code generation in the VS2005 toolchain binaries

How cl 14.00.50727 turns source into the shapes in `Bin/`, and which build settings each binary used. Same
format as `../mountandblade-decomp/docs/codegen.md` (cl 13.10) and `../spore-decomp/docs/codegen.md` (cl 15): mechanism, then
source choice, then native shape, then where it was shown. Read those two as well. cl 14 sits between them, and most of
their backend sections (loops, register allocation, stack layout, block layout, ABI) describe the same `c2` family.
Where a lever from them is confirmed on these binaries, it is copied here with the address.

## 1. The binaries and their build

### 1.1 What is known per binary (2026-11-10)

| Binary | Evidence | Settings |
|---|---|---|
| all | Rich: toolset build 50727, PE date 2006-12-02, imports MSVCR80/MSVCP80 | dynamic CRT (`/MD`); CRT not decompiled |
| `cl.exe` | Rich has only C (id 109) / C++ (id 110) objects, **no LTCG ids**; PDB section contributions are 1-byte-aligned COMDATs, packed | **`/O1 /MD /Gy /TP /Zc:wchar_t-`**, `/GS` on (the default). Shown by the 7 util.obj functions in `src/cl/util.cpp`: `xfree` 0x4082dc needs `/O1` (or `/O2 /Os`; `/O2`, `/Ox`, `/Os` alone fail); decorated names use `G` for `wchar_t` (`?concat@@YAPAGPAGIPBG@Z`), so `wchar_t` is a typedef (`/Zc:wchar_t-`); `IsRunningUnderIDE` 0x407f08 has the cookie and an ebp frame from `/GS` plus a 64-wchar buffer |
| `c2.dll` | Rich mostly id 113 (LTCG C, 163 objs); names are `@name@N` | **C, `/O2 /Gr` (`__fastcall` default), `/GL` + `/LTCG`**. Leaves match from a plain object compile (`log2` 0x10b98820, `TupInsertAfter/Before`, `TupReverseList`, `MscRevList`); `TupFindBlock` 0x10bf5310 takes its argument in **eax** (an LTCG custom convention) and matches only through `tools/ltcg.py` with `--internal`; all six match there |
| `c1.dll`, `c1xxast.dll`, `c1ast.dll` | Rich mostly id 114 (LTCG C++) | untested |
| `link.exe` | Rich mostly id 114 (LTCG C++); `YG` names (`__stdcall` default), `G` for `wchar_t` | **`/O2 /MD /Gy /Gz /TP /Zc:wchar_t-` + `/GL`**, `/GS` on. Shown by 21 MATCHes in output/memory/hash.obj (docs/link/decomp.md) |
| `c1xx.dll` | Rich mostly id 118 (POGO-optimised C++?) | PGO, untested |
| `vcprojectengine.dll` | PDB path `...\bbt\opt\...` | BBT post-link layout, untested |

The Rich id-to-tool mapping (109 C, 110 C++, 113/114 LTCG C/C++, 118 POGO) is from memory and not yet confirmed.
Confirm it by building an object of each kind with this toolchain and reading its `@comp.id`.

### 1.2 What the PDBs give and hide

Public PDBs (19 of 24 binaries): every external function's **decorated name** (so the full C++ signature),
the **module list with original object paths** (`F:\SP\vctools\compiler\utc\...\optimize.obj`: a translation-unit
map) and **section contributions** (each COMDAT's start, size and module). No types, no private symbols, no line
numbers, no per-module compile flags. File-local (`static`) functions have a contribution but no name.

### 1.3 Checking LTCG code: `tools/ltcg.py`

Under `/LTCG` the code generator runs at link time over the whole program. A function that nothing outside
the program can reach may get a **custom register convention**: arguments in eax/edx/ecx, registers kept live across
it by its callers. Its callers may also inline across objects. An object compile can't reproduce either, so
`ltcg.py` compiles the sources `/GL`, links a probe DLL `/LTCG`, and compares functions in the DLL by map name.
Every defined function is exported (a standard-convention root) except those passed with `--internal`, which need
callers in the sources (real or stand-in) and then get the convention the code generator picks. Calls out of a
function are compared by target name. Shown 2026-11-10 on `TupFindBlock` (the probe caller needed `__declspec(noinline)`
to keep it out of line; the original's four callers are 1-2 KB functions, likely over the inliner's budget).

For whole modules (2026-12-13): `ltcg.py --all-internal` needs no hand list. It reads each function's entry
convention from the original (`ltcgstub.Code.facts`): plain `__fastcall` ones are exported, custom ones stay
internal and get a generated exported forwarder (`c2root_<module>_<k>`, `#pragma inline_depth(0)`) so they stay
out of line; functions whose address the original takes outside the build get their address taken. Hand-written
stand-ins (`probe_*`/`stub_*` functions, `src/c2/probe_<module>.c`) are linked as roots and never scored; a function
one of them calls gets no generated forwarder. On tuple.c + probe_tuple.c this gives the same 65 MATCH as the hand
`--internal` list. A one-root `/Od` stand-in with dummy locals scored lower (63), and a plain `inline_depth(0)`
caller still had 39 functions inlined into it. Functions written but missing from the probe are listed as `absent`.
`--disasm SYM` prints both versions side by side. `tools/c2score.py` links every `src/c2/*.c` module (plus its
probe files) in ONE `/LTCG` link, because c2 inlines and re-registers other modules' helpers. It prints per-module
written / bound / MATCH / bytes and writes `work/decomp/progress/c2_summary.json`. Two modules that declare the same
function with different argument types make c2 crash at link time (C1001: globlopt's `TupFixIval(i64, TY)` against
tuple.c's `TupFixIval(TY, __int64)`). ltcg.py reports these as SIGNATURE CLASH and links around them.
`tools/c2sigs.py <obj>` prints prototypes from the cl 15.00 PDB's C++ names to settle such cases. All wine cl/link
runs from these tools share 2 slots (`work/locks/`, `C2_WINE_SLOTS`).

Linker layout differs: our `/LTCG` link pads functions to 16 bytes with `int3`, while the original's contributions are
`IMAGE_SCN_ALIGN_1BYTES` and packed. This matters for a final relink, not for per-function checks.

Signs of an LTCG custom convention in the original: a parameter tested in `eax`/`edx`/`edi`/`esi` at entry with no
load (`TupFindBlock`: `cmp byte [eax+8]`), or a call that passes `ecx`/`edx` through untouched because the caller
knows the callee's registers (`WpaSbvTestBit` 0x10c044a0 calls `SbvTestBit` with ecx/edx as received).

### 1.4 Smell tests

- `cmp dword ptr [esp+4], 0` on a parameter, where `/O2` gives `mov eax,[esp+4]; test eax,eax` (and stores it back
  before a tail `jmp`): size optimisation (`/O1` or `/Os`). Shown on cl.exe `xfree` 0x4082dc.

### 1.5 Names and types of globals

The publics name **data** too, with the type in the decoration: `?Context@@3PAUcontext_s@@A` is `context_s* Context`,
`?Verbose@@3HA` is `int Verbose`, `?Il_suffix@@3QBUilsuffix_s@@B` is `const ilsuffix_s Il_suffix[]`, and
`??_R0?AVProcessChannel@@@8` is an RTTI type descriptor (cl.exe is built with `/GR`). A global with **no** public
(cl.exe's digit table at 0x417bc8) is a file-local `static`. `/opt/homebrew/opt/llvm/bin/llvm-pdbutil dump -publics`
lists them (section 2 is `.rdata`, section 3 `.data`).

## 2. Levers confirmed on cl.exe (`/O1`)

Each was found by `tools/sweep.py` (every combination of a template's alternatives, ranked by aligned diff) after
hand edits stalled. Several needed two changes at once, each neutral alone.

- **Compare by subtraction.** `int c = *s; if (c - L'"' == 0) ...; bs = c - L'\\' ? 0 : bs + 1;` gives the
  original's `lea ecx,[eax-0x22]; test ecx,ecx` and `add eax,-0x5c; inc edi; neg; sbb; not; and`. Writing `c == K` gives
  `cmp ax,K` and a different register flow. (`strqlen` 0x408010.)
- **Operand order of an unsigned compare, plus statement order.** `if (n <= len) cmderr(0); wchar_t* p = dst + len;
  n -= len;` gives `mov ecx,eax; cmp edi,ecx; ja` and the original's register use; `len >= n`, or `n -= len` before the
  pointer, does not. Unsigned `n > 0` / `n <= 0` gives `jbe`, `n != 0` gives `je`. (`concatmeta` 0x408c1f.)
- **Declaration order of locals moved registers**: `int bs` before `int len` (`strqlen`).
- **A character temporary in a copy loop.** `for (;; n++) { wchar_t c = *(p = buf < p ? p - 1 : 0); *out++ = c;
  if (!c) break; }` schedules `mov [esi],cx; inc esi; inc esi; test cx,cx` as the original; `while ((*out++ = *...) != 0)`
  tests before the increment. `p = buf < p ? p - 1 : 0` is the original's branch-free `cmp; sbb; and`. (`l2a` 0x408200.)
- **The rare case last.** `if (_isatty(1)) { ... } return 0x7fffffff;` and `if (used < newsize) { ... } else cmderr(0);`
  put the rare block after the common path, as the original does; the early-return spellings put it inline.
  (`initscreenline` 0x408290, `check_bufsize` 0x408651.)
- **A scope block ends an inline destructor before a call.** `{ CConsoleLock lock; ... } done(2);` releases the
  mutex before `done`, as in `cmderr` 0x408a6c. `CConsoleLock`'s destructor is inline and its constructor is out of line
  (in clmain); there is no EH frame, so cl.exe is built without `/EHsc` (at least util.obj).
- **`__declspec(noreturn)`**: `cmderr` is noreturn (an `int3` follows its calls where nothing else does); `done` is
  not, although it ends in `exit`.
- **A fill loop becomes `rep stosd/stosw`.** `while (bs-- >= 0) *d++ = L'\\';` compiles to `shr ecx,1; rep stosd;
  adc ecx,ecx; rep stosw` with `0x5c005c`, as `strqcpy` 0x408072 has; an out-of-line `wmemset` call does not.
- **Static locals.** `static int line = Nologo ? 1 : 4; static int maxline = initscreenline();` reproduces the guard
  word with one bit per static, in declaration order (`incrementscreenline` 0x408c86).

- **Separate early returns let callee-saved pushes sink below them.** `if (a) return r; if (b()) return r;` instead of
  `if (a || b()) return r;` makes cl push ebx/ebp only after those checks, and the early exits skip the pops.
  (`ErrorReportingFilter` 0x409aef: aligned 37 to MATCH. `compile` 0x407d96 has the same late esi/edi pushes.)
- **A noreturn error call after the work, not before it.** `if (wcslen(cmd) < 0x800) { ...; return r; } cmderr(0);`
  puts `cmderr` after the `ret` behind a `jae`; `if (wcslen(cmd) >= 0x800) cmderr(0);` keeps it inline, and a `goto`
  to a label at the end doesn't move it. With `(unsigned)strqlen(...) >= 0x402` for a `jb`, `dolink` 0x40742e went from
  aligned 17 to MATCH. (The same rule as "the rare case last" above, for noreturn calls.)
- **An early `return hr` inside a nested block stays separate from the final one.** `if (h != INVALID) { loop;
  FindClose(h); if (hr >= 0) goto done; } return hr;` gives the original's shared exit and `jl` (`LoadUILibrary`
  0x409330: aligned 11 to MATCH).
- **Declaration order sets the order of zero-initialised registers.** `worklist_s* tail = 0; worklist_s* head = 0;`
  gave `xor ebp; xor ebx; xor edi` in the original's order (`build_full_worklist` 0x406305, `to_worklist` 0x406542).
- **Iterate the parameter itself, keep a copy for the error message.** `int f(const wchar_t* p, ...) { const wchar_t*
  fmt = p; ... while ((c = *p) != 0) { p++; switch (c) ... } ... cmderr(id, fmt); }` (`replaca_strlen` 0x4068c6:
  aligned 146 to 2).
- **Load a list pointer through its address.** `pass_type* const* list = &Sourceinfo[t].passes; ... *list` gives the
  original's `lea ecx,[eax+0x4148c8]`, with `*list` re-read at each use (`compile_batch` 0x407b49, a small gain).
- **Two arms passing the same final argument go through one variable.** `e = ext[0] ? ext : mapext;
  _wmakepath_s(..., e);`, plus declaring `drive, ext, fname, dir` in that order for the frame layout (`mapname`
  0x406573: aligned 44 to MATCH).
- **A plain `static` gets the custom register convention by itself.** `GetDWPath` 0x4099cc takes its arguments in
  ebx/esi; defining it `static` in the same file reproduced that with nothing else (util_watson.obj).
- **Template functions out of line.** `PstNext<SRCTARG>` (`??$PstNext@USRCTARG@@...`) is a non-inline template in the
  file plus an explicit instantiation (compile.obj).
- **No `/EHsc` anywhere so far**: util, compile, loadui and util_watson have no EH frames, `CConsoleLock` included.

- **Callers see a same-TU callee's register use; `inline` hides it.** A function defined in the file is compiled
  first, and its callers use what it clobbers: with an empty `thread_print` (0x40a25f) defined in mpcl, callers clean up
  with `add esp,N` where the original has `pop ecx`. Declaring it `inline` (a varargs function is never inlined, so it
  stays out of line but its callers lose the knowledge) gave the original's cleanups. This alone matched `MP_main`
  0x40b68c and fixed most of `MP_server_main` and `worker_thread`. Moving the definition to the end of the file,
  `noinline`, `naked`, dllexport or taking its address did not. (Same family as M&B codegen.md 14A "`inline` on a
  visible callee hides its register use".)
- **Dead parameter homes hold address-taken locals,** including an inlined callee's by-value parameter, and that can
  force an ebp frame. `PipeProcessChannel::write` 0x40a8e3 matched only with `DWORD written; WriteFile(..., &written,
  ...)`, which lands in `[ebp+0xc]`. Seen also in `send`, `dispatch` (inline `write_int`) and `_write_helper`.
- **Block-scoped locals share stack slots; function-scoped ones don't.** Two `{ HANDLE h; DuplicateHandle(..., &h,
  ...); }` blocks plus `p` and `process` sharing one slot took `start_server` 0x40aea0 from aligned 165 to 76.
- **`return ++count;` and `count++; return count;` allocate differently** (`add_head_nosync` 0x40a475, `add_tail`
  0x40aa29 through an inline `add_tail_nosync`).
- **A switch with an explicit duplicate case keeps a dead `dec eax`.** `case 0: if (!ok) FAIL; break; case 1: FAIL;
  break; default: FAIL;` (`read_robust` 0x40a7d3).
- **Compare operand order picks the `cmp` direction.** `p != Sourceinfo[k].passes` gives `cmp edx,[mem]`, the reverse
  `cmp [mem],edx`; with a do-while inner loop this matched `init_batches` 0x40acdd. `if (x - 0x29c != 0)` gives
  `sub eax,K; je` (the subtraction lever above).
- **`__forceinline` on a constructor inside a big function.** In the 1 KB `MP_server_main` 0x40b0ec plain `inline`
  left `PipeProcessChannel(w, r)` out of line; `__forceinline` inlines it, keeping the base's vptr store (vptr1,
  `process = -1`, vptr2) as the original does (the inliner's per-function budget, M&B codegen.md 7).
- **A function that returns whatever is in eax** has no `return` statement (`MP_is_server` 0x409fbf); C4716 is an
  error by default, so it needs `#pragma warning(disable: 4716)`.
- Smaller ones: assign in the constructor body, not the initializer list (`if (w) src = w->src; else src = 0;`,
  0x409ed0); repeat `n + 2` (`xnew(n + 2); read(s, n + 2)`) instead of naming it (0x40a108); the error branch first in
  `CreatePipe_robust` 0x40a684; `worker_thread` 0x40b508 calls `start_server(MP_index)`, re-reading the TLS variable,
  not its `arg`.
- **SEH, not C++ EH.** mpcl's and dos's frames are `__try/__except/__finally`, so they don't need `/EHsc` either.
- **Compiler-generated thunks are bound by decorated name:** `// @ 0x40c7e3 ??__Ework_queue@@YAXXZ` (the dynamic
  initializer of a global with a constructor; `??__F` is its atexit destructor).

- **Stack-slot order in a big function follows the declaration order of hoisted locals.** Hoisting a large
  function's block-scoped locals to the top, declared in the original's slot order (`kids, dropped, form, m, pats, f`),
  took `handlematch` 0x4047f0 (1041 bytes) from aligned 101 to MATCH. It did nothing for `wmain`, `prescan`, `ldargs` or
  `sqm_note`, whose differences are register allocation. (Contrast M&B's cl 13.10, where slot order didn't depend on
  declaration order in 24 shuffles: test both ways.)
- **A dummy list head.** A 0x18-byte frame with the list at `[ebp-0x14]` is `flag_s head; head.next = 0;
  appendflag(&head.next, ...)` (`extractflags` 0x401eea).
- **An early return in an inlined helper puts the found case out of line.** `static inline const combo_s* findcombo(...)
  { for (...) if (...) return &Combos[k]; return 0; }` gives the original's `xor edi,edi` for not-found; a `c = &x; break;`
  loop does not (`parse_args` 0x404dcd).
- **`switch (*src++)`** with `default: *d++ = src[-1];` gives int compares and the constant 2 held in edx for the pointer
  steps (`doexpand` 0x402fb7).
- **The C++ const overloads of `wcschr`/`wcsstr` load their argument first.** On a non-const `wchar_t*` the inline
  overload is used (`mov eax,[ebp]; push eax`); a `(const wchar_t*)` cast calls the CRT function directly (`push [ebp]`)
  (`check_help` 0x402113). The original mixes both, so choose per call site.
- **An indexed array beside a walking pointer.** `for (f = ...; f; f = f->next, i++) if (EncDefaults[i]) ...` gives the
  guard and the pointer set-up after it (`mark_defaults` 0x40229b).
- **Zero first in a conditional.** `p == 0 ? 0 : *p` gives `jne` and `movzx`; `p ? *p : 0` adds `xor ax,ax`
  (`flag_these_pass_ids` 0x4018bc).
- **Index side effects, per site.** `argv[(*pi)++] + 2` matched `Uargs` 0x403d6e; `argv[(*pi)++]; p++;` as separate
  statements matched `srcarg` 0x402ac0.
- **Two adjacent stores come out reversed.** `buf[n] = L'\\'; buf[n + 1] = 0;` is emitted `[n+1]` first, as in the
  original (`get_ilfile` 0x4023fc, `dirof`): write them in the natural order.
- **A static's custom convention follows its parameter types.** A static taking `unsigned short id` got it in eax;
  `int` brought back stack passing (`sqm_write` 0x402ebf).
- **Two `wcslen(get_message(...))` calls in a row are a `__max(a, b)` macro**; one CSE'd call is `if (n > w) w = n`
  (`dump_pass_info` 0x4053cd).
- **Define statics in address order.** The .obj keeps source order, and callers then see their callees.
- **The CRT's secure template overloads are original source.** `wcscpy<0x400>` and friends (`??$wcscpy@$0EAA@@@...`)
  come from `#define _CRT_SECURE_CPP_OVERLOAD_STANDARD_NAMES 1` before the CRT headers (clmain.obj); `0x4014b8` is
  swprintf.inl's static inline `swprintf`, bound with `// @ 0x4014b8 swprintf`.

- **A dword flag local must be `int`, not `bool`.** With `bool enc` cl gave it a byte slot and hoisted 0x400 into
  ebx; `int enc = 1/0` matches the original's `mov dword ptr [ebp-0x10],1` frame and keeps 0x400 a pushed immediate
  (`dopass` 0x407694: aligned 768 to 308).
- **A ternary in a call argument becomes `neg; sbb; add`; the original wrote two calls.** `if (g->next)
  wcscat_s(alts, 0x50, get_message(0x78)); else wcscat_s(alts, 0x50, get_message(0x79));` gives `cmp [esi+4],0; je;
  push 0x78; jmp; push 0x79` and one cross-jumped `call get_message` (`check_requires` 0x403ace: aligned 115 to MATCH).
- **A pointer loop variable beside an index used in the body.** `for (wchar_t** pa = &argv[i]; *pa; pa = &argv[++i])
  { ... argv[i] ... }` (test through `pa`, body through `argv[i]`) keeps `&argv[i]` in edi and the index in ebp (`ldargs`
  0x402948: aligned 138 to MATCH; `*pa` in the body gave 112, no `pa` 131).
- **`x >> 16` and `x & 0xffff` on the DWORD, not HIWORD/LOWORD.** The macros make cl narrow each field to a word load;
  shifts and masks on the dword field keep one dword load split in registers (`get_version_string` 0x4041fb: 41 to MATCH).
- **The induction variable declared outside the `for` header.** `int i = 1; SqmSwitches_t* e = &SqmSwitches[1];
  for (; i < 0x11e; i++, e++)` gives `inc ebx` before `mov esi,&tab`; `for (int i = 1; ...)` loads the pointer first
  (`sqm_log` 0x4044f9: MATCH).
- **Branch polarity inside a nested if.** `if (*end != L'-') hi = lo; else { ... }` gives the original's `je dash; jmp
  skip` pair; `hi = lo; if (*end == L'-') { ... }` gives one `jne` (`validate_arg` 0x4018f0: MATCH).
- **Statement order around `va_arg`.** `int radix = *fmt == L'd' ? 10 : 16;` before `unsigned long v = va_arg(ap,
  unsigned long);` puts the `setne` before `add esi,4` (`format` 0x4086c4: MATCH).
- **`wchar_t* out = (wchar_t*)xnew(n); wchar_t* buf = out;`** (the copy after the call) spills `buf` from the shared
  register as the original does; the chained `buf = out = xnew(n)` spills after the `pop` (`sztoszv` 0x40838d).
- **Guarded `for` fills become `rep stos` without an extra guard.** `if (n) { for (i = n; i; i--) *out++ = c; }` gives
  the original's `shr; rep stosd; adc; rep stosw`; indexed, do-while and pointer-bound forms add `jbe`/`jle` guards
  (`sztoszv`). Also there: the init order `copy = 1; nq = 0; bs = 0;` and `while (*p - L'\\' == 0) { p++; bs++; }`
  (increment `p` before `bs`) set the store and `inc` order.
- **A result variable instead of reassigning a by-value parameter, plus an explicit `else`** (`mr_prepare` 0x406a31:
  56 to 22), and a store through the parent node (`w->st.szSbr = ...`, not `st->szSbr`, which addresses `[ebx+0x24]`
  as the original: 22 to 19). Its remaining `lists` register comes from the caller: `compile` 0x407d96 pushes edi
  before the call where the original pushes it after (shrink-wrapping); fixing `compile` should fix both callees.
- **`if (b) { body } else cmderr(0);`** for a guard with a noreturn error call orders the error blocks as the original
  (`check_compile_collide` 0x402696: 32 to 18).

Near misses after the 2026-11-10 workflow (aligned figure; each source comment says what was tried, and the
workflow's negative results are there too):
- clmain: `configure_asmlist` 4, `expand` 6, `unlinkflag` 12 (the original's loop isn't rotated; every loop spelling
  rotates), `report_failure` 14, `check_compile_collide` 18, `sqm_note` 18 (ebx/edi swap around `wcschr(...) + 1`),
  `acquire_pass` 20 (merging the arms as `!wdll || (wexe && wdll > wexe)` gives the right layout and size but permutes
  slots: combine with a slot fix), `respfile` 28, `findpass` 66, `domatch` 171 (pi wins ebx, so the constant 2 isn't
  hoisted), `expand_combo` 181 (p/m swapped), `wmain` 304, `prescan` 928.
- compile: the `/GS` parameter shadow copy in `compile` 0x407d96 is **not** the difference (docs/c2/frame.md 3.6):
  c2's `MscGSShadowPtrParams` must shadow `cx` in the original too, because `limit_batch_files` writes through a
  pointer loaded from it. The original keeps the copy in ebx for the whole function; ours spills ebx in the loop, so the
  copy gets a stack slot (`_cx$GSCopy$`, frame 0x828 vs 0x824). Look for what takes ebx in our loop (register priority,
  docs/c2/regalloc_cost.md), e.g. with `tools/c2trace.py` on `@Spillcosts@12`. This also moves the registers
  `mr_prepare`/`compile_batch` get their arguments in.
- compile: `replaca_strlen` 2, `mr_prepare` 19 and `mr_next` 66 (both inherit `lists`' register from `compile`),
  `mr_options` 90, `compile_batch` 245, `replaca` 258, `compile` 305, `dopass` 308.
- mpcl: `dispatch_compilation` 5, `append_nosync` 32, `start_server` 76. dos: `execute` 54.
- util: `get_message` 12, `strqcpy` 27, `do_rm_il` 66, `help` 141.

Checker caveat: a TLS access (`[ecx+4]`, a SECREL relocation, e.g. `MP_index`) is masked in the positional diff
but counted by the aligned one, so "aligned" overstates the gap for those functions.

## 2b. Specs read from c2 itself (docs/c2/)

Since 2026-11-10 the compiler's own code is the reference: `docs/c2/il.md` (IL structures, `src/c2/il.h`),
`regalloc.md` and `regalloc_cost.md` (colouring, priorities: `priority = Σ 2^loopdepth · P_b · cost`, ties by def
position, registers chosen eax, ecx, edx, esi, edi, ebx, ebp; scratch registers rotate eax/ecx/edx on one cursor per
function at /O2), `frame.md` (slot order, sharing, the K&R quicksort above 128 bytes of locals, `/GS` shadowing, /O1
frame-pointer choice) and `validation.md` (each rule tested adversarially with probe compiles). `tools/c2trace.py`
logs c2's decisions during a compile. `x87.md` covers x87 code: FP globregs are coloured as virtual GF0..GF7 (at most 7
live), then `X87MapGFxToSTx` turns them into stack code one instruction at a time, then FPPeeps/LoFinalLower peepholes. Prefer those over the empirical rules here when they disagree: e.g. at /O2 loop
blocks **are** weighted (2^depth), and the "1/2 under an if" weights are ratios of register pressure, not constants.

## 2c. Found while matching c2.dll (`/O2 /Gr`, `/GL` + `/LTCG`), 2026-12-14

Added by the decompilation runs (tools/dsfix.py collects the model's `CODEGEN:` notes in
work/dsfix/codegen_lessons.jsonl; Sonnet agents add their own). Each: source shape, then the code it gives, then where.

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
- **Check a callee's declaration before working around it** (`python3 tools/declcheck.py`). The public name settles it:
  `__imp__X@12` is a `__stdcall` DLL import with 12 parameter bytes, `__imp__X` a `__cdecl` one. `@f@N` is `__fastcall` and N
  counts all parameters, so its `ret` is normally N-8; /LTCG may change the `ret` and the registers, but not N. Fix the
  shared header, not one caller. A private alias or a cast at a call often marks a wrong header: pogopdb.c had 27 of them.
  Read the arguments at the original's call too: PogoDbReadValueProbe was declared with 1 parameter instead of 3, which hid
  a missing loop body in PogoPrepUpdateProfile 0x10cb40e0.
- **`PROBE_STATIC` (src/c2/bitvect.h) for a function other files call**: `static` in a per-module probe, nothing in the whole-c2
  link. The probe then shows the function under a custom convention, so its body can be matched there, and callers in
  other files still see it in the whole link (a plain `static` hides it from them). /LTCG gives a non-static internal
  function its custom convention in the whole link anyway.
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
- **Unidiomatic levers that count** (a match is a match, whatever the source looks like; what matters is that the
  logic is the original's): casting a callee's convention or function-pointer type at the call (MdmMakePopReg
  0x10c55530), an unused `volatile int` local that forces a frame slot and stops a tail `jmp` (WvmGetTypeSigSymSrc
  0x10c7f000), an unused extra argument (WvmMdPrintInitSymName 0x10c814c0), argument order that differs from our
  prototype. A lever that is needed often says that a declaration is wrong: the `__stdcall` casts on PogoDb* calls
  were there because the header declared those DLL imports `__cdecl`. Fix the declaration when the evidence is there.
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

- **A long body that repeats another function's is that function, inlined.** GoptSingleUseCopyPropLegal holds a copy of
  GoptSummarizeExpression with constant arguments folded in, then calls the real one. Compare the block shapes of a
  function's callees with it before transcribing a loop twice. Write the shared body as `__forceinline static` and let
  both use it.
- **A value loaded before a test it has no part in is an argument of an inlined call.** `head = s->defs` read before `if
  (!FreeList) refill()` is `s->defs = Push(s->defs, x)` with Push inlined.
- **A flag computed as `not cl; and cl, 1` is an inline function returning `unsigned char`**, not a test in the `if`.
- **The same null test twice in a row** (`if (p && !p->next) return; for (l = p; l; ...)`) is two statements: keep both.
- **Two callers that pass arguments the other way round than you declared mean the declaration is reversed.**
  HshAddToKillList was `(killed, killer)` in our source, and three calls outside its file passed `(killer, killed)`. /LTCG
  had put the first parameter in ecx. Check every call before fixing one of them.
- **`and esp, -8` and the registers of a call are decided by the whole link.** A single-module build does not show them;
  judge the logic there and the bytes in the whole link.

- **Check each call's arguments against the callee's own registers, not against the decompiler's order.** Under /LTCG the
  decompiler loses or swaps arguments (a literal `0`, two pointers reversed) and the result still compiles and reads well.
  Found this way on 2026-12-15: 25 or so wrong calls to the ItfMovableInRange / ItfDefInRange / ItfUseOrDefInRange family
  in 12 files, a reversed dominance test (LoptCombineInterf), a reversed width test
  (`GoptEquivable(value, read)` in GoptFindCopyValue 0x10b526e0). Method: the callee's body says what each register is;
  each original call site says what goes in it.
- **A field offset decides which field.** `s->def` (+0x14) for `s->hsh` (+0x18) both make sense next to `->opcode`
  (+4 in both structs). GoptFindCopyValue.
- **Read once into a local when a call follows**: `SSR* b = m->ssr; if (b && f(a) && f(b))` keeps b in a callee-saved
  register; `m->ssr` written twice loads it again after the first call. GoptWvmCanCopyPropValue 0x10b52f60.
- **Call first, then read the flag**: `r = f(x); r |= Flag == 1 && g(x);` as two statements; `f(x) | (Flag == 1 && ...)` in
  one expression may read Flag first. GoptSummarizeExpression 0x10b4dd50.
- **A free-list head kept in a local across its refill** (`n = head; if (!n) n = refill(); head = n->next;`) has no store of
  the global before the loop that links the new block; `if (!head) head = refill();` has. GoptCanonicalize, GoptCopyPropagation.
- **A flag that only ever is 0 or 1 but is stored with `mov dword ptr`** is an `int` (or BOOL), not a byte. GoptFindCopyValue.

- **Group the wrong arguments by callee, not by function** (2026-12-15, linked judge). One wrong belief about a callee is
  repeated at every call. Found in one pass: `TupFindUseSym(instr, sym, &leaf)` called with `(sym, 0, &leaf)` or
  `(sym, &leaf, &leaf)` at 34 sites; `p2type(type, size)` with size 0 at about 30; `get_msg` looking up the bare number
  instead of number + 1000 / 2000 / 4000; `TupFixIval(value, type)` reversed; `putsym(table, sym)` reversed;
  `IMetaGetFieldInfo` without its scope; `TupAlloc` with the wrong kind (a symbol leaf made as a register leaf).
- **The number after `@` in a public name counts parameters the code no longer shows.** `@IMetaGetFieldInfo@24` has six,
  though the callee reads five: every caller passes 7 for the last and LTCG folded it into the callee.
- **An argument that looks missing because the register already holds it.** `mov eax, edi; call` right after a test of edi:
  decompilers drop it or put a neighbouring value there.
- **A helper that stays a call in the original and is inlined in ours**: `__declspec(noinline)` when every caller calls it
  (GoptRemove). When the original inlines it at some sites only, keep the function and add a `static __forceinline` copy for
  those sites (HshCmpLeafs in HshFindEntry).
- **A list pop that writes the head back on the empty list too** is an inline function returning the node
  (`n = head; x = n ? n->next : 0; head = x; return n;`), not `if (head) {...}`.
- **`case` that falls into the operand walk.** In a tree walk, a case that handles its own list usually goes on to the
  operands; `continue` there skips them (SymWalkTuples, TK_TUPLIST).

- **Where a missing argument's value comes from.** A custom /LTCG call shows every live argument: the callee's
  register map (`work/ltcgconv/c2.dll.json`) names the registers, the pushes are the stack arguments **in declared
  order**, and a value absent from both is a parameter the callee never reads, or one that is the same constant at
  every call. About 200 calls were filled in this way on 2026-12-15. Traps met:
  - the first two `__fastcall` parameters become the custom registers, so the *stack* arguments start at the third:
    `newcomdat(group, selection, name, cls, key, type)` has name first on the stack, group in eax, selection in ebx;
  - an address in a register that "is the function" may be the first tuple: check what the callee does with it
    (FgBuildNullFlowGraph: ebx = first tuple, first push = the FUNC);
  - `[esp+N]` moves with every push between the load and the call; count them before naming the local;
  - the declared order can be read from the pushes: MscIsQuestionable is `(a, flag, ty, cmp, b, cc)`.
- **`@name@N` gives the parameter count** (N/4, 8-byte values count twice). A definition with fewer bytes has lost a
  parameter; one with more has an invented one. `tools/declcheck.py` lists both.
- **The compiler finds wrong calls for you** (2026-12-15). `cl /Zs /W3` over the sources (`work/passwalk/syntax.py`, about
  four minutes) reported about 150 calls with missing, extra or reordered arguments in functions that compile cleanly.
  - A `#pragma warning(disable: ...)` in a module hides them: check a copy with those pragmas blanked out.
  - C4013 (undeclared function) is reported only at the first use in a file. The call then goes out as `__cdecl`, so the
    name never reaches the real `__fastcall` / `__stdcall` function; the list of unresolved externals shows it again.
  - C4020 / C4024 / C4047 at a call: the decompiler listed the arguments in register-number order, or put the value of a
    shared register in a slot. Read the callee's registers, then the pushes.
  - C4028 / C4029: header and definition disagree. One of them feeds every caller wrong; the original's registers decide.
  - Two parameters of the same type in the wrong order give no warning at all (`LoFindLinkedAddrReg1(leaf, instr, out)`
    called as `(instr, leaf, 0)`); only the judge or `work/passwalk/callat.py` shows those.
- **A callback parameter missing from the pushes** was the same constant at every call and LTCG folded it into the callee
  (`FpoGenerateFuncFPO` inlines the append of one 0x20-byte record).
- **A decompiled helper that does not exist** (`NewTmpReg`, `OptMakeZero`, `_FMrt_i4_`) is an inlined copy of a real one:
  look for a real function with the same stores, or write a `static __forceinline`.
- **log2 + 1 of a constant size** compiles to a counting loop starting at 3 for size 4: the inline gets `2 * size - 1` and
  shifts before it counts, so the first shift is folded.

- **`default: __assume(0)`** makes a jump table without a range check (`movzx ecx, [eax-13]; jmp [table+ecx*4]`). A
  class table transcribed as a zero-filled data array silently turns every case into case 0: OptInstrExpr 0x10baf6e0.
  Dump the table from the original and write the `switch`.
- **Reading a small function that fails** (2026-12-16; 130 compared by hand, 35 source errors found). What was wrong, most
  common first:
  - The compiler's byte table in front of a jump table written as a data array, `switch (T[x]) { case 0: ...`. The table
    sits in `.text` right after the function. `work/passwalk/swtab.py` turns it back into `switch (x) { case 0x11: ...`.
  - A branch split wrongly: `cmp; mov eax, [eax+57h]` with no jump between means the load is unconditional.
  - The wrong link of a chain: `FgRemoveLabelIfUnused` freed the reference instead of the tuple it refers to, and
    `FgCorrectDominatorsGraph` started at the first block instead of the second.
  - The last store of a function under the wrong name (`Wvm_flag` / `FWvmCanCompileFunc` swapped).
  - An address of the original left in the source as a number (`(char*)0x10cfed2c`): write the string or `&RegSym[5]`.
  - `x->end` read again in a loop where the original keeps it in a register over calls: a local in the source.
  - `test al, al` after a call: the callee returns a byte (`bool`), not `int`.
  - `and eax, 80000007h; jns; dec; or; inc` is signed `% 8`; `cdq; cmp edx / jg / jl / jae` is one 64-bit compare.
- **Functions the original calls and our link never does** (`work/passwalk/nocall.py LINK`) are either inlined by us alone
  (then `__declspec(noinline)`) or missing from an unfinished draft of the caller. One inlined helper changes more than its
  caller: with `warning_helper` inlined, `warning` took its level in edx, not ecx, and every function that warns differed.

- **Never write a global through its address.** `*(T*)&G`, also for a read and also with `volatile`, marks `G` as
  address-taken. From then on any store through a pointer may change it, so the compiler reloads `G` after every such
  store and no longer keeps it in a register or removes dead stores to it; under `/LTCG` that applies in every module.
  A cast (`((T)G)`, accepted by this compiler as an l-value too) does not do this. Tested with a static at `/O2`; in
  the whole-c2 link one such macro over `_Module` and `_LineOffset` coincided with 16 lost matches. Sign in the
  listing: ours has `mov reg, [G]` again after a store where the original does not.
  `work/passwalk/addrtaken.py` lists globals whose address we take and the original never uses as a value.
- **The width of a global** is the width the original writes it with (`mov byte ptr [G]` = `u8`, `word` = 16-bit);
  `movsx`/`movzx` on a read gives the sign. A dword read of a 16-bit global also occurs, so trust the writes
  (`work/passwalk/widths.py`).

## 2d. Source structure read from the machine code (Spore, 15.00.30729.1 `/O2`), 2026-12-16

Each line was confirmed by a byte match on at least one Spore function; `tools/structfix.py` writes these forms.

Names and registers:
- **A value the source did not name.** A call result or an incremented counter written in place takes its register after the
  values around it: `f(g())`, `if (++count < 1000)`. A separate temporary changes the registers of the other variables.
- **`add ebx, 4`** on a register that is used before and after is one variable stepped. A second name gives `lea`.
- **A field read again for each use** (`v = b[i]; p = b + i` with `b` read twice) keeps both address sums folded.
- **A field load that sits high among computations** belongs lower in the source, after them: the scheduler moves it up.
- **`mov ecx, [esi-4]; sub esi, 4`** is `--p; x = *p`, the load written where it is used.
- **A parameter's own slot is updated in a loop**: the parameter itself is the loop variable, not a copy of it.

Structures and classes:
- **`sub esp, 0Ch; mov eax, esp; mov [eax], ..`** is a structure passed by value: from a local filled member by member
  (constants go through registers), or copied whole from memory. With no other write to `ecx`, the call has no `this`.
- **A parameter reloaded from its slot in every iteration** is a structure passed by value (an STL predicate): c2 keeps
  such a word out of registers across blocks.
- **`mov eax, esp; mov [eax], ecx; test ecx, ecx; je`** in front of a call is a reference-counting pointer passed by value:
  the load, the test and the count are its copy constructor, and the arguments pushed before it belong to the outer call.
- **`and bl, 1` after `setne bl`** is `bool ok = true; ok &= c != 0; ok &= f(c);`.
- **A class with a written copy constructor** is scheduled differently from a plain structure copy when passed by value.
- **A constructed object assigned** shows as a run of zero stores followed by the real stores to the same fields.
- **Two temporaries of `new (e++) T(a)` under `/EHsc`** keep two dead-looking stack stores of the old pointer.

Control flow:
- **`p = mem ? new (mem) T : 0; p->f(); return p;`**: the code after the join may be copied into both arms. The copy for the
  null pointer then works on a register zeroed with `xor`; write one tail.
- **A second `test` of the new pointer, or `xor esi, esi; jmp`** is the same statement followed by `if (p)`.
- **Arms that store different values to the same places and return**: name the values and store once at the end.

64 bits, bytes, constants:
- **`and eax, K; xor ecx, ecx; or eax, ecx; je`** is a 64-bit flag test; `eax` and `edx` both set before each `ret` is an
  `__int64` result.
- **A leftover `sar edx, 1Fh`** in our code means that the halves came from a signed `>> 32`. With `unsigned __int64` it goes.
- **`test dl, dl; js`** is `x & 0x80`.
- **Two 16-bit fields zeroed next to each other** may come out in the opposite order of the source.
- **The same function address stored as an immediate several times** is several functions that the linker folded
  (`/OPT:ICF`): one name would be kept in a register, so give each its own.
- **A divisor loaded apart** (`mov ecx, [esi+8]; xor edx, edx; div ecx`) instead of `div [esi+8]` means that the load was kept
  apart from the division; a `volatile` read reproduces it.

Forms that did not help: copies of three or four words written as structure assignments (they compile to the same code when
the addresses are plain), and two pointers stepped in the other order.

## 3. Open questions, in the order to settle them

1. cl.exe: settled. All seven driver modules are written (src/cl); `python3 tools/c2score.py --bin cl.exe`
   (2026-12-13): 187 of the 200 functions of clmain/compile/util/dos/loadui/util_watson/mpcl MATCH, with the same
   flags in every module. The 13 diffs are large functions (domatch, wmain, dopass, compile, replaca, help, MP_main
   ...). The C (id 109) objects are CRT startup from the lib.
2. LTCG: settled for leaves and an internal callee on c2. Open: whether real callers (with their inlining) can match
   when their TU's callees come along, and which module flags c1/link use (C++? `/O1`?).
3. c1xx PGO: without the profile, block layout and inlining follow training data we don't have. Expect equivalence only.

### Wrong signs, found by counting (kindcount.py, 2026-12-16)

- Count `jl/jg/jle/jge` against `jb/ja/jbe/jae`, `movsx` against `movzx`, `sar` against `shr`, `idiv` against `div` in
  ours and the original. A swap (one more of the first, one fewer of the second) is a wrong sign in the source. 170
  functions showed one; many had the original's exact instruction count.
- One field declaration often explains many functions: a label's subclass (`+0x31`) and a segment's class (`+0x4d`) are
  signed chars, an SSA use count is unsigned.
- A loop `for (i = 0; i < N; i++) table[i]` becomes a pointer loop that ends with a **signed** compare against the table's
  end address. A pointer loop in the source (`p < table + N`) ends with an unsigned one.
- A global whose address only static data holds (an option table) is address-taken too: stores through pointers and loads
  of it stay in order. Put the real table in the source.
- A `switch` whose search tree leaves values untested has `default: __assume(0)` (WvmMessage).

### `__declspec(align)` on any local takes ebx from every helper (2026-12-16)

- One local declared with `__declspec(align(N))`, **even align(4)**, sets `FHasMustAlign` for the whole unit; under /LTCG the
  unit is the DLL. No helper then gets a parameter in ebx. In c2.dll 319 functions take an argument in ebx; our link with 28
  such locals had 21 (test: `R850_mustalign.cpp` plus a function with `align(4) int z[2]` -> `m` moves to the stack).
- Never force an `and esp, -8` frame with an aligned dummy. The frame comes from a real 8-byte local (i64 or double).

### Shapes learned from link 26 and the call-graph comparison (2026-12-16)

- **A free-list node cleared right after the pop** is `memset(n, 0, size)`: `test eax, eax; je; mov ecx, [eax+8];
  mov [free], ecx; xor ecx, ecx; stores in order`. Field-by-field zero stores share the 0 with the null test instead.
- A search loop in an inlined helper (`while (e && e->src != s) e = e->next; return e;`) keeps the caller's own null test
  after it. Written in the caller itself, that test is threaded away.
- `l = (flag) ? copy(l) : l;` and `if (flag) l = copy(l);` compile alike; the `jmp` over a `mov eax, l` in the original comes
  from which register `l` lives in, so fix the callee's parameter registers first.
- Return values `return (A || B) && C;` give one shared `xor eax, eax` tail; nested `if (...) return 0;` give several.
- `case 10: return x; default: __assume(0);` against `default: return x;` decides between a `sub/je/sub/je` chain and
  `cmp; setne` for three consecutive results.
- An uninitialised local that is set only under a condition must stay uninitialised: `= 0` costs a store and a register.

### Control-flow shapes found through the lifter's goto misses (cl 15.00 `/O2`, 2026-12-16)

Each was checked by compiling both forms against a Spore function's bytes.

- **Blocks follow the source's order.** Which arm of an if/else comes first in the code, the order of a switch's cases, and
  which return stands last are the source's (0100fb00, 009128b0).
- **A search loop that handles its hit inside and returns** (`do { if (hit) { f(); return; } next; } while (p != end);`) has
  the hit's block behind the loop. `while (!hit) { next; if (p == end) return; } f();` duplicates the test at the loop's
  end instead (009cb460).
- **`p = new T ? ctor() : 0; if (p) p->AddRef();`**: the null arm (`xor reg, reg; jmp back`) stands behind the function's end, and the
  other arm skips the second test. Writing the `AddRef` inside the non-null arm loses that (005b4170, 00ada110).
- **Two case values tested one by one with the same target** (`sub eax, 0; je L; sub eax, 1; je L`) are two cases with equal
  bodies, merged after the tests are made. `case 0: case 1: body` is a range test, `cmp eax, 1; jbe` (007e06b0).
- **A jump over one `mov` against a `cmov`.** `x = A > B ? A : B` with memory operands (a MAX macro) and `if (v) return v; return d;`
  keep the jump. `if (a <= b) a = b;` on locals is a `cmov` (00854300, 00ebfd50).
- **An arm that returns straight away where the others set a constant** may be a later `if (x == 0) return r;` that c2 threaded
  (`x = 0; if (a) x = 2; else if (b) x = 1; if (x == 0) return r;`, 00ebfd50).
- **A byte of a local array read as an int's low byte** (`(u8)*(int*)&buf[0]`) makes c2 load the int and take `al` and `ah`. Read it
  as `*(u8*)&buf[0]` for `movzx r, byte ptr [esp+N]` (00874c00, 00874d20).
- **A variable set where it is first needed, after the test that reads the same place** (`if (r.first == *q) return; n = r.first;`)
  loads that place last. Setting the variable before the test loads it first (009cb460).

- **`add r, 8` against `lea r2, [r + 8]`** when the old value is not needed again: one variable updated in place
  (`p = p + 8`) adds in place, a second variable (`q = p + 8`) gives the `lea` in another register (0074eb70, 008e3230).
- **A pointer stepped beside a counter** (`p += 12; i++;`) may be `b[i].key` in the source. With the index, c2 makes the
  pointer itself, and the frame slots of the two differ from those of a hand-written pointer (00acd790).
- **One call after an if, with an argument or object that each arm sets**, may be the call written in each arm. c2 merges the
  arms' equal ends only as far as they are equal, so one arm keeps a load of its own (`mov edx, [ebx]` before the jump, 0096bb80).

### What an extra outside caller does to a whole-program link (2026-12-16)

`tools/ltcg.py` gives every function an exported forwarder so that a module can be linked alone. In a link of the whole
DLL those 3,700 forwarders are extra callers with unknown arguments. They keep constant and unused parameters alive, stop
single-caller inlining, and an exported function itself keeps the standard convention. The original exports 4 names. Use
`c2score.py --roots FILE` (`work/passwalk/mkroots.py` writes the file: only what nothing reaches, 270 functions).

- **Compare argument counts first.** In a whole-program link a wrong constant in one caller, or a parameter our body does not
  read, changes the callee's registers and every caller. `@name@N` gives the number of parameters in the source; the
  registers and stack pops of the code give the number that was left. A caller of ours that passes 0 where the original
  passes a variable is a source error, often a logic error (2026-12-16: 24 swapped calls of `LoI64HiWord`, the branch targets
  in `SwLinearSearch`, the nested-type lookup in `IMetaResolveTypeRefImport`).
- **An argument that is the same constant in every call of the original** needs one more call that is optimized away:
  `if (z) f(...)` with `int z = 0;` (docs/c2/ltcg.md 2.4).
- **A callee that reads a global where a parameter is missing** was called with that global: `f(Count, p)`. Write the
  parameter and pass the global.
- **Link the objects in the original's order.** The functions of one object are one run of addresses, so the order can be
  read off the symbols. c2.dll: 20 matches gained and 5 lost, together with that day's source fixes.

### Branches and joins in lifted code (tools/branchform.py, 2026-12-16)

What c2 (`/O2`, 15.00) did to a branch, and the source that gives it back. Read the machine code from the left column.

- **The same call right before `test; je`** whose both arms use the result: the call stood in both arms (an inline
  getter); c2 moved the common head up. Merged ends are the same: write the call in each arm.
- **A jump into the middle of the other arm, past a load of the same thing** (`mov edx, [ebx]; mov ecx, ebx; jmp` to after
  `mov edx, [ecx]`): the virtual call stood in both arms, c2 merged only the part that agreed.
- **`new`'s null arm that jumps over the next test**: `p = raw ? ctor(raw) : 0; if (p) p->AddRef();`. The 0 arm knows the
  answer and is sent past the test.
- **A test that a guard already decided** (`if (n > 0) { loop }` whose guard skips the next `if (n >= 2)`; `cmp a, b; je X;
  ..; cmp a, b` right after): the second test stands after the whole `if`, reached from both sides.
- **`sub eax, 0; je A; sub eax, 1; je A`**: a switch whose cases 0 and 1 have the same code, written out twice.
- **Which return is last** comes from the source: the arm that falls into the shared last `return true;` is laid out last.
- **A zero in a callee-saved register held over calls and returned** (`xor edi, edi; ..; mov eax, edi`): one result variable
  `int r = 0;`, set in the arm, returned once. `return 99; .. return 0;` gives a late `xor eax, eax`.
- **`jmp eax` at the end of a function with a stack frame**: each local passed by address was declared in the block that
  uses it. Declared at the top, the last call stays a `call`, and the slots come in another order.
  For a virtual call the object also has to be a `__restrict` pointer, or cl fears that its vtable is that local (the
  lifter: refptr.tail_calls).
- **`pop edi; mov [esi], vt1; mov [esi+8], vt2`** at the end of a destructor: both vtable stores are plain. With a pointer of
  its own for the second base the first store goes ahead of the `pop` (the lifter: vtstores).
- **A parameter stepped in its stack slot** (`mov eax, [first]; add eax, 8; mov [first], eax; cmp eax, [last]`) while a
  callee-saved register is free: an iterator class of one pointer passed by value, not a plain pointer. `*r = dest` at the
  start and `return r` at the end is such a class returned (the lifter: iterparam).
- **A second pointer stepped beside the loop's own** (`lea ecx, [esi+0x14]`, then `[ecx-0x10]`, `[ecx-0xc]`, .. ): cl made
  it, because the elements hold member objects. The register holds the second address of the form (element + member) + field:
  members at 0xc and 0x18 of three floats each give 0x14; members at 8 and 0x14 give 0x10. Fields all written off the element
  give no such register. Move the member boundaries until the displacement fits (the lifter: grouped).
- **`push ecx; mov ecx, [x]; mov eax, esp; mov [eax], ecx; test ecx, ecx; je; .. AddRef`** before a call: a counted pointer
  passed by value, its copy constructor run in the argument's place. In the callee, a null test and Release of a parameter as
  the last thing is that object's destructor. The same with three floats and `sub esp, 0xc`: a structure with a copy
  constructor of its own (the lifter: argobj, refptr.by_value).
- **`mov eax, [p]; and al, 3`**: a bit field. A masked int loads only the byte.
- **`mov ecx, [esp+12]; movzx eax, cl; movzx ecx, ch`**: `buf[0]`, `buf[1]` of a char array, not shifts of an int. A byte
  load of the slot where the int was read whole is also a char array.
- **`add ebx, 4` where a `lea` would do**: the pointer itself goes on (`p += 4`), or the old value is dead and the two are one
  variable. `v += e; ..; v -= 2;` stays two instructions only with other statements between the two.
- **`cmp [x], eax` after two calls**: `f() == g()` in one expression; the calls go right operand first.
- **`push ebx` / `push edi` after the first tests instead of at the top**: early returns (`if (!p) return false;` one after
  another), not nested ifs with one `return false;` at the end. A `break` to that same end is a `return` too.
- **`cmp` of a member kept in eax although a variable would sit in ecx**: the member is written out at each use; c2 makes
  the one load. A named variable for it changes the register.
- **Stores to the frame missing in ours**: they belong to one struct whose address goes to a call. Split into two
  locals, c2 drops the stores to the one whose address is not taken.
- **`sete al; test al, al` without `xor eax, eax` ahead**: the flag is a char or bool, not an int.
- **A parameter pushed from its stack home each time round a loop, while a register is free**: an object of one dword
  passed by value (an empty or one-pointer predicate), not an int. c2 keeps an int in a register.
- **`ebx = 4 - first; .. lea eax, [ebx + esi]; sar eax, 2; cmp eax, 1`**: `for (; 1 < last - first; --last)`, the body
  using `last[-1]` (a heap sort). c2 moved `last - 1` and `4 - first` out itself.
### What the order of instructions says about the source (2026-12-16, Spore /O2, `tools/argref.py`)

Each was found on a function whose C++ differed from the target only in order or registers, and each makes it match.

- **An address made before the virtual call's method is loaded** (`mov edx, [ecx]; lea eax, [esi+4]; push eax;
  mov eax, [edx+0x104]; call eax`) was held through a reference: `int a = p + 4; int& r = a; q->f(r);`, which is what an
  inlined member taking `const T&` leaves. A plain variable or an inlined function returning the address does not do it:
  c2 puts the single definition back at its use (005c1130, 00e34020, 00ea1c10, 00e186d0, 00b0bb50, 00babe70).
- **The same across another call**: the address is kept in a saved register over a call that does not use it (00c5edb0).
- **A constant pushed before the call that returns the object**: `Get()->member->f(4)` is one expression; with the
  object in a variable the push comes after the call (00fe7d70).
- **The second operand of `a | b` made first**: the operand is read through a reference (00707540).
- **`this` read through a reference** (`int& r = self_copy`) decides ties between its copy and what stands beside it.
- **Structures copied load, store, load, store** through volatile members; a plain copy loads them all first (00764430).
  A copy constructor written member by member gives a third order, and by-value struct arguments show it (0060f1f0, 00884080).
- **A constant or float load held behind a store**: `_ReadWriteBarrier()` after the store (00b63bd0), also after
  `x |= 8` (00a1f960). Stores in source order against the scheduler: volatile stores (007d1010, 0097fd40).
- **One parameter stays in eax to every `ret` of a void function without calls**: the source returned it and no caller
  read it (0070ec30).
- Tried, no gain: volatile loads; every single-definition temporary through a reference, one at a time and in pairs (24
  near misses, 0 matches; three came closer).
### What a register or a slot that came out as another one says about the source (2026-12-17, Spore, `tools/regfix2.py`)

Each was read from `c2trace.py regs` of the real source beside the lifted one, and then compiled to the original's bytes.

- **Every value that is a variable takes a register by priority; a value that is none takes the next scratch register.**
  One scratch pick more or less (eax, ecx, edx in turn) renames all that follow, so a 1 to 3 byte miss is usually one
  temporary written as a variable, or the reverse:
  - `if (c) t = a; else t = b; p->x = t;` against a store in each arm, whose common end cl merges (010c5ee0);
  - two stores before two equal returns against one store of `c ? a : b` (00a175c0);
  - `memcpy`'s arguments in variables before the call: each is a candidate for esi or edi (009745f0);
  - `o = g; slot = v; o->f(&slot)` against `g->f(&slot)` (00ec9a80).
- **A block counts in the priority of every value that lives past it**, also when its test is gone: `p = mem ? new (mem) T
  : 0; if (p) p->AddRef();` is not `if (mem) { ...; p->AddRef(); }` (00ad97c0, `this` in ebp and not ebx).
- **The same expression written twice is not a copy of one variable.** cl finds the common value itself, and the copy it
  makes then stays apart: `int** pi = (int**)g_tbl;` beside `tbl = g_tbl` gives `add edi, 4`, `pi = tbl` gives `lea edi,
  [eax + 4]` (00b520a0); `Log2(last - first)` beside `last - first > 28` keeps the loop's own `test` (007749e0).
- **A value in a register over one stretch and in a slot over another is one variable** (00dc1800, 00657ad0). Lifted as two
  the priorities split and both lose.
- **Two values worked out, then two stores side by side: a temporary object** (`float tmp[2]`, then `out[0] = tmp[0]`,
  008e5320; `FI tmp = *info; *ref = tmp;`, 008dbeb0).
- **`lo & hi` against -1, `lo | hi` against 0: one `__int64`** (00a85090). A 64-bit value split in both arms of an if is
  one 64-bit variable split after it; split in the arms cl leaves a dead `sar 31` (00fc9a10).
- **`xor ecx, ecx; test al, al; sete cl; mov al, cl`**: `return !f();` as it is worked out. Through a bool variable it is
  `sete al` (0059cc40).
- **A function whose eax at `ret` is whatever the last call left is void**; declared int, the one web of eax holds every
  call's result (00c60850). The same for a leftover address or load that means something else at each `ret`
  (`add eax, ebx` of a folded address; M&B 0x51d7c0). `neartriage --image` reads it off the callers (rettype.py). `sub eax, 1; jne` on a parameter there is `switch (a) { case 1:`.
- **A base-class pointer at an offset** (`(Base*)(p + 8)` from a cast) moves the scratch rotation by one (00f06660).
- **A global loaded first, the call's arguments after it**: `fmt = g; _ReadWriteBarrier(); f(a, b, fmt)` (00881ed0).
- **Under `/fp:fast` parentheses count**: c2 orders the terms of `a + b + c` itself but keeps `a + b + (c)` apart, and so
  does a `(float)` cast on one term. A distance test `d.y * d.y + d.z * d.z + d.x * d.x < r * r` is found by which term
  stands alone, the three differences in address order, and the sum on the left of `<` (00576550).
- **A dead parameter's home that takes one value after another, each passed by address**: every value is a local of its
  own (`{ bool b = p->f; Write(s, &b, 1); }`, an inlined `WriteBool(s, bool)`). As assignments to the parameter they also
  move the parameter's own load and the whole scratch rotation (00a846c0, 00f48b80).
- **`mov ecx, edi; test ecx, ecx; je; mov [this->p], 0; call [vtable]` with edi still in use**: an inlined `Release(T*& p)`
  that reads the member again through its reference (00bcb430).
- Spelling a chosen value as `?:` in the argument or as if/else gives the same code (13 functions tried, no byte moved).
- /Od: a by-value class argument built by its copy constructor has slots of its own inside the frame (00464580); an int
  slot with fewer than 4 bytes to the next one is a char (0056a350); `wcscmp(a, b) == 0` on a path of its own is an
  inline function's whole body (0042a8b0).
- Tried and not found: the loop of 00bbfa30 (`cmp edi` or `cmp esi`, 1 byte) and 0064f540, where `j - 1` must be one value
  in the test and in the step; the null test of `this` that 01041bc0 keeps and cl drops from every spelling tried.

### More of what the order says (2026-12-17, Spore /O2 and /Od, `tools/schedfix2.py`)

Each was confirmed by a byte match; most on one function, so read them as levers to try, not as laws.

- **A structure filled on the stack** is written field by field in address order, each value where it is stored. The
  scheduler mixes the constants into the loads. The same holds for `dx, dy, dz` (00e67510, 00653110, 00576550).
- **Dwords moved as a block** with nothing between are one structure assignment, also from what a call returned
  (`mPos = p->GetPosition();`): then the next call's `this` is read after its arguments (00ea6230, 00f343a0).
- **A member's own method** that reads its own field keeps the field's offset from the member: `lea ecx, [esi+28]` with a load of
  `[esi+40]` behind it is `q = p + 28; q->f(*(q + 12))` (00cd18a0, 00cf4ea0).
- **A smart pointer's reset** (`if (mp) { mp = 0; old->Release(); }`) reads the member itself. A copy of the value read before it stays
  in its own register, hence `mov edi, [m]; mov ecx, edi; test ecx, ecx` (00bcb430, 00e9a0c0).
- **The object of a call read in the call or before it.** Read in the call, its load stands after the argument pushes' address
  arithmetic (00ec9a80); in a variable, ahead of loads in the arguments (00e1d610). With the outer object's vtable loaded before the
  inner call, the inner call is written in the outer one's arguments (006090e0).
- **Sums of squares in steps** (`d = x * x; d += y * y; ..`) are evaluated in that order and before the other side of the compare; one
  expression is reordered (00c6af40). A field used twice in a float expression is written twice, not put in a variable (007f6910).
- **x87**: a temporary that is squared is `double`, not `float` (010434c0).
- **A loop's counter and bound** belong right before the loop, after what the scheduler has mixed them with (01154410);
  `end = begin + n; p = begin;` in that order where copy() was inlined (00fa96d0).
- **`mov al, 1` ahead of the first compare** is one result variable that the early exit changes (00a42640).
- **`movzx edx, dx` twice** is an `unsigned short` parameter of an inlined setter (007c4a60). An address taken of a dead parameter's slot
  is an inlined function's own by-value parameter (00a846c0); a structure built of consecutive parameters is one parameter (00ba7a80).
- **A constructor's float constants**: the stores behind them drift; written in the fields' order they match (00f04740).
  Sorting the integer zeros kept in a register as well was worse (00a80ee0).
- **`mp = 0` before the vtable load** of the old object: an ordinary pointer; `__restrict` lets the load pass the store (007f2240).
- **A list's step in both arms** (`cmp [p+8], k; mov p, [p]; je`): the compare reads the old node (00b5db40).
- **Registers restored before the last call's argument is pushed**: the exits share one call (`goto out`), they do not each
  have it (00921bc0).
- **A load of a parameter left between two stores** that could have been moved up: something kept the statements apart; a compiler
  barrier behind each store matches (008f3090, 00a59c50). What the source really had there is not known.
- **/Od keeps the source's operand order**: the side whose load comes first is written first, also where the code then multiplies the
  other way round (004154b0); `jmp; jmp` is `if (a) return x; else if (b) return y; return 0;` in an inlined accessor
  (0041e990); a byte copied with its source read first is a one-byte structure (004b6a30).

### What GoptCanonicalize decides (read in full, 2026-12-16; docs/c2/opt.md 3.11)

- `x % c` (c a constant, not a power of two, `/Ot`) becomes divide, multiply back, subtract only when x is a plain
  variable. On an expression, a call result, a memory read or a promoted `short` it stays `idiv`. So `(a + b) % 10`
  and `int s = a + b; s % 10` are different code; `x % 10` and `x - x / 10 * 10` are the same.
- `/fp:fast`: `x / y` becomes `x * (1.0 / y)` unless both operands are expressions; a lone reciprocal turns back into
  `fdiv`, two divisions by the same `y` share it (`fld1; fdiv y`, then multiplies).
- Every memory read gets its own `OPLOAD` temp and every read of a `?:` value its own copy. That is why a count of
  differing IL lines grows across this pass without the pass deciding anything.
- When reading a 7 KB function against our C, the call list and a count of offsets and constants on both sides found
  the one wrong condition (a type read from the destination leaf, not the instruction) faster than the listing did;
  the instruction total differed only by helpers the original inlines (TupAlloc, the list node allocator, TupHasVolatile).


### Expression and structure shapes from lifter misses (2026-12-17, Spore 15.00.30729.1, `tools/structfix2.py`)

Each line was confirmed by a compile that matched the named function(s).

Pointers and classes
- A conversion to a base at offset K tests for null: `p ? p + K : 0`. In an argument or after a load it is
  `lea r, [p-4]; neg r; sbb r, r; and r, p` ahead of a call only for a real `static_cast<Base*>((Derived*)(p - 4))`;
  the same `?:` written out is evaluated later, after the call (0095fb60, 00dd1280).
- `lea eax, [p-8]; cmp [x], eax; ..; lea esi, [p-8]` (the address made twice): a comparison of *pointers*. Two int sums
  `(int)p - 8` are one common subexpression, two `char*` ones here were not (00834990).
- `new ((void*)v->end++) T(x)` leaves two dead stores in the frame and a null test; `p = new T(a)` with the constructor out of
  line gives `mov esi, eax` after the call (006a2940, 007e3d90, 00688dd0).
- `?:` of two addresses, `*(a > b ? &a : &b)`, is what a max() by reference inlines to (009d3530).
- EH on `this` in a function that leaves something else than `this` in eax: a destructor. Several vptr stores: a base with
  several vptrs. An inlined destructor call followed by `operator delete`: the scalar deleting destructor
  (0067e830, 0073aae0, 0076ed30).
- `push ecx` first, `add esp, 4` right after the first call, and no other room made: `this` passed on (00f25490).

Values and variables
- A local whose address a call gets and which also sits in a register is one variable (`i` in `v.push_back(i)`). Stored
  through the new element's pointer, the original does not read it back; ours does unless that pointer is
  `int* __restrict` (a variable: the cast alone does nothing) (0071ec20).
- `sete al; test al, al; je`: an inlined bool function with a `return false` of its own:
  `bool r; if (P) r = (f() == x); else r = false; if (r) ..`. `if (P && f() == x)` folds the byte away (00c26310).
- `mov eax, 1; ret; xor eax, eax; ret` next to `xor al, al; ret`: a bool function with `return a > b;` in one place and
  `return false;` in another (00ffdbb0).
- `xor bl, bl; ..; mov al, bl; ret; mov al, 1; ret`: `bool r = false; switch (k) { case ..: r = true; } return r;` (00f25490).
- `pop esi; mov al, 1; ret` (the pop before the value): the end was common to both arms (`if (c) { A } else { B } return
  true;`) and cl doubled it. `return true` in each arm gives `mov al, 1; pop esi` (00dd1280). The same for two copies of
  `xor eax, eax; cmp a, b; setne al; ret`: one `return a != b` of a variable that starts with its default (00ee78c0).
- `mov ecx, 0x8000; test cx, ax` after a call: the callee returns a `short` (`GetKeyState(k) & 0x8000`) (00847f90);
  `mov ax, word [..]; ret`: the function itself returns 16 bits (008b3400).
- `mov edi, [esi-0x80]; ..; call [GetLastError]; push eax; mov eax, [edi+4]; call eax`: the inner call stands in the argument
  list, `p->g(GetLastError(), 0)`. Likewise a load written in the argument list comes after the pushes to its right
  (0094e650).
- An iterator (class) parameter passed by value and stepped is written back to its stack slot at each step; a pointer
  parameter moves to a register (00770140, 00829110, 009bedb0, 00eaf310, 010233e0).
- An unused dword in the frame next to a local: the two are one struct whose other member stays in a register (008dbcf0).
- A structure built in the frame and copied whole: one block-scoped structure for each copy. One structure shared by several
  copies makes the frame larger (0095f0f0, 00a67440).
- A zero-constructed structure copied whole keeps one register a member over a call (01370950).
- A function with arguments in registers of our choosing is a `static` function in the same unit (00e4c330, 00a4f010).

Floats
- `x*x + y*y + z*z` and `z*z + y*y + x*x` load their members in different orders; both are found (00ea6760, 010187c0).
- `*(float*)(b + 4) = *(float*)(a + 4)` in one statement is `fld; fstp`; through a float variable it is movss; with a
  `_ReadWriteBarrier` between load and store it stays movss (01078000, 00a411b0).
- The left side of a float comparison is evaluated first; `fidiv [mem]` wants the int in the division itself (008d9850).
- `1.0f - EPS` folds; the source read two named constants from memory: keep the reads (0122c390 and seven more).

Scopes: a local in an inner block whose address is used after the block is gone there; cl drops the stores into it
(00939950). A rewrite that narrows scopes must look for such an address.

### Copies and slots: what they say about the source (2026-12-17, cl 15.00, Spore; `tools/copyfix2.py`)

`/O2`, register copies:
- **A parameter read from its stack home every time although registers are free** was a class of one word passed by
  value (an iterator), not an `int`: cl never keeps such a parameter in a register across a call (00958ca0, 00829110).
- **A static function whose callers are all seen gets a convention of its own.** A `static __declspec(noinline)`
  stand-in picks the registers: a parameter read once before the first call arrives in eax; one also read after calls
  arrives in the first free callee-saved register (esi, edi, ebx), and a busier local in front moves it on; one read
  once after the calls stays on the stack (00805290, 008b3400, 00b6d160).
- `movss` load and store kept apart from what stands around them: `_ReadWriteBarrier()` after the copy (00a411b0).
  `fld`/`fstp` of a plain copy: written directly, with no variable (01078000).
- **`lea r, [a+b*4]` whose value is never needed again**: the element was bound to a reference, or returned by
  `operator[]` of a vector (00c559e0, 007afae0).
- A shift count copied to ecx through `movzx`: the count was a `char`; through `mov`: an `int` (00de38b0).
- `push ecx` after `sub esp, N` is an argument, so the function reads ecx; `push ecx` alone makes room (00b18420).
- **A constant set into ebx / bl at the top and moved to eax at the end**: one `result` variable returned at one place,
  not a `return` in each arm (00eddf30, 00f47c20).
- `mov ecx, 8000h; test cx, ax` after a call: the callee returns a `short`; the low half of an `int` gives `test eax`
  (00847f90). A call through an import is a `dllimport` function: cl loads the slot into a register by itself, after the
  variables have theirs; a variable holding the pointer takes their registers.
- **A parameter copied once and changed only through the copy is the parameter itself** (`++start`; 008dd820).
- `mov ecx, eax; mov [m], eax; cmp ecx, ..` where two paths join: each path stored to the member (00adf390).
- **`mov byte ptr [esp+x], al; mov edx, [esp+x]; push edx`**: a struct of one byte passed by value (EASTL's
  `false_type` tag). `operator[]` of its hash maps: the found iterator is compared and returned from a scope of its own,
  the pair is built by a constructor in the next one, and the two share their slots (00893170, 007c3a90).
- A pair's words loaded into registers again and then stored (`mov edx, edi; mov esi, ebx`): `push_back`, whose value
  is copied into a local before `*end = e` (00b86650). Five words moved one by one at the end: `*out = *e;` (0088b100).
- `mov [esp+N], 0` nothing reads, in a function that returns a class: the class has a destructor (00732fb0).
- `test r, r; jge; fadd 2^32` after `fild`: the value is unsigned. Its slot, when it is that of a dead parameter, is
  cl's scratch; which parameter's is taken depends on the declared width of the others (0088b100).
- **A loop that counts down to 0 around a body that never reads the counter** was `for (int i = 0; i < n; ++i)`: cl turns
  the counter itself, but the registers follow the source's `i` and `n`. The zero it shares with the test before is a
  literal, not a variable; `mov eax, 5; lea ecx, [eax-4]` are the literals 5 and 1 (00a89680).
- `mov r, a; and r, b` where `a & b` alone gives the other order: the id's constructor cleared the second word first
  (`b = 0; a = p[0]; b = p[1];`), a store cl removes after it has ordered the loads (00a89680).
- `and al, 1; ..; push eax` with no `movzx`: the callee takes a byte (00a89680).
- `mov edi, edi` and `lea ebx, [ebx]` inside a function are padding before a loop, not reads of an argument register
  (006fd9a0, 008732d0). A callee that is only `ret` says nothing of its arguments: a stubbed out call (00a51cf0).
- A `switch` whose jump table sends many values to the block of the `default`: those are the table's gaps, not cases.
  Written as cases with the default's body, the body is compiled twice (009049e0).
- `lea ecx, [p+k]; mov [m], x; mov [esp+n], ecx; jmp`: the store stands before the assignment of the spilled value; cl
  moves the `lea` up, the spill stays (009049e0).
- `call f; mov [esp+10h], eax; mov [esp+14h], edx; fild qword`: one 64-bit variable assigned; written as two halves it
  gets a `sar 1fh` and a second slot (00b322c0). Blocks of their own let two 8-byte locals share a slot.
- `mov r, K; push 1; push r` with r used nowhere else: the constant is a one-word class passed by value (005ef590, 00ba5650).
- `sub esp, 0ch; mov eax, esp; mov [eax], ecx; ..` before a call: a structure of that size passed by value; its members
  as three arguments give three pushes (00ba5650).
- `add eax, -K; cmp eax, 1; ja` is a range test `x >= K && x <= K + 1`; a subtraction in the source gives `sub eax, K`.
- Two registers stepped side by side, one by 1 and one by the element's size: one counter `i` and `data + i * 3`; the
  second is cl's product. A store address `[esi+edx*8+18h]` kept whole, not turned into a pointer of its own, says the
  array's start was a pointer variable set before the loop (`float* d = p->mData;`; 009dc760).
- `fld [p+8]; fld [p+4]; fld [p]` for a sum of squares: the source is `x*x + y*y + z*z` in member order and without
  parentheses; `(x*x + y*y) + z*z` already compiles differently (010187c0).
- `mov edi, [esi-80h]; ..; call [f]; push eax; mov eax, [edi+4]`: `p->m(f(), 0)` with the call in the argument list;
  the vptr is read before the arguments. With f's result in a variable it is read after (0094e650).
- `lea esi, [eax-4]; mov ebx, 4; sub ebx, edi` before a loop, `lea eax, [ebx+esi]` in it: one pointer walked down,
  `for (; last - first > 1; --last)` with `last[-1]` in the body; all three values are cl's (00d9efa0).
- Three `movss` loads and then three stores into the argument area: a vector passed by value whose copy constructor
  reads all members first; written member by member, each load is followed by its store (00d9efa0).
- A local with a frame slot of its own, although a parameter's slot is free where it is stored: the source set it while
  that parameter was still to be read, so its statement stands first, whatever the order of the two loads (00b51c20,
  00a89680).
- `push ecx; mov eax, esp; mov [eax], ..; mov [eax+4], ..; mov [eax+8], ..` after a call whose arguments were not taken
  off: a structure of three words, over the two words that were still there (00e6f5b0).

Exception frames:
- One state and no returned value: a destructor; with a returned `this`: a constructor (0067e830, 00841fd0).
- The slot of `this` is kept when the state's object uses it; a class whose vptr is stored again in its own destructor
  is not `novtable` (007b2900, 0076ed30). Several vptr stores of one base: several bases (0073aae0).

`/Od`, where every slot is a statement about the source (slots below that of `this` are cl's own temporaries):
- `mov [t], 1; jmp; mov [t], 0; mov al, [t]` at the end: `return a && b;` as one expression. A `?:` has its slot there
  too, also with statements in an arm (`p = new T()`; 004c58b0, 0056d080).
- `mov al, [v]` with no `setne`: the function returns the byte type itself, not `(bool)v` (004a7e60).
- **`if (p) { *p = x; [t] = p; } else [t] = 0;`** is placement `new (p) T(x)`; calls in the constructor must not leave
  a value (`c ? (void)f() : (void)0`, not `c && (f(), 1)`), or every later register shifts by one (004281d0, 004b6000).
- **`mov r, [A]; mov [B], r; ..; mov [B], r2` with A never written**: the result of an inline member (`operator->`,
  `operator T`); A is its slot, read before it has a value (0044c4d0, 0048cc20).
- Every object passed by value through its copy constructor takes a slot of 4 bytes more. A structure or an array of
  more than about 60 bytes starts at a multiple of 8; the locals of an inline function do not (0042a8b0).
- `lea ecx, [obj+4]; mov edx, [eax]; mov [ecx], edx`: a member set by a method of the object (`m.SetPos(v)`); without
  the offset cl addresses the member directly (0045aed0). `mov dx, [m]; add dx, 1`: `++` on a `short`.
- A length computed before the call into esi and added after it: `memmove(d, f, l - f) + (l - f)` in an inline function
  with the pointers as parameters; written in place it is computed twice (00475bd0).
- Two words copied one after the other: a 64-bit value; both loaded, then both stored: a structure (004786e0).
- `xor eax, eax; lea/add ecx; mov [ecx], eax; mov [ecx+4], eax; ..`: `memset` as an intrinsic (00568110).
- A returned reference count leaves `add ecx, 1; mov [t], ecx` before the real update: `return n++ + 1;` (004e3260).
- `jmp L1; jmp L2` after an arm: a `return` in an inline function's `if` with an `else` (004b29b0, 0041e990).
- `f()->m(a, p.AsOutParam())`: the object is fetched, then the old pointer released, then the arguments pushed; both
  the object and the released pointer lie in cl's own slots, so the release must be an inline member (004b29b0).
- Operands are evaluated as written: `m->scale * (float)(b >> 4)` and `(float)(b >> 4) * m->scale` differ (004154b0).

### Control-flow shapes, second round (tools/gotofix2.py, 2026-12-17)

What the machine code says about the source, each from a matched Spore function (cl 15.00) unless
it says otherwise.

`/O2`:

- **`&&` / `||` tested half by half against the same variable**: `t == end || v < *it` followed by a second `it != end`
  test that is still there means the second test read `mpEnd` from memory again (an inlined EASTL `insert`); with one
  variable cl threads the jump and the test is gone (00f2ba80).
- **`test eax,eax; jl X; cmp eax,K; jg X`** where one unsigned `cmp; ja` would do: the first half was written on the
  memory (`p->n >= 0 && k <= K`), the second on a variable (00f0b4d0: this
  part comes out right, the function does not match yet).
- **`cmp [p],0; je; .. jmp L; L: mov eax,[p]`**: a `while (*p)` / `for (; D; step)` left with `break`; a guard plus
  `do` reads the value once (006896a0; also 00a23d20, which still differs by a register).
- **A loop whose bottom `jmp`s to its test**: the condition is an inlined function; cl does not turn such a loop round
  (006be6e0).
- **`for (i = a; D; step) if (found) { r = i; break; } .. return r;`** against two returns: look whether the bounds are
  loaded in the loop (written in place) or before it (00edcec0, 0061dfa0).
- **`xor bl,bl` before the first call and `mov al,bl` at the end**: `bool r = false; .. return r;` (00f25490).
- **`xor al,al` at one `ret`, 0/1 in eax at another**: a bool function; `return c;` of a comparison (00ffdbb0). A callee's
  al returned untouched (no `test eax,eax; setne al`): the callee is a bool function too. `test al,al; jne; ret` with al
  left alone: `if (!f()) return false;`, the zero is already there (007638a0, 00d6cab0).
- **`setcc bl` without `movzx`, then `push ebx`**: a bool parameter, the comparison written in the call (00a9bea0).
- **`mov byte [esp+4],al; .. mov eax,[esp+4]; push eax`**: a bool variable passed to a bool parameter (00c471c0).
- **`movss xmm0,[K]; movss [m],xmm0; fld [m]; ret`** where `return 1.0f` is `fld1`: `return c ? 1.0f : 0.0f;` (00da84f0).
- **`sub eax,0; je; sub eax,1; je`**: cases that each have their own `return;` and a default that breaks (01045c30).
- **Every arm of a switch ends in the same call, one on the constant 0**: one variable and one call after the switch, cl
  copied the short tail (00d48b50).
- **`mov ebx,2; .. test bl,2; je; (free); test bl,1; je; (free)`**: `c ? f(x) : S()` of class objects; the flag register
  says which temporary to destroy. One expression, the destructor in the class (00f29410 and two more).
- **`lea eax,[esi+K]; mov [m],eax` with esi dead behind it**: the value went through an `int* __restrict` local; a plain
  store is `add esi,K` (00d94440). The same for `if (p) *p = v;` of an inlined push_back (0071ec20).
- **`push 1; call g; push eax; .. call f`**: `f(g(), 1)`, one expression (00cfa990).
- **A frame larger than the locals the code names**: an object handed to a callee reaches up to the next local; one int
  there is a wrong program, the callee writes over its neighbours (00e848c0, 00e6c860).
- **`and eax,K; xor ecx,ecx; jne; test eax,eax; jne`**: a 64-bit `x & K` tested (00cdff70).

- **A test whose answer is already known** (`test ecx,ecx` right behind the branch that decided it): the source read the
  field again. cl joins the tests of one variable, not of two reads (00a770a0, 00f2ba80). The same second read shows in
  EASTL's inlined `push_back` as two frame slots with the end pointer (006810e0, 00a35ef0): `T* e = mpEnd; mpEnd = e + 1;
  new (e) T(v);`, not the variable the capacity test used.
- **`xor eax,eax` / `mov eax,1` at the ends of a bool function**: one `return A && B && C;`. Returns of their own set
  `al`; in an int function every early return gets its own copy of the ending (00a770a0).
- **`cmp eax,esi; sete al; test al,al; je`**: `bool b = false; if (p) b = p->f() == this; if (b) ..`, the flag set inside
  an `if` and tested behind it (00c26310, 00c236e0).
- **`mov ecx,8000h; test cx,ax` behind a call**: the callee returns a `short` (`GetAsyncKeyState(k) & 0x8000`); for an
  int result it is `test eax,8000h` (00847f90).
- **`movzx dx,al; mov al,[ecx+1]; inc ecx; .. test al,al; jne`**: `for (; *p; ++p) *o++ = *p;`; cl carries the byte round
  the loop by itself, a variable for it in the source changes the registers (0092ce80).
- **Three stores `[esp+8]`, `[esp+0Ch]`, `[esp+10h]` of `w[i] * s` that are read back**: `float f[3]` filled by a loop cl
  unrolled; separate floats stay in registers (009b0cb0).
- **`fild qword` of `x & 7FFFFFFFh:lo`, then of `x & 80000000h:0`, `fchs; faddp`**: `(float)` of an `unsigned __int64`
  (0100d410).
- **`cmp lo; jne; cmp hi; je; cmp hi; jl; jg; cmp lo; jbe`**: one `x == y` and one `x > y` of `__int64`s; `jl` / `jg` on the
  high half means signed, `jb` / `ja` unsigned (0066aa40).
- **A row of `cmp id,K; je` where two arms jump to one ending**: the source wrote the same arm twice
  (`if (id == K) return p ? this : 0;`), cl kept one copy (an AsInterface, 0094e340).
- **A value copied and compared with its own copy behind a call, with no reload** (`mov eax,edi; cmp eax,edi; jne`): the
  source read `end()` again and cl knew the callee writes no memory, because its body stood earlier in the file. With a
  declaration only, `noalias` or not, the field is loaded again; with the body the reloads go (00c7a7d0, EASTL's
  `vector_map::find` behind `lower_bound`; the registers still differ there).
- **`mov eax,[esp+0Ch]; sub esp,8; test eax,eax; jne` with only `add esp,18h` at the end**: the `sub` is the frame, cl
  merged its release with the last call's cleanup (0091ecf0).

`/Od`:

- `xor eax,eax; mov [ecx],eax; mov [ecx+4],eax` through a kept address: an aggregate value-initialized in a constructor.
- Two `jmp`s in a row: a `return` inside an `if` arm of an inlined function that has an `else`.
- An address kept in a slot and used twice for `|=`: the compound assignment is on an inlined function returning a
  reference.
- `mov [ebp-N],1; jmp; mov [ebp-N],0; mov al,[ebp-N]`: one `return A && B;`. `sbb; neg; mov [ebp-1],al`: a named bool.
- The operand order of `comiss` tells `b <= a` from `a >= b`.
- `sub esp,N; push ecx; fld x; fstp [esp]`: the `push ecx` is room for a float argument, ecx is not read.

### Which reading the machine code speaks for, before any compile (tools/firstpick.py, 2026-12-17, Spore `/O2`)

Each sign below was seen in the original code of functions that matched only as a later version; the version it names
is now tried first. With all of them, the first version tried matches 595 of 1,000 learning functions (566 without)
and 803 of 1,198 on the small benchmark (787 without); total matches do not change (728, 986).

- A return block right behind the `if` that skips it, with a later jump back to it (`jne L; or eax, -1; ret; L: ..;
  jne back`): the source returned there and returned the same value again further down. c2 keeps the first return at
  its place and joins the later one to it. One `return` at the end of nested `if`s puts the block last.
  (17 of 3,198 functions; the first version matched none of them, `tails` matched 7.)
- `mov A, [m1]; mov B, [m2]; sub A, B` with B used again later: both operands were read inside the expression, left
  one first, and `m2` was read again afterwards (c2 joined the reads). A variable loaded before the statement would be
  loaded before the left operand. 12 of 13: Spore's 41-byte destructors of global strings (`mpEnd - mpBegin`).
- A load into eax/ecx/edx that is then copied to a saved register in the same block: one variable living across a
  call is loaded straight into its saved register, so the source read the place more than once.
- A function without calls that leaves a value in eax at each `ret`: returning it costs nothing if the source was
  void and fixes the registers if it was not. Not when eax is a zero kept for stores (`xor eax, eax; mov [ecx], eax`)
  or a byte moved through al: returning that adds an instruction.
- Bytes between the locals that nothing in the function touches: c2 packs separate locals, so the locals are members
  of larger objects at fixed places. The first version matched 0 of 35 such functions (the structure version 2).
- Not a sign: a return before the last register is saved. Putting the nested reading first there lost 9 first
  matches on the small benchmark and gained 1.
- Not a sign: which first-form step ran. On 881 functions with both compiled, the in-place form (`regs`) matched
  where the plain one did not 88 times, the reverse 9 times, and no single step turned that around.
- Order cannot add matches: of 66 functions whose version list was cut by the 60 s budget, 400 s matched one more.
- `vsecs` of two runs of the same code on a shared box differ by a third; compare compile counts instead.
