# lift2il64: lift2il for x64

`tools/lift2il64.py` is lift2il's x64 front end (lift2il.py decodes 32-bit x86 only). It takes a function's
machine code from a PE32+ built by MSVC, lifts it to the lift2il IL dialect, writes C++ through il2c's Emitter, and
`check` compiles that C++ and compares it with the original (`tools/x64check.py`). It was written against cl 17.00
(Visual Studio 2012) x64 code, and other versions are untested.

    export C2_CL64="wine /path/to/VC/bin/x86_amd64/cl.exe"      # the compiler command (on Windows, the cl.exe path)
    python3 tools/lift2il64.py il    1401234560 --binary game.exe           # the lifted IL
    python3 tools/lift2il64.py unit  1401234560 --binary game.exe           # C++
    python3 tools/lift2il64.py check 1401234560 --binary game.exe --flags /O2,/GS-,/MD,/GR
    python3 tools/lift2il64.py bench --binary game.exe --sample 1000 --seed 3 --min-size 1 --max-size 100000 --json out.json

Function sizes come from the executable's `.pdata`. A leaf function has no unwind data, so give it `--size N`, or
pass `--index FILE`, a JSON file `{"functions": [{"address": "0x...", "size": N, "flags": [[...], ...]}]}`. The
optional `flags` field gives the flag sets to try for that function, for example `/O1` for the size-optimised ones
or `/EHsc` for the ones with C++ EH. `--flags` gives one set, comma-separated; to try several, separate the sets
with `;`. The default is `/O2,/GS-`. A function whose float compares branch on equality without a parity check
(`ucomiss` then `je` / `jne`, no `jp`) was built with `/fp:fast`: each set is tried with `/fp:fast` first; one with a
parity check never gets it; when the bytes do not say, `LIFT64_FPFAST=1` tries `/fp:fast` after the plain sets (for
code built with it throughout). `--extra-set A,B,..` (repeatable) adds whole flag sets after those, `--only-extra`
tries them alone. A C++ exception frame is read from the executable's unwind data (a `__CxxFrameHandler3` FuncInfo,
`ehinfo64.py`); give such functions `/EHsc` in the index. The C++ names functions `FUN_<va>` and globals `g_<va>`, and x64check resolves
those names to their addresses. Register webs are named `v1001`, `v1002`, ... (variables; `t\d+` is the name of
cl's own temporaries to `ncolsim.named()` and `realize --from-ncol`).

What the lifter writes beyond plain statements:
- packed SSE through the `_mm_*` intrinsics, scalar ops on vectors through the `_ss` ones (`sqrtss` from another
  register as `_mm_move_ss(d, _mm_sqrt_ss(s))`), division by constants, `sbb` / `bt`, variadic calls;
- cl's null-checked pointer adjustment (`lea r, [x+D]; test x, x; jne; xor r, r`, or the `je` form) as
  `nullcast_downD(x)` / `nullcast_upD(x)`: inline helpers that `static_cast` between two classes D bytes apart;
- `rdtsc; shl rdx, 32; or rax, rdx` as `__rdtsc()`, `rol` / `ror` as `_rotl*` / `_rotr*`;
- one signature per callee: when two call sites of one callee disagree (a stale register read as an argument), the
  function is lifted again with an integer register wherever they disagree;
- C++ EH frames (the `-2` UnwindHelp store): the body inside `try { } catch (...)`, rethrown or swallowed;
- `MARKS = True` ends each statement with `//@<address>` (lsearch64), `RETVAR` (off) gives the return value its own
  variable.

The register webs are numbered in address order of their first definition, so the text does not depend on
`PYTHONHASHSEED`.

## Metrics and fixed benches

`tools/x64metrics.py` measures how far a no-match is from the original, from x64check's two listings: `edits`
(Levenshtein distance over the instructions, in-function jumps position-free), `edits_noreg` (the same once every
register is `R` and every `[rsp/rbp+off]` is `[S]`), `mapcost` (register choice and stack layout as a mapping over the
shape-aligned instructions: the pairs that break the majority mapping plus the mappings that are not the identity,
so one different allocation costs about 1) and `regpairs` (our register -> the original's). `lift2il64 check` prints
them and `bench` rows carry `edits` / `shape` / `mapcost`. `edits_noreg` 0 with `mapcost` above 0 means the code is
right and only registers or slots differ.

`tools/lbench64.py make NAME --min 200 --max 1200 --count 300` picks a fixed set of functions by size (from the
index, or `--from LIST`, a JSON list of `[address, size]`), `run NAME --tag T` lifts and checks them (6 jobs) and
writes `work/lbench64/NAME.T.json`, `compare NAME A B` lists the matches won and lost between two runs and how many
shapes got better or worse.

## regfix64: the code is right, the registers are not

`tools/regfix64.py VA --binary EXE` takes the lifter's best variant (or `--src`), and:
1. compiles and compares it: the `regpairs` mapping says which original register each of ours stands for;
2. traces our compile with `c2ncol.py --c2 17.00`, which gives each variable (`v1xxx`) its register;
3. asks `realize.py --from-ncol --want-regs` for the original's register for each callee-saved variable;
4. compares every variant realize keeps and lists the matches (`WORK/<va>/match_N.cpp`).

When no register needs to move, the difference is the stack frame. regfix64 then prints `frameinfo64`'s reading of
each stack address passed to a call. A slot is a return slot when the callee returns that pointer (the hidden return
value of a class returned by value: `T x = f();`, which cl's frame packer places after the named locals); otherwise
it is an out parameter. regfix64 also prints `c2trace.py slots --image --search` (the frame packer against the
original).

## Compiling on a Windows compile machine (`--laptop`)

`lift2il64.py bench`, `lbench64.py run` and `regfix64.py` take `--laptop`: the lifting stays local, the compiles and
compares go to a Windows machine through `tools/laptop64.py` (one upload per chunk of 120 functions, its own worker
pool there; lint off and /W0 as the local bench). The client reads its connection settings from
`a local config file`; nothing about the machine is in the tools. laptop64.py is optional: without it, `--laptop`
stops with a message and every tool runs on the local x64check. Rows carry the same metrics as the local path
(edits, shape, mapcost; regfix64 also needs `regpairs`, which laptop64 computes the same way as x64metrics).

Two more backends of the same runner, picked by environment: `LAPTOP64_LOCAL` (the compile kit directory) with
`LAPTOP64_MSVC_ROOT` (a VS2012 unpack) runs it here under Wine; `LAPTOP64_POD` (`user@host:port`, with
`LAPTOP64_POD_KEY` and `LAPTOP64_POD_ROOT`) runs it on a Linux box over ssh that holds the kit, the unpack and the
game image. For a whole-list bench, run lbench64 itself on that box in many small shards (`xargs -P <cores>`), so
lifting and compiling overlap there.

## C++ EH tables

`tools/ehinfo64.py VA` decodes a function's `__CxxFrameHandler3` FuncInfo: states and their cleanup funclets (each
call, and where its `rcx` points in the parent's frame: a local, a pointer in a slot, a by-value argument's home, a
member of `this`), try blocks and catch handlers, and ip-to-state. `tools/ehobj64.py VA` uses it on constructors whose
every state destroys a member of `this`: it rebuilds the members as classes whose inline constructor forwards to the
original's call and whose destructor binds to the original's through its `FUN_` name. The constructor runs them as
member initializers, so cl writes the original's state machine.

`tools/lsearch64.py` (mutation search: merge / fold / type / order edits scored by x64metrics) is a reference only and is
not part of the release.

## x64check

`tools/x64check.py BINARY VA SIZE SOURCE.cpp [--flags ...] [--warn-clean]` compiles with `C2_CL64` and compares the
target function with the original:
- The bytes outside relocation fields are equal, and the compiled function is no longer than the original
  (trailing int3 and nop padding is fine).
- Every relocation resolves to the address the original uses:
  - a `FUN_/g_/DAT_/PTR_/LAB_<hex>` name is that address;
  - `__ImageBase` is the image base, and `_tls_index` is the slot that the image's TLS directory names;
  - a label inside the function is the same offset;
  - a string or float literal counts as long as the original reads the same bytes there;
  - a thread-local variable compares by its offset in `.tls` (SECREL).

If anything differs, x64check prints an aligned listing of the two functions.

## tidy64

`tools/tidy64.py` rewrites lift2il64's C++ (one statement per line, every operand cast) into plain C++:
- it drops implicit casts;
- it propagates copies and folds single-use temporaries;
- it names variables by what they do;
- it writes frame objects as named structs;
- it declares locals where they are first set.

`tools/tidycheck64.py one lifted.cpp PACKDIR` keeps the most rewritten candidate that still matches and builds
without warnings at /W3. PACKDIR is the per-function folder that `check` and `bench` write under `--work`.

## Result (2026-11-25, a retail x64 game built with cl 17.00, 1,000 functions sampled uniformly from its index)

| size | match | close (<=10% or <=3 insns) | near (<=25%) |
|---|---|---|---|
| <=32   | 82% | 7% | 0% |
| <=64   | 77% | 3% | 1% |
| <=128  | 49% | 3% | 15% |
| <=256  | 14% | 5% | 14% |
| <=512  | 2%  | 1% | 10% |
| >512   | 0%  | 0% | 6% |
| all    | 51% | 4% | 7% |

2% of the functions are compiler-made (adjustor thunks, unwind and catch funclets) and have no source form. A match
uses offsets, stand-in types and `FUN_`/`g_` names; the real types and names are still to come.

## Return slots (`frameinfo64.py`, opts `retslot`)

`frameinfo64.py VA` reads, from the binary alone, every stack address passed to a call: a **return slot** when the
callee returns that same register (`mov rax, rdx` before its ret: the hidden return pointer of a class returned by
value), else an **out param**. regfix64's frame report prints it. `unit(..., {"retslot": 1})` rewrites a named local
filled through a return slot as `RetVal8 x = ((RvObj_FUN_X*)obj)->call();` (RetVal8 has a declared copy
constructor, so it comes back through the hidden pointer) and its reads as `x.v`. Measured on 150 open functions of
a retail x64 game that pass a return slot: no match either way, shape better 2 / worse 28 / same 113, 7 compile
errors (a later use outside the declaring block; `FUN_X_rv` clashing with the function itself). It is therefore
opt-in, not a default variant. The frame packer visits the object by its uses exactly like the plain local, so a
home-slot order like Ff55807's (the local the original places after a callee-saved save) is not explained by the
return slot alone. It is two other things (slots.md 6.3): the lift copies a parameter into a variable at entry
(`v1009 = a0`) and passes the copy, which leaves the parameter's home free for a local where the original's
parameter (passed to the calls itself) refuses every local; and a local the original has smaller (4 bytes) is visited
before an 8-byte one. Ff55807 reproduces the original's whole frame with `a0` in place of `v1009` and `int` for
the two out-parameter locals.

## Parameter copies, out-parameter sizes, `or r, -1`

- `or r, -1` lifts as the constant -1 (cl's short load of -1; the register's old value is not read). Before, the
  lift read the register's previous value (`v = w | -1`), a false dependency that changed allocation.
- opts `pcopy` (a variant whenever a parameter is copied at entry): `v1009 = a0` with no other def of either and no
  address taken becomes a0 itself. cl 17.00's packer leaves a parameter's home to the parameter when its only uses
  are call arguments (slots.md 6.3); the copy frees the home for a local. 300 functions: shape better 14 / worse 16.
- opts `outsize`: a local whose address is only passed to calls is typed by the callee's first store through that
  pointer (1 / 2 / 4 bytes; following register copies of it). The packer visits frame locals by size first.
Ff55807 with pcopy and its two out locals declared int: frame 4 of 4 at the original's offsets, 4 edits left (a
callee-saved register for the second `lock xadd`'s -1: ebp in the original, eax here, also 1 byte of `test`).

## Interlocked decrement / increment

`mov|or r, -1; lock xadd [m], r; dec r` (or `add r, -1`; r may be a copy of a hoisted -1) lifts as
`r = _InterlockedDecrement(&m)`, and the `1 / xadd / inc` form as `_InterlockedIncrement` (opts `noxaddfuse` turns it
off). That's cl's own expansion of the intrinsic. With the xadd's result as a variable of its own, the chain splits
from the hoisted -1 and takes another register (port-1700.md 13). Ff55807 matched with it, plus the pcopy and
`ret void` variants and its two out locals as int.

## Zero pairs, byte webs, submit-clean output

- opts `zeropair` (a variant when the lift has a literal 8-byte zero store): `*(__int64*)(p+N) = 0` as two int zero
  stores. While a register holds a known 0, cl stores 0 through it (`mov [m], rbp`); `mov qword ptr [m], 0` is two
  adjacent int zero stores combined late (immcand.md 7). Ff0ab54 matched with it.
- opts `bytewebs` (a variant when a web qualifies; Lifter.byte_webs): a web whose every def writes a byte (8-bit
  destination, movzx from a byte) and whose every read is an 8-bit register read is declared unsigned char. Wider,
  its zero def becomes `mov ecx, edi` instead of `xor cl, cl`. F884e1f matched with it.
- Intrinsic casts are `(long*)`, not `(long volatile*)` (same code; volatile in a function body is refused at
  submit), and locals that are declared but never referenced are dropped (C4101 at /W3 is refused as Q11).

## Intrinsics, packed doubles, big frames (the x64 game unsupported sweep)

Of 95 functions in a 1,800-function the x64 game bench that did not lift, 71 lift now:
- frames over a page: `mov eax, N; call __chkstk; sub rsp, rax` is the prologue's `sub rsp, N` (a big local)
- `[rsp + frame]` read: `_ReturnAddress()`; lea of it: `_AddressOfReturnAddress()`
- `rep stos{b,w,d,q}` / `rep movs*` (rdi / rcx / rsi dead after): `__stosd((unsigned long*)p, v, n)` and kin
- one-operand `mul` / `imul`: 64-bit `__umulh` / `__mulh`, or `_umul128(a, b, &hi)` when both halves are read;
  32-bit: a 64-bit product. (`mul` + `cmovo` + `cmovb` is cl's `new T[n]` size: not lifted.)
- `/fp:precise` equality: `jp T; jne T` is `a != b`, `jp past; je Y` is `a == b`
- scalar idioms: `movd x, r32` feeding only `cvtdq2pd` is `(double)int`; `cvtps2pd` / `cvtpd2ps` on scalars;
  `pxor x, x` (the break before cvtsi2sd); `andps/andpd x, mask-in-a-register` is fabsf / fabs (xconst);
  `sqrtsd` is sqrt; `movss/movsd x, y` into a scalar web is a copy
- packed doubles: a third vector kind d = `__m128d` (`_mm_*_pd`, `_mm_shuffle_pd`, `_mm_cmp*_pd`, `_mm_move_sd`,
  `_mm_*_sd` on a vector, `_mm_movemask_pd`, `_mm_loadu_pd`); also `pshufb` (`_mm_shuffle_epi8`), `popcnt`
  (`__popcnt`), `stmxcsr` (`_mm_getcsr`)
- an incoming xmm value (an entry register, a call's xmm0) ties a web to a scalar only when a non-call
  instruction reads it (a call's argument registers are maybe-reads); a vector whose result is read only as its
  low lane is written through `_mm_cvtss_f32` / `_mm_cvtsd_f64`; a stack slot used as two vector kinds is two
  variables
Bench (all 1,800 rerun): no match lost, shape better in 134 and worse in 60; none of the 71 match yet (nearest 5).
Left: `new T[n]` (4), unaligned argument slots (4), computed TLS offsets (3), cpuid / bsf / ldmxcsr, one
variable typed vector and float (F7920fc).

## Local widths, float mode (shape-gap survey)

A survey of 399 the x64 game near-misses (shape > 6; norm rows aligned register-blind) found, besides allocation knock-on
(register copies, spills, frame size), two lifter causes:
- an address-taken local was declared by its widest token, and `&local` (the `s0=&` lea) is a 1008 token: a slot
  only ever stored as int became `__int64`, and cl sign-extends into it (`movsxd` / `cdqe` where the original has
  `mov r32`). The address-of token no longer counts toward a local's width. Bench: shape better 230 / worse 19,
  F5cb2a9 matches.
- float compares with no equality branch say nothing about /fp: fp_mode now returns "compare" and flag_sets tries
  /fp:fast as well (`comiss a, b; jb` is a < b under /fp:fast, but !(a >= b) under /fp:precise, so it is not
  evidence). Bench: shape better 147 / worse 0.
Also seen: 0x1429... lazy resolvers (`if (!g_fn && g_get) g_fn = g_get(hash)`) reload globals and locals right
after storing them: volatile in the source, refused at submit.

## new T[n]

cl computes `new T[n]`'s size as `mov eax, sizeof(T); mul n; mov d, rax; cmovo d, -1` (count * size, -1 on
overflow), and adds `add d, 8; cmovb d, -1` when T has a destructor (the array cookie). Lifter.new_size lifts the
first as `d = newsizeS(n)`: a new-expression of an S-byte class whose operator new[] returns its argument, so cl
emits the same sequence and the allocation after it (the x64 game's inlined MemoryManager: `if (g_state != 2) init(&mm,
&g_state); Allocate(&mm, size, 0, 0)`) lifts as itself. Fd60db7 is then 2 edits off (a load scheduled above a
store). The matcher takes the forms seen in the x64 game: the cmovo on rax itself or on a copy, the -1 loaded in between
(`mov rax, -1` after the copy), unrelated instructions interleaved. Of the x64 game's 19,855 open functions 40 have the plain
form (34 lift now; the rest fail elsewhere) and 17 the cookie form. Where T has an inline constructor cl inlines
its element loop with a biased pointer (`lea rcx, [rax + 2]` for F6266ce), which a lifted loop does not
reproduce: both that and the cookie form need T rebuilt (ctor from the loop body). The cookie form is not lifted: a probe (T with a ctor, a dtor and that operator new[], /O2 without /EH)
gives the original's code exactly: size, inlined allocator, `test rax, rax` null check, the count stored as a
dword at the block, the ctor loop inlined. Lifting it means rebuilding T (ctor from the loop body) and the class
operator new[] from the allocation.

## Kept unused loads, INT_MIN

The original sometimes keeps a load nothing reads (`mov rax, qword ptr [rax]` on a pointer a call returned). The
lifter writes it as a bare `(*(T*)(x));`, which cl drops. Variant `deadload` (offered when such a statement is not
the vtable read of a virtual call through the same pointer on the next line) writes it as a read of a volatile
member: `struct DeadLoad_T { volatile T v; };` and `((DeadLoad_T*)(x))->v;`. cl keeps that load, and the lint takes
a volatile member where it refuses a volatile cast (Q1). The same variant takes a frame local that is only ever written (a kept `mov dword ptr
[rsp + N], 0`: in the original, cl's own flag variable for temporaries built in one arm of a conditional) as a local
of `struct Kept_T { volatile T v; };` whose member takes the stores. The vtable read of a virtual call is left alone
when the call follows within three statements (an argument may be set up in between).

`-2147483648` is unary minus applied to an unsigned literal in MSVC (C4146, refused as Q11, and +2^31 in an
`__int64`); every lift writes INT_MIN as `(-2147483647 - 1)`.

## Near-miss causes (a classified sample), and the rules from it

A sample of 360 open functions of a retail x64 game, 1 to 20 edits off (every variant compiled, the best kept), was
bucketed by the differing rows of each best diff. The largest groups are allocation and scheduling (a register copy
more or less, a callee-saved save placed elsewhere, instructions in another order); the lifter-side groups are
small. Rules and variants from it:
- `nulljoin` (a variant when the original has an unthreaded null-check join, `kept_null_joins`: `test r, r; je T`
  with T starting `test r, r; je` again): `if (p) p = *(T*)(p + N); if (p) ..` becomes
  `p = p ? ((Acc_N_T*)p)->Get() : 0;`, the load as an inline accessor in a `?:` arm (opt.md 8.1 item 6: the inlined
  accessor leaves a copy at the join's head, so cl does not thread the arc). Where the pointer is loaded before a
  branch and still used on the other side, the original's registers need the arm to read the member afresh inside
  the branch (`T* c = this->m; o = c ? c->Get() : 0;`); the variant does not write that.
- a call through a pointer in a global (`call qword ptr [rip + X]`, an import slot) is written through a declared
  function pointer, `extern R (*g_X)(A);` and `g_X(..)`, when the global is read nowhere else and called with one
  signature (`global_fnptrs`, a rule). The same code as the cast through a byte array; the source reads plainly.
- `shortwebs` (a variant when a web qualifies; `Lifter.byte_webs(2)`): a web whose every def writes 16 bits
  (`movzx r, word`, a 16-bit destination) and whose every read is a 16-bit register read is declared
  `unsigned short`. Wider, cl compares it as `cmp ecx, 10` where the original has `cmp cx, 10`.
- `argtrim` (a variant when a call's argument registers have a hole: one nothing sets before the call while a later
  one is set): the call takes only the arguments before the hole. The later register holds a caller temporary (an
  index the code also addresses with), not an argument; read as one, the hole was a never-assigned variable that
  cl loads from a stack slot.
- `slotstruct` (a variant when a home slot whose address is taken is split by offset, `v_lh1` and `v_lh1_2`): the
  slot as one struct local (`struct { unsigned short f0; unsigned char f2; } v_lh1;`). Split, a part that is only
  stored is dead to cl and its store dropped, while the callee reads the whole object through the pointer.

On the 360: matches 3 -> 5 (one `shortwebs`, one `slotstruct`), edits 3720 -> 3668, 11 closer and none further
(argtrim 6, shortwebs 3, slotstruct 2). `nulljoin`, on the 22 open functions with a kept join (15 have the lifted
`if` form): 5 closer, 3053 -> 3038 edits, no match.

Other groups (not lifter fixes, or not fixed yet): a leaf function's index span running over a second, unreferenced
leaf function (the original's tail is another function); a null-check the original keeps after an inlined lookup
(threading, opt.md 8.1); a tail call the original makes where the lift has an escaped local (cl 17.00 x64 makes no
tail call while an address-taken local is in scope; a block-scoped one allows it before a direct call, not before a
virtual one); `je L; jmp F` where cl writes `jne F` for every if / switch form tried.

## Near-miss causes, second pass

The same sample, its constant, load, compare, width and tail-call groups split by hunk. Rules (always on) and
variants from it:
- a byte result (`Lifter.byte_ret`, a rule; variant `retwide` keeps the old reading): when some ret's rax is
  written as al alone (`mov al, 1`, `xor al, al`, setcc) and every other one is that or `movzx eax, r8` (cl's
  return of a bool variable), the function returns `unsigned char`. Typed by the widest write the mix was
  `__int64`, and cl wrote `mov eax, 1` / `xor eax, eax`.
- byte webs take a 32-bit `xor r, r` def when another def of the web writes the byte (`xor edi, edi` and
  `mov dil, 1`: the arms of a bool), and count a byte write that joins the web of an earlier def.
- `and eax, 0x8f; cmp al, 9` (`masked_byte_cmp`, a rule): a byte compare of a register whose every def is a 32-bit
  `and` with a mask below 0x100 is the source's 32-bit `(x & 0x8f) == 9` (cl compares the low byte, the rest being
  known zero). Lifted as a byte compare, cl narrows the load and the `and` as well (`movzx eax, byte ptr [m];
  and al, 0x8f`). Only with a mask and a constant below 0x80, or an equality / unsigned branch after it.
- `*m -= 1; if (*m == 0)` (`dec dword ptr [m]; jne`, a rule) is `if (--*m == 0)`; as two statements cl reloads
  the counter for the test (`cmp dword ptr [m], 0`).
- `test word ptr [m], dx` reads dx: capstone leaves the register operand of a memory `test` out of its reads, and
  the parameter was lifted as a never-assigned variable.
- `selarm` (a variant when the form occurs): `p = b + N; if (c) p = *(b + N);` (an inline buffer, or its heap
  pointer stored in the same place) as `p = !(c) ? b + N : *(b + N);`. As an if, the assignment dominates the load
  and cl reads through p (`lea rdx, [r8 + 0x18]; .. mov rdx, [rdx]`); as ?: it loads `[r8 + 0x18]`.
- `fneg` (a variant when a float compare is negated): `if (!(a <= b))` / `!(a < b)` as `a > b` / `a >= b`, the
  exact fall-through of `comiss a, b; jbe` / `jb`. Negated, cl can compare the other way round
  (`movss xmm0, b; comiss xmm0, a; jae`); a matching function compiles the negated form to the original, so it is
  not a rule.
- `xleft` (a variant when a call has both rcx and xmm0 written): the call takes rcx when only calls read it and
  xmm0 is also read by other instructions (a `comiss` before the call: a leftover, not the argument). As a rule it
  won as often as it lost (a float argument that is also stored, a variadic double).

On the 360 (every variant, the best kept): matches 5 -> 7 (one `masked_byte_cmp`, one `xleft` with `pcopy`),
edits 3668 -> 3577, 26 closer and 1 further (a function whose dx parameter had been the never-assigned variable).
The byte result applies to 43 of the 360, the masked compare to 5, the decrement to 8 (5 closer); of the 26
closer, `xleft` is in the best variant of 11, `selarm` of 3, `fneg` of 2.

Looked at and not fixed: `je L; jmp F` (again: switch, if chains, int / __int64 results, /O1, /Ox, /Gy,
/hotpatch, /Zi, /EHsc all give `jne F`); a bool built from `||` whose 0 arm is `xor edi, edi` (cl writes
`xor dil, dil` or `xor al, al` for every bool / unsigned char form tried); `n ? data : 0` and `n ? data + n : 0` kept
as two tests (an inline accessor pair brings the shape closer but not the registers); an `eh vector destructor
iterator` tail call in a destructor (needs the class rebuilt); `cmp eax, [m2]` where the lift gives
`cmp [m1], eax` (the operand order of an `==` whose operands are both loads).

## Near-miss causes, third pass

The same sample again, its constant, load and compare groups split once more (zero kept in a register or stored as
an immediate, a fresh `xor` or a copy of the zero register, a load the original repeats, `test` or `cmp`). Rules
(always on; each has an opt that turns it off):
- an int compare result (`Lifter.setcc_wide`, a rule; opts `nosetwide`): `xor eax, eax; cmp ..; sete al`, a setcc
  whose register's one reaching def is a 32-bit `xor` of itself, is cl's int-wide result (`int r = a == b;`, a
  function returning int). The bare `sete al` is a byte result, and the byte return rule no longer counts this form.
  The compare's register operand that holds the zero (`cmp qword ptr [rbx], rax`) is cl's own late substitution of
  the literal 0 (immcand.md 7.3). Read as a byte, the function returned `unsigned char` and cl wrote
  `cmp qword ptr [rbx], 0; setne al`.
- a word immediate store (`Lifter.word_pair`, a rule; opts `nowordpair`): `mov word ptr [m], 1` is two byte stores,
  `*(unsigned char*)m = 1; *(unsigned char*)(m + 1) = 0;`. cl 17.00 never stores a 16-bit immediate (immcand.md
  7.1: a length-changing prefix; it loads the value into a register and stores that), so the original's is two
  adjacent byte stores it combined. Not for a named frame slot (a home slot or a scalar local, where the halves
  would become two variables).
- a byte result's own web (`Lifter.byte_keep`, a rule when the function returns a byte; opts `nobytesplit`):
  `mov al, 1` / `xor al, al` / setcc keep the rest of the register, so their read of it joined every value rax held
  before (a pointer loaded into rax, a call's result) to the result's web, and the pointer was declared with it.
  When every use of the byte is an 8-bit read or the ret of the byte result, the partial write starts a web of its
  own (the pointer and the call results get their own types and variables).
- the byte result takes a call's result (`Lifter.byte_ret`, opts `noretzero`): a call whose result reaches a ret
  only on the zero arm of its own test (`call f; test rax, rax; je R`, R returning rax unchanged: cl reusing the
  known 0 for `return false`), or whose result is otherwise read only as al (`test al, al`: a bool callee, the
  function's `return f(x);`), no longer stops the byte reading. A recursive call is no longer declared ahead of
  the definition (the two return types disagreed once the result was a byte).
- a 16-bit result (opts `noretword`): the byte rule for `xor ax, ax` / `mov ax, word ptr [m]`, the function returns
  `unsigned short`.

Variant:
- `framelea` (offered when it changes the text): the frame object takes an address-taken slot above the accessed
  ones. A slot only lea'd (its address passed to a callee, never read or written here) above the last slot the code
  reads or writes becomes a field of the same object, not a local of its own; as two locals cl may order the slots
  and size the frame differently. As a rule it lost on 3 of the 14 functions it changes.

On the 360 (every variant, the best kept): matches 7 -> 7, edits 3577 -> 3522, 12 closer and none further. By rule:
the int compare result and the word pair together 1 (10 -> 5), the word pair 2 more (16 -> 10, 20 -> 19), the byte
result's own web 2 (11 -> 2, 11 -> 6), the call result in a byte return 4 (17 -> 7, 13 -> 8, 11 -> 3, 19 -> 18),
`framelea` 3 (1 or 2 edits each); outside the sample `framelea` matched a function that passes the address of one
field to a callee and of the object to another. The 16-bit result changed one function and no edit.

Looked at and not fixed:
- a kept null test after a hash-table lookup (`cmp [rax], key; je F` .. `F: test rax, rax; je miss`, 4 functions 2
  edits off): every arc into F has the pointer tested non-null, and cl drops the test in the lift for every form
  tried (an inline find returning the entry, `found = 0` on the miss arcs, `?:` with an inline accessor, a
  `_ReadWriteBarrier()` before the test, a volatile read). The barrier not keeping it says the test is removed by
  the dominating compares, not by the join threading of opt.md 8.1.
- a ring buffer's previous slot, `(i + N - 1) & (N - 1)` over an array of 24-byte entries: cl folds every spelling
  tried to `dec; and` (plus / minus 1, `% N`, a 64-bit index, int / unsigned, `!`, `1 - (i & 1)`, `(i & 1) ^ 1`
  gives `not`) where the original keeps `inc` / `add 0x1ff` and an `lea` of the array offset.
- a release through a ref-count at the end of a function as a tail jump (`add rsp; jmp [rax + 8]`) when the
  counted pointer is an address-taken local: a struct with an inline destructor gives the code exactly but a
  `call`; a block-scoped local, the pointer as an unused fourth parameter, a member function returning the
  pointer through a hidden slot do not get the jump either (cl 17.00 makes no tail call while the local's address
  has escaped; without the local a void virtual call is tail-called).
- `mov ecx, [m]; and ecx, 2; je` where cl writes `test byte ptr [m], 2` for every `&` / bitfield / bool form tried
  (a volatile read gives `test al, 2`); `xor ecx, ecx; cmp eax, ecx; sete cl` where cl writes `test eax, eax` for
  every `== 0` / `!` form and flag set tried (the function is not 16-aligned: perhaps not cl 17.00 C++).

## Layout readings, aligned vector globals

- opts `layout`: `dupret` (a goto to a short tail ending in `return` becomes a copy of the tail: the source's early
  returns), `gotos` (no structuring, address order), `elseswap` (every if / else's arms swapped, condition negated).
  Measured on 590 the x64 game near-misses (295 under 150 bytes, 295 mid): one of them beat the 4 usual readings in 41
  (dupret 25, gotos 13, elseswap 3), best edits -0.8% overall, no match. dupret and gotos are appended to the
  variants; elseswap is opt-in.
- a global read or written as a 16-byte vector (at a 16-aligned address) is declared
  `extern __declspec(align(16)) unsigned char g_X[];`: as a plain char array cl moves it with movups / movdqu where
  the original has movaps / movdqa (4% of small near-misses).

## EH local objects (`tools/ehlocal64.py`)

For a function whose FuncInfo states destroy one local of its own frame (`[rsp + off]`, ehinfo64's ("frame", off))
and that has no try / catch, ehlocal64 turns the lift's frame region (`lframe`) into an object of a class whose
inline destructor is the cleanup funclet's destructor D lifted (`inline __int64 ehdtor_D(__int64 a0)`; a leaf D
without .pdata is lifted up to its first ret). cl then writes the funclet and the state table: its own copy of the
destructor stands in for the original's out-of-line one, and the checker takes it. The normal path's inlined copy
of D, at each point where ip2state leaves the object's state, is found by aligning D's compares, branches, calls,
stores and arithmetic (register moves, loads and lea vary with the caller) and its statements are dropped (MARKS).
Variants: function or block scope (the block ends with the last top-level statement before the state's end: a
block-scope local or a temporary destroyed before the code after it), and the object's size (what the body touches,
or the gap to the next used slot / the frame's end, less 0, 8 or 16 bytes).
the x64 game: of 749 open EH functions, 175 destroy only frame locals; 37 qualify today, 4 match straight from the tool
(F543488, F64509f, F99aec2, F4137cd: a functor {vtable, owner} on the stack around one call).
Fc8db16 matched by hand: the temporary is the argument of an inlined base constructor
(`base_init(this, f())`), which the tool does not write (7 edits). Not handled: several locals, try / catch, locals
reached through a pointer in a slot ("framep"). tidy64 takes the result: a bare `{ }` block, the frame object as
`struct Locals { fields; ~Locals() { .. } }` declared where the block declares it, and the ehdtor_ helpers tidied
as units of their own (no typed globals; the body leaves globals they use untyped).

## Not yet handled

Every instruction the lifter refuses or has not met on a lifted path: [lift2il64-unsupported.md](lift2il64-unsupported.md).

- Re-rolling loops. cl rotated and duplicated the loop tests, so the goto-shaped lift gets re-optimised
  differently. This is the main cause of misses above 128 bytes.
- x64 C++ EH beyond try / catch (...) and ehobj64's constructors: other objects with destructors.
- Parity float branches and one-operand mul / imul.
- Hidden return slots. A class returned by value is lifted as a named local and a pointer, not as `T x = f();`, so
  cl can place its slot elsewhere (frameinfo64 finds these slots).
- Register choice beyond what regfix64 can ask realize for.

## Near-miss causes, fourth pass (hand-worked near-misses)

137 open functions 1 to 4 edits off were worked by hand; the lifter-side causes from them:
- float bits through a stack slot (`Lifter.slot_tys`, `bit_slots`, a rule; opts `nobitslot`): a frame slot stored as
  a float and loaded as an int of the same size, or the other way round (`movss [rsp + N], xmm0; mov eax,
  [rsp + N]`), is cl copying the float's bits. The access of the other kind is written through a pointer to the
  slot, `*(int*)&v_lh2`. Lifted as the declared variable with a cast, the copy was a conversion (`cvttss2si`), and
  an int stored into a float slot (`float = (int)x`) warned C4244, refused at submit. When every int store into the
  float slot stores a known 0 (`mov [rsp + N], ebx` with ebx zeroed: the source's `x = 0.0f`, cl storing its zero
  register), the store stays a value, written `v = (float)(..)`: as bits cl no longer keeps the 0.0 it compares
  against in a callee-saved xmm.
- early returns under `dupret` (`early_returns`; opts `noearlyret`): `if (c) goto L; ..; return x; L:;`, a short
  tail ending in a return just above its label, is `if (!c) { ..; return x; }`. As a goto over the tail cl lays the
  return out where the label's code goes and merges later identical returns into that one; the early return keeps
  the original's order. `earlyret` applies it outside `dupret` (the plain structuring did not produce the form in
  the samples).
- `keeptest` (a variant when `kept_hit_tests` finds one): an inlined hash-table find whose hit arc keeps a null
  test, `F: test r, r; je miss` where F is reached only by jumps `cmp [r + N], key; je F` and not by falling
  through. Every arc into F has r tested non-null already, and cl threads the test away for every plain spelling
  (an inline find returning the entry, `found = 0` on the miss arcs, `?:` with an inline accessor, a barrier). Read
  through an inline function returning a 16-byte struct, `t = hold16p(r)` (`hold16(p).p`, a struct returned through
  a hidden slot), the value is no longer the one the dominating tests saw and cl keeps the test. The source shape is
  the table's `find()` returning an iterator `{entry, end}` by value. An 8-byte struct (returned in rax) does not
  keep it.
- `tailblock` (a variant when the original tears its frame down and jumps to a callee, and the lift has locals
  whose address is taken): cl 17.00 x64 makes no tail call while an escaped local is in scope. The escaped locals
  (and the variables that carry their addresses) are declared in a block that ends with the last statement naming
  them, and a virtual call followed by `return` is written as a call through a function pointer read from the
  vtable: a member call through a `vcN` class is not tail-called even with the block. Not reproduced: an original
  that takes the address of a parameter's own home slot and still tail-calls (every spelling of `&a1`, a by-value
  struct parameter, a block-scoped copy, keeps the call, or moves the slot).
- `joinrel` (a variant when the lift fused a kept `lock xadd [m], r; dec r; jcc` release and the lifted text has a
  release right after an if/else, followed by another release): cl 17.00 folds an xadd whose result is dead to
  `lock dec` unless the -1's copy chain meets two definitions (port-1700.md 13a and 16). The original kept it
  because each path into the join released the same object with its own -1, and a later pass merged those
  releases into one block and hoisted the -1 to one `or r, -1`. The variant copies the join's release (the
  `t = &..; c = _InterlockedDecrement(t); if (c == 0) { .. }` group) into the end of both arms. It never invents a
  release: with no if/else before it, or no release after it, the text is left as is. Two releases of one object
  back to back with no if/else before them (a temporary and a copy) keep the xadd for a reason this does not cover.
  On the one function seen with an if/else before the kept xadd: 5 edits and a wrong length -> 2 edits at the right
  length, the xadd exact (the rest is one argument load's order).

On the 137 (every variant, the best kept, lint off): matches 0 -> 11 (6 `keeptest`, 3 `tailblock`, 1 bit slot,
1 early return), edits 375 -> 345, 13 closer and none further; every match also passes with the lint on. On 338
other open functions (240 no-match, 60 that did not build, 60 that did not lift, the 6 matches; at most 1,200
bytes): no match won or lost, no new build failure, edits 15553 -> 15529, 8 closer and none further (bit slots 4,
`keeptest` 2, `tailblock` 2).

Bench note: the compile kit's diff compares instruction text, so a candidate can be no match with 0 differing rows (the
same instruction in another encoding: `cmp ax, imm16` as `66 3D iw` against cl's `66 83 F8 ib`, a longer jump, a
rex prefix). Rank such a row by its byte-differing instructions (relocation and displacement fields masked) rather
than as 0 edits. A "relocation target differs at +N" error when the code is a different length is the comparison
reading the original's bytes at our relocation's offset (the instruction moved), not a wrong target: the lift's
lea target was checked right in both cases looked at.

Looked at and not fixed: an original that takes the address of a parameter's home slot and still makes its tail
call (above); a second kept null test at a function's end before a release call, after the lookup's own (wrapping
it as well does not keep it); a 4-byte local whose address the callee returns (a constructor returning `this`),
which outsize cannot type, leaving the frame one slot off.

## Call arities from the call's own block (`argnear`)

From one 4 KB /O2 function worked by hand, whose calls the lift gave invented float arguments
(`(float, float, float, float)` for calls that take two pointers, `this` alone, or a third integer argument the
original never sets):
- `argnear` (a variant when any call is affected; `ARGNEAR = True` makes it the default): an xmm register is an
  argument only when the call's own block (since its last call) writes it and nothing but the call reads that
  value; a trailing integer argument register written only in another block is not an argument (another
  statement's value still in the register); and when the call sites of one callee disagree, the arity most of them
  set wins, not the longest. On that function the three direct callees get their real signatures and the
  differing instructions go 811 -> 674.
- As the default for every function it is mixed (near 128: edits 21.8% -> 22.9%, its one match lost; mid 300:
  shape 27.9% -> 27.2%, one new build failure), so it is a variant.
- `nop dword ptr [rax + rax]` (loop alignment) reads no register: as a read of rax it joined every value rax held
  around the loops into one variable. No change in the compiled code on that function or the near bench.

`lbench64 run` caches each compile by the lifted text, flags, address, compiler command and `--set` values
(work/lbench64/cache, `LBENCH_NOCACHE=1` to skip): a rerun compiles only what a change touched (near: 58 s -> 6 s).
