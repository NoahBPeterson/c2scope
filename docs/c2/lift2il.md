# lift2il: retail x86 code to C++ that recompiles to it

Support matrix: [lift2il-matrix.md](lift2il-matrix.md).

`tools/lift2il.py` lifts a function's machine code to c2's IL at Lower's entry (the dialect `c2il.py` dumps);
`tools/il2c_lift.py` writes that IL as C++ through `il2c.py`'s emitter. Compiled at the binary's flags, the C++ should
give the original bytes back. 32-bit x86 only, MSVC 7.1 / 8 / 9 (c2 13.10, 14.00, 15.00).

```
il2c_lift.py lift BINARY VA --size N --c2 BUILD [--partial] [--outline]
```

- `--c2` names the build the binary came from: it decides the IL's float types (4004/4008 on 13.10, 5004/5008 later).
- `--partial` writes what lifts and a `/* lift2il: unsupported <what> at <va> */` comment at each construct it cannot
  lift (an EH shape it cannot write leaves the plain body, the EH states as comments): a draft of a big function, never
  a match.
- `--outline` prints one line per basic block (size, memory reads / writes, named calls, how it ends, loop heads, the
  EH frame) instead of C++: for functions too big to read as code.
- With a corpus (`corpus.py`'s JSONL: an image, rows of VA / size / relocation mask), `il2c_lift.py check` lifts,
  compiles and scores a sample (`lbench.py`'s scorer).
- `l2c_search.py CORPUS VA...` (or `--from CHECK.jsonl`, the DIFF rows of `il2c_lift.py check --json`) takes the
  near misses further: it compiles every single rewrite of the lifted C++ that leaves what it computes alone
  (adjacent independent statements swapped, a compare's or a commutative operator's operands exchanged, two
  declarations swapped, a temporary's signedness, a reference alias that shifts the symbol keys behind register
  ties: symkeys.md) and keeps the closest, for `--rounds N`. On 442 register / copy / schedule near misses it matched
  47; on Spore's 124 large near misses, 4. A variant is never proved equivalent: a MATCH is the original's bytes, a
  DIFF only the search produced is a lead.

## How it works

1. capstone, then the CFG; switch tables (`cmp r, N; ja D; [movzx r, byte [r+B]]; jmp [r*4+T]`) are found first, and
   the instruction list stops at the tables inside the function's bytes.
2. The stack: esp tracked from the entry, so `[esp+d]` and `[ebp+d]` name one frame slot (`_aN` an argument, `_lN` a
   local). The prologue (callee-saved pushes before any write, also shrink-wrapped ones past the first branch, frame
   setup, `push ecx` slots) leaves no tuples.
3. Register webs: reaching definitions over the CFG; one web is one variable. ecx read from the entry is `this`.
4. One IL tuple per instruction pattern; calls take the pushes and stores since argument setup began. The calling
   convention is inferred (the callee pops: `__stdcall` / `__thiscall`; ecx written for the call: `this`; cl merges
   cdecl cleanups across consecutive calls).
5. il2c_lift writes C++: control flow structured by il2c (if, if / else, do-while), callees declared from their call
   sites, then clean-ups that matter to cl's register allocator (dead copies dropped, single-use temporaries inlined,
   address-only locals sized to their frame room).
6. No goto, ever: what the structuring left as a jump is rewritten by `tools/degoto.py` (below, "No goto") into early
   returns, break / continue, loops, if / else and && / || conditions; a lift with no goto rewrite that matches is
   UNSUPPORTED, never a goto.

Globals and callees are named by address (`g_<va>`, `FUN_<va>`), with the binary's relocations deciding which
constants are addresses.

## What lifts

| construct | as |
|---|---|
| if, if / else, else-if chains | il2c's structuring of forward branches |
| while, for, do-while | cl rotates them into a guard and a bottom test: `if (c) do { .. } while (c);` |
| break, continue, early return, && / \|\| | degoto's rewrites of the jumps the structuring rules do not place ("No goto") |
| dense switch (jump table, byte-indexed two-level tables) | `switch (x) { case N: .. }`, the case labels at their code |
| sparse switch | cl's compare tree, lifted as if-chains |
| `c ? x : 0`, boolean results | `setcc`; `sbb` masks folded into selects |
| calls | cdecl / stdcall / fastcall / thiscall, virtual calls (`il2c_vc` stand-in classes), function pointers, imports, recursion |
| structs and classes passed by value | `*(S*)(base + off)` for a dword copy; a class with its copy constructor `FUN_<ctor>` |
| integer arithmetic | signed division by constants (magic numbers), `rep movsd` as memcpy, `rep stos` as memset |
| x87 | arithmetic incl. integer operands (`fimul` ..), `fsqrt` / `fabs` / `fsin` / `fcos` / `fpatan`, compares through `fnstsw` + `test ah` (incl. the parity forms, NaN-exact) and `fcomi` / `lahf`, float returns (typed double), `_ftol` as `(int)x`, values merging at joins |
| `__int64` (register pairs) | `add/adc`, `sub/sbb`, constant `shld`/`shrd` shifts and `and`/`or`/`xor` on a pair, as one `__int64` operation; the pair's inputs are a call's edx:eax (through `mov` copies), a memory pair (also each half loaded separately), `cdq` / zero, constants, or another such value; its consumers a pair store, the compare chain `cmp hi; jl/jg; cmp lo; jb` as one compare, an `__int64` return in edx:eax, or the halves split back out (`lo = (int)t`, `hi = (int)(t >> 32)`) for other readers. A fold is kept only when every reader of what it drops is accounted for (`find_i64`). Not joined: two halves of unrelated origin (cl compiles `(hi << 32) \| lo` as real code) |
| SSE | scalar float / double; on Spore, `cvtss2si`, the floor / ceil sequences and the `maxss` / `minss` clamps as the vetted helpers of spore-decomp `match/include/sse_helpers.h` (`SseRoundToInt` ..), and on cl 15.00 `fistp qword` as `X87RoundToInt64` |
| TLS | `__declspec(thread)` globals |
| C++ EH (`__CxxFrameHandler3`) | static initialisers, constructors / destructors (incl. polymorphic), RAII locals, `new` with a class `operator delete` (incl. placement), `try { } catch (...) { ..; throw; }`; every other shape, and `__try`: "Exception handling" below |

C++ EH needs C++ linkage (an `extern "C"` function is nothrow under /EHsc, so cl drops the states).

## What does not lift yet

- jump tables of other shapes (an index bias, computed jumps);
- `__int64` values whose halves arrive from unrelated places (a 64-bit local split across registers);
- 3DNow!, SSE3, SSSE3, a vector argument in an xmm register;
- a jump through a pointer at the end of a function: how many arguments go along;
- hand-written assembly that is entered in the middle or goes on in code other functions run too (C runtime helpers);
- member functions called from a C unit, `this` reassigned.

## /Od mode (`tools/il2c_od.py`)

Selected when a corpus row's flags contain `/Od` (`lbench.py`), or `il2c_lift.py unit CORPUS VA --od`. At /Od cl gives
every declared local a frame slot and reloads it for each statement, so the /O2 shape (a temporary per register value) adds
a store and a reload per temporary. The /Od emitter writes what a source file would have:

- **Folding.** A temporary with one definition and one read goes into that read when nothing between them writes a slot
  it names (any store / call when it reads memory) and no control flow lies between; a plain reload (`a4`, `this`, a
  constant, `&slot`) is repeated at every read (reaching definitions split one eax into its webs first); a result nobody
  reads loses its assignment (a call keeps the call). Consecutive stores of one constant are a chain (`c = b = a = 0`).
- **Parentheses.** cl evaluates `x = (e)` and `x = e` in different orders (the right side first with the parentheses), so
  the text carries only the parentheses precedence needs (`minparens`); `(int)` / `(float)` casts of values already of
  that type go too (a float load under `(float)` becomes an SSE convert).
- **Frame.** Named locals are allocated by a name hash, so the lifter's `v_lN` (slot at ebp-(N-4)) go into one packed
  struct local laid out at the original's offsets, the dead room (inlined callees' slots) as `int dead[]`; a block of 64
  bytes or more is 8-aligned, so a block whose size is 4 mod 8 is two structs, named `fb` (allocated first) and `fa`. Slots
  that overlap (a structure seen in pieces) are reached by byte offset from the struct. `this` is the member function's own
  home slot (the lifted unit is `D_<va>::FUN_<va>`, a thiscall method: a `__fastcall` free function would store edx),
  and slots deeper than it are compiler temporaries: an if / else assigning one becomes a `?:`.
- **Control flow.** `goto L; I: inc; L: if (c) { body; goto I; }` is `for (; c; inc)` and `L: if (c) { ..; goto L; }` is
  `while (c)` (a goto followed by its label costs an extra jmp); `if (A) { if (B) goto L; } body L:` is
  `if (!A || !B) { body }`; an arm that leaves by `goto` is an else; both arms ending in `t = e` before `return t` are a
  `return` each, and the last one is not wrapped in an else (cl emits a jmp for it).
- **Shapes.** Dword copies from one pointer to another, from a pointer to a local structure, and `memcpy` of a multiple of
  4 bytes are one structure assignment (`*(S3*)d = *(S3*)s`, `rep movsd` from 16 bytes); a virtual call evaluates its
  object twice (once for the vtable, once for `this`); under `/Ob1` an inlined `if (flags & 1) f(p)` with a constant flag
  and `xor eax, eax; cmp; setcc al` (an inlined bool compare) are `__forceinline` helpers.
- **Return value.** A value is returned only when eax is written right before the epilogue (`return e;`); a leftover eax
  is a void function. A callee whose pushed arguments the caller pops at once is cdecl, not thiscall (`and ecx, 1; je`
  leaves a dead ecx).

- **More control flow.** An arm's `goto` to a label that other arms also reach is an else (else-if chains), also when
  the label follows the ends of enclosing if / else arms; `if (A) { if (B) { s; goto L; } }` is `if (A && B)` with an
  else. Loops whose body has more back edges are `continue`, a goto to the label right after the loop `break`, and a
  body ending `if (c) { A } else { goto I; }` (the other way leaves the loop) is `if (c) { A; break; }`. A compare
  tree on cl's switch temporary (`mov [t], x; cmp [t], K; jg ..; je ..`) is a `switch` whose case labels sit at the
  targets and which closes at the label every other value reaches (the temporary's slot leaves the named frame).
- **Inlined callees' traces.** An operation on two constants was an inlined callee's parameter that c2 replaced by a
  constant (`mov eax, 31; cmp eax, 60`): the left one is written `il2c_k(31)` (an identity `__forceinline` template);
  `neg x; sbb r, r; neg r` is a bool store of `x != 0` (`il2c_nz(x)`); `x = x & ~(w << s) | (il2c_k(k) & w) << s` is
  an inline bitfield setter (`il2c_bf_S_N(&x, k)`: the field is computed before x is loaded). Shift counts are ints
  (an `(unsigned char)` count is a movzx).
- **By-value objects built in place.** `sub esp, N; mov [ebp-x], esp` and stores through the slot's reloads: an
  inline constructor's `this` building the argument in the outgoing area; written `il2c_bi_SIG(m0, m1, ..)`, a class
  with that `__forceinline` constructor and a declared copy constructor (without one cl builds a temporary and copies
  it); the constructor's two temporaries (its `this` and the slot above) leave the named frame.
- **Calls.** An entry ecx reaching a call is a leftover (/Od reloads `this` from its home for every call); a float
  call's result that goes straight to the shared epilogue is the return value.

- **The last rewrites** (`od_forms`, 2026-12-24; also over the versions written without a goto; `L2C_OD_FORMS=0`: none).
  Each is a form cl compiles in one way only at /Od:
  - `A || (t = x, !(B && C))` as a condition stores the comma's right side as a 0/1 value first; `A || (t = x, !B) || !C` does not.
  - `t = n - 1; n = t; if (t < 0)` is `--n < 0`; first in a loop, its condition.
  - `do { break; S; } while (0); while (C) { ..; S }` is `for (; C; S)`: the step stands in front of the body, one jump round it.
  - A virtual call through a pointer kept in memory reads the variable for the vtable and again for `this`:
    `(*(C**)v)->f()`; on a member at +N, `((H*)v)->m.f()`.
  - A `new (p) C(..)` or `delete p` whose value nobody takes still leaves it in a slot: `p != 0 ? p->C(..) : 0;`.
  - `if (c) t = 0; else t = 1;` read once by the next statement is `(c ? 0 : 1)` there: a compiler's temporary, below `this`.
  - Consecutive stores through one pointer read (`t = p; *(t + 76) = a; *(t + 80) = b`) are a structure or 64-bit assignment.
  - `x * o.x + y * o.y + z * o.z` returned by an inlined member is evaluated from the last product to the first
    (`addss xmm2, xmm1; addss xmm2, xmm0`); the same sum in the statement goes first to last in xmm0 [M: 15.00 /fp:fast].
  - A bool function returning a byte local returns a bool, not `!= 0`; a declaration nobody uses still takes a slot, so it goes.

  Measured on 832 Spore functions (132 unsolved, the 700 largest solved), first answers: 177 -> 225 MATCH, none lost.

What it does not do yet (Spore's 1,023 non-exact /Od rows <= 1500 B, 2026-11-27: 275 MATCH, 645 DIFF): inlined
callee bodies whose parameters cl spilled to temporaries (the deep slots below `this`'s home that are not `?:`
results or dropped postfix results, below: about 110 DIFF rows; an inline helper with the expressions as arguments reproduces the spill only for some
argument shapes), complex expressions that need a callee-saved register (`push esi` in an /Od frame, 27 rows), objects
built in place by nested inline constructors (11 UNSUPPORTED), x87 stack underflow, `sbb` masks other than the bool
store, EH frames (1 row of the 1,023 has one: not a volume class at /Od).

**Nested in-place copies** (`nested_inplace`, Spore 005240e0): a by-value argument built in the argument area by an
inline copy constructor whose member at +K has its own inline copy constructor. /Od shows the member's source as a
reference temporary (`lea r, [ebp+S+K]; mov [ebp-B], r`: the address of a subobject at a nonzero offset is an
expression, inline.md rule 13) and the member's `this` as another (`mov r, [ebp-A]; add r, K; mov [ebp-C], r`), its
floats copied by fld / fstp (an indirect source, even under /arch:SSE). The lift is one argument
`*(il2c_bvn_i_ff*)&p` with both copy constructors written out; the window's instructions are that copy. Rows whose
source is two adjacent locals rather than one object (00524150) lift but keep a frame DIFF.

**Postfix results dropped** (`od_postinc`, Spore 00540210). A slot below `this`'s home that is stored once and never
read, right before `X = X + 1` (or `- 1`) of a value it was computed from (`t = *(p+4) + 1; *(p+4) = *(p+4) + 1`), is an
inlined member's `return x++ op k;` whose result the caller drops:

- **What c2 makes of it [C: c2trace il at @WrnEmitWarnings, 15.00].** The inliner turns the callee's return into
  `t70 <- t69` with `t69 = [n] + 1`, and the increment follows. t70 is an IL temporary, not a symbol (rule 11's `sN`
  is a symbol: a return value that is a load or a nested inline call's result gets one, and /Od places those with the
  named locals, above `this`'s home).
- **Where /Od puts it [M: probes, identical on 13.10.3077, 14.00, 15.00].** Below the named locals and `this`'s home,
  in one downward sequence with the `?:` results, in evaluation order (`x ? a : b`, `q->D()`, `b ? a : x`, `q->P()`
  take -0x14, -0x18, -0x1c, -0x20 under a home at -0x10). In a free function the same sequence starts below the
  named locals.
- **What does not make one [M].** The same statement written directly (`q->n++ + 1;`, `(void)(...)`), `return ++n`,
  `return n = n + 1`, `return n += 1`, `return n + 1`, a dropped call result (`return ext(n)`): none stores a
  temporary. A named local in the inline (`int r = n++; return r;`) is a named slot, above `this`.
  `return n++;` (old value), `return n-- * 4` and `return (m = 2, n++)` do.
- **The lift.** The two statements become `((il2c_pi_K_T_H*)(B))->f();`, a packed helper with the value at +K and
  `__forceinline int f() { return x++ op k; }` (E with X replaced by `x++` / `x--`). E may read X once besides
  constants, and X's base B must be a variable, `this` or a constant (`il2c_k(0)` included): an expression would be
  the inlinee's `this` symbol, a named slot (inline.md rule 14). A member of the packed frame structure (`fb.v_l56`)
  is such an expression (Spore 004ca430 grew by 24 bytes), so the rewrite runs after the frame is placed and only
  where the base is a separate local. Only in member functions (where the lifter knows which slots are below
  `this`'s home); `L2C_OD_POSTINC=0` turns it off.
- **Measured** (staticbench `_v2` selections, e4a644c -> this change with the error fixes below): Spore /Od 76 -> 80
  MATCH, all four through this rewrite (004ad370, 00521ba0, 00540210, 00546f80; chk.py confirmed,
  work/staticbench/new_spore_od_v2_2.txt); Spore /O2 14 -> 22 (the prologue and x87 fixes below; new_spore_o2_v2_1.txt);
  M&B 1 -> 1; no MATCH lost.

## /O2 shapes (2026-11-28)

- **Calling conventions.** A call whose stack arguments the caller pops, even when the cleanup is scheduled a few
  instructions later (`call f; mov ebp, [edi+4]; add esp, 0xc`) or merged with later calls' (`add esp, 0x14` after two
  calls of 2 and 3 arguments), is cdecl: not a thiscall (a thiscall callee pops its own), and the stack depth after
  it counts the cleanup once. `add esp, 4; add esp, N` before the ret is this call's cleanup, then the frame's.
- **Return values.** `call f; ret` in a function whose other paths return a value returns f's result.
- **Constants.** `or r, -1` / `and r, 0` of a register nothing set (or a call clobbered) is the constant.
- **Loads.** movsx reads a signed char / short.
- **SSE compares.** comiss / ucomiss set the flags as fcomi does (unordered sets ZF, PF, CF): the branch takes the
  fcomi table, so `comiss a, b; jbe L` skips code that runs when `a > b`.
- **Out-structures.** A local whose address leaves and the named slots above it (to the next such local or the
  frame's top) are one array: as separate ints cl drops the stores it cannot see read.

- **Function addresses.** A relocated immediate whose target lies in an executable section is a function's
  address, not data: `&FUN_<va>` (declared `extern "C" void __cdecl FUN_<va>(...)` when no call declares it), or,
  for a callee known only as a member stand-in, the bits of a pointer to that member (`il2c_mfa(&C_x::FUN_x)`,
  single inheritance: 4 bytes). M&B passes constructors to `eh vector constructor iterator` this way (00524860).
  The bytes do not change (both forms are a dir32 fixup); the source reads as what it is.

Measured on the Spore /O2 sample: 51 -> 71 MATCH; M&B 0 -> 1; Spore /Od 275 -> 283 (the cdecl / constant rules apply
there too); no MATCH lost, the /O2 regression sets unchanged or better.

## Lifter errors of the full Spore runs (2026-11-27)

The full runs (`spore_all_od1`, `spore_all_o2a`, `spore_all_o2b`) had 52 EMIT-ERROR / CL-ERROR / TIMEOUT rows; by cause:

- **x87.** capstone spells `fcomip` / `fucomip` as `fcompi` / `fucompi`: they pop too (the stack was left one deep,
  then underflowed: most of the IndexErrors). A /MD binary's CRT math helpers are import thunks (`jmp [IAT]` to
  msvcr90's `_CIasin`): `crtfp.match` names them by the import. A call's st0 result is looked for past conditional
  branches on the fall-through path (`call f; test esi, esi; jle L; fsub [x]`).
- **Frames.** A callee-saved push popped in an epilogue that still calls (`pop esi; test ecx, ecx; je L; call edx;
  L: add esp, N; ret`) is a save, not an argument; the stack probe after `push ebp; mov ebp, esp` (/Od frames over a
  page) is frame setup and keeps ecx (it was a call that clobbered `this`); the bytes above the topmost dword local of
  an esp frame are `v_lmN` (were `v_l-N`); an argument slot no parameter starts at (`lea eax, [esp+0x25]`) is
  `(char*)&a36 + 1`; `mov edi, edi` (filler after a jmp) is nothing.
- **Row extent.** int3 padding after a ret / jmp that nothing branches past ends the function (rows whose size runs
  into an adjacent `jmp` thunk).
- **EH.** A destructor body that reads the function's slots is refused; the return value loaded after the
  destructor's call is the function's `return`.
- **Folds.** A temporary whose address is its one use (`f(&t)`) is not folded (`&0`).
- **Refused with a reason (UNSUPPORTED) instead of broken C++:** a register argument no standard convention passes
  (eax, ebx, esi or edi live from the entry and read: LTCG custom conventions such as Spore 0084cf20; a register a
  call leaves beside its modelled result, edx of an edx:eax return or eax beside st0, also reads as never written but
  stays a DIFF row); a slot above a realigned frame's top (`and esp, -16` at /Od /Oy); an EH state set inside a
  branch (a leftover `__EH`); in an EH function, esp's value stored (an object built in the argument area whose
  address a state keeps); a jump to the function's own entry (tail recursion as a loop); a callee taken for a
  by-value class's copy constructor that is also called plainly.
- **Time.** `rename_webs` keeps reaching definitions as bitsets, `od_fold` updates its counts per edited line,
  `drop_unused_decls` and `inline_x87` count once: Spore 00441440 (23 KB /Od) and 007864c0 (58 KB /O2), over lbench's
  60 s before, lift in 21 s and 17 s (00441440's unit is byte-identical with and without the speedups).

## Structure causes of the closest DIFFs (2026-11-28)

The Spore-Decomp session sorted the 498 closest lifts of the full runs (bdiff <= 32; spore-decomp
work/claude/lift_structure_breakdown.md) by cause. What each turned out to be, and the rule now in the lifter:

- **Calling conventions at call sites** (#2).
  - The frame has one teardown: in `call f; add esp, 0xc; pop edi; pop esi; pop ebx; add esp, 0xc; ret 4` the first
    add is f's cleanup (f is cdecl), the second the frame's; also `add esp, N; mov esp, ebp` / `leave` at /O2 (Spore
    00656b80). The prologue walk-back from a ret takes one `add esp`.
  - A call whose stack arguments the caller pops by exactly their size before the next call / branch, with no earlier
    call's arguments still pending below them, is cdecl even when ecx was written before it: ecx is a leftover
    (`sub ecx, eax; and ecx, -2; cmp ecx, 2; jle; push eax; call free; add esp, 4`: Spore 0065d9f0, 0065d720, 006963d0,
    007ec660, 008d6be0, 009338e0, 009699d0). A merged cleanup counts the pending bytes too (`own + pending`).
  - A cleanup merged with later calls' (`push x3; call edx; push x3; call ecx; add esp, 0x18`) is a caller pop for
    the stack depth as well (all_caller_popped), so the slots read after the first call are the right ones (Spore
    007f7670 read a28..a44 for a4..a12). `call ecx` passes no `this`.
  - In an esp frame whose entry reserves a slot with `push ecx`, the epilogue's `pop ecx` is that slot, not a
    cleanup of the last call (`call [g]; mov ecx, eax; call; pop edi; ...; pop ecx; ret 0x10`: the stdcall callee pops
    its own: Spore 00c8f470).
  - ebp read from the entry (a catch / unwind funclet in its parent's frame, Spore 01211470 and 14 neighbours) is
    UNSUPPORTED with the LTCG custom-convention reason.
  - Not fixable here: `add esp, 4` where cl writes `pop ecx` for a 4-byte cleanup (Spore 011e3c50, cl 13.10: both
    compilers always choose `pop ecx`; the project notes it as /GL's peephole); `push edi; ..; call; pop edi; ret`
    and `push esi; mov esi, eax; call; pop esi; ret` (Spore 00a60e70, 00e78de0, 00a62f80..00a63060): the callee takes
    esi / edi (an LTCG custom convention), and these are also the #9 rows where retail has `call; ret` for our `jmp`;
    Spore 00830910 is /Od code under a corpus row that says /O2.
- **Calls through pointers** (the rest of #2). A call through a register loaded from memory, or through memory,
  that is no virtual call takes the convention the bytes show: the callee pops (`stdcall=1`) through a `__stdcall`
  pointer; `this` in ecx (`mov edx, [esi]; mov ecx, ebx; call edx`: a delegate or a pointer to member, Spore
  00dddb10; /Od 00545220) as `((C*)obj->*(*(PM*)&slot))(..)`, a pointer to member of a one-member class (4 bytes,
  single inheritance). `mov edx, [eax]; push ..; push eax; call [edx+K]` (the vtable of the first stack argument)
  and `call [ecx+K]` pass no `this` in ecx: a COM-style interface, __stdcall (Spore 011fd6f0, 011fd730).
- **Nested calls.** A cdecl call whose cleanup (the first `add esp` before the next call / push / branch) pops less
  than was pushed since argument setup began is nested in the next call's arguments: it takes only its own, the
  pushes above wait (`push eax; push 1; push K; push g; call f; add esp, 0xc; push eax; call h; add esp, 8` is
  `h(f(g, K, 1), x)`; the lifter had given f all four). Written nested (with the outer callee's load, and the inner
  one's, inside the call expression), cl pushes x before calling f as retail does (Spore 010527f0; nest_calls).
- **A scaled index after a shift.** `sar ebx, 2; lea eax, [eax + ebx*4]` (an element count scaled back: `p + n`)
  lifts the scale as `n * 4`: as `(n << 2)` cl folds the pair into `and ebx, -4; add` [M: probe, 15.00] (Spore
  00a9a7f0, 00eaeef0).
- **cl 13.10 rows built /G7** (a finding for the project's flags, not the lifter): Spore 01133020, 0113b9d0,
  0112da30, 0112da60 (`/O2 /MD /Gy /TP`, no /arch) match with /G7 added (`sub edi, 1` for `dec edi`, `add esi,
  esi` x2 for `shl esi, 2`); the /arch:SSE 13.10 rows tried do not change with it.
- **A virtual call on a member object.** `mov eax, [ecx+0x120]; mov edx, [eax+0x58]; add ecx, 0x120; call edx`: the
  vtable read through the owner's base before `this` is formed is `((V*)(p + 0x120))->f()`, written with the object
  as that expression at the call (vcall_member): a named `this` computed before a store that comes between is a lea
  first and the vtable read through it [M: probe, 15.00] (Spore 00971b60, 00971be0, 00c24430).
- **bool results** (#5).
  - /O2: in a bool function the byte variable it returns (and the byte copies it is returned through) is the source's
    `bool` when every assignment is 0 / 1, a compare, a byte load (`*(bool*)`), or a call's result used nowhere else
    (the callee then returns bool, so `bool b = f()` keeps al): `mov al, bl` instead of `test bl, bl; setne al`
    (bool_vars; Spore 006bd430, 00805310, 00806230, 00aeeda0, 00c5b210, 00ff5c50, 0112c640, 00675700, 0065bc20).
  - /Od [M: probes, 15.00]: a bool function returning a byte it loads returns a bool lvalue (`return *(bool*)&v;`:
    `mov al, [ebp-x]`, where `(bool)(unsigned char)v` costs `cmp; setne`: Spore 0045cd90, 0054efb0, 007fc690,
    007fc790); an int function's `return (x == 0)` compiled `neg eax; sbb eax, eax; add eax, 1` is `return !x;` (the
    compare spelled out is `test; sete; movzx`: Spore 005632d0); a temporary set to 1 / 0 in an if / else and returned
    through a cast is a `return` in each arm (od_return_merge looks through `(bool)`: Spore 007fd390).
  - Not done: a ret of a callee's tested al next to a bool variable's (`call; test al, al; jne L; ret; L: mov al, bl`,
    Spore 0069df90): every source form probed (`if (!f()) return false; return b;`, `r ? b : r`, an unsigned char
    function) compiles branch-free (`neg al; sbb al, al; and al, bl`).
- **Member address in the base's register** (#4). `mov ebx, [esi+0x18]; mov edi, [esi+0x1c]; add esi, 0x18` (an
  in-place add, the base's web ends there): the source read the member through its address (`v = &this->m; v->b;
  v->e`). Loads at the member's offsets in the straight run before the add (since the last call, past every other
  read of the base; also an operation's memory operand) read through the pointer, formed before them (member_base;
  Spore 006a2b20). The other direction (retail `lea eax, [esi+0x5a8]` into a new register where we `add esi`,
  Spore 00d943b0) is register allocation: the same text with the address inlined into its store compiles the same.
- **`sub r, K` / `add r, -K`** (#7). cl lowers a switch with a few sparse cases as `sub eax, K1; je L1; sub eax, K2;
  je L2` [M: probe, 15.00; the if-chain `x == K1 .. x == K1 + K2` is `cmp eax, K; jne`, the differences written out
  `sub eax, K; jne; add eax, -8`]. A chain of subs whose differences only the next sub reads (the lifter's reaching
  definitions; a void function's ret, a bool function's byte writes do not count), each tested against 0, is a
  `switch` on the first operand with cases K1, K1+K2, ..; a last `jne D` makes D the default and the fall-through the
  last case (sub_switch; Spore 00ea2670, 00a52840, 00816b90).
- **Frame size** (#10). A cdecl parameter copied to a temporary that is only passed as stack arguments, in a
  function with an address-taken local, passes the parameter itself: a dead cdecl parameter's home takes a local
  only when the parameter is read by something other than a call argument (frame.md rule 9), and the copy is such a
  read: cl put the local in the home (`sub esp, 0xc` for retail's 0x10, Spore 00f39130; param_args). Other frame
  sizes (00f2f5e0: 0x27d8 for 0x27e4) are arrays whose extent the code does not show.
- **fild for fld** (#13). A float stored over an int argument's slot and read back is the slot's bits
  (`*(float*)&a4`), not a conversion (Spore 00f1aa10).
- **Webs.** A call's ecx reached by several explicit writes (`lea ecx, [eax-4]` on one arm, `xor ecx, ecx` on the
  other) is one variable: the else arm's `this = 0` was dropped (Spore 00804f80).
- **Row extent** (#11, #12). Rows whose size runs into the next function with no padding between (Spore 0094d360,
  00dd1910, 00b204d0: `ret 4`, then another function's code up to its `ret 8`) cannot match (a /Gy object puts each
  function in its own section); the signature now takes the first ret's pop. The rest of #11 is retail code our
  structuring does not produce (tail-duplicated returns, Spore 0057c4b0, 00813370).
- **Measured** (9ba5742 -> 18439c4 -> the call rules above): the 498 rows 2 -> 56 -> 63 MATCH; staticbench `_v2`
  (refreshed 2026-11-28: Spore /Od 635 rows, /O2 1,500, M&B 254) Spore /Od 0 -> 7 -> 8, /O2 5 -> 20 -> 22, M&B
  0 -> 0, no MATCH lost; all new ones confirmed by chk.py (work/staticbench/new_spore_od_v2_3/4.txt,
  new_spore_o2_v2_2/3.txt, new_spore_498_1/2.txt).
- **Not addressed** (#1 independent loads / stores in another order, #3 a load on one side, #6 branch polarity, #8 a
  memory operand folded): the examples looked at are /Od frame layouts of inlined callees (0044c450, 0045b660,
  00548860), a redundant `test ecx, ecx` our code drops after a refcount release (0060d210), and a member read twice
  that our compile merges (00968c10); no source rule found for them yet.

## No goto (`tools/degoto.py`, 2026-11-28)

The lifter's output has no `goto`, ever (spore-decomp's CI fails a change that raises a function's goto count,
tools/ci/goto_check.py). il2c's structuring and il2c_od's passes still leave a jump where their rules do not place
it; `degoto.variants(text)` rewrites every function body that has one, as the last step of `il2c_lift.unit` (a text
without goto is returned unchanged, so every goto-free lift compiles exactly as before). It parses the body into a
statement tree, applies rewrites until no goto is left, and writes it back; each strategy (an order of rewrites) is
a complete rewrite or fails, and the distinct results are compile-checked in order of preference (lbench, il2c_od's
selfcheck): the first that matches wins. When none matches (or none can be built) the row is UNSUPPORTED with the
shapes in its reason, its closest goto-free candidate kept as the draft; `il2c_lift.py lift` prints the first one.
`L2C_GOTO=1` keeps the old output (for comparisons only).

The rewrites, all on the statement tree (`where a goto goes` is the next statement it reaches, labels skipped, the
end of an arm continuing after its `if`):

| shape (`degoto.shapes`) | the rewrite |
|---|---|
| switch | `switch (x) { case K: goto L; .. }`: the case labels move to their code, the body runs to the default's label (when that is the last, the default is the code after the switch) or to its list's end. A case whose code is the default's gets a block of its own (`case 0: break;`, or a copy of the default's short tail): labelling the default's statement drops it from the jump table (`sub ecx, 1; je ..` chains, Spore 00bebd00) |
| break, continue | a goto to where an enclosing loop exits / continues |
| to-return | a goto to a return (or a void function's end) is a copy of that return; a run of up to 4 plain statements ending in one is copied with it (cl merges identical return tails); `structured` strategies leave returns to the rewrites below |
| forward | `if (c) goto L; S; L:` is `if (!c) { S }`; an arm ending in the goto takes S as its else; `if (A) { X; if (B) goto L; } S; L:` is `if (!A \|\| (X, !B)) { S }` (X up to three expression statements, written inside the condition with the comma operator); a goto to the end of an enclosing list goes to that list's end; an arm that cannot fall through takes the statements up to the label as the other arm; `if (a) goto L; X; if (b) goto L;` is `if (a \|\| (X, b)) goto L;` |
| forward to code reached only by that goto | the code (it follows a return) moves to the goto, with the return or the loop break it ran into (`for (..) if (*p == k) { ..; return; }`) |
| backward | `L: S; if (c) goto L;` is `do { S } while (c);`; `L: if (c) { B; goto L; }` is `while (c) { B }`, `L: if (a) { X; if (b) { B; goto L; } }` is `while (a && (X, b)) { B }` (Spore 004549b0, /Od); otherwise `for (;;) { .. }` with the goto its `continue` |
| forward-into-code | a loop entered in its middle (`goto L; M: A; L: B; if (c) goto M;`) is `for (;;) { B; if (!c) break; A }`; a loop's exit block shared with its entry (`p = 0` of two `?:`, Spore 00992480) is copied to the back edge; a loop's exit to code after it that skips X (`do { .. goto R; .. } while (d); X; M: ..`) is `for (;;) { ..; if (!d) { X; break; } }` |
| what is left | a wrapper loop that runs once, the goto its break (`do { .. } while (0)`, `for (;;) { ..; break; }`); a flag (`il2c_fN = 1; break;`, the skipped statements under `if (il2c_fN == 0)`) |

**Switches (2026-12-09).** Beside the rule in the table, every strategy has two switch variants, tried after the plain
ones (`L2C_SWSTUB=0`: off). `sw-`: a case whose code is outside the statements after the switch is a stub in its body
(`case K: goto L;`, which the other rules make a break or a return), and a value that goes where the default goes is
left out when it lies between two others (cl's table has the default's address there anyway: Spore 00deb5d0). `swg-`:
first, a case's block that cl placed elsewhere and only the switch reaches moves back behind the switch (Spore 00dee890,
00f21a90). Of 152 Spore /O2 rows with a switch's gotos, 58 had a goto-free form before and 106 have one now.

`case` labels are entries: code that looks dead or skipped may be reached by the switch. The flag rules, `falls` and the
nested-switch region respect that; before, a rewrite could read an unset flag, drop a loop exit, or put an outer
switch's case in an inner one. `tests/degoto_fuzz.py` checks it: random switch / goto programs, every rewrite run
natively (clang) against the goto version.

A flag costs nothing at /O2: c2 threads a flag that is set and tested at once away, so the flagged form compiles to the
goto form's jumps. That makes it the form that keeps retail's block order where a structured one does not: a loop
exit to code that retail placed after the return (`f = 0; do { if (c) { f = 1; break; } .. } while (d); if (f != 0) {
B } else { X }`, Spore 00bc51c0, 00bcaab0, 00bcac60, 00d652a0, 0088a330, 00bfcc80: the move puts B inside the loop
and c2 lays the loop out otherwise); an arm whose goto falls out of the if while its own `return` is unconditional
(Spore 0086aa50: the structured `if (x == 768) return;` is a conditional jump to the shared epilogue, retail's
`jne L; pop esi; ret` duplicates the epilogue). At /Od a flag is a real local, and `for (;;) { ..; return 0; }`
costs a jmp to the epilogue and a dead back edge: an /Od `if (c) goto L;` back to a loop head with a return after
it has no goto-free source (Spore 004fde40 stays UNSUPPORTED).

After a strategy, `tidy` (its own variants, tried first) writes the loops a reader would: `X; if (c) { Y } break;`
with Y not falling through is `X; if (!c) break; Y`, a continue ending a loop's body goes, `if (c) { A; continue; }
B` at a body's end is `if (c) { A } else { B }`, `for (;;) { if (!c) break; .. }` is `while (c) { .. }`.

Measured (lbench on spore-decomp's 1,059 lifted slices, 883 goto-free and 176 with goto, corpus flags; ng_base ->
ng_v4): 975 -> 974 MATCH. The 816 goto-free matches are unchanged (their text is); of the 159 matches whose lift had a
goto, 158 are goto-free matches (natural 136, structured 14, flagexit 6, wrapped-ret 2), 1 is UNSUPPORTED (004fde40,
/Od backward). By shape (functions; one can have several): backward 49 of 50, forward 120 of 120, forward-into-code
14 of 14, switch 10 of 10, to-return 31 of 31 (break: none, il2c's loop exits always skip code). The 16 DIFF rows
with a goto are UNSUPPORTED. staticbench (`ngb`, L2C_GOTO=1 -> `nga`): Spore /Od 8 -> 10 MATCH (004c5030,
004e8be0), /O2 22 -> 25 (00c3e2c0, 00d4af80, 01137a30: a structured or flagged form matches where the goto form did
not), M&B 0 -> 0, no MATCH lost; DIFF rows with a goto become UNSUPPORTED (/Od 206, /O2 671, M&B 158 rows; 4 M&B rows
have no structured form at all: backward / forward / forward-into-code mixes no rule reaches).

### Loops with several entrances (`tools/manyentry.py`, 2026-12-24)

A jump into the middle of a loop has no form in `if` / `while`, but C++ has one: a `case` label may stand inside a loop
that the switch encloses (Duff's device). `duff` reads a dispatch (a jump table, a compare chain, `if (c) goto L`) into
the blocks of one ring. cl rotates such a loop, so the block with the test often comes first in the code; the ring is
written from the block behind the test, the test as the `do .. while`. It is the first version tried. **[C]** a Duff
loop of calls matches at /O1 and /O2 of 15.00, the copy loop at /O1 with `n % 8` and the constant written out.
`states` is the last resort when no rule finds a form without `goto`: `for (;;) switch (il2c_at)`, one case per label.
It is meant to behave like the original and does not compile to its code. `L2C_MANYENTRY=0` turns both off.

`tools/roundtrip.py` tests such shapes: it compiles and links a source file (`tests/data/roundtrip/flow.cpp`) and lifts
every function from the image, with the linker's jump tables.

## Source control flow (`tools/srcflow.py`, 2026-12-24)

c2 writes other jumps than the source's: it lowers a switch to a tree of compares with a jump table in it, sends a
jump past a test whose answer it knows, merges equal returns and copies short ends. Written back as they are, those
jumps need flag variables and `do { } while (0)`, and go through c2's steps again from another start. srcflow.py
undoes the steps. The `src-` strategies in degoto.py use it and are tried before the older ones, so they decide the
lift's first answer; the older ones are still tried after them. Among the `src-` forms the one with the fewest
invented constructs (flags, `while (0)`, `for (;;)`) comes first. `L2C_SRCFLOW=0` turns the srcflow.py rules off.

| rule | what the code shows | what is written |
|---|---|---|
| `trees` (on the IL) | a jump table together with compares of the same value, or three or more groups of values reached through range tests | one `switch`; a test that something else still reaches stays |
| `unthread`, `retest` | a jump to just behind a test whose answer is known on that way | the jump goes in front of the test: `if (x \|\| a) ..; if (x \|\| b) ..`, `n = s > 0 ? 2 * s : 1; p = n ? alloc(n) : 0;` |
| `split_exit` | the end of one if's body jumps into the body of the next if | `if (c) { A } if (c \|\| d) { B }` |
| `and_else` | only the way on which every test held skips the else code | `if (a && (s, b)) X; else Y;` |
| `same_test` | the same `if (d) goto M;` in front of a jump and in front of its target | one test (the heap functions of `<algorithm>`: a loop, then `if (n == k)`) |
| `back_return` | a jump back to a short run that returns | that return written again: the source had it in both places and c2 merged them |
| `own_ends` | a case that runs into another case which only returns or breaks | the case gets its own `return` / `break` |
| `one_store` | arms that store v to M and return v, and a tail that stores to M and returns M | one variable, one store, one return |

`tools/rejoin.py` generalises `unthread` and `retest` (the `src-met-` forms, tried before the plain `src-` ones; the
fewest invented constructs still decide). It follows what is known at a place: the values variables and memory were
given since paths last met, and the conditions passed. A call or a store through a pointer forgets memory and every
local whose address is taken.

| rule | what the code shows | what is written |
|---|---|---|
| `rejoin` | a goto whose target is also reached from an earlier place through nothing but tests with a known answer, reads of what a variable already holds, and values nobody reads later | the goto ends at that earlier place, mostly the end of the if it is in: `if (end < cap) { *end++ = v; } else grow(); end = this->end;` |
| `hoist` | `if (c) { A; T } else { B }` where T does nothing after B | T behind the if: `if (r < -255) r = -255; if (r < 0) ..`, `p = x ? f() : 0; if (p) ..` |

`L2C_REJOIN=` (empty) turns both off; `L2C_REJOIN="rule@before .."` sets where in the order of rules they stand.

`src-joined` (each case gets its own copy of a tail that cases share) is used only when no other `src-` form exists
and it needs no invented construct.

Three rules elsewhere changed with it:
- `layout.arrange`: a jump back to a merged return says nothing about its if's sense, and for a `src-` form a new arm
  order is taken only when it explains every jump.
- `joinret.join` leaves equal short returns apart only where srcflow wrote a merged one back.
- `reread.plain` treats `if (p == 0) break; p->f();` like `if (p) p->f();` (no volatile second read).

Checks: `tests/probes/lift_srcflow.py` (small sources compiled, lifted, only the first text scored, plus one check per
main rule) and `tests/degoto_fuzz.py [PROGRAMS [SEED]]`, which now also generates goto functions with tests of
variables and compares each rewrite's run with the goto version's.

## Loops (`tools/loopform.py`, 2026-12-24)

c2 turns a counted loop around: the test goes to the bottom with a copy ahead of the loop as a guard, `a[i].f` becomes
a pointer stepped by the element size and moved near the most used fields, a second pointer with the same step becomes
the first plus a difference, a counter nothing else reads counts down to zero, and a bound the loop does not change is
read ahead of it. The lift reads that result. Written as C++ it goes through the same passes again and gives another
preheader and other registers. `loopform.undo` takes the steps back, in this order:

| step | from | to | needs |
|---|---|---|---|
| range | `n = (d + c) >> 2` beside a stepped `c` | `for (; 1 < q - p; --q)` | branchform.unreduce's conditions |
| params | `t = a8; .. ++t ..` | the parameter steps | `a8` read nowhere else; a copy the machine code shows (`pa8`) stays |
| diff | `d = q - p; c = *p; p[d] = c; ++p` | `*q = c; ++p; ++q` | every use of `d` is `p + d`; p's start stays ahead of q's |
| scaled | `for (o = 0; o < 80; o += 4)`, `p < table_end` | a counter up to 20, `o` / `p` from it | a constant trip count |
| up | `if (n > 0) do { ..; --n; } while (n != 0)` | `for (i = 0; i < n; ++i)` | an offset or pointer to index beside it, or a constant count: `while (n--)` gives the same code and is left alone |
| index | `o = 0; do { .. b[o] ..; o += 48; ++i; }` | `b[i * 48]` | o and i start together and step together |
| rebased | `p = b + 28; .. p[-20] ..` | `p = b; .. p[8] ..` | a use of `p - 28` in the text |
| sink | a value set between guard and loop | set where the loop reads it | |
| predec | `.. p[-1] ..; --p` | `--p; .. *p ..` | |
| whiles | `if (c) do { .. } while (c)` | `while (c)` / `for (; c; step)` | the guard is the loop's own test on the start values; the step moves to the header only if nothing reads the variable after it |
| bound | `n = p->n; for (; i < n; ..)` | `for (; i < p->n; ..)` | the loop stores nothing and calls nothing |

The result is the lifter's first version (`NAME+loop`), the reading as it was the second. Other forms come last:
`+loop`, `+loopfield`, `+loopat`, `+loopfor`, `+loopone`, `+loopptr`, `+loopkeep`. They include one pointer for a
struct's and its member's fields, and a pointer moved to field 0 without a use that shows it. As a first answer those
two lose matches.

Index and pointer spellings of the same loop gave identical code in the jpeg functions tried, so the index form is
used.

`uv run tools/loopform.py FILE.cpp [STEP,STEP..]` prints a lifted text after the steps. `L2C_LOOPFORM=0` turns the
pass off in the lifter; functions over 4,500 bytes skip it. Test: `tests/probes/lift_loops.py`.

A loop whose body ends in an if with one arm that leaves is turned over first, so that its last test is the loop's.
Three things a rule must check, each a wrong result once: the counter is not read between its start and the loop; a
parameter does not step inside another loop, which would start again from its first value; the variable is not set in
the loop's own test.

## Objects and inline helpers (`tools/objforms.py`, 2026-12-24)

An /O2 build breaks small objects into dwords and frame slots, and inlined helpers into joined values. These rules
write them as objects again. They run in `first_form` and once more on the version that goes first; `L2C_OBJFORMS=0`
turns them off. They are not applied to /Od or /TC units.

| rule | the code shows | the C++ becomes |
|---|---|---|
| `struct_copies` | 3 to 16 int dwords read from consecutive places and stored to consecutive places, in ascending order (any order into the frame from elsewhere) | `*(il2c_soN*)d = *(il2c_soN*)s;`. Not for floats (each moved by itself), not where both offsets are the same and not 0 (a copy constructor's members), not for a member later called through as an object. A dword used again is read back from the copy. Constants and parameters stored among the copy's moves are written before it |
| `constants_before` | a constant stored before the copy's last dword | the store before the assignment |
| `built_values` | 2 to 4 floats put in frame slots, then copied as dwords to consecutive members | `*(il2c_fvN*)d = il2c_fvN(x, y, z);` |
| `frame_joins`, `frame_order` | slots copied together, slots that match one pointer's fields, a memcpy target nothing reads; frames up to 128 bytes without a cookie keep their objects in order of size (slots.md rules 2, 3, 7), so a small slot above a larger object is a part of a neighbour | one object of the frame; used only when one smallest set of joins puts the sizes in order |
| `constant_members`, `params_stored` | constants or parameters stored in another order than the members | stores in member order |
| `wrapped` | a stack parameter and a value from memory loaded into registers before the first push, no load between the pushes | the call through an inline function with the same parameters |
| `first_of` | `x = a->F(k); if (x == 0) x = b->F(k);` | an inline function with an early return |
| `read_again` | `movaps xmm0, xmm1` before the store of a tested float | the pair filled through a `const float*` |
| `appended` | a node linked in at the end of a list | each link written from the list itself |
| `released` | a smart pointer's slot cleared, then the old object called | the old pointer taken before the slot is cleared |
| `member_address`, `member_object`, `in_condition` | a temporary for a member's address or a bool result | the expression at its use |
| `bit_test` | `shl eax, cl; test al, MASK` | `((1 << n) & MASK) != 0` in int |
| `own_methods` | a lifted member function with a loop that is also handed the object its own object lies in | no member functions in that unit |

A related change in `restrict_calls`: no `__restrict` pointer for a virtual call right after a store through a
pointer, because the vtable's load would then pass that store too (Spore 00f2c950).

Test: tests/probes/lift_objects.py, source in tests/data/lift/lift_objects.cpp.

A structure copy names only pointers of its own function whose assignment is always run before it.

## Source expressions (`tools/exprform.py`, 2026-12-24)

The lift has one temporary per machine instruction. cl gives every named variable a register candidate of its own, but
numbers and places a common subexpression that it finds itself in another way, so the two spellings compile
differently. tools/exprform.py undoes steps that only the compiler makes. Each rule takes a unit's text and returns
the new text, or None.

In the first answer (`SURE`: no match lost on 1,198 solved and 1,658 other functions):
- shifts: `b = a + a; c = b + b; d = c + c` becomes `d = a * 8`.
- maxs: `t = *p; u = *q; if (t <= u) t = u; *p = t` becomes `*p = *p > *q ? *p : *q`.
- tests: a load compared with constants twice or more in one call-free condition, and read nowhere else, is read in
  each test.
- again: a value whose definitions are all the same pure expression is written at each use. A parameter that is
  assigned anywhere has two values and does not count.

Only in the extra version `regs-expr` (`RULES`, all rules together; tried second), because each is a guess that is
right in some functions and wrong in others:
- cursor: `n2 = n - 1; v = b << 8; w = v + c` becomes one variable stepped in place.
- predicate: a last parameter only passed on as the last argument becomes an object of one word by value (std::sort's
  helpers).
- bound: `n = e - b; if (n > 0) do {..} while (i < n)` has the bound written in the test. Not done when the bound
  comes from a call, or from memory with a store or call on a way round the loop: cl would have to read it again, so
  the source had a variable.
- loaded: a pointer loaded once is written where it is read or called through.

When the first answer changed, its text before exprform is also tried, as version `regs-named`. `L2C_EXPRFORM=0` turns
everything off; /Od code is never touched. Test: tests/probes/lift_exprs.py with tests/data/lift/lift_exprs.cpp.

## Statement order in the first version (`tools/stmtorder.py`, 2026-12-24)

The lifter writes statements in machine-code order. That is the order after c2's scheduler, not the source's.
`stmtorder` undoes a move, or writes a value where the original computed it, when the code shows it. `L2C_STMTORDER=0`
turns it all off, `L2C_SO_<NAME>=0` one rule. Not used for /Od.

| rule | the original shows | written as | example (Spore) |
|---|---|---|---|
| zero | `xor eax, eax` is the first write of eax, earlier loads went through ecx / edx | `z = 0;` before the loads | 00c364e0 |
| step | a pointer step between two halves of an expression | the step after the expression | 00932e50 |
| rmw | `m -= 1`, then m read back | `v = --m` | 00922270 |
| argcall | a call made while a later call's arguments wait on the stack | the call nested as the argument | 01378e80 |
| barrier | the second constant store to one place issued after an fstp | `_ReadWriteBarrier()` before it | 00799c70 |
| vtend | two or more vtable stores end a destructor | a barrier before them | 00fc57b0 |
| atomic | an interlocked call's pointer, or a count read used once in a test | in place | 0094ea80, 01006880 |
| counter | a do loop that compares its counter with a value, several steps before the test | the counter's step first (a count down to 0 stays last: `sub r, 1` sets the flags) | 00acd790 |
| innerarg | a load that is an argument of a nested call | read there | 00a4f0b0 |
| lastarg | a load that is the last argument, the others being loads in place | read there | 00e82770 |
| bvcopy | a by-value class copied load, store, load, store to the end | a class with a copy constructor (a plain struct loads its last dword before storing the one before) | 0060f1f0 |
| globinc | a global read, stepped and written back while the old value is used | the global read at each use | 00c44940 |
| retest | a load tested in a scratch register, then copied to a callee-saved one | two reads, not one variable | 00cf9520, 007f3b70 |
| object | a method call's object loaded before an argument's load | the object named before the call | 00e1e500, 00f264b0 |
| tableix | a compare with an element of a global table, the index global too | the index named first | 00bd3c30 |
| armcall | a branch, no setcc, chooses the constant passed to an interlocked call | the call in each arm | 00fb9fc0 |
| storeback | a parameter's own value stored back to its home | a barrier before the store | 00bf5b90 |

In il2c_lift.py: the scratch-rotation swap is not made when the other value's register was still in use
(`L2C_ROTBUSY`, 0067aee0), and squares are put in place after the last copy removal (00c88870).

Smaller rules with a switch of their own: `L2C_KEPTFOLD=0`, `L2C_REREAD1=0`, `L2C_SIGNBIT8=0`, `L2C_AND1RET=0`;
`L2C_SHIFTCAST=1` puts the `unsigned char` cast of a shift count back.

Tried on every solved first version and rejected (gained / lost): every load of a value used several times read in
place (4 / 66), every such address in place (1 / 15), every such global in place (2 / 6), the object of every method
call named (2 / 1), every constant start value moved above the loads (1 / 3), the counter first in every do loop (1 /
4), inlined members' fields addressed off the outer object by displacement (0 / 4). Naming a constant or moving its
definition never changed the bytes.

### Loops turned back (`tools/loopturn.py`, 2026-12-24)

For a loop with several ways out, c2 sends the guard's jump and the bottom test's jump on separately, each as far as it can,
so the lift shows the two copies of one test with ends that look different. `loopturn.first` (`L2C_LOOPTURN=0` turns it off)
follows both ways from the point where the test is known to be false, skipping tests whose answer is then known. If both do
the same up to the next return, the loop is a `while` again. It keeps the text when a statement between guard and loop
starts a stepped pointer by arithmetic: that is c2's own strength reduction, and moving it ahead of the guard costs matches.

A count that is read just ahead of a `while (i < n)` and used nowhere else is read in the test. An end compared with `!=`
stays where it is: a search over `first, last` has it in a parameter.

The stage runs on the finished first version and never on a library algorithm: `libforms.py` recognises its algorithms by
the unturned loops, and running ahead of it lost four hash insertions.

### Loops that return (`tools/loopcall.py`, 2026-12-24)

A search or an allocation loop inside an inlined function returns from the middle of the loop. After inlining there is no
return, only jumps to what follows the call with the result in one variable. Written with `break`, c2 places the ways out
elsewhere. Where the ways out of a loop have code of their own and give exactly one live variable its value, the loop is
written as a `static __forceinline` function with returns (`L2C_LOOPCALL=0` turns it off).

### Loops with two ways out, picks and early returns (`tools/flowform.py`, 2026-12-24)

The first C++ is goto-free, but a loop that c2 rotated keeps its guard and its bottom test apart when it has a second way
out. `flowform.py` runs last on the version that goes first (`L2C_FLOWFORM=0` turns it off):

- `if (c) { for (;;) { A; if (b) break; S; if (!c) return; } R }` is `while (c) { A; if (b) { R; break; } S }`. The guard
  and the bottom test are compared with the values the loop starts from; what stands between the guard and the loop goes
  into the loop when it is arithmetic or a read that the loop does not change (c2 moved it out). With nothing between the
  two tests it is `while (c && b) S`. 4 of 1,000 hard functions match by it alone.
- `t = &a; if (c) t = &b;` on two locals is `if (!c) t = &a; else t = &b;`: the address c2 sets ahead of the jump is the
  arm written first (std::max, std::min).

`joinret.py` joins equal returns into one; it no longer joins `if (c) return e;` (`L2C_GUARDRET=0`: as before). A return
that the test jumps over stands there in the source: c2 copies returns to jumps that go to them.

`loopform.py` keeps three loops as they stand (`L2C_LOOPHALF=0`: as before), because half of its rewrite is worse than
none: a counter and a pointer still stepped side by side after all its steps (the pointer's start is a read, so it cannot
be written as `start + i * K`); a count-down whose variable is copied behind the test of the guard; and a bound that is a
volatile read is not moved into the test. Without any of `loopform.py` the 1,000 hard functions gained 6 and lost 2, the
1,198 solved ones lost 11 and gained none: the three conditions keep the 13 and win 4 of the 6 back.

What did not help, measured on 601 misses of the hard list (32,000 texts, up to four rewrites on top of each other, the
best two kept each time): swapped arms, guards for nested ifs, returns joined or doubled, `&&` split or joined, `?:`,
loops turned over, one-case switches, tails copied. 9 functions matched, 7 of them by the rules above or by one shape
each. Jumps in place of the flags `degoto.py` writes (131 of 2,051 functions) changed nothing: c2 threads them. A first
text whose blocks are the original's misses for its values, not for its ifs.

## Readings lbench tries (2026-12-10)

The same instructions come from several sources that c2 does not compile alike, so `il2c_lift.unit` gives the plain
reading and others as variants (`alt_variants` / `goto_variants`; lbench compiles them in order and keeps the closest).
Checks: tests/probes/lift_structure.py.

| reading | what the code shows | what the source had |
|---|---|---|
| `+reload`, `+size` (reloads.py) | a location loaded twice with nothing between that writes it | two spellings c2 does not know to be one: an inline `size()`, then `v[i]`. Written volatile, or through one pointer |
| `+keep` (reloads.keep) | `mov r, [m]; test r, r`, r read nowhere else | a read cl did not fold into the compare: volatile in the compare itself (in a variable's initializer it folds again) |
| `+fold`, `+tests` (foldtmp.py) | `test al, al` with a zero register free for `cmp al, bl` | an expression: a named variable is a register candidate, `if (f())` is not |
| `+sc` (structcopy.py) | a run of dwords moved between two pointers | `*d = *s` |
| `+while` (whileloop.py) | `S; if (c) do { B; S } while (c)` | `while (S, c) B` |
| `+switch` (swtree.py) | an ascending chain of `cmp x, K; je` | a switch (a `jg` tree or a `sub; je` chain always is one) |
| `swapped`, `tails` (degoto.py) | a block after the function's end that a test jumps to | the arms in the order they stand in; every jump to a return its own `return` |
| `+spill` (no unspill.py) | a frame slot and a register copied to each other | two variables (the default reads one) |
| `+value` | eax left over at every ret | a returned value (the default reads void) |

Always applied, where the plain form cannot compile to the code: a byte write whose uses read only that byte is a
variable of its own (`byte_webs`: else a bool function's `mov al, 1` joins every call's result); a null test cl would
drop, read through a pointer or before the load (`reloads.registrar`, `reloads.twice`); `x << K` as `x * 2**K`
(`reloads.muls`: c2 turns `(x >> 5) << 5` into one `and`, not `(x >> 5) * 32`); a ternary's tail in both arms written
once (`reloads.joinzero`); an element's address before its first use (`reloads.element`).
Also `t = x - K; if ((unsigned)t <= N)` as `x >= K && x <= K + N` (`reloads.ranges`), two dwords or'ed and tested as
one `__int64` (`reloads.int64s`), a vtable store the next virtual call reads back or later stores overwrite as a
volatile one (`reloads.vtstores`, `deadstores`), `cdq; push edx; push eax` as one `__int64` argument
(`il2c_lift.cdq_args`), and a 64-bit compare with a half loaded between its jumps (`find_i64`). `+param` writes a
parameter that changes as itself; `+cursor` (cursorcopy.py) a range copy that returns its cursor in a one-pointer
structure, the iterators passed by value as structures. The readings without any of these come last.

### What c2 takes to overlap, and other readings from the near misses (2026-12-10, il2c_lift)

Of 1,713 /O2 lifts within 32 bytes of Spore, 724 (42%) had exactly the original's instructions in another order. Most of
that is memory disambiguation (sched.md rule 4), so these readings change it. Rates are lifts that matched, of unmatched
ones chosen because they show the pattern or are near misses; several rules were measured together.

| reading | pattern | measured |
|---|---|---|
| `restrict` | a local is stored just before a virtual call: the object through a `__restrict` pointer made before the store (the original loads the vtable first in 59 of 62 clear cases; spore-decomp's own sources say `__restrict`) | with `ptrload` and the tail-call rule: 63 of 163 near misses, 17 of 200 farther ones |
| `ptrload` | a member loaded right after another of the same object is stored: through a pointer of its own (rule 4a) | with `restrict` |
| `leabar`, `newbar` | `_ReadWriteBarrier()` (no code) between a member's store and the next one's address; in the two arms of a new-expression | 21 of 130, some through other readings |
| `sret` | a function that fills what its first argument points to and returns it returns a class | 20 |
| `vtptr` | a second base's vtable pointer stored through that base | 5; with `sret` 27 of 80 (2 through others) |
| `erase` | a vector's erase: p + 1 before the end is loaded | 7 of 9 |
| (default) | a bool function that returns a byte as it is returns unsigned char | 8 of 53 (as bool, 0 of 152) |
| (default) | a small compare under a signed jump keeps its sign | 4 of 36 |
| `oneret` | a map's operator[] has one return | 0 of 21: closer (61 to 15 bytes), one store still out of order |

Tried without effect: `__restrict` on every other base pointer (3 of 160), typed pointers for `int` temporaries,
`__declspec(noalias)` on callees (drops stores), one barrier between every two stores (0 of 1,813).
Open: the fixed hash_map constructor (32 identical copies): three empty temporaries share one stack slot in the original.

## Small objects as values (`tools/objvals.py`, `calleebody.py`, `condtemp.py`, `insertform.py`, 2026-12-24)

Containers pass, return and copy objects of one to four words. In lifted text each word is an `int` of its own, and cl
allocates and schedules that otherwise. These rules write the type, its constructor and the copy, in the first answer
(`+val`; the reading before them is next). Each cause was found by one edit that made a function match; the numbers are
functions of a 7,239-function learning set that the rule changed / made match / lost. Tests:
tests/probes/lift_objvals.py. Off: `L2C_OBJVALS=0` (all), or the switch named.

| the machine code | what the source had | rule | measured |
|---|---|---|---|
| a byte 0 stored in a frame slot whose dword is pushed | an empty class by value: `false_type()` | `tags`, with a body for the callee (`calleebody`: which parameters it reads, writes, keeps; `L2C_CALLEEBODY`) | with the next: 121 / 26 / 0 |
| key words copied and zeros stored into an object right before the call that gets its address | `f(value_type(key, mapped_type()))`. One register for all zeros: the value type has no constructor; one each: it has | `pairs` | see above |
| three or more addresses handed to parameters the callee never looks at | `Hash(), Equal(), Alloc()` by const reference | `empties`; `copied`: an object made by its constructor and copied whole | 32 / 29 / 0 |
| bytes of the frame nothing names, above an object whose address is taken | the object is that much larger | `widths` (`L2C_OBJWIDTHS`) | 320 / 9 / 0 |
| `jmp eax` as the last call, with a frame object's address out before | the object it calls is `restrict`, frame objects out of scope | `tail_calls` | 32 / 3 / 0 |
| the last argument is the home the result goes to, never set, and the callee never reads it | `it = uninitialized_copy(first, last, dest, tag())`: iterators by value, an iterator returned, an empty tag | `spent` | the next two together: 82 / 69 / 0 (`L2C_CONTAINERS`) |
| three arms that end in the same `end = begin + n` | a vector's `operator=`: the statement stands once, behind the arms | `one_end`, `reread`, `pointers`, `spans`, `scaled` | |
| a frame word set to 0 at the start and never read; a register tested for bits 2 and 1, a destructor behind each | `String s = n ? widen(n) : String();` | `condtemp` (`L2C_CONDTEMP`) | 42 / 33 / 0 |
| `add esi, eax` before the address of the returned object is loaded | `return pair<iterator, bool>(iterator(node, bucket), true)` (after it: a plain structure of three words) | `insertform.inserted` (`L2C_INSERTFORM`) | with the next: 28 / 15 / 0 |
| a search loop left with `jmp` to a second test of its pointer | `for (; p; p = p->next) if (eq) break; if (!p) { .. return made; } return found;` | `insertform.found`, `read_ahead` | |

What cl keeps apart, measured on these:

- **A pointer read and an integer read of one address are two values.** `x.mpEnd - x.mpBegin` and `copy(x.mpBegin,
  x.mpEnd)` load `mpEnd` twice when the arguments are typed as pointers; with `int` arguments one register or a spill
  serves both (`pointers`). Everywhere else than in the vector's shape the rule changes 481 functions, makes none
  match and loses 12, so it stays there.
- **A copy constructor whose effects c2 cannot see** makes every word of the object memory. The original's stood in the
  unit; `__declspec(noalias)` on it gives the same code. It must take a pointer: with the address passed as an integer
  c2 drops the stores into the object as dead (tools/liftrun.py found that; the bytes of the matches were the same).
- **The flag word of a conditional temporary** is made only for a class with a destructor: no text with a variable of
  its own keeps the first store of 0.
- **An iterator inside a pair** is made before the pair's address is loaded, three words of one structure after it.
- **A by-value argument** through an inline function is evaluated before the call's other arguments are pushed.

Tried and left out: two-word copies as a structure or an `__int64` (89 changed, 1 match), a scalar copied from a
parameter as a structure (9, 0), one or two empties by reference (loses), a body for every callee (loses), members
stored in their order outside a container's copy constructor (136 changed, 3 matched, 18 lost).

Open: a hash table's walk with the conditional title (8 functions), the conditional temporary of an empty string kept in
registers (3), `insert` with a key of three words (6).

## EH scopes (`tools/eh_scopes.py`, 2026-12-09)

What eh_unit's fixed shapes refuse (several objects, inlined constructors and destructors, objects in nested blocks) is
written by a general rule. Every state store is an object's birth or death, and the unwind map says which:

- **A state on a frame object** becomes a class whose members are the object's frame slots. The statements before its
  store that fill those slots are the inline constructor, the ones after the store that leaves it (`__EH(parent)`) the
  inline destructor, what is between its scope. cl drops the leaving store when nothing after it can throw: the
  destructor is then looked for at the end of the block, and the callees in it are declared `throw()` (else cl would
  put the store back).
- **A state on a `delete`** is a `new` expression whose constructor is the code under the null test.
- **Anything else is a guard**: an empty object whose inline destructor makes one call that never runs. It leaves the
  state and no code, and whatever the original's destructor does stays where it is, after the scope. lbench compiles
  the guard form of every EH function as a second reading.

The same trick (`if (0) f();` in an inline function) keeps the frame of a constructor with no state store at all: cl
decides on the frame before the call goes (007aa620). A constructor / destructor with some stores dropped gives each
subobject the code that names its bytes.

On Spore's 294 functions refused for EH (not counting the cleanup fragments): 276 lift and 275 compile, 4 match. Left:
states changed in a branch, states stored through a register, esp kept as a value.

## Classes (`tools/class_forms.py`, `tools/dtor_info.py`, 2026-12-10)

Inlined library code (a vector's destructor, a string's free, a smart pointer's release) allocates registers as the
member functions it came from do, not as the same statements written out. The lift adds variants that write such code
as `__forceinline` members of stand-in classes:

- `cls-meth`: the statements on a subobject's address (`t = base + K`), or an inlined-destructor shape (load a member,
  test it, free or release it), become `il2c_mN_<va>::f()` called on `base + K`. `cls-methN` writes only region N,
  `cls-dtor` only the destructor shapes, `cls-args` / `cls-meth-args` load arguments where a call uses them.
- `cls-void`: a function whose last act is an inlined free leaves the callee's eax behind; read as void.
- `releases()` (always on): `if (--p->refs == 0) { p->refs = 1; delete p; }` with a null test before the delete is the
  class's `Release()`: cl keeps that test only for `delete this` in an inlined member.

In EH functions `eh_scopes` sizes an object by what its real destructor touches (`dtor_info.extent`) and lets a
stand-in destructor make only the calls the real one makes (`dtor_info.calls`). `eh_unit` (constructors and destructors
with subobject states) moves values cl scheduled across a state store back, handles several polymorphic bases, and
declares container free functions `throw()` so that cl drops the states the retail code dropped.

Switches, all on by default: `L2C_CLASSFORMS`, `L2C_EHCROSS`, `L2C_FRAMEOBJ`, `L2C_HOMES`, `L2C_ARGLOADS`, `L2C_NOTHROW`.

## Vectors (2026-12-09)

A web of xmm values that a packed instruction reads or writes is an `__m128` (`e016`), each instruction its
`_mm_` intrinsic. `movss; shufps x, x, 0` is `_mm_set_ps1`, the three-`unpcklps` tree `_mm_set_ps`, a scalar use of a
vector `_mm_cvtss_f32`. cl realigns the frame of any function with an `__m128`, so the `#pragma optimize("y", off)` that
a plain ebp frame gets must not be there (with it cl takes ebx for the frame). `SseMin` and `SseSaturate255ToByte`
(sse_helpers.h) cover the `minss` shapes. RenderWare's vector code in Spore is /GL: it lifts, and cannot match.

## Library algorithms (`tools/libforms.py`, `tools/vecinsert.py`, `tools/vecone.py`, `tools/vecrange.py`, `tools/hashins.py`, 2026-12-24)

A container's templates are in every program once per element type, and the lift of one was right and far from the
source: cl's registers follow where the library's inline functions begin and end, which no rewrite of one statement
restores. So the function is recognised as a whole and written again. `vecinsert.Eval` runs the lifted tree on values
(a temporary is a sum of parameters, members with the time of their load, call results), so cl's shifts, copies and
merged tails are gone before anything is compared; an entry finds the algorithm's parts in it and prints the library's
text with the element's size, members and functions put in. `libforms.py` lists the entries; it is the last step on the
version that goes first, and the plain reading stays the next one. `L2C_LIBFORMS=0` turns it off.

| entry | what it knows |
|---|---|
| `vecinsert` | `insert(position, n, value)` of a vector {begin, end, capacity} |
| `vecone` | `insert(position, value)`, which is also `push_back`'s slow half |
| `vecrange` | `insert(position, first, last)` |
| `hashins` | `insert(value)` of a hash table with chained nodes: any hash that xors words or walks a string, any comparison, node and allocator |

What decided exactness, each found by taking the matching text apart (15.00; 14.00 gives the same):

- A copy or relocation goes through an inline function of its own; the tag it is dispatched on is an empty structure
  passed by value, the iterator it returns a local with an empty constructor.
- The number of bytes to allocate is a variable (`nb = n * size`), the new size one variable set by one `?:`.
- The end in the new storage is one variable: `end = move(..); construct(end); ++end; end = move(.., end);`.
- An element's copy constructor takes the address it copies from as an operand, called or inlined; a member that counts
  references is assigned in a function of the two members' addresses.
- `*(int*)(self + 4)` is only written where the member still has the value the code read (`Text.seen`). liftrun.py found
  three wrong texts without this rule; with it they matched.
- A function that returns its object through a pointer lets cl share the object's slot only when its body is in the unit
  and does not keep the address (`vecinsert.bodies`, where the callee's code is the plain construct loop).

- A comparison called in a loop that only reads: cl knew that and loads members again where it likes. The callee's body,
  written by the lifter itself, stands in the unit (`tools/leafbody.py`); a declaration cannot say it.
- `insert`'s result {iterator, bool} built from an iterator object, or from three words: the bucket's place is added up in
  the object's own register in the first case (`hashins.nested`). A key of 64 bits compared as one integer.

To add an entry: `tools/inlinemine.py` counts, over a project's matched functions with source, which inline functions they
call and what the lift has in their place; `tools/ruletry.py RUNDIR MODULE:rewrite --corpus C` scores a rewrite over a run
(fires, gains, loses, closer, further) in seconds per thousand functions; `why(text)` says what an entry did not understand.

## `push_back()` and `empty()` (`tools/pushback.py`, 2026-12-27)

`list.push_back(v)` is inlined at every call, so a lift shows its inside:

```cpp
t1 = *(int*)(self + 324);                                   // the end
if ((unsigned int)t1 < (unsigned int)*(int*)(self + 328)) { // room?
    *(int*)(self + 324) = t1 + 4;
    if (t1 != 0) { *(int*)t1 = v; }                         // placement new tests its address
} else {
    ((C_00630b30*)(self + 320))->FUN_00630b30(t1, &v);      // the slow half, never inlined
}
```

This does the same as the source, but the end and the vector's address are now variables of the function. In the source
they belong to the inlined member, and c2 numbers, propagates and colours them differently. `pushback.py` finds the shape
on the statement tree and writes `((il2c_vec0*)(self + 320))->push_back(v);`, with a small struct `il2c_vec0` whose
members hold the same statements. `begin == end` of the same vector becomes `empty()`.

- **Compared as values, not text.** The end, the capacity, the grow call's arguments and the copied value must all
  belong to one vector. A place that does not compare is left as it was.
- **Elements:** any number of words, a `memcpy`, a called copy constructor, or a pointer with a virtual AddRef.
- **Floats copied by `fld` / `fstp`** mean that the element has its own copy constructor: c2 copies a plain struct as
  ints (Spore 007168c0). The struct is written with one.
- **Both layouts of the slow half:** in an `else`, or behind a way with room that returns.

It is an extra version, tried after the plain ones and again on the closest version. The plain one is often the right one:
of 49 matched Spore functions with a push, 29 also match in this form. The other 20 mostly keep the pushed value in a
variable as well as in memory. A body for the grow function in the unit does not change that, and `__declspec(noalias)`
on it brought no match either (tried on 40 texts). Two lifts match only in this form: 00845260 and 00a34d70, which needs
`empty()` too. `L2C_PUSHBACK=0` turns the first use off.

## Flags the code shows (`tools/flagfix.py`, 2026-12-09)

The corpus gives an unmatched function its module's default flags, and the function's own code can contradict them:
SSE arithmetic means /arch:SSE, and /fp:fast too (cl 15.00 under /fp:precise computes on x87 even with /arch:SSE: of
Spore's matched /arch:SSE functions with SSE arithmetic, 1,244 of 1,253 are /fp:fast); an EH frame means /EHsc; no
cookie allows /GS-. lbench corrects the unmatched rows; 378 of the 5,000-row benchmark (7.6%) had a wrong /arch,
/fp or /EH flag. A project that takes the source needs the corrected flag for its module.

## Refused shapes, and wrong lifts that were not refused (2026-12-10)

What the Spore rows the lifter refused needed. Each rule has a switch that turns it off (`X=0`); checks in
`tests/probes/lift_shapes.py`.

- **The stack model** (`lift2il.run_checked`, `L2C_STRICT`). The first walk guesses how many arguments a call takes. It
  now also notes where the guesses contradict each other: two depths at one join, esp not 0 at a `ret`, arguments left
  over, a callee's own `ret N` disagreeing. If any is noted the function is lifted again with the counts read from the
  callees (1), then with pushed arguments kept in locals across branches (2), then with by-value objects built in
  `sub esp, N` room as locals (3); the first consistent result wins. 64 of 300 (21%) of a sample of nonmatching rows
  were inconsistent before, 8 after.
- **What a call leaves in ecx and edx** (`webs`, `L2C_CALLREGS`). A callee that writes neither keeps the caller's value
  (link-time code generation: the caller knows). One that writes edx returns a pair: the result is one `__int64`, its
  halves `(int)t` and `(int)(t >> 32)`.
- **cdq** (`find_cdq`, `L2C_CDQ`): `x / 2`, `x / 2^n`, `abs`, or else `x >> 31`.
- **A temporary nothing sets** is a misread: the unit ends in a comment naming it (`unset_temps`). Before the two rules
  above 316 of 4,656 lifts (6.8%) had one, and none of them matched.
- **Division** (`L2C_DIVFAR`, `L2C_DIVLIN`, `L2C_DIV33`, `L2C_MULHI`): the multiplier loaded in another block, the last
  add merged into an expression, 33-bit unsigned multipliers; a true high half is `(int)(((__int64)a * b) >> 32)`.
- **strcmp, wcscmp, `new T[n]`** (`L2C_STRCMP`, `L2C_NEWSZ`): the inline loops as intrinsics; the overflow check as an
  inline `operator new[]`.
- **Overloads** (`L2C_OVERLOADS`): one address called with several argument lists is declared once per list, with C++
  linkage.
- **cut_tail** (`L2C_CUTTAIL`): code after the last instruction the entry reaches is dropped. About 20 benchmark rows
  are two functions under one size; they cannot match.
- **x87** (`L2C_FSTP0`, `L2C_ST0MORE`, `L2C_FISTP`, `L2C_EDGEFLAGS`): interleaved truncations, `fistp dword` (inline
  asm), `lahf` after flag-neutral code, flags carried along edges.
- **Single instructions**: `bswap`, `rol` / `ror` by cl, `lock cmpxchg` and `cmpxchg8b`, `cbw`, calls through an argument
  (`L2C_CALLARG`), switch tables with code between `ja` and `jmp` (`L2C_SWSCHED`) or no bound found (`L2C_SWTABLE`).

An EH cleanup funclet listed as a function is status FRAGMENT in lbench (47 of the 5,000 rows), not UNSUPPORTED.

What stays refused is mostly MMX and integer SSE2 (`movq`, `emms`, `movdqa`, `pshufd`): CRT or Intel library code and
hand-written loops. Nothing cl wrote from C++ needs them, so they are not worth a rule.

## Inlined callees at /O2 (`inline_sites`, opt-in: `L2C_INLINE=1`)

The project's byte-exact leaf callees (no call, no x87, 6..40 body instructions; `build_inline_db` over the corpus's
matched rows, cached in work/cache/inlinedb_<corpus>.json) are shapes (registers and stack slots wildcarded, member
offsets kept: invert/inlining.py's `detect`). A region of the lifted function with a callee's shape is replaced by
one `OPINLINE` tuple: the callee lifted on its own becomes `__forceinline il2c_inl_<va>(..)` defined before the
caller, its inputs (stack arguments, `this`) bound to the caller's registers at the region by aligning the two
instruction lists, its result to the register its last eax write maps to (when the caller reads it). Regions whose
other values the caller reads afterwards stay written out. On the Spore /O2 selection 31 of 1,500 rows have such a
region (mostly 12- and 16-byte copies: `SetKey`, `hkVector4` copies); re-inlined they compile to the same bytes as the
written-out lift on 29 rows (no MATCH gained or lost; 2 rows change by a few bytes), so it stays off by default.

## The ten blockers of a matching lift (Spore staticbench, 2026-12-08)

staticbench `sp1208` (the current lifter on the `_v2` selections: Spore /Od 1,023 rows, /O2 1,500) had 389 MATCH
and 2,134 rows that do not match. Counting the goto-refused rows by their closest candidate's DIFF class, the
blockers were: (1) control flow no goto-free form reproduces, 826 rows; (2) other operations (`structure`), 586;
(3) `copies`, 197; (4) `schedule`, 83; (5) a register argument outside the standard conventions, 66 (82 rows in the
reasons list); (6) argument-area shapes, 58; (7) EH shapes, 47; (8) `frame`, 37; (9) a crash on float constants, 27;
(10) unhandled instructions, about 40. 1 and 2 are one cause seen twice: of 465 structure rows within 128 bytes,
the commonest differing hunks are one load present on one side only (`mov r, [r+K]`: 72 / 62 rows) and the
callee-saved pushes and copies that follow from it (load CSE, loadcse.md).

What this pass changed (`sp1208` -> `sp1208i`, each step measured, no MATCH lost):

- (9) Float literals near FLT_MAX stay within it (cl 15.00 refuses `3.4028235e38f`, C2177): 27 rows lift.
- (10) `cmovcc` (a select on the last compare), `lahf` after an SSE compare with loads scheduled between,
  `rol` / `ror` by a constant (`_rotl` / `_rotr`), `cwde`; imul's immediate is never an address.
- (1, 2) A slot-0 virtual call with 1 is `delete p` (the store before it keeps its place); `t = x + K; *p = t;
  if (t == 0)` is written with the expression twice (`add r, K`, not `sub r, -K`); a call's eax read only
  through a partial write is unused; one return after an if (`merge_returns`); /Od bool returns of frame members
  and unsigned char locals as bool lvalues.
- (5) 53 of the 82 rows are EH funclets (ebp live from the entry): refused as `EH funclet`, they match with their
  parent. The rest are written `static` with the registers as parameters and an extern caller: cl gives a static
  function a register convention of its own [M: Spore 008e2580 by hand, (a, b) in eax, esi]; every parameter
  order is an `alt_variants` entry that lbench compiles; this-calls too (self an ordinary parameter, the unused
  edx dropped). A register pushed for a call at the entry is that call's argument, `neg; sbb; inc` is `x == 0`
  and counts toward a bool return, and a compare is returned as is: 008e2580 is a MATCH from the lifter. 28 of
  the 29 rows lift; still refused: a recursive one (011ecfa0). Not reached: orders cl will not pick (00609e50
  keeps one parameter on the stack).
- (6) An argument indexed by a register is `(&aN)[i]` [M: probe, /Od folds it to `[ebp + r*4 + 8]`]. /Od
  by-value copies whose address is spilled (`sub esp, N; mov [ebp-x], esp; push src; mov ecx, [ebp-x]; call B`)
  are a class whose copy constructor is inline around the member's out-of-line one (`S(const S& o) : b(o.b)
  {}` [M: probe]); a struct returned into an argument slot (`sub esp, 0x24; mov edx, esp; push ..; push edx;
  call f; add esp, 0xc`) is `g(f(..))`, f returning a class with a copy constructor (a POD result goes through
  a temporary); a `sub esp` after the frame followed by a copy of esp is argument room, not frame; several
  objects built in place for one call (`f(Vector3(..), Vector3(..))`) are one argument each. Of the 58
  argument-area rows, 3 MATCH, 13 DIFF, 10 at the goto refusal. Left: 0043ffa0 / 00449420 differ only in two
  frame slots that look like an inlined helper's temporaries.
- (7) One EH local constructed inside a block (`eh_local_nested`). Not done: two or more locals (their
  constructors are inline: field stores, a partly inlined release in the destructor), inline objects in nested
  scopes.
- (8) lbench masks a lifted function's SECREL fields (a thread-local's offset is the linker's). A declared byte
  of a parameter that is only read is the parameter's byte, not an uninitialised local (0053eb10).
- (3, 4, 8) `l2c_search` on the 100 nearest copies / schedule / frame rows matched 8 (6 by an alias lever, 1 by a
  swap): work/lift_wins/spore_search_1208/.

Left: the structure rows are a long tail (each rule above is worth one to four rows); load reuse is the largest
single cause and the place for a rule from loadcse.md's table; inline-asm x87 control-word code (`fnstcw`) has no
C form; the /O2 EH rows needed multi-object inline constructors ("EH scopes").

## Forms read off the instructions (`tools/valform.py`, `lastform.py`, 2026-12-24)

The last steps of the first answer. Each rule looks for one thing in the code that the text as it stands would not compile
to, and writes the source that does. A result that would not compile (`il2c_lift._compiles`) is dropped.

| Module | What the code shows | What is written |
|---|---|---|
| `valform.py` | a constant's width, a byte compared as an int, one unsigned compare for a range, two copies of what follows an `if`, a loop test that is there once, 16-bit moves, a missing sign word | the type or form that gives it; `find` of a sorted vector as the library has it |
| `iterform.py` | the next element loaded before the step | `*it++`, a deque's and a hash table's iterator, `begin()` |
| `stepbase.py` | a member's first load through its object, the member's address after it | the load through the object, then the address |
| `tailscope.py` | a last call that is a jump | locals whose address went out in a block that ends before it |
| `lastform.py` | a call's float result stored once | `*p = f();`, unless p itself is read from memory (cl may read it before the call: Spore 00ba5e10) |
| `fpool.py` | a read-only float or double read at another address than cl's one copy of that literal | the constant as a variable: cl folds and moves literals, not a variable's value |
| `fltform.py` | two constant operations one after the other, under /fp:fast | the first in parentheses; `x * a * b` would be one multiplication |
| `valplace.py` | three neighbouring floats worked out alike; a pointer loaded, used only below itself, then stepped down | the fields of a local struct; the stepped pointer defined first |
| `basearg.py` | an argument's `lea r, [obj+K]` before the load of the virtual function's slot | the object converted to its second base class: `p + K`, or a member's address, puts the slot's load first |

A recognised library algorithm (`libforms.py`) is final: the object rules do not touch it afterwards. Switches:
`L2C_VALFORM`, `L2C_LASTFORM`, `L2C_ITERFORM`, `L2C_STEPBASE`, `L2C_TAILSCOPE`, `L2C_FLOATRESULT`, `L2C_LIBFORMS` = 0.
`L2C_RULERR=1` shows an error inside `libforms` instead of leaving the rule out.

## The search when the first answer misses (`lbench.py`, 2026-12-24)

The lifter writes some 430 versions of an /O2 function (a reading of its control flow, one or more rewrites on top). They
compile to about 43 different codes. What `lbench.py run .. --task lift2il` does with them, all limits in seconds of CPU
(`clbatch.now`; the time of day outside Linux), so that a busy machine finds the same matches as an idle one:

1. **The versions in the order of what they are worth** (`tools/vorder.py`): how often a version with that rewrite matched
   elsewhere (`tools/vorder.json`), and what the rewrite did on this function so far (nothing new: last; closer: first). It
   stops at a worth of 0.03.
2. **`nearmiss`** on up to eight versions with different code, those within a cost of 30 (one per instruction that differs, two
   more per instruction that is another one with the registers left out).
3. **The right parts of several versions in one text** (`tools/regionjoin.py`). Each version's code is compared with the
   original instruction by instruction. Where the closest version is wrong and another one is right, the other's text is split
   into the parts that differ (changed lines, together when they set or declare the same variable); each part is compiled on
   its own in the closest text, the ones that help are put together, and it goes on from there.
4. The versions left out in step 1, down to a worth of 0.002, then 2 and 3 again.
5. The readings on the closest versions (`regfix2.py`, `second.py`), then 2 and 3 again, as long as the code comes closer.

A match is the original's bytes, whatever made it. A joined text that does not match may compute something else (a part can miss
a line it needs), so a row without a match keeps the closest text that is not a joined one.

After step 3 it ends for a function whose closest text is still further off than 60 (`L2C_FAR`): of 122 functions that
started that far off, 1 matched later, and that one was closer than 60 after the first join.

400 Spore functions (246 of them without a match at the first answer and compiled with cl 15.00), 60 + 40 s each, nothing
cached:

| | before | now |
|---|---|---|
| matches among the 246 | 81 | 101 |
| found within 5 / 10 / 20 / 40 s | 68 / 77 / 81 / 81 | 81 / 90 / 98 / 101 |
| CPU s of search a match | 28.5 | 25.1 |

(The numbers leave out the lifting of the versions, about 4 CPU s a function, the same on both sides.) On 1,500 functions
nothing was fitted to: 432 match with the first answer, 880 (58.7%) with the search (measured before the early stop, which
lost none of 358 matches on 813 other functions). Three of the 81 are no longer found.

`L2C_ORDER=0` / `L2C_REGIONJOIN=0`: as before (every version in the lifter's order; steps 2 to 4 left out). `L2C_VARIANT_BUDGET`
(60): the seconds a row gets. A result's `phases` say where they went. `L2C_VLOG=DIR` writes every version compiled, with its
code, to DIR/VA.jsonl. After new rewrites were added, `vorder.py learn` makes the table again from a run with `L2C_MATRIX=1`;
a rewrite the table does not know is tried late.

## Near misses (`tools/nearmiss.py`, `lbench.py run .. --search N`, 2026-12-10)

Half of the lifts within 40 instructions of the original are one source-level habit away from it. The search compiles the
lift, aligns our instructions with the original's (registers and displacements kept), maps each differing instruction to
its source line (/Z7 line records) and tries what that difference suggests, best first, up to N compiles a row. A
rewrite that brings the code closer is followed at once. Every rewrite keeps what the function computes: statements move
only past statements that neither write what they read nor read what they write, a load is repeated only over code that
stores nothing it may read, a float sum is reordered only under /fp:fast. `nearmiss.py CORPUS VA.. --src RUNDIR/src -v`
runs it on rows of a finished run and prints every step.

What the differences turned out to be, and what cl makes of the source **[M: compiles of 15.00; each match is the
original's bytes]**:

| difference | cause | the source that gives it |
|---|---|---|
| frame 4..0x400 bytes too small, slots shifted | an object a callee fills was declared as one int, its other members as ints that nothing sets | one object from its first slot to the next slot that is a variable (`frame:*`; the emitter's `unset_slots` does the certain half: a slot read and never written belongs to the object below it) |
| two floats' slots apart, one in a parameter's home | a `Vector3` local as three floats: each is its own slot colour | one structure (`runs`) |
| a local in a dead parameter's home, ours only | the parameters are one structure passed by value: while a member is read later no member's home is free | `struct P { .. }; f(P p)` (`argstruct`); a parameter never read between two that are is the sign |
| `sub; sub; sub` then stores: z, x, y for x, y, z | three lone floats: cl computes each at its store, in the order of the sorted operands | `V v(a, b, c); out->x = v.x; ..`: a structure's members keep the source order (`vecS`, `vecL`) |
| `xmm1` for `xmm2`, loads in another order in a sum of products | the lift names each product; `(a*a + b*b) + c*c` has a node for the parentheses that `a*a + b*b + c*c` has not | loads at each use, no redundant casts or parentheses (`plainfp`) |
| eax for edx, ecx for eax in scratch values | a named value is coloured (eax first), an expression's value takes the next register of the rotation (regalloc.md 0.6) | values read once written at the use (`plainall`), or the reverse (`split`) |
| `mov eax, [slot]; mov edi, eax; test eax, eax` for `mov edi, [slot]; test edi, edi` | a callee's out-parameter read into a variable: c2 copies the slot into the variable's first uses (regalloc.md 3.6.10) | `t = *(volatile int*)&slot` (`volatile`). What the original wrote is not known |
| an extra `mov eax, esi` / `xor eax, eax` before the ret | a void function whose last eax read as a result | `void` |
| `test eax, eax; setne al; test al, al` | a bool callee declared int | `bool f()` (the emitter does it when every call is tested) |
| `add esp, 0xc` after each of three calls, or a slot 12 bytes off | `mov ecx, [x]; push ecx; call`: a leftover ecx read as `this` in a call whose cleanup is merged with the next ones' | `__cdecl` (`cdecl:`; lift2il now counts the arguments pending below) |
| `lea ecx, [ebx+ebx*2]; add ecx, ecx ..` in another register | `x * 24` lifted as shifts and additions: one scratch pick each | the product (`mul`; `L2C_PRODUCTS=1` in the emitter) |
| `fstp [m]; fld [m]` between two calls | a float result named before it is passed (a store rounds) | `f(g())` (`nest`) |
| a load, add or store one place off | statement order (sched.md: ties go to the earlier) | `swap`, `sink`, `hoist` |
| a store or a load one place off, with another store of the object next to it; or a vtable pointer stored twice, ours once | the original reached that member through an inlined method's `this`, which c2 takes for a place that may overlap (sched.md rule 4a) | `int* q = &s->m; *q = ..` (`ptr`, `ptrstore`; `L2C_KEPTSTORES=1` in the emitter does the double store) |
| the stores into the first argument, which is then returned, ordered freely among the others | a class returned by value | `il2c_R f(..) { .. return il2c_R(a, b); }` (`sret`) |
| a load that waits for a store to a frame slot, or to a global, in ours only; `lea reg, [slot]` for a callee whose result is then read | the callee returns a class by value: c2 knows that its result overlaps nothing | `t = &(const R&)f(a)`, `g(f(a))` for a result passed on as two words (`byval`, tools/structret.py). Helps far drafts most: 167 of 571 came closer, none matched by it alone |
| the frame written as one structure (`il2c_fr0`): loads wait for stores to other members, stores the original dropped are kept | several objects: c2 takes a store to one member as something an access through another member's address may touch | the structure cut into runs of members (`cut:`, tools/framesplit.py, `L2C_FRAMECUT=0` is off). Of 181 such drafts 31 came closer by a cut alone; with the near-miss search after it 1 matched (Spore 00e05de0). The full search on 60 of the closest: 4 match with it, 2 without, none lost |
| a draft that needs a `volatile` or a barrier for a second load, registers still off | the value was no variable: the source read the memory again each time (regback.md 2) | the reads written where they are used, two members compared or subtracted through one inline method, a call's argument computed first (`flat`, `drop`, `+pair`, `+arg`, tools/rereads.py; Spore 006f9020, 005f8ad0, 00eae610, 00fe43c0) |
| a spare load of a parameter, or its home written too early | a local that cl put in a dead parameter's home was lifted as the parameter | a local (`params`) |
| esi and edi exchanged | two variables with equal priority (regalloc.md 0.2) | `ref`, `bind`: a reference binding shifts the counts; often nothing found |

**Result** (box, main 4618a3f + the search): of the 915 DIFF rows of main's run that are within 64 differing bytes,
`--search 40` matches 117 (12.8%), for 32,595 compiles (279 a match). 115 of the 117 have neither a goto nor inline
assembly; one keeps gotos (00d8cf80) and one uses the vetted helpers of sse_helpers.h (01138d40). A cap of 24 compiles
gives 86 for 20,693. What made them: a place through a pointer 36, `ref` 16, `reload` 16, `swap` 7, `sret` 6, and 23
others at most 5 times each. All 348 rows main matched (261 /O2, 87 /Od) still match. A full 5,000-row run of the
search has not been made.

**`rereads.py` and `structret.py` in the search (2026-12-25).** On 702 drafts within 40 instructions, already improved by
the moves of rereads.py alone, 160 compiles each: 3 matches. The full search on 160 near misses of the two benchmarks: 85
match with the two rules, 84 without (two gained, one lost: the new texts use up part of the same budget). The switches are
`L2C_REREADS=0` and `L2C_BYVAL=0`. Both rules may change what a text computes, so only a match counts.

`products`, `kept_stores` and the parameter homes of this search are off in the emitter (`L2C_PRODUCTS`,
`L2C_KEPTSTORES`, `L2C_PARAMLOCAL`): as the base text the first two lost 10 rows that another variant matches.

**Versions are compiled in groups.** `lbench.py run`, `nearmiss.py` and `l2c_search.py` hand the next 8, 20, 40, then
60 versions of a function to one cl process before the search looks at them; the order and the results are those of
single compiles. `CLBATCH=N` in the environment sets the most files in a run (default 60), `CLBATCH=1` compiles one by
one. Files whose flags name an output or shared state (/Yu, /Yc, /Zi, /Fd, /Fa, /GL, /MP ..) are always compiled
alone. `uv run tools/clbatch.py check A.cpp B.cpp .. -- FLAGS` compiles files both ways, says which objects differ
(none should) and how long both took. In your own tool: `clbatch.compile_many([(src, flags, tag), ..])` instead of
`w8_score.compile_one`, or `clbatch.Texts` for a search that asks for one text after another. For different flags in
one list nothing special is needed: each flag set gets its own runs.

cl 13.10 under wine does not end after a fatal error (a missing #include, more than 100 errors); a compile over its
time limit is now killed with everything below it.

## Does the C++ do the same? (`tools/liftrun.py`, 2026-12-24)

ilcheck.py asks whether the lifted IL behaves like the original. tools/liftrun.py asks it of the recompiled C++: each
function is lifted (il2c_lift.unit), compiled with its row's compiler and flags, and the new machine code runs beside
the original in two Unicorn machines from the same made-up states.

    uv run tools/liftrun.py CORPUS.jsonl --va VA,VA --out DIR [--jobs N] [--runs N] [--versions N]
    uv run tools/liftrun.py CORPUS.jsonl --vas FILE --out DIR
    uv run tools/liftrun.py ... --texts T.json      # {"VA": "C++"}: judge these texts instead of the lifter's

It needs a Python with unicorn, capstone and pefile (`uv sync --extra liftcheck`, or LIFTCHECK_PYTHON).
DIR/units.jsonl holds the sources and objects, DIR/out.jsonl one verdict a line. Use a new DIR for each run.

Compared at each call and at the return: the callee, `this`, the stack arguments, how much is popped; every store
outside the frame by its final value (their order is free); the returned value in the width of its type; the
callee-saved registers; and words put into a frame object whose address a callee gets and that the original never
reads itself. Calls do not run: both sides get the same made-up result.

Verdicts:
- agrees; agrees in part (more runs could not be judged than could).
- wrong: `seed` and `ov` are the state that shows it.
- wrong after null: every difference comes after the original read through a null pointer, where it would have
  crashed. cl leaves out `if (p)` after `*p`, so look at one before calling it a bug.
- not judged, cl error, refused, error.
`wild`, `rounding`, `soft` and `null` count runs left out or excused, with the reason in the docstring.

It cannot see: code no run reached; stores to and from the frame that no callee gets; the order of independent stores;
the unwind side of an EH frame; what only a callee's real effect on a frame object would show. It is a test, not a
proof.

Results 2026-12-24, on functions whose lifted IL agrees, first C++ only, `--runs 400`:

| set | functions | agrees | wrong | wrong after null | refused | not judged, in part or cl error |
|---|---|---|---|---|---|---|
| Mount & Blade | 573 | 513 | 26 | 12 | 21 | 1 |
| Spore | 836 | 778 | 18 | 20 | 15 | 5 |

The verdict depends a little on `--runs`: a wrong state that 200 runs miss can turn up in 400. Two kinds of `wrong` were
no error of the C++ in the rows read: a local whose low byte alone is set and that is then passed as a dword (the upper
bytes are left over from other code), and a comparison with a NaN that cl 13.10 compiles in its own way.

Run it after every new rule that rewrites the text. A benchmark of matches does not show a rule that makes wrong C++ out
of a function that did not match before: seven such errors of the rules above were found only here.


## Readable C++ with the same machine code (`tools/readable.py`, 2026-12-24)

The lifter's own text is one statement per IL line, every address an int:

    t1004 = (int)((int)(a4));
    *(float*)((char*)(t1004) + 152) = ((float)FUN_004e1c70((unsigned int)((int)(a12)), (unsigned int)((int)1), t9));

`readable.py one FILE.cpp --flags "/O2 .."` or `readable.py run RUNDIR` (every source of an lbench run) rewrites it: structs
with fields for the addresses, methods and virtual functions of those structs, objects for the locals whose address is passed,
values where temporaries stood, few casts. Each step is compiled and kept only if the object is the same one: the bytes of
every code and exception-data section, and the relocations with the names they go to. A step that changes the code is tried
again by halves (by variable, by line), so one bad spot does not cost the rest. A match therefore stays a match, and a text
that does not match yet stays as far from it as it was.

Measured on 352 matched Spore functions (cl 15.00, medium and large ones): all 352 keep their object; casts 37,585 -> 10,904,
`(char*)` offsets 5,005 -> 1,612, lines 45,529 -> 30,964; a function takes about 25 compiles.

What it does not know: names (p1, obj1, f_4c), and which structs of two functions are one class. Each function gets its own
structs, `S1_<va>` .., with only the fields it touches. Statements it cannot parse (inline assembler, MMX intrinsics) are left
alone, and so are the names in them.

A spelling that looks redundant and is not: brackets inside a float sum. `a * a + b * b + (c * c)` and the same without the
brackets evaluate in another order, and so does `(x + y) + z` in some places. The `brackets` step drops them line by line where the code allows it.

## Measuring (`tools/staticbench.py`)

`staticbench.py run` lifts each project's real non-exact functions (fixed selections in work/staticbench/sel_*.txt:
Spore's /Od rows <= 1500 B, a 1,500-row sample of Spore's /O2 rows, Mount & Blade's rows <= 1500 B; `refresh`
rebuilds them as the `*_v2` selections from the projects' current state: Spore's nonmatching.txt rows under match/
and src/game/ minus every manifest VA, M&B's status.py `equiv` tier; `run` defaults to the `_v2` ones, and `compare`
of an old run against a `_v2` run restricts both to the rows they share) with the plain
lifter (lbench --task lift2il) and appends the counts, DIFF classes, UNSUPPORTED reasons, MATCH set and a hash of
each emitted unit to work/staticbench/history.jsonl; `compare A B` lists MATCHes gained and lost and the rows whose
C++ changed; `verify A B spore_od` checks B's new MATCHes with spore-decomp's chk.py.

## Every instruction form (`tools/liftforms.py`)

The lifter used to learn an instruction when a game's function needed it. `liftforms.py` asks about all of them: one tiny
function per form (an instruction with the kinds of its operands: `add r8h, m8`, `shld r32, r32, cl`, `fcomip st0, st1`),
built with c2's own inline assembler, and one more per condition cl can read after it (`/ jl`, `/ setbe`).

```
uv sync --extra liftcheck               # unicorn, the emulator (or LIFTCHECK_PYTHON=a Python that has it)
liftforms.py run                        # lift each form, run the IL beside the instructions (10 s)
liftforms.py run --cpp [--only REGEX]   # the whole way: IL -> C++ -> cl -> run beside the instructions (6 min for all)
liftforms.py show 'shr m32,3'           # one form: its instructions, its IL, the verdict
liftforms.py list                       # c2.dll's own instruction table: covered / left out, with the reason / MISSING
```

2026-12-24: 5,913 forms, all right as IL and as C++ recompiled with cl 13.10, 14.00 and 15.00 (when it was written, 2,492 of 5,039 were right as IL).
"Right" means for the values tried, NaN included for float compares; it is a test, not a proof.
`list` prints what is not done: 3DNow!, SSE3 and SSSE3. cl writes those only for intrinsics in the source.

What it does not test: calling conventions (`liftcalls.py`, below), x87 values across jumps and calls (`liftx87.py`,
below), and most shapes cl makes of several instructions together.

Rules that came out of it:

- **Partial registers** (`find_merges`). A write of al, ah or ax keeps the rest of eax. The lifter follows which bits of
  a register are read later and which are known to be zero, and writes the merge (`eax = eax & ~255 | b`) only where
  something reads the kept bits.
- **Flags** (`Flags`, `cond`). `sub` / `add` / `inc` / `shl` leave different flags for the same result: `js` after `cmp a, b`
  is the sign of a - b, not a < b; `jb` after `add` is the carry.
- **A NaN sets ZF, PF and CF** (`fcond`). `setb` after `comiss a, b` is `!(a >= b)`, `je` alone is "equal or unordered".
- **Instructions with no C++ operator** (`bsf`, `fscale`, `frndint`, the bits of a float ..) are helpers of the unit
  (`HELPERS` in il2c_lift.py); the x87 ones are inline assembly, so they do what the original does but such a unit is
  not a candidate for a match under a rule that bars `__asm`.
- **C++ side** (only `--cpp` finds these): `shr` of an int in memory needs an unsigned lvalue; a select or `setcc` on floats
  compares floats; `-x` of a double is not `-(float)x`.

## Exception handling (`tools/ehtables.py`, `tools/ehlift.py`, `tools/ehwrite.py`, `tools/lifteh.py`)

**A function's real extent.** A function list made from call targets cuts a function with handlers where its first handler
starts, and lists the handler as a function. `ehtables.py` reads the extent from the code and the tables: every jump that
stays in the frame, jump tables, the tables the entry registers (`FuncInfo` of `__CxxFrameHandler`, the scope table of
`_except_handler3` / `4`), the handlers, and the places where they go on. A row that is cut short is lifted whole. A row that
is a handler, a funclet or a later part raises `ehlift.PartOf`: `part of 00445ea0`, with the address in `parent`.

```
ehtables.py extents CORPUS.jsonl [--cut] [VA ..]   # where each function ends, its handlers, the rows it covers, "part of"
ehtables.py show CORPUS.jsonl VA ..                # the try blocks, handlers, states and scopes of a function
```

**In the IL** the handlers, the destructors' funclets, the filters and the `__finally` blocks follow the body as parts of
their own (`OPEHCATCH`, `OPEHUNWIND`, `OPEHFILTER`, `OPEHFINALLY`; the header of `ehlift.py` has them all). They name the
same frame slots as the body, and `OPEHSTATE` says where the state changes. The runtime's prologs (`__EH_prolog`,
`__EH_prolog3`, `__SEH_prolog`, `__SEH_prolog4` and the epilogs) are read as the instructions they stand for.

**In C++** there are two writers. `il2c_lift.unit` looks for the source's shape, to match: objects with destructors, one try
block. `il2c_lift.unit_runs`, and `unit` where it finds no shape, use `ehwrite.py`, which keeps what the function does: real
`try` / `catch` clauses with the caught types' names, or `__try` / `__except` / `__finally`, round the body, the frame as an
array of bytes, each handler a function that works in it. It has `goto`s and matches nothing.

**The test** (`lifteh.py run`, `run --cpp`): 81 functions of `ehcases.py` that cl compiles, one per shape. The callees throw an
int, a class, a derived class, a pointer, a string, a double, or return, as a script says. In `run`, ilcheck finds the
handler on both sides, each by its own tables, and compares calls, stores and results. In `run --cpp` one program calls the
original and the recompiled C++ 400 times each and compares their logs: constructors, destructors, calls, results and what
gets out of the function. All pass on 13.10, 14.00 and 15.00 at /O1, /O2 and /Od. `static` cannot be linked in the second.

Known limits: a class caught by value is moved to its place in the frame as bytes after its copy constructor has run, so
one that keeps its own address is wrong there; a caught template class has no C++ (its IL is right); `_set_se_translator`
and exceptions of the processor are not run.

## C++ that behaves the same, for any function (`il2c_lift.runnable`, `tools/liftrun.py`)

`il2c_lift.unit` looks for the source's shape and refuses what it finds none for. `il2c_lift.runnable` refuses only what
C++ cannot say. It gives one of two forms, and the text's first line says which:

- **source**: `unit`'s text.
- **general**: the IL written down as it is by `ehwrite.py`. It has `goto`s, the frame is one array of bytes at the
  original's offsets (`fr` stands for the frame's base), and x87 temporaries are doubles. It matches nothing, but it is
  more often right than the source form.

The general form comes first for a function with handlers and for one whose own or whose callees' arguments are in
registers no C++ convention uses; the source form comes first for all others.

```
il2c_lift.py run CORPUS.jsonl VA [--form general]
il2c_lift.py lift GAME.exe VA --size N --c2 15.00 --runs [--form general]     # no corpus needed
```

**Registers no declaration can name** (cl gives a `static` its own convention). The function is written `FUNr_<va>`, with
those registers as its first parameters in the order eax, ecx, edx, ebx, esi, edi, ebp, then its stack words. Every lifted
caller calls it so: the lifted sides agree with each other, not with the binary's code.

**Arguments built through esp** (`push ecx; mov ecx, esp; call copy_constructor; call f`): the slot below the frame has a
name of its own in the array, the constructor gets its address, and the call passes what is in it by then.

**The test.** `liftrun.py CORPUS.jsonl --va VA,.. | --vas FILE [--form source|general|both] [--jobs N] [--out DIR]` lifts,
compiles with the row's own flags (several files in one cl process, `clbatch.py`) and runs both codes in unicorn from the
same made-up states. It compares calls, arguments, what pointers to locals point to, stores and results. Without `--form` it judges the first form,
and the other one for the functions where the first does not agree. DIR/out.jsonl has one verdict a function; each version's
source is beside it. Needs a Python with unicorn (`uv sync --extra liftcheck`, or `LIFTCHECK_PYTHON`).

| verdict | meaning |
|---|---|
| agrees | no run differs; `ins_run` of `nins` instructions were run |
| agrees in part | the same, but the runs that got to something the judge does not run were left out |
| wrong | a run differs: `kind`, `msg`, and the state (`seed`, `ov`) that shows it |
| wrong after null | only after both sides read through a null pointer |
| not judged | the reason is in `nj`: a `static`, whose registers cl chooses, or something the judge cannot run |
| refused / cl error | no C++, or cl rejects it: `msg` |

A difference is put down to rounding only where the original differs from itself, at that place or before it, when its
floating instructions round another way.

## Every way of passing values (`tools/liftcalls.py`)

A caller and its callee, both small, for each way cl passes values between functions. Most are written with cl's inline
assembler as naked functions, so the convention is the one in the code and not one cl chose. 215 more ("/O2: ..", "/O1: ..",
"/O2 /arch:SSE2: ..") are C++ that cl compiles (`tools/callcases.py`): there the pushes, the cleanup and the registers of
static functions are cl's own.

```
liftcalls.py run [--only REGEX]         # lift both sides, run each beside its code, then the two ILs as one program
liftcalls.py run --cpp [--only REGEX]   # the C++ of each side, compiled, with the original other side
liftcalls.py run --cl [--flags "/O1"]   # callers and callees in C++ (tools/liftcalls_cl.py), each as cl compiles it
liftcalls.py show NAME                  # one case: both functions, their IL, the verdicts
liftcalls.py list                       # the groups
```

In the pair run the caller's IL calls the callee's IL. A register or stack word that was not passed holds garbage there.
So a lost argument, a result nobody returns, or two sides that disagree about a register show as a wrong value.

897 pairs, those 215 included: cdecl, stdcall, fastcall and thiscall with 0 to 6 dwords and with every kind of argument; results; registers
of cl's own choice, xmm registers too; argument areas; function pointers and tables; thunks, adjustors and tail calls;
calls after a branch; registers passed on; variable arguments; and shapes that the lifter once read wrong in programs. All
the pairs are right but 5, which are known not to pass; the list `KNOWN` in the tool gives the reason for each:

- a tail call in a function that nothing calls: nothing says that there is a result;
- a second result in ecx beside eax: refused (cl makes none);
- a vector argument in xmm0: refused;
- `o->get()->m(x)` with x pushed before the virtual `get()`: the same code as `o->get(x)->m()`;
- a conditional jump out of the function: refused, the function list has cut one function in two.

`--cl` has 109 cases, most of them from reviews that proved faults with them: static functions with registers of cl's
choice, switches that read an argument in some cases only, results through wrappers, frames over a page. All are right with
the default flags, with `/fp:fast`, and on 13.10 and 15.00; at `/O1` one is refused (known, in `liftcalls_cl.py`). `--flags` compiles
them otherwise.

Through C++, 1,965 of the 2,050 functions are right, 77 have no C++ and 8 are known (`KNOWN_CPP`: the refused cases above,
and an `__int64` shifted by 64 or more, for which C++ has no answer). "No C++" is the writer's answer when

- the function takes values in registers no declaration can name. Where it is static in the original, cl chooses the same
  registers again when a caller is compiled with it, so the writer and the test do that. That static function is a
  stand-in: when a call in it lacks a register argument of its own callee, a comment in front of it says so;
- a float goes in or out in an xmm register;
- the caller goes on with a value in eax, ecx or edx that it knows a static callee leaves alone.

A callee called in two places must be called with the same registers and the same number of stack arguments; a pair whose
IL disagrees on that is wrong even when the values come out right.

What the lifter reads from the code:

- **Which registers a callee takes** (`tools/callregs.py`). A register is an argument when some path of the callee reads it
  before writing it. A `push` that saves the register, a `push ecx` that makes room, `sbb r, r`, `or r, -1` and fillers
  such as `lea ecx, [ecx]` do not count as reads. ecx alone is `this` (or the argument of a `__fastcall`), ecx and edx are
  `__fastcall`; anything else is a convention of the function's own.
- **Names in the IL.** A register argument is `_this`, `_aedx`, `_aeax`, `_aebx`, `_aesi`, `_aedi` or `_aebp`. A call's
  register arguments stand before its stack arguments; the export for ilcheck says which register each one is in.
  `L2C_ENTRYREGS=0` turns the names off. In C++ no declaration can name such a register: the writer tries a static
  function (cl may choose the same registers for it), and otherwise declares a local.
- **One signature per callee.** How many stack arguments, which registers and which convention a function has is decided
  once, from its own code and what it pops, and every call and tail jump to it uses that answer, as does the function's own
  lift. A function that calls itself is asked like any other.
- **An entry `push ecx`** is room for a local, a saved value or an argument that is written later (`push ecx` then
  `fstp [esp]`). The cleanup after the call, the callee's `ret N` and the slots the callee reads decide. One `push ecx` can
  serve several nested calls with one `add esp` at the end.
- **The value a push had.** An argument is the register's value at the push, also when the register changes before the call
  or when each of two arms pushes its own.
- **`__fastcall` through a pointer.** When a function loads edx just for a call through a pointer, ecx and edx are its
  arguments (`fastcall=1` on the call; `L2C_FASTPTR=0`: off). A virtual call that has the vtable in edx is not one.
- **Who cleans up after a call through a pointer.** The stack behind the call decides: when the function only adds up with
  the arguments popped by the callee, the call is a stdcall one (or a method). A C runtime function reached through an
  import is cdecl, whatever the SDK's count for its name says (`callees.import_pop`).
- **How many words a callee reads is the least a call of it can pass** (`callee_reads`). When the plain walk gives a call
  fewer, or the stack is off at a `ret`, the function is walked again with stricter readings (`run_checked`). If none adds
  up, it is refused.
- **Argument slots written again.** When a call pops nothing and every slot it could have read is written anew before the next
  call, the slots are the next call's arguments (two floats of a method stored over those of two `ceil` calls).
- **Floats in xmm registers** (`tools/xmmregs.py`). With `/arch:SSE` or `/arch:SSE2` cl passes a static function's floats
  and doubles in xmm0, xmm1 .. and returns one in xmm0. The arguments are `_axmm0` .. in the IL, and a call whose result
  comes back in xmm0 has the note `xret=1`. No declaration asks for that, so the C++ writer refuses such functions.
  `L2C_XMMREGS=0`: off.
- **A jump through a pointer** passes on what the function's own callers push. A cdecl function that jumps to a method
  passes no stack arguments.
- **Results.** edx:eax is one `__int64` when every return sets both and either a caller reads edx or the function's own
  code says so: it writes an edx nothing in it reads (`cdq`, `adc edx, 0`, `mov edx, [m+4]`), or hands on both halves of a
  callee's. An edx that a callee left over, or one beside a bool, is no result (`callregs.returns64`). A byte or word result whose
  whole eax a caller reads is an int. eax stays live over a call to a function that never writes it. A function that saves
  and restores eax returns nothing. A tail jump passes on the target's arguments and returns its result, st0 included.
- **What a call leaves alone** (`callregs.writes`). All of the callee's code is read, jump tables and the functions it
  calls included. Where that is not possible and the code after the call reads edx, the function is refused. A register a
  call leaves alone is an argument of the next call when that one reads it. Behind a call that throws, a register holds what
  it held where the code was jumped from.
- **Which call a push belongs to.** A callee says how many bytes it pops: the walk follows its jumps to the first `ret`,
  through thunks and import thunks. That count is compared with the bytes written for the call. One `add esp` can clean
  up after several calls. A push can stand before a branch and its call in both arms, or in both arms and its call after
  them. A float loaded for a later call is saved before the call in between.
- **`_alloca`** is a call of `?__lift_alloca` that names where the block starts and how it is aligned.
- **64-bit helpers of the CRT** (`_allshl`, `_alldvrm`, `_aulldvrm`) are the operator they stand for.
- **Data in the code.** A jump table or a constant between a `jmp` and its target is stepped over, also when it does not
  decode (`L2C_CUTDATA=0`: off).

What it refuses, on purpose:

- a function of which part is missing: a conditional jump out of it, a jump into the middle of another, a frame it did not
  set up. Fix the function list (address and size) and lift again;
- a callee that pops arguments the IL does not have;
- an exception handler's part of a function (a funclet: it uses its parent's ebp).

### How deep the stack is, and whose arguments the pushes are

`Lifter.run()` follows esp block by block. What a call through a pointer pops is not in the code of the call, so
`run_walks()` lifts the function in up to eight ways and takes the first whose picture does not contradict itself
(`flow_bad`: two depths at one join, bytes left at a `ret`, a callee that reads more than was pushed ..):

1. the plain walk, then three stricter ones that trust only what a callee's `ret N`, its reads of `[esp+N]` and the
   caller's `add esp, N` say;
2. the same with the stack's balance solved over the whole function (`tools/callpops.py`): each unknown call is one
   variable, each join and each `ret` one linear equation, and esp is never above the frame's bottom;
3. with the outgoing arguments as memory of the frame: a push stores to its slot and the call reads its slots. It
   lifts arguments two paths push, and an object that code builds on the stack through a pointer.

When no way agrees with itself the function is refused; `L2C_FLOWBAD=1` gives the best IL anyway. Pops that the code
leaves open (`push b; push a; call [m1]; push eax; call [m2]`: 8 and 4 bytes, or 4 and 8) stay a guess: the last
pushes go to the first call that can take them. What is pushed ahead of a call that takes none of it is the next call's
(`push b; push a; call getter; push eax; call [m]`: 12 bytes).

**An argument is what its slot held at the call.** A slot written after the push is followed: through esp, through a copy of
esp (`mov eax, esp; mov byte [eax], 1`), and a push kept over one call and written over for the next. An argument that is
read from a frame place written before the call goes into a temporary first. A push of a register that holds nothing (ecx
behind a call) is room for an object, when the slot's address is taken right after it. A `push ecx` of the caller's value is
room only in a function that gives the room back in front of a `ret`; elsewhere it is an argument.

**A value that nothing sets.** IL that reads a temporary no line writes, or passes an argument slot no line stores to, is
refused with `a value that nothing sets (tN at ADDR)`. It is a misread, or assembly. A value that only some of the paths
set is not found this way.

**A jump out of the function while its frame still stands** is a call that never comes back (`noreturn=1`), if the target
pops nothing and reads no argument. Any other one is refused.

A refusal that starts with "hand-written assembly" names what no compiler writes: `pushal`, `popfd`, `cld`, a
conditional jump into another function, a call of the next instruction, values taken from the caller on the x87 stack.

A jump that several compares reach gets its condition from each of them: every writer stores the condition each reader
asks for in a variable (`fsave`), the reader tests it.

`liftcalls.py seeds` lifts all its cases under three hash seeds of Python. A loop over a `set` of names or tuples runs in
another order in the next process; what numbers or picks something sorts first.

## x87 values across jumps and calls (`tools/x87flow.py`, `tools/liftx87.py`)

The x87 registers are a stack. To name a value the lifter has to know how deep the stack is, also after a jump and after
a call that may leave a result on it. `x87flow.py` finds the depth at every instruction in two walks. The first goes back
and finds what the code still takes off the stack. The second goes forward from the entry. A call whose callee cannot be
read left a value when the code after it takes more than was there. Where the two do not agree, the function is refused
("the x87 stack does not add up at X").

- A stack slot that has different values on the ways into a block is a variable, set on each way in.
- The x87 status word is followed to the `test ah, MASK` or `and` that reads it, also in another block and with the mask in
  a register. A NaN takes the same branch as in the original.
- A function that takes values on the x87 stack is refused, except the CRT's own (`_ftol`, `_CIsqrt`, `_CIpow` ..).
- The CRT's math helpers are recognised by their code (`tools/crtfp.py`). Two helpers can start alike (asin and acos); then
  the routine behind the stub decides, and if that does not either, the call stays without a name.
- Whether a callee returns a float is read from its code, through as many functions as hand the result on, and whatever
  stands between the call and the `ret`. A function whose callers read eax returns none.
- A float that the original rounds by storing it stays rounded in the C++.
- An x87 value still in memory (`fld [m]`, not used yet) is read before a store that may change it: any store through a
  pointer or to a writable global can (`L2C_X87PIN=2`: only a store of a float type).
- A status word or `lahf` that stands in eax at a `ret` is no result.
- 80-bit values in memory: a load (`fld xword ptr`) is a helper call on its three words; a store is refused, as no type of cl's holds one.
- `float` or `double`: without `/fp:fast`, cl 14.00 and later round what a float function returns (`fstp dword; fld
  dword`). A function that returns a calculation without that is a `double` one, and so is the result in its callers.
  With `/fp:fast`, and on 13.10, the code does not tell.

`liftx87.py` tests this: 326 cases, C++ compiled by cl at `/O2`, `/O1` and `/O2 /fp:fast`, and shapes written in assembly.
Its commands are those of `liftcalls.py`. All are right as IL and as recompiled C++. The cases of an `(int)` out of an int's range are left
out of `--cpp`: C++ gives no answer for them, and cl has two (`_ftol` and `cvttsd2si`).

## System instructions (`tools/sysins.py`)

One table says for each instruction which intrinsic it is, what it reads and where its results go. The lifter, the C++
writer, the checker and `liftforms.py` all use it. It covers

- `cpuid`, `rdtsc`, `rdpmc`, `rdmsr`, `wrmsr`, `in`, `out`, `ins`, `outs`, `pushfd` / `popfd`, control and debug registers;
- `ldmxcsr`, `stmxcsr`, `pause`, the fences, `prefetch..`, `clflush`, `movnti`, `movntps`;
- `cmpss` / `cmpsd`, `rcpss`, `rsqrtss`, `minss`, `maxss`, `cvtss2si`;
- `bsf`, `bsr`, `bt`, `bts`, `btr`, `btc`, and the `lock` forms;
- `hlt`, `cli`, `sti`, `invlpg`, `int 3`, the virtual machine instructions, reads and writes through `fs:`.

cl 13.10 has no intrinsic for most of them, and `fxsave` and `fxrstor` have none in any of these compilers. There the C++
is a small function with the instruction itself in `__asm`.

An emulator cannot run `in` or `rdmsr`, and `rdtsc` gives another value each time. The checker makes up their results, the
same for both sides, and compares what each instruction got and in which order they ran.

Refused: `fs:[0]` outside an exception frame, `pushad`, and bytes that do not decode where the code goes.

## MMX and SSE2 vectors (`tools/simd.py`, checker: `tools/ilsimd.py`)

Every MMX instruction and every packed integer or double SSE2 instruction is the intrinsic it comes from. The types are
the ones c2's own IL has: `f010` for `__m128i`, `e010` for `__m128d`, `c008` for `__m64`; the lifter writes `e016` for
`__m128`.

- A register that holds one kind of vector here and another there is one variable, read with a cast.
- `movss`, `movlps` and the like write a part of a register and keep the rest. The lifter keeps the rest only where
  something reads it.
- A function can return a vector in xmm0 or mm0.
- A function whose frame is not aligned and that uses aligned vectors was probably inline assembly. Then the C++ with an
  `__asm` block is tried first (`L2C_ASMBLOCK=0`: off). Under a rule that bars `__asm` such a match does not count.
- MMX and x87 use the same registers. Code that mixes them without `emms` is refused.

Not supported: vector arguments, 3DNow!, SSE3 and SSSE3.

## What the checker compares (`tools/ilcheck.py`)

`ilcheck.py` runs the IL beside the code. Its docstring describes the method. For reading its verdicts:

- Integers and pointers are compared exactly, floats that x87 or SSE computed up to 1e-5 of their value.
- `agrees, wild only`: every judged run touched the null page. Such an agreement is weak; count it apart.
- An argument the IL leaves out is wrong when the callee's own code reads it or pops it (`tools/calleefacts.py` reads both
  from the code), or when the caller takes more bytes off the stack than its calls were given. Of a callee reached through a
  pointer only the stack's height is known: a `ret` with the stack off says one of these calls has the wrong count or the
  wrong convention.
- A call the IL does not have is wrong, a copy constructor that builds an argument included.
- A float branch that goes the other way is judged when the operands are equal or really differ. A rounding apart, it is
  counted (`fpbr`), and `liftforms.py`, `liftx87.py` and `ilcheck.py` print the count. Few made-up states have equal
  operands where they are computed, so `<` for `<=` can pass there.
- Register arguments are compared with the registers.
- An object passed by value whose copy constructor ran in place is checked by the constructor and its source, not by the
  bytes.
- The bytes above a `setcc` or another narrow copy, and stack bytes that an earlier call may have written over, are not
  compared.
- A float argument is compared as the slot holds it. A result of `_ftol` out of range is the low half of the 64-bit
  integer, as the helper gives it.
- A NaN made from a NaN keeps its bits, as the processor has it. The remainder 0 of `fprem` is +0, as the emulator leaves
  it; a processor gives -0 for a negative dividend.
- An integer cut from a float so large or so close to a whole number that rounding decides it is not judged. Nor are the
  bits of a NaN that one side has quieted, or a switch reached past its range check in a run that forces branches.
- A 64-bit shift by 64 or more gives what the CRT's helpers give.
- The CRT's math helpers are computed and not run. A domain error ends that run.
- `ILCHECK_SEEDS=N`: how many made-up states are tried.

What it cannot see:

- an extra or a missing argument of a callee that neither pops it nor is sure to read it;
- which convention a call through a pointer has where the stack adds up either way;
- a room argument the function leaves unset (`push ecx` as a third argument the callee never reads): it is called wrong
  though the lift is not. 3 of the 400 kept-aside Mount & Blade functions are such (004127b0, 004cb6b0, 004cd4b0: the
  argument goes to 004727a0, which reads two words);
- a function that changes the x87 rounding mode, calls a runtime helper the checker does not know or runs off its end: "not
  judged";
- whether the C++ is the original's: see "What a match is".

**Is the checker strict?** `liftmut.py run` changes one line at a time in the ILs of a few C++ functions, and each change must
be noticed. `liftmut.py sample EXPORT.jsonl --image IMG` does so with a program's functions and counts (`--checker` for
another `ilcheck.py`). On 1,571 functions of two programs, up to 400 changes of a kind, only lines that ran:

| change | changed | noticed before 2026-12-24 | noticed now |
|---|---|---|---|
| call left out | 400 | 362 | 393 |
| copy constructor left out | 13 | 0 | 13 |
| store left out | 400 | 327 | 388 |
| load 4 bytes on | 400 | 289 | 342 |
| constant + 1 | 400 | 276 | 320 |
| pointer argument + 4 | 400 | 264 | 395 |
| last argument left out | 400 | 148 | 375 |
| the local beside | 400 | 166 | 387 |
| float condition | 350 | 7 | 70 |

What still passes mostly makes no difference in a run: the start of a counter nothing else reads, an offset where both
places hold the same value, a `memcpy` of no bytes.

## What a match is, and what it is not

A MATCH is byte-identical code, relocations aside, from source with placeholder names and types. Many more functions
lift and compile but differ (DIFF), mostly in register allocation, instruction scheduling or frame layout; the c2scope
tools (`c2trace.py regs`, `slots`, `schedwant.py`, `slotwant.py`) explain and search those differences. On functions
over a few KB, read the `--outline` or the `--partial` draft for structure (one base pointer, which copies, the block
order) rather than as code to keep.

## Answer key (2026-12-10, `tools/liftkey.py`)

What the lifter gets wrong, read off functions whose real source is known: matched /O2 rows are lifted from their bytes
alone, compiled and scored by lbench, and for the ones that differ the IL at Lower's entry of the source and of the lift
are put side by side (`liftkey.py sample`, `rate`, `il`, `classify`, `show`). `classify --matched` counts the same
differences in the rows that match: one as common there as in the rows that differ (a signed for an unsigned type: 34%
of both; a copy in a variable) does no harm. Solved functions are easier than unsolved ones: their rates carry over to
nothing.

1,644 rows (500 per size band up to 1 KB and all 144 above it; weighted, the population's sizes): 649 (39.5%; 66.4%
weighted) matched before the rules below, 780 (47.4%; 72.8%) with the first five. 0 of 703 lifts that differ had the
source's IL: every one has an IL difference. The rules:

- **Void functions** (`ret_leftover`, L2C_RETREAD). 25% of void functions were lifted as returning eax (205 of 820 whose
  return type the decorated name gives). A value made to be returned is read by nothing but the ret, or copied from a
  register; every definition of eax that reaches a ret read elsewhere as well (tested, stored, dereferenced), with a
  call's clobber, a constant or arithmetic among them, means void (about 95 of 105); a load alone is compiled both
  ways. The reading not taken is the variant `value` / `void`.
- **ecx left over at a call** (`callee_ecx`, L2C_CALLEEECX). The caller's `this` still in ecx is an argument when the
  callee's own code reads ecx before writing it, whatever the caller does with `this` elsewhere. Against the decorated
  names of 4,000 matched functions: 1,033 of 1,092 member functions read it, 1,633 of 1,692 cdecl ones do not (most
  of the rest are adjustor thunks with odd names). The other reading is the variant `ecx`. A virtual tail call takes
  the stack arguments this function's own ret pops, no more (a thiscall callee pops them).
- **memcpy / memset import thunks** by name (`lib_calls`, L2C_LIBCALLS): 245 of the benchmark's 5,000 units call one.
  As the intrinsic, c2 knows what the call writes; variant `nolib`.
- **A structure copy's IL goes no further up than the frame stores that fill its source** (`hoist_copy`): with the copy
  first, c2 drops the stores as dead.
- **A switch's `sub eax, 1; je` chain** counts as a use of eax, so a void switch is recognised as one (sub_switch).
- **Variants** (`tools/l2c_nest.py`, L2C_NEST), compiled last, the closest kept: `nest` / `nest-args` / `nest-cond` /
  `nest-loads` (temporaries read once written into their reader: the source's evaluation order instead of the
  scheduler's), `scopy` (dwords copied between consecutive offsets as one structure assignment), `vtbar` / `vtvol`
  (a `_ReadWriteBarrier()` after vtable stores, or the stores volatile: a destructor's store of its vtable stays
  above the member loads c2 would hoist over it), `stbar` (the same after any store a load follows), `addr` / `read`
  (a member's address, or a load with no store or call before its last reader, written out at each reader),
  `frame` / `frametop` (the locals in memory as one structure at their places: an object whose own and whose members'
  addresses are passed, which the lift cuts into separate locals). Each compiled alone on the benchmark's rows that
  did not match, before any of the above: vtbar matched 10, nest 18 (nest-args 2 more), stbar 5 more, frame and
  frametop 11, addr and read 5, and on top of all these reuse 4 (one variable for values whose lives follow each other).
  A lift longer than 2,000 bytes gets no variants.

Benchmark (the 5,000 unmatched /O2 rows, 2026-12-10, one tree with these rules' switches off and on): 117 -> 201
matches (2.3% -> 4.0%), none lost. The void rule's and hoist_copy's parts without a switch are in both. Of 627 /Od rows: 75 -> 76 (`od_tail` follows a jump to the shared epilogue, 007fa180), none lost.

**Argument counts and `this`** (second round, 2026-12-10; 389 -> 401 of 5,000 on top of main, none lost; 725 of the
5,000 lifts change):

- **What every caller says** (`tools/callees.py`, L2C_CALLERS): the image is swept once (cached in work/corpus/), and for
  each call target the sites are counted where ecx was set only for the call (fresh), set and also read (used), or not
  set since the previous call (stale). Stale or used sites mean no `this` (a `Get()` called with a leftover in ecx), only
  fresh ones a method. A call through a global pointer gets no `this`.
- **Imports pop their own**: the SDK's import libraries name each __stdcall's bytes (`__imp__recvfrom@24`).
- **A virtual call pops its own** (`method_call`, L2C_VCALL): the table is loaded from the object in ecx. So
  `push x; call [vt]; push eax; call f; add esp, 8` is `f(p->v(), x)`, not `f(p->v(x))`.
- **Unknown callees in between** (L2C_UNKCALLS): f popping more than was pushed since a call leaves that call less.
- **Dead argument slots** (L2C_DEADALL): `add esp, 0x18; fstp [esp]; call f` passes the float in a slot that earlier calls
  left (7 pushes, 6 cleaned up).
- **Structures by value** (L2C_BVFRAME): `sub esp, 12; mov edx, esp` filled from parameters or locals, in virtual calls
  too, several in one call.

Tried, no gain: a countdown loop written counting up (48 units, 0 matched), a bool function returning an unsigned char
(372 units, 1 matched), floating-point expressions without the lift's parentheses (cl keeps each as an OPPAREN tuple; 211 units
compiled, 0 matched, 4 closer, 2 farther), byte arguments declared as bytes (a `movzx` only pushed: 19 units, 0 matched).

Left, by functions affected among the 657 that still differ (and in the 240 matched rows compared, where it is harmless):
variables reused for unrelated values 35% (13%), a member's address formed ahead 21% (8%), a condition's form 23% (11%),
the block order 20% (3%), a load kept or read again 19% (2%), a structure copied or passed by value 11%, locals cut out
of one object, float arguments stored into the dword a merged `add esp` leaves (`add esp, 0x18; fstp [esp]`: 44 of
the benchmark's 5,000).

## A match has the right addresses too (2026-12-24)

The comparison masks relocations, so it cannot see which global a load reads or which function a call reaches. The search
that joins regions of different versions of a text (regionjoin.py) can put one version's condition over another's arms;
where the arms differ only in an address (Spore 00fd3c10: `if (x != 1) memcpy(d, A, 64); else memcpy(d, B, 64);`) the
result had the original's bytes and the wrong meaning. lbench's scorer now also runs tools/relcheck.py on every function
whose bytes agree: names that end in an address, the data the object defines (float constants, strings, tables) and jump
tables must agree with the original's. One that does not is a DIFF of class `address`, and the search goes on. Two
operands of one commutative operation in the other order (`a * b`) are the same value and stay a match.

## The kept load behind its first use (`inplace.keep_after`, 2026-12-27)

An inlined `size()` reads the vector's two pointers itself; the loop behind it then keeps `begin` in a variable:

    n = (v.end - v.begin) / 12;  b = v.begin;            // the original
    e = v.end;  b = v.begin;  n = (e - b) / 12;          // the plain lift: the same instructions, the two loads swapped

c2 makes one load of the two reads of `begin`, and the place of the assignment decides the order. `keep_after` lets the first
use of a kept load read the memory and sets the variable behind it, right behind the use or behind the plain assignments that
follow. It is a reading of the closest versions (second.py, name `keepafter`; `L2C_KEEPAFTER=0` turns it off), and it does not
cross a store, a call or a write of the address.

Measured on Spore (15.00), every place tried alone on the best text of 714 unsolved functions, together with the mixes of loadcse.md 10
(a tested value read from the variable or from the memory): 2 match (00de9fc0 by this move, 007fd890 by a mix), 192 come closer. Repeating the best
edit up to 8 times on those 192 gave no further match and a median of 3% fewer differing instructions: these edits finish
a function that is nearly right, they do not rescue one that is far off. The mixes are therefore not a lifter reading.

## Variants of a switch's end (2027-01-01, not built)

**Symptom.** In a big switch many cases differ from the original only in "jumps into a shared tail" against "has its own
copy", with equal bodies otherwise. That is the exit label's jump list (il_fg.md, "What sets the order of a label's
reference list"), not the cases: rewriting a case does not help.

**The case** (Mount & Blade `Operation::execute`, 69,416 bytes, 590 cases, 13.10.3052 /O2 /MT /Gy /TP; measured by that
project). Four versions that behave the same and differ only in how the switch ends:

| | last case | `default:` | cases identical | size |
|---|---|---|---|---|
| A | `if (c) X; else Y; break;` | `report; break;` | 378 | 67,344 |
| B | as A | `goto bad;` and, after the switch, `goto ok; bad: report; ok:` | 479 | 69,192 |
| C | `if (c) { X; break; } Y; break;` | as B | 587 | 69,416 |
| D | `if (c) { X; goto ok; } Y; break;` | as B | 590, MATCH | 69,416 |

Traced there: in A no whole move of the exit's list before code generation; in B one (1,516 jumps) and an early partial one (591),
because the if/else join stands right before the last jump to the exit; in C the whole move alone. D was not traced. D
gives the bytes; it is not proof of the original's wording.

**Is it general?** A probe of ours, a switch of 61 cases with four kinds of body, with the same four ends. Cases among the
first 59 whose code differs from version A's, with nothing but the end changed (split at each case's own constant, so
a rough count) **[M]**:

| compiler | B | C | D |
|---|---|---|---|
| 13.10.3052, 13.10.3077 | 23 | 28 | 28 |
| 14.00, 15.00 | 9 | 0 | 9 |

So the end reaches the other cases on all four builds, and which ends are alike depends on the build. The probe has no original to
match, so it does not say which end is right more often.

**What to do in the lifter.** The original's layout does not show the wording: last case, report and exit are consecutive
in all four. So write the variants and keep the one whose whole function is nearest (rdiff, bdiff), instead of choosing one rule:

- the report inside `default`, or after the switch;
- the last case as if/else, with an early `break`, or with an early `goto` to the exit label.

That is at most 6 compiles for a function with a switch, and worth trying only when the symptom above is there. Measured on
that function and no help: moving an empty case to the end, and dead statements after the last if/else.
