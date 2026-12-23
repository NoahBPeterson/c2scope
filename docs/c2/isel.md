# c2 instruction selection: which x86 instruction c2 picks for integer code

Scope: c2.dll 14.00.50727.762 (VS2005 SP1), x86, integer code, `/O2` (speed, `_Speed` = 1) and `/O1` (size,
`_Speed` = 0). This page says how IL operations become x86 instructions and which of several equivalent
encodings comes out. Not covered here, see instead: x87 code (x87.md), register choice (regalloc.md,
regalloc_cost.md), instruction order inside a block (sched.md), block order and tail merging (layout.md,
il_fg.md), frame layout (frame.md), what c1xx hands over (frontend.md).

**Tags.** **[C]** = confirmed: shown by a probe compile, and where an address is given also read in the code.
**[R]** = read in the code, not probed. **[I]** = inferred. **[M]** = measured: a probe in `tests/data/rules/RX_*.cpp` decides it on all four builds (checks in `tests/probes/misc.py`). Addresses are c2.dll VAs.

**Probes.** All in `work/scratch/isel/`. `run.sh FILE /O2` compiles one file and prints a compact listing;
`out/<file>.O2.fmt` / `.O1.fmt` hold one line per function. `passdiff.py FILE FUNC passA,passB,..` prints, per
function, the IL difference between the entries of consecutive passes (it wraps `c2trace.py il`), which is how
the "pass" column below was established. `opnames.txt` is the dump of `_TupOpcodeName` (10ceb3d8): machine
opcode numbers used below (1 mov, 0x12 lea, 0x2d add, 0x2f cmp, 0x33 test, 0xc2 movzx, ...) come from it.

**Re-verification.** A second pass re-tested the /O2 rules with fresh C++ probes in `work/scratch/isel/verify/`
(`run.sh FILE.cpp` compiles with `/O2 /TP /MT /GS /EHsc /Gy`; `show.py out/FILE.fmt` prints one line per function),
in free functions, member functions and functions with an EH frame, and against Fallout 3's code. Probe lists
marked "(re-verified, C++ game flags)" held there; the tally and the corrections are in §14. The /O1 columns
were not re-tested.

**The CPU level is fixed.** cl 14.00 rejects `/G5` `/G6` `/G7` (warning D9002) and never passes `-G#` to c2, so
MODULE+0x420 is always 7 (il_pipeline.md §3.1). Every "blend / Pentium 4" choice below (`add r,1` instead of
`inc`, `add r,r` instead of `shl r,1`, no `push [mem]`) therefore depends only on `_Speed`. **[C]** (`/Bd`
shows c2's command line; `cmp.c` compiled with `/G5`, `/G6`.)

---

## 1. Where each decision is made

| step | pass (il_pipeline.md §5.3) | decides |
|---|---|---|
| c1xx | front end | byte/word extracts through pointers (`(*p>>16)&0xff` arrives as a 1-byte load of `[p+2]`), struct copies as block moves, `x % 2^k` |
| read | RdrGetTuples → SwGenSwitch 10bed250 | switch method: chain, binary search, table (§9) |
| 3 | Half 10c3aa80 | byte 1 of a variable (`(v>>8)&0xff`) (§4) |
| 3 | SizeOpt 10be0340 | 8/16-bit compares and operations (§4) |
| 3 | Mul2Shift 10baa730 | multiply and divide by constants (§3) |
| 3 | Opeq 10c715f0 | `x = x op y` as a read-modify-write (§7) |
| 3 | AddrModes 10c09cf0 | address expressions and `lea` (§2) |
| 3 | MscBuildQuestion | which if/else diamonds become OPQUESTION (§5) |
| 4 | Lower 10c3e5e0 | machine opcodes, operand legality (memory operands), setcc/sbb templates, call sequences, div/rem |
| 5a | Peeps 10c5ba80 | compare removal after arithmetic, and/test folding, tail calls (§6, §8) |
| 5b | Globregs, Color | constants kept in registers, loads folded back into uses (regalloc.md) |
| 5c | Sizeext 10c65000 (/O2 only) | `mov r8,[m]` widened to `movzx r32,[m]` (§4) |
| 5c | MdmInsertEntryExit 10c53e80 | prologue and epilogue pseudo-instructions `_epush`, `_epop`, `_eret` |
| 5e | LoFinalLower 10c28970 | `xor r,r`, `test r,r`, `or r,-1`, lea→add/mov, inc/dec, shl→add, stack cleanup forms, partial-register fixes (§11.1) |
| 5e | LateGlobalOptimize 10cc9e20 | redundant copies and loads across the function (§11.2) |
| 5f | FgDoLateFlowOpts, FgCodeMotion | tail merging, epilogue duplication (layout.md) |
| 5h | MscClean 10b9f040 | reuse of a register that already holds a constant, an address or a memory value (§11.3) |
| 5h | Schedule | order (sched.md) |
| 5i | FgLowerSwitches 10b2a0e0 | jump tables emitted; `_epush`/`_epop`/`_eret` become `push`/`pop`/`ret` |

The split matters for prediction: a form decided before register allocation (lea, setcc, load folding) can be
predicted from the source alone; a form decided after it (§11) depends on which registers hold what at that
point, and on the instruction order *before* scheduling.

## 2. Addressing modes and `lea`

Probes: `lea.c`, `mem.c`, `ad_*.c`; `verify/v_int.cpp` a_*, `verify/v_int2.cpp` lea2, lea48, sub2, a5b, K::ehlea
(re-verified, C++ game flags). The forms are made by AddrModes 10c09cf0 (BuildAddr 10c09ea0) at the end of
phase 3, before Lower and before register allocation; `il --at @AddrModes@4,@Lower@4` shows an OPADD at the
first and an `lea` tuple at the second.

Terms: a **variable** is a named local, parameter, global, or a temporary with several uses (all are register
candidates by now); an **expression temp** is a single-def single-use temporary; **memory** is a load through a
pointer (`*p`, `p->m`, `a[i]`).

**A0. What AddrModes looks at. [C]** It walks the function backwards and calls BuildAddr for every memory
operand whose base is an expression temp, and for every 4-byte integer instruction with a register destination
(a candidate lea; 10c09d90..10c09db3). BuildAddr follows the definitions of expression temps through
assignments, adds, subtract-of-constant, multiply by 1/2/4/8 and shift left by 1..3, and absorbs them. Anything
else (subtract of a register, a load, a conversion) is a leaf. There is no cost or use-count test: a value used
twice is a variable, so it is a leaf and is computed once (ad_1.c b4: `lea esi, [ecx+eax*4]; lea edx, [esi+5]`).
No code here or in Lower reads the CPU level, and nothing splits a 3-part lea.

**A1. What a non-memory result becomes (10c0afde..). [C]**

| shape | result |
|---|---|
| `B + I`, no scale, no displacement | `lea` only if B and I are both variables and B is not the destination; otherwise a real `add` (an operand is an expression temp or memory, or the source is `x = x + y`) |
| `B + d` | `add B, d` if B is an expression temp or the destination itself; `lea [B+d]` if B is another variable (which F9 turns into `add r, d`, signed constant kept, when the registers coincide) |
| `I * s` alone | `shl` under the same test, else `lea [I*s]` |
| any scale > 1 with another part, or index with displacement | always `lea` |

So `a + b` on two parameters is `lea t, [a + b]` at Lower's entry (lea.c a1; `il --at @Lower@4`). An lea needs
both parts in registers, so **both operands are loaded**: `mov eax, b; mov ecx, a; add eax, ecx` (the final
`add` is F10, because the destination ended up in one of the part registers). Compare:
- `a - b`: not an address; `mov eax, a; sub eax, DWORD PTR b` (a14);
- `a + b + c`: `lea t, [a+b]`, then a real add of the temp with c folded: `add eax, ecx; add eax, DWORD PTR c` (a9);
- `a += b` kept in a register: `add esi, DWORD PTR _b$` (ad_1.c b7), but `c = a + b` with all three live:
  `lea esi, [edi+ebx]` (b9);
- `a + *p`: a real add; the pointer value is loaded and the variable folded (`mov eax, [eax]; add eax, a`;
  mem.c m19), while `a + gi` with a global is an lea and loads both (m18).

**A2. Operand order. [C]** Base = first operand of the add in the IL, index = second. The optimizer has put the
operands in its canonical order by then, so `a + b` and `b + a` both give `[a+b]` (ad_1.c b1, b2). A scaled term
is always the index, and a scale is absorbed only once. A pointer plus scaled index prints `[ecx+eax*4]` with the
pointer as base (a3, a19).

**A3. One address holds base + index·{1,2,4,8} + displacement (+ symbol). [C]**

| source | code |
|---|---|
| `a + b + 5` | `lea eax, [ecx+eax+5]` (a2) |
| `a + b*4 + 12` | `lea eax, [ecx+eax*4+12]`, one lea; a 3-part lea is never split (a4) |
| `a*2 + 7` | `lea eax, [eax+eax+7]` (a6; F12) |
| `a + b*8 + c + 3` | `lea edx, [ecx+eax*8]; lea eax, [edx+eax+3]`: a fourth term starts a second lea, with the constant in the last (a10) |
| `a + b + c` | `add eax, ecx; add eax, DWORD PTR c` (a9) |
| `a + b + b` | `lea eax, [ecx+eax*2]` (a32) |
| `a + 1`, `a - 5` | `add eax, 1`, `add eax, -5` (lea with base = destination, F9) |
| `p[i]`, `p[i+3]`, `s->z[i]` | `[ecx+eax*4]`, `[ecx+eax*4+12]`, `[ecx+eax*4+8]` |
| `g[i]`, `g[i+5]` | `_g[eax*4]`, `_g[eax*4+20]` |
| `&p[i+7]` | `lea eax, [ecx+eax*4+28]` |

**A4. A scale applies to one variable only. [C]** A shift or multiply of a sum is not an address:
`(a + b) << 2` is `add eax, ecx; add eax, eax; add eax, eax` (a13). The optimizer factors common scales first,
so `a*4 + b*4` gives the same code (a18) and `a*2 + b*4` is `lea eax, [ecx+eax*2]; add eax, eax` (a17).
An index that is itself a sum is computed first: `p[i + j]` → `add ecx, eax; mov eax, [edx+ecx*4]` (a22),
`p[i*2 + j]` → `lea edx, [eax+ecx*2]; mov eax, [eax+edx*4]` (a23). For a `char` array all three go into the
address in two steps: `add ecx, eax; movsx eax, BYTE PTR [ecx+edx]` (a21).
`b*4 - a` is a shift then `sub eax, DWORD PTR a` (a16): subtraction never enters an address.

**A5. Multiplies feed addresses. [C]** After Mul2Shift (§3) the ×2/×4/×8 pieces are absorbed:
`gs[i].z[j]` with a 48-byte element is `lea eax, [eax+eax*2]; lea edx, [ecx+eax*4]; mov eax, _gs[edx*4+8]`
(a29: 48i + 4j + 8 = 4(12i + j) + 8), and `a*2 + gi` is `lea eax, [ecx+eax*2]` (m84).

**A6. Where an lea turns back into something else. [C]** Only in LoFinalLower, after allocation: F8-F12 in
§11.1. So whether the listing shows `lea` or `add`/`shl` depends on the registers: destination equal to a part
→ `add`; three parts or a third register → `lea`.

**A7. Memory operands always take the whole mode. [C]** `mov eax, _gi[eax*4+8]`, `_loc$[esp+ecx*4]`,
`[ecx+eax*4+12]`. One exception (10c0aed4): when base and index are both not enregisterable (volatile), they are
added first: `mov eax, _gv; add eax, _gvp; movsx eax, BYTE PTR [eax]` (ad_2.c f4).

**A8. An address used twice. [C]** `p[i] += a` reaches Color as `lea t, [p+i*4]; add [t], a` (the address temp
has two uses). Color's FoldTooCheapDefs (regalloc.md) folds it back into the operand: /O2 `add [eax+ecx*4], edx`;
at /O1 only when IsFoldWorthIt (test at 10b0ddf6), else `lea eax, [ecx+eax*4]; add [eax], ecx` (ad_1.c e14).
AdrFoldLea 10c0b640 does the same for a base defined by an add or lea during Lower **[R]**.

**A9. A member's address kept in a named local is not folded back.** `T** slot = &f()->m164; T* c = *slot;` (one
use of `slot`) gives `add eax, 0x164; mov eax, [eax]` after the call, where `T* c = f()->m164;` gives
`mov eax, [eax+0x164]`. **[M]** (cl 15.00, Spore 0x00d705b0 matched only with the pointer local; which pass keeps
the add, and whether a second use changes it, is not traced.)

## 3. Multiply, divide and shift by constants

Probes: `mul.c`, `div.c`, and `ms_tab.c` (340 constants), `ms_mul.c`, `ms_div.c`, `ms_sh.c`, `ms_cache.c`;
`verify/v_int.cpp` mul_*, mc_*, d*, r*, shl*, rot*, `verify/v_int2.cpp` r25, r7, dff, K::ehmul (re-verified, C++ game flags).
`ms_model.py` (`gen(c, speed)`) implements 3.1 and agrees with cl on imul-versus-sequence for all 340 constants
at /O2 (`out/ms_tab.O2.cmp`). Only `_Speed` matters here: `/O2 /Os` behaves as /O1 and `/O1 /Ot` as /O2.

### 3.1 Multiply (Mul2Shift 10baa730, phase 3)

**M1. Gate. [C]** (MsIntConsiderMul 10baa640, MsGenMulShift 10ba9550.) Integer multiply with one constant
operand, result exactly 4 bytes, constant ≠ 0. `short`/`char` operands are promoted first and qualify; 64-bit
goes to `__allmul`.

**M2. Budget. [C]** A shift/lea sequence replaces `imul` only if its cost is below B, where
**B = 9 at /O2 and 2 at /O1** (10ba957c).

**M3. Costs. [C]**

| step | cost |
|---|---|
| ×3, ×5, ×9 (lea) | 6 |
| `(m << k) + m'` with result `m*2^k + 1` | 6 if k is 1, 2 or 4; else k + 2 |
| `(m << k) − 1` form | 5 if k ≤ 4; else k + 2 |
| negative `1 − (m << k)` (sub, then neg) | 6 if k ≤ 4; else k + 3 |
| neg | 1 |
| ×2, ×4, ×8 | 1, 2, 3 |
| trailing shift k of an even constant | k is taken from the budget, not added to the cost |

**M4. Search. [C]** (MsFindSequence 10ba9250; memoised in a table MsInit 10ba9750 preloads with 1, −1, 2, 4, 8,
3, 5, 9.) For odd c: try the factors 9, 5, 3 (c divisible), then c − 1, then c + 1 (for c < 0: factors, then
1 − c, then c + 1), each recursively with the remaining budget. A later candidate wins only if strictly cheaper
(MsTryOption, `jae` at 10ba9229). For even c = m·2^k: needs B − k > 0, solve m with budget B − k.

**M5. Consequences at /O2. [C]**
- 3, 5, 9: `lea eax, [eax+eax*2]` etc. 6, 10, 18, 12, 20, 24, 36, 40, 72: lea then `add eax, eax` once to
  three times (F14); 48, 80, 96: lea then `shl eax, 4/5`.
- 7: `lea eax, [ecx*8]; sub eax, ecx`. 15, 31, 63: `mov eax, ecx; shl eax, k; sub eax, ecx`.
  17, 33, 65: the same with `add`. 127, 129 and beyond: `imul`.
- A product of two leas costs 12: 25, 27, 45, 81 are `imul`. So are 11, 13, 19, 21, 22, 23, 26, 29, 35, 37, 100.
- Sequence (not imul) for 2..260: 2-10, 12, 14-18, 20, 24, 28, 30-34, 36, 40, 48, 56, 60, 62-66, 68, 72, 80,
  96, 120, 128, 144, 160, 192, 256. Negative to −69: −2..−10, −12, −14..−18, −20, −28, −30..−34, −36, −60,
  −64, −68 (−1: `neg`; −3: `lea eax, [ecx*4]; sub eax, ecx; neg eax`).
- Pure powers of two always end as shifts: those that fail the budget stay a multiply and Lower makes them
  `shl` (`shl eax, 10`).

**M6. /O1. [C]** With B = 2 only ×2 (`add eax, eax`) and ×−2 (`neg eax; add eax, eax`) pass; powers of two are
`shl`; everything else, including 3, 5 and 9, is `imul eax, c`.

**M7. The table is per function, and that leaks. [C]** The memo table lives for the whole function and the
even-constant path checks a cached cost against B instead of B − k. So an odd multiplier solved earlier in the
function makes `m << k` succeed where it fails alone: `g = a*7; return b*112;` gives
`lea eax, [ecx*8]; sub eax, ecx; shl eax, 4`, while `b*112` alone, or with the statements swapped, is
`imul eax, 112` (ms_cache.c; also 124 after 31, 126 after 63, 1088 after 17). When a target shows a shift
sequence for a constant that should be imul, look for an earlier multiply by its odd part in the same function
(inlined code counts).

**M8. What the constant is. [C]** Mul2Shift sees the constant after c1xx and the optimizer have combined
things: `arr[i*7]` with int elements is a multiply by 28 (`lea ecx, [eax*8]; sub ecx, eax; mov eax, _arr[ecx*4]`),
a struct index is a multiply by `sizeof` (48: `lea eax, [eax+eax*2]; shl eax, 4`; lea.c a28), and
`a*7 + b*112` is first factored to `(b*16 + a)*7`. The multiplicand is copied into a temp first, so the
decision does not depend on whether it is in memory. The emitted ×2/×4/×8 and adds are then folded into
address modes by AddrModes (§2): `a*5 + b` → `lea eax, [b+a*4]; add eax, a`.

### 3.2 Divide and remainder

**D1. Magic numbers only at /O2. [C]** MsIntConsiderDiv 10baa5c0 tests `_Speed` first. Also required: constant
divisor, non-constant dividend, not 64-bit, |divisor| not a power of two and not 0. Unsigned divisors of the
form 2^32 − 2^k (0xFFFFFFFF, 0xFFFFFFFE) get no magic (`xor edx, edx; or ecx, -1; div ecx`), because the
power-of-two test is made on the value as an int.

**D2. The numbers** are those of Hacker's Delight `magic`/`magicu` (MsGetSignedMagic 10baa000,
MsGetUnsignedMagic 10baa4a0; tables for 3..12 at 10ced6a8 and 10ced710). **[C for 3, 5, 6, 7, 9, 10, 12, 25,
100, 641, 1000]**

**D3. Signed form. [C]** (MsSignedDivide 10ba9ba0.) The dividend is always copied to a register first:

```
mov  ecx, x            ; copy of the dividend (never eax or edx)
mov  eax, M
imul ecx               ; edx = high half
add  edx, ecx          ; only if d > 0 and M < 0   (7: M = 92492493h)
sub  edx, ecx          ; only if d < 0 and M > 0   (-3)
sar  edx, s            ; only if s != 0
mov  eax, edx
shr  eax, 31
add  eax, edx          ; quotient
```

A negative divisor uses its own magic, with no trailing `neg`. `unsigned short` and `unsigned char` dividends
are promoted to int and use this signed form (div.c wud16, bud8).

**D4. Unsigned form. [C]** (MsUnsignedDivide 10baa0d0.) Without the add indicator the multiply takes the
dividend straight from memory: `mov eax, M; mul DWORD PTR x; shr edx, s; mov eax, edx`. With it (7, 14, 19,
21, 0x7fffffff): `mov ecx, x; mov eax, M; mul ecx; mov eax, ecx; sub eax, edx; shr eax, 1; add eax, edx;
shr eax, s−1`.

**D5. Remainder. [C]** GoptCanonicalize 10b4a920 (in GlobalOptimize; test at 10b4b0bd) rewrites `x % c` to
`x − (x / c) * c` when D1 would accept the division and x is a plain variable. The multiply back then follows
3.1 (lea for 3, 5, 6, 9, 10, 12; `imul edx, 25`), ending `mov eax, ecx; sub eax, edx`. When x is an expression
the rewrite is not made and a real `idiv` stays even at /O2: `(a + b) % 10` is `cdq; mov ecx, 10; idiv ecx;
mov eax, edx`, while `(a + b) / 10` uses the magic number (ms_div.c d_sum_s, d_sum_u). `a/10 + a%10` shares the
quotient and becomes `a − 9q` (`lea eax, [eax+eax*8]`; div.c dm10). The sign fix appears as `add edx, eax`
only when the multiply back is an `imul edx, c` (v_int2.cpp r25: `shr eax, 31; add edx, eax; imul edx, 25`); when
it is an lea or shift sequence the fix is the usual `add eax, edx` and the sequence starts from eax (r7:
`add eax, edx; lea edx, [eax*8]; sub edx, eax`; v_int.cpp r10s) **[C]** (corrected in §14).

**D6. Powers of two and the generic form (Lower: LoSpecialDivRem 10c4a270, LoDivide 10c49d50, LoRemainder
10c4a000; both levels). [C]**

| operation | code |
|---|---|
| unsigned `/ 2^k`, `% 2^k` | `shr eax, k`; `and eax, 2^k−1` |
| signed `/ 2` | `cdq; sub eax, edx; sar eax, 1` |
| signed `/ 2^k` | `cdq; and edx, 2^k−1; add eax, edx; sar eax, k` |
| signed `/ −2^k` | the same, then `neg eax` |
| signed `% 2^k` | `and eax, 80000000h+(2^k−1); jns L; dec eax; or eax, −2^k; inc eax; L:` (a branch, at both levels) |
| signed `% −2^k` | `cdq; xor eax, edx; sub eax, edx; and eax, 2^k−1; xor eax, edx; sub eax, edx` |
| other signed | dividend in eax, `cdq`, `idiv` by a register or memory operand |
| other unsigned | `xor edx, edx; div` |

At /O1 a constant divisor is loaded with `push imm8; pop ecx` (F4) or `mov ecx, imm32`, then `idiv ecx`.

### 3.3 Shifts

- Register `shl` by 1 is `add r, r` at both levels; by 2 or 3 it is two or three `add r, r` at /O2 and `shl` at
  /O1; by 4 or more always `shl` (F13, F14). **[C]**
- Shifts in memory are never converted: `shl DWORD PTR [eax], 1` (div.c shlm1). **[C]**
- `x << 2` and `x << 3` leave AddrModes as `lea t, [x*4]`; LoFinalLower turns an index-only lea whose
  destination is the index register back into a shift (F11), so the add chain appears only when the value
  stays in one register. **[C]**
- Variable count: count in ecx, `shl/sar/shr r, cl`. `sar` and `shr` by a constant are never rewritten. **[C]**
- `(a << 5) | (a >> 27)` on unsigned is `rol eax, 5`, with a variable count `rol eax, cl`, at both levels;
  `_rotl`/`_rotr` are inline only with `/Oi` (/O2) and calls at /O1 (div.c rot, rotv; idi.c i6, i7). Which pass
  recognises the pattern: `OptRotatePeep` (§13). **[C probes]**
- **Byte swaps and rotates per build (f3decomp R1150, probe tests/data/rules/R1150_bswap_rot.cpp).** No shift/mask
  spelling becomes `bswap` on any build (14 instructions, `shl/and/or/shr`); only `_byteswap_ulong` is `bswap`.
  `_byteswap_ushort(*p)` is `mov cx, [eax]; mov ah, cl; mov al, ch` (registers as allocated; f3decomp saw
  `mov ch, al; mov cl, ah; mov ax, cx`). `(unsigned short)((x >> 8) | (x << 8))` is `movzx; shr; shl; or`. A byte
  swap through `unsigned char*` stays byte moves. `_rotl(x, 8)` is `rol` everywhere; **the shift spellings
  `(x << 8) | (x >> 24)` / `(x >> 8) | (x << 24)` are `rol` / `ror` on 14.00 and 15.00 but `shr; shl; or` on
  13.10.3077 and 3052** (13.10's OptRotatePeep does not fire on them at /O2 /TP). **[C probe, all four builds]**

## 4. Zero and sign extension, 8- and 16-bit operations

Probes: `ext.c`, `ext2.c`, `half.c`; `verify/v_int.cpp` ex_*, cp4b, cp2b, nar, nars, cmpch, cmpc5, cmpm,
`verify/v_int2.cpp` stall, and0, or5, K::ehsz (re-verified, C++ game flags).

**4.1 Extension is always `movzx` / `movsx`. [C]** Loading an 8/16-bit value into a 32-bit result uses
`movzx r32, BYTE/WORD [m]` or `movsx`; the `xor r,r` + `mov r8,[m]` pair is never generated for an extension
(e1-e10, e39-e42). A register source gives `movzx eax, al`, `movsx eax, ax` (h18-h21). `int → __int64` is
`cdq`; `unsigned → __int64` is `xor edx, edx` (e52, e53).

**4.2 A truncating cast and an `&` are different IL and stay different. [C]**

| source | code |
|---|---|
| `(unsigned char)a`, a in memory | `movzx eax, BYTE PTR a` (e7) |
| `a & 0xff`, a in memory | `mov eax, a; and eax, 255` (e11, h13, h15) |
| `(unsigned char)b`, b in a register | `movzx eax, al` (h18) |
| `b & 0xff`, b in a register | `and eax, 255` (h17) |

So `and eax, 0FFh` in the target means the source had a mask, `movzx` means a cast (or a narrower variable).

**4.3 Byte 1 of a value (Half, phase 3). [C]** `(v >> 8) & 0xff`, with v a named variable (signed or unsigned
shift), becomes a byte load of v's second byte: `movzx eax, BYTE PTR _a$[esp-3]` for a stack variable (h1, h4),
`movzx eax, ah` for a register (h16). Shifts by 16 and 24 are not converted for a variable (h2, h3, h5:
`shr/sar eax,16; and eax,255`). Through a pointer every byte position is narrowed, but by c1xx: the IL at
Half's entry already holds `[p+2]:1` (h9-h12, h28; `il --at @Half@4`). With a **signed** `*p`, byte 2 keeps a
redundant mask: `(*(int*)p >> 16) & 0xff` is `movzx eax, BYTE PTR [eax+2]; and eax, 255`, while byte 1 (`>> 8`) and
every unsigned form have no `and` (v_int.cpp ex_pb2 against ex_pb1; h10 is unsigned) **[C]**. `(unsigned char)(*p >> 8)` is not
narrowed by either (h26: `mov ecx,[eax]; sar ecx,8; movzx eax,cl`).
Stores: `*p &= 0xffffff00` is `mov BYTE PTR [eax], 0`, `*p = (*p & ~0xff) | 5` is `mov BYTE PTR [eax], 5`
(h30, h31, x39; c1xx). `*p |= 0xff` stays a dword `or` (h32).

**4.4 8/16-bit arithmetic stays narrow when the result is stored narrow. [C]** `*p = *q + 1` on chars is
`mov cl,[eax]; add cl,1; mov [edx],cl`; shorts use `cx` with the 66h prefix (x7-x11, e18-e21). When an operand
is an `int` already in a register the operation is done on 32 bits and only the store is narrow (x12:
`add eax,1; mov WORD PTR [ecx],ax`); for a byte result from two int variables in memory it is done in 8 bits
(x13, x14: `mov al, BYTE PTR _b$; add al, BYTE PTR _a$`). A narrow value returned or used as `int` is extended
at the load and computed in 32 bits (e35, e54, x16-x20). 16-bit multiply by a constant is `imul si, 3` (x30).

**4.5 Compares of narrow values. [C]** Two chars or shorts compare in their own width, the first loaded into
a byte/word register, the second from memory: `mov cl,[a]; cmp cl,[b]` (e28-e31, x22). A narrow memory operand
against a constant is compared in place: `cmp BYTE PTR [ecx], 5`, `cmp WORD PTR [ecx], 1000` (e32-e34), and so
is a cast of an int in memory: `(unsigned char)a == 5` → `cmp BYTE PTR _a$, 5` (x24-x27). SizeOpt (SzoResizeCmp
10be0bf0, between GrgIdentifyCandidates and AddrModes in the trace) narrows `(x & 0xff) == c` to a byte compare
(h35: `cmp BYTE PTR [ecx], 18`; h41: `cmp al, 18`; c69: `and al,3; cmp al,1`; c68: `cmp BYTE PTR _a$, 0`). Masks
that are not the low byte are not narrowed (h34, h38, h39: `and ecx, 65280; cmp ecx, 4608`).

**4.6 Sizeext: repeated narrow loads into one register (/O2 only). [C]** Sizeext 10c65000 runs after
RegSimpleAssignBody, only when `_Speed` (il_pipeline.md). Per block it counts, for each 8/16-bit register, the
loads `mov r8/r16, mem` into it (`_LdDstRegDefCount`); when a register is loaded more than once in the block
(compare at SizeextTuple 10c650f0: `1 < count`), is not ebp, and the full register is free of other values there
(SizeextRegLiveNoConflict 10c65240), each such load becomes `movzx r32, mem`.
Probe x2 (`p[0]=q[0]; ... p[3]=q[3]`): /O2 `movzx edx, BYTE PTR [eax]; mov [ecx], dl` three times, then
`mov al, [eax+3]` (al is loaded once); /O1 `mov dl, [eax]` each time. x1 (two copies, two different
registers) keeps `mov dl` / `mov al` at /O2. Same for words (x3).

**4.7 Partial-register fix. [C]** In LoFinalLower, SmdFixPartialStalls 10c631f0 looks for a full-register
read that follows a narrow write of the same register. The narrow load is then widened: x21
`movzx eax, BYTE PTR _a$; cmp al, BYTE PTR _b$; sbb eax, eax` (the trace shows `mov al` at LoFinalLower's
entry and `movzx eax` after it), while x23, where the byte is in cl and the `sbb` uses eax, keeps `mov cl`.
It applies at /O1 too (x23 at /O1). This is also why a setcc result is always preceded by `xor r32, r32`
(§5): a zeroing `xor`/`mov r,0` of the full register counts as the fix (InstrFixesPartialStall 10c62cb0) **[R]**.

**4.8 Bit tests on bytes: see §6.4.**

## 5. Bool values, `?:`, and the neg/sbb forms

Probes: `cmp.c`, `idi.c`, `q_ques.c`, `q_misc.c`; `verify/v_int.cpp` q_*, K::eq0, K::lt, `verify/v_int2.cpp` qp, qc1,
sbbv, ucmp, K::ehq (re-verified, C++ game flags); `bool` results behave as `int`.

**5.1 Which diamonds become a "question" (MscBuildQuestion 10b9dfe0 → BuildQuestion 10b9e5c0, end of
phase 3). [C]** A conditional branch qualifies only as a full diamond: the compare directly before the branch;
each arm exactly one assignment of a leaf (constant, variable; no `*p`) to the same destination, or one
`return leaf`. `a < b ? 4 : 6`, `if (a<b) r = 4; else r = 6;` and `return a == b;` qualify.
`r = 6; if (a < b) r = 4;` does **not**: it stays `mov eax, 6; jge L; mov eax, 4` (q_ques.c e9 vs e10).
An arm with a computation (`c + 1`), a load through a pointer, or different destinations stays a branch.

**5.2 Type gate (MscIsQuestionable 10b9e0e0, QuesNoJumpsNeeded 10c5dc60). [C]** Result and compared operands
must be integers of at most 4 bytes; float, double and `__int64` compares stay branches (idi.c i21, i22).

**5.3 Arms. [C]** Both arms constant, or one arm the constant 0 and the other a variable (QuesSccArmsSimple
10c5ebb0, QuesSbbArmsSimple 10c5ec50). `a < b ? c : d` with two variables is always a branch
(`mov eax, c; jl L; mov eax, d`; cmp.c c25), and so are min, max, abs and clamps written with `?:` or `if`
(c26-c30, i2-i5, i8, i10). `abs()` under `/Oi` is the only source of `cdq; xor eax, edx; sub eax, edx` (i1, i11).

**5.4 Cost and choice (QuestionLower 10c5dd00, called from LoSetOpcode in Lower). [C]** Each form gets a cost
from the table at 10cdf098 (pairs are /O2, /O1); a non-byte setcc result adds (2, 2) for the `xor r, r`. The
form is branchless only if min(cost) ≤ **10 at /O2, 12 at /O1** (10c5dcdc); sbb wins ties (10c5dd2b).

*setcc templates* (FindSetccPattern 10c5dd50). T = value when the condition holds, F = otherwise.

| arms | cost | code after `xor r, r; cmp` |
|---|---|---|
| {1, 0} | (2, 3) | `setcc` |
| {0, −1} | (4, 4) | `setcc; dec` |
| {2, 1} | (4, 4) | `setcc; inc` |
| differ by 1 | (4, 6) | `setcc; add r, min` |
| both nonzero, differ by 2, 4 or 8 | (4, 8) | `setcc; lea r, [r*d + min]` |
| both nonzero, other | (8, 10) | `set!cc; dec; and r, T−F; add r, F` |
| one arm 0, other X (constant or variable) | (6, 7; +4 at /O1 for a non-byte result) | `set!cc; dec; and r, X` |

The condition is inverted whenever the 1 has to land on the smaller arm: `a < b ? 3 : 7` is
`setge al; lea eax, [eax*4+3]` (c24). At /O2 `dec`/`inc` print as `sub eax, 1` / `add eax, 1` (F15).

*sbb templates* (FindSbbPattern 10c5e470). Only for unsigned `<`, `>`, `<=`, `>=` and for `==`/`!=`.
Signed relations cannot use sbb. For `==`/`!=` the carry is made with `sub t, b` (omitted when b is 0) and
`neg t`, so the tested value must be in a register (cost (2, 3) more if it has to be loaded). `>` and `<=` swap
the compare operands, which puts a constant into a register (`mov eax, 5; cmp eax, x`; c15); `<=` and `>=` swap
the arms. T = arm taken when CF = 1.

| arms (T, F) | cost | code after the compare |
|---|---|---|
| (−1, 0) | (2, 2) | `sbb r, r` |
| (0, 1) | (4, 3) | `sbb; inc` |
| (1, 0) | (4, 4) | `sbb; neg` |
| (0, −1) | (4, 5) | `sbb; neg; dec` |
| T = F − 1 | (4, 5) | `sbb; add r, F` |
| F = 0 | (4, 5) | `sbb; and r, T` |
| T = F + 1 | (6, 7) | `sbb; neg; add r, F` |
| T = 0, F variable | (6, 7) | `sbb; not; and r, F` |
| other constants | (6, 8) | `sbb; and r, T−F; add r, F` |

**5.5 Worked cases. [C]**

| source | sbb vs setcc | /O2 | /O1 |
|---|---|---|---|
| `a == 0` (int) | | `xor eax,eax; cmp a,eax; sete al` | same |
| `a < b` unsigned | 4 vs 4 | `cmp; sbb eax,eax; neg eax` | same |
| `a < b` signed | — vs 4 | `xor eax,eax; cmp; setl al` | same |
| `a ? -1 : 0` | | `neg eax; sbb eax,eax` | same |
| `a ? 1 : 2` | 6 vs 6 (/O1 8 vs 6) | `neg; sbb; add eax,2` | `xor; cmp; sete al; inc eax` |
| `a == 0 ? 5 : 0` | | `neg; sbb; and eax,-5; add eax,5` | same |
| `a < b ? c : 0` | setcc 8 (/O1 13 > 12) | `setge al; sub eax,1; and eax,c` | branch |
| `a >= 3 && a <= 9` | | `add eax,-3; mov ecx,6; cmp ecx,eax; sbb eax,eax; add eax,1` | same with `push 6; pop ecx`, `inc eax` |
| `a && b`, `a \|\| b` | | branches, `mov eax,1` / `xor eax,eax` arms | same |
| `(a \| b) == 0` | | `or eax,b; neg eax; sbb eax,eax; add eax,1` | `inc eax` |

The zero operand of the compare in the first row is the freshly zeroed result register (§11.2). A range test
`lo <= a && a <= hi` is turned into one unsigned compare of `a − lo` against `hi − lo` before c2's lowering;
as a branch it is `add eax, -lo; cmp eax, hi−lo; ja` (c45).

## 6. Compares and branches

Probes: `cmp.c`, `half.c`, `q_cmp.c`, `q_tr.c`; `verify/v_int.cpp` c_*, b_*, f_*, K::bt* (re-verified, C++ game flags).

**6.1 Operand order follows the source. [C]** Nothing canonicalises `b > a` into `a < b`: `if (a < b)` is
`mov eax, a; cmp eax, b; jge`, `if (b > a)` is `mov eax, b; cmp eax, a; jle` (c50, c51). Exceptions: a constant
on the left is swapped with the condition reversed before Lower (`if (5 < a)` → `cmp a, 5; jle`; c52), and the
sbb forms of §5.4 swap for `>` and `<=`.

**6.2 Which operand is loaded. [C]** With two memory operands the first is loaded and the second stays in
memory (`mov ecx, [eax]; cmp ecx, [edx]`; c57). The first operand is compared in place when the second is a
register or an immediate: `cmp DWORD PTR [eax], 5`, `cmp DWORD PTR _gi, 1000`, `cmp _a$, eax` (c56, c91). The
folding is done in Lower (LoSDSUPeep 10c48fa0) **[R]**.

**6.3 Compare with zero. [C]** In a register: `test r, r` (F19, made in LoFinalLower, so it depends on the
value being in a register after allocation). In memory: `cmp DWORD PTR [m], 0`, with no load, when the value is
not needed afterwards (c47, c55, c90). At /O1, and at /O2 when a zero register exists, the 0 becomes that
register (`xor eax, eax; cmp _a$, eax`; §11.2, §11.3).

**6.4 Bit tests. [C]** `if (x & mask)`: the `and` becomes `test` when its result is otherwise unused. Narrowing
happens in SizeOpt (before Lower) and in F21:

| operand | mask | /O2 | /O1 |
|---|---|---|---|
| memory | within bits 0-7 | `test BYTE PTR [m], imm8` (also 80h) | same |
| memory | within bits 8-15 | `test DWORD PTR [m], imm32` | `test WORD PTR [m], imm16` |
| memory | higher | `test DWORD PTR [m], imm32` | same |
| register | 01h..7Fh | `test al, imm8` | same |
| register | 80h | `test al, al; jns/js` (F20) | same |
| register | FFh | `test al, al; je` | same |
| register | 100h, FF00h | `test eax, imm32` | `test ax, imm16` |
| register | 8000h | `test eax, 8000h` | `test ax, ax; jns` |
| register | ≥ 10000h | `test eax, imm32` | same |

The address is never offset to reach a higher byte. Two tests of the same operand joined by `||` with the same
target merge: `(a & 1) || (a & 2)` → `test BYTE PTR a, 3` (PpTestFold 10c5cc20); the `&&` form does not.
`(a & 0x80000000) != 0` as a value is `shr eax, 31` (c77).

**6.5 Flags reused after arithmetic (PpExtraCompare 10c5c110, in Peeps). [C]** `cmp X, 0` is dropped when the
nearest preceding flag-setting instruction in the block computed X (one copy `mov X, t` in between is allowed;
instructions that do not touch flags are skipped; a label or call stops the search):
- after `and`, `or`, `xor`, `test`: for every condition;
- after `add`, `sub`, `neg`, `inc`, `dec`, and shifts by a constant 1..31: only for `==`/`!=`, and for `< 0` /
  `>= 0`, which become `js` / `jns` (c65: `sub eax, b; jns`). `> 0` and `<= 0` keep the `test`;
- never after `imul`, `mul`, `div`, rotates, `not`, `lea`, a shift by cl, or sbb-style results.

The check runs in Peeps and again in LoFinalLower at each `cmp` (before F19). That matters for `c = a + b`,
which is an `lea` during Peeps (§2): when the lea ends as `add r, other` (F10: the destination is one of the
components) the compare is dropped afterwards (c64: `add eax, ecx; jne`); when it stays an lea into a third
register the `test` stays (q_cmp.c xa1: `lea esi, [ecx+eax]; test esi, esi; jne`). `a += b` with b in memory is
an add from the start (o15: `add esi, _b$; jne`).
`(x & 2^k) == 2^k` uses the `and` flags with the jump inverted.

**6.6 Sign and unsigned idioms. [C]** `a < 0 ? -1 : 0` is setcc-based (`setge al; sub eax, 1`), not
`sar eax, 31` (c37); the source `a >> 31` gives `sar eax, 31`. Unsigned `a < 1` / `a >= 1` are `cmp a, 1; jae/jb`
(not `test`; c74, c75).

## 7. Loads, stores and immediates

Probes: `mem.c`, `cl.c`, `ext.c`, `ad_*.c`; `verify/v_int.cpp` l_*, r_*, s_*, push*, call*, K::rmw, K::pushm,
`verify/v_int2.cpp` K::st2*, st8, ld3, K::ehpush (re-verified, C++ game flags).

**7.1 Folding a load into the operation. [C]** In `x op y`, y is used from memory and x is loaded:
`sub eax, DWORD PTR b`, `and eax, DWORD PTR a`, `imul eax, DWORD PTR a`, `add eax, DWORD PTR [ecx]`,
`test DWORD PTR b, eax`, `idiv DWORD PTR [ecx]` (a14, m21-m25, c63, dvm). When one operand of a commutative
operator is read through a pointer and the other is a variable, the pointer value is the one loaded and the
variable is folded (`*p + a` and `a + *p` both give `mov eax, [eax]; add eax, a`; m19, m20). Exception:
`+` of two variables (A1).

How it is decided **[C]**: Lower (LoOkInstr 10c43b20; no `_Speed` test) treats variables as registers and only
pointer loads as memory. For `dst = s1 op s2`: s2 may stay memory when dst and s1 are expression temps; a
commutative op with a variable first and a pointer load second is swapped, so the load becomes s1 and gets its
own `mov`; otherwise s1 is copied to a temp and s2 is left alone. Of two pointer loads the first in IL order is
loaded (`*p + *q` and `*q + *p` both load `[p]`; ad_2.c f2), a non-commutative op keeps source order. Then
Globregs/Color decide for each variable: one that gets no register becomes the memory operand if the instruction
accepts one there, else it is loaded.

Per instruction (LoLegalTupleDstSrcs 10c423a0) **[C]**:
- `cmp [m], imm` and `cmp [m], reg` are legal; memory with memory loads the first (§6.2);
- `test [m], reg` in either order;
- `imul r, [m]` yes; `imul r, [m], imm` never: the multiplicand is always loaded first
  (`mov eax, [eax]; imul eax, 100`; m29, m30), at both levels;
- `idiv [m]` / `div [m]` keep a memory divisor; a constant divisor goes to a register;
- `op [m], x` (7.2) needs x in a register or immediate: `mov eax, gj; add gi, eax` (m17).

**7.2 Read-modify-write. [C]** Opeq 10c715f0 (opeq_tuple 10c71660, phase 3) turns `t = X op y; X = t` into one
tuple `X = X op y` (trace of m4) when the two X are the identical operand and the computation is directly before
the store (a store through another pointer in between prevents it; ad_1.c e16). Operators: add, sub (left
operand), and, or, xor (either operand, also through a chain of the same operator), shl/shr/sar (left operand).
Not multiply, divide, neg, not, rotate, or `y − X`. At /O1 only, Peeps (10c5bb56, `_Speed == 0`) additionally
merges `mov t, M; op t; mov M, t` for any two-address operator except multiplies, which gives the `neg [m]`,
`not [m]`, `shl [m], 1`, `rol [m], 3` forms:

| source | /O2 | /O1 |
|---|---|---|
| `*p += a`, `*p = a + *p`, `gi += gj` | `add [eax], ecx` | same |
| `*p += 5`, `&= ~4`, `\|= 4`, `^= 4` | `add [eax], 5`, `and [eax], -5`, ... | same |
| `*p -= 1` | `add [eax], -1` | `dec DWORD PTR [eax]` |
| `*p <<= 3`, `>>= 1` | `shl [eax], 3`, `sar [eax], 1` | same |
| `*p = -*p`, `~*p` | load, `neg`/`not`, store | `neg [eax]`, `not [eax]` |
| `*p = *p * 2` | load, `add ecx, ecx`, store | `shl [eax], 1` |
| `*p = a - *p` | load a, `sub ecx, [eax]`, store | same |
| `*p = *p * 3` | load, lea, store | load, `imul`, store |
| byte / word | `add BYTE PTR [eax], cl`, `add WORD PTR [eax], 3`, `or BYTE PTR [eax], 128` | same, with `inc` |

**7.3 `push` and `call` of memory. [C]** At /O2 a pushed argument that is not a register, constant or address
is forced into a register (LoLegalTupleDstSrcs case push, `_Speed` test at 10c42ecc); at /O1 only operands
narrower than 4 bytes are. A pointer load is split by Lower itself; a variable that gets no register is loaded
between the entries of Globregs and Color (passdiff on mem.c m44: `push <- _gi` at Peeps, `mov t <- _gi; push t`
at Color). So /O2 never has `push DWORD PTR [m]` and /O1 has it whenever possible.
Indirect calls: a target read through a pointer is loaded first at /O2 (LoLowerCall, `_Speed` test at 10c41004:
`mov edx, [ecx+4]; call edx`) and called through memory at /O1 (`call DWORD PTR [eax+4]`); a function-pointer
variable is called through memory at both (`call DWORD PTR _gfp`). Tail jumps follow the same rule
(`mov ecx, [eax+4]; jmp ecx` against `jmp DWORD PTR [eax+4]`).

**7.4 Storing constants. [C]** `mov [m], imm` for 8, 16 and 32 bits (`mov WORD PTR [eax], 7`) is always legal.
A constant used several times is an immediate candidate (CmdIdentifyImmedCandidates 10c26030 in Globregs;
regalloc_cost.md) and is kept in a register when that pays. At /O2 the observed rule is: each use counts 1 if
the other operand is a global/stack variable or a memory operand with a symbol or nonzero displacement, 0
otherwise (CmdSubCost 10c237c0); a register is used when the sum is ≥ 2 **[C for the outcomes: five probes
here and eight in v_int.cpp / v_int2.cpp (s_00, s_01, s_12, s_gg, s_1000, K::st2, K::st2b, K::st2c); M on all four
builds: `tests/data/rules/RX_constreg.cpp`, 13 forms (pointer offsets 0/1/2, globals, 0, 5, 7, 1000, -1, pushes,
`this` members, bytes, mixed pointer and globals) agree with the rule on 14.00, 15.00, 13.10.3077, 13.10.3052; I for
the mechanism]**. Through `this`, two stores of one constant to members at nonzero offsets therefore already share a
register (`xor eax, eax; mov [ecx+8], eax; mov [ecx+12], eax`; K::st2). Byte stores alone use a byte register:
three `p[k] = 0` on chars give `xor cl, cl; mov BYTE PTR [eax], cl; ...` (v_int2.cpp st8) **[C]**. So it is not "three stores": `p[1] = 5; p[2] = 5;` → `mov ecx, 5` (1+1), `p[0] = 5; p[1] = 5;` → two
immediates (0+1), two globals → register (cl.c z10). A pushed constant counts 0, so /O2 never shares a register
for pushes. Mixed 8/16/32-bit stores share one register (`mov BYTE PTR _gb, al`; z12). /O1 uses byte sizes.

Examples (mem.c m9-m13, m53-m56):

| stores of the same constant | /O2 | /O1 |
|---|---|---|
| 0, twice | `mov [eax], 0; mov [eax+4], 0` | `and [eax], 0; and [eax+4], 0` |
| 0, three times | `xor ecx, ecx; mov [eax], ecx` ×3 | same |
| 5, three times | `mov ecx, 5` + 3 stores | `push 5; pop ecx` + 3 stores |
| 1000, twice | two immediates | `mov ecx, 1000` + 2 stores |
| −1, three times | `or ecx, -1` + 3 stores | `or [eax], -1` ×3 |
| 4 equal arguments | `push 0` ×4 | `xor eax, eax; push eax` ×4 |

A register that already holds the constant is used regardless of these counts (§11.2, §11.3).

**7.5 Register constants. [C]** 0 → `xor r, r`; −1 → `or r, -1`; others `mov r, imm32` at /O2; /O1 forms in F3,
F4. Where the flags of a preceding instruction are still needed, `mov r, 0` stays (F1's ccPending test).

**7.6 Memory is re-read after a store through a pointer or a call. [C]** `*p = gi; *q = gi; return gi;` loads
gi three times (cl.c z14); `a = *p; ext(); return a + *p;` keeps a in a callee-saved register and reloads `*p`
(m94). Copies memory to memory go through a scratch register of the value's own width
(`mov cl, [eax]; mov [edx], cl`).

## 8. Calls and returns

Probes: `call.cpp`, `call2.c`, `pro.c`, `q_tail.c`, `fl_b.c`; `verify/v_int.cpp` k_*, p_*, K::tail*, K::ehtail,
`verify/v_int2.cpp` cl1-cl3, fc, td, tf, tll, taddr, K::fwd*, K::gsbuf, `verify/v_t.cpp` (re-verified, C++ game flags).

**8.1 Arguments. [C]** Arguments are evaluated and pushed right to left, each pushed as soon as it is computed;
a nested call's result is pushed right after that call's own cleanup (k28: `call ext; add esp, 4; push eax;
push esi; call ext; add esp, 4; push eax; call ext2; add esp, 8`).

| argument | /O2 | /O1 |
|---|---|---|
| constant, address | `push imm8/imm32`, `push OFFSET x` | same (4 equal constants: one register, `xor eax,eax; push eax` ×4; regalloc_cost.md) |
| value in memory | `mov eax, [m]; push eax` | `push DWORD PTR [m]` |
| value in a register | `push r` | same |
| char / short | `movsx/movzx eax, ...; push eax` | same |
| `__int64` | high half pushed first; from an int: `cdq; push edx; push eax` | same |
| float / double | `push ecx` / `sub esp, 8`, then `fstp [esp]` (/O1: `push ecx; push ecx`) | |
| struct by value | `sub esp, N` + copy (§10.5) | |

At /O2 the loads and pushes of several memory arguments interleave under the scheduler, three registers in
rotation (q1: `mov ecx,[eax+28]; mov edx,[eax+24]; push ecx; mov ecx,[eax+20]; push edx; ...`; sched.md).
The `mov`-then-`push` choice is made at Lower (§7.3).

**8.1a Empty tag objects by value (f3decomp R1250). [C probe tests/data/rules/R1250_tag_temps.cpp, all four
builds]** Each empty-struct temporary passed by value (the STL's `_Ptr_cat(...)`, `_Range_checked_iterator_tag()`)
is a byte store of 0 to its own `$T` slot and a dword load of that slot for the push: two temporaries are two
stores and two loads (`mov BYTE PTR $T2606, al; mov ecx, $T2606; mov BYTE PTR $T2600, al; mov eax, $T2600`), also
when both have the same type. One named tag object passed twice is one load (14.00/15.00: `mov eax, _t$; push eax;
mov ecx, eax; push ecx`; 13.10: the same register pushed twice). An inline function returning the first tag gives
the same code as a plain temporary. f3decomp's original reloaded one shared slot (`mov edx,[ebp+8]` twice); in the
probe the two temporaries keep separate slots, so a shared slot needs the packing of their function (frame.md §4).

**8.1b C++ EH around inlined member constructors (f3decomp R1320, R1310). [C probes, all four builds]**
- A local whose inlined constructor builds member subobjects whose own constructors contain a call, even one
  folded away (`Arr(unsigned n = 0) : d(0) { if (n) Grow(n); }` with n = 0), gets one EH state per member: the
  state after construction is 1 (`mov __$EHRec$.state, 1`) and an unwind funclet for the first member stays
  (two funclets). Without a call (`ArrT() : d(0) {}`) the state is 0 (`mov __$EHRec$.state, eax`, eax = 0) and
  there is one funclet. (tests/data/rules/R1320_eh_member_states.cpp f1, f2)
- State stores between two states with the same upper bytes are byte stores: with two locals, -1 to 0 `mov
  DWORD PTR state, ebx` (ebx = 0), 0 to 1 `mov BYTE PTR state, 1`, 1 to 0 `mov BYTE PTR state, bl`, back to -1
  `mov DWORD PTR state, -1` (f3).
- A `catch` block is emitted right after the parent's `ret`, inside the same function's COMDAT
  (`__catch$?f@@...$0:` on 14.00/15.00, `$Lnnn:` on 13.10): `call Tidy; push 0; push 0; call __CxxThrowException@8`
  for a rethrow, or `mov eax, $LN7@g; ret` (the continuation address) when the handler returns.
  A function index that splits the handler off cuts the parent at its `ret`.
  (tests/data/rules/R1310_catch_after_ret.cpp)

**8.2 Conventions. [C]** cdecl: caller cleans (8.3). stdcall and thiscall callee: no cleanup, `ret N` in the
callee. fastcall: stack arguments pushed first, then `mov edx, ..; mov ecx, ..` (k8-k10). Member call: `this` in
ecx, vtable in eax; the target is loaded at /O2 (`mov edx, [eax]; push 1; call edx`) and called through memory
at /O1 (`call DWORD PTR [eax]`; k16). A function pointer that is a named variable is called through memory at
both levels (`call DWORD PTR _fp$[esp]`; k18).

**8.3 Cleanup. [C]** After a cdecl call: `add esp, N`, merged forward into the last call of a straight-line run
and into the frame release (LoFinalStackOpt, §11.1). /O2 uses `pop ecx` only for a 4-byte cleanup directly
followed by the return (F24). /O1 uses `pop ecx` for 4 and two for 8 after any call (F26), and reuses the top
slot with `mov [esp], imm` (§11.1).

**8.4 Tail calls (PpCallRetToJmp 10c5cef0, called from FgDoLateFlowOptsOnce). [C]** `call f; ret` becomes
`jmp f` when all of these hold:
- optimising, the function has no C++ EH state, not instrumented for PGO;
- only labels between the call and the return, and the call's result is returned unchanged (or void);
- the callee's stack-argument bytes equal the caller's, or the callee takes none and the caller is cdecl
  (`return ext0();` from any cdecl function; k33). A callee with more, or with fewer but nonzero, argument
  bytes is called normally (q_tail.c k1, k26);
- a callee-pop caller needs a callee-pop callee with the same byte count; cdecl → stdcall: no (k6);
- when the callee takes stack arguments: every incoming parameter is at most 4 bytes and is an integer or
  pointer. A `double`, `__int64` or `float` parameter forwarded unchanged is still a normal call (v_t.cpp td2,
  tl2, tf2; the float is re-pushed through `fld`/`fstp`). The test does **not** apply to a callee without stack
  arguments: `int f(double d) { return ext0(); }` and the `__int64` and `float` versions are `jmp ext0`
  (v_int2.cpp td, tll, tf) **[C]** (corrected in §14);
- no `/GS` cookie in the function: with a local buffer the call is followed by the cookie check and stays a call
  (v_int2.cpp K::gsbuf) **[C]**;
- the call does not take the address of, or otherwise reference, the caller's frame;
- each outgoing argument is either the identical incoming slot (no code), or, **at /O2 only** (`_Speed` test at
  10c5d2c8), a register or constant, in which case the push becomes a store into the incoming slot:
  `mov DWORD PTR _a$[esp-4], 1; jmp _ext` (c47, k23, k24). An argument pushed from another memory location is
  refused, so `return ext2(b, a);` is a normal call (k4).

At /O1 only the "identical slots or no stack arguments" case tail-calls (k1, k3, k33). Indirect and fastcall
register-only tail calls work (`mov edx, b; mov ecx, a; jmp fc2`; k8). At /O2 a value held in a register is
stored back to its slot even when unchanged (k23: `mov _a$, eax; jmp`).
Member functions **[C]** (v_int2.cpp, v_int.cpp): thiscall → thiscall with the same argument bytes is a tail call
(`int K::fwd(int a) { return other(a); }` is `jmp K::other`; a virtual one is `mov eax, [ecx]; mov eax, [eax];
jmp eax`; `return o->vf(1);` is `mov ecx, o; mov eax, [ecx]; mov _o$, 1; mov edx, [eax]; jmp edx`); thiscall with
stack arguments → cdecl is not (K::tail: `call ext; add esp, 4; ret 4`), nor is a callee with fewer argument bytes
(K::fwd2).

**8.5 Frame allocation and epilogue. [C]** (Layout is frame.md's subject; the instruction forms are:)

| item | /O2 | /O1 |
|---|---|---|
| 4 bytes of locals | `push ecx` (F22) | `push ecx` |
| 8 bytes | `sub esp, 8` | `push ecx; push ecx` (F23) |
| ≥ 12 bytes | `sub esp, N` | `sub esp, N` |
| ≥ 4096 bytes | `mov eax, N; call __chkstk` | same |
| release without frame pointer | `add esp, N`, merged with a preceding argument cleanup; `pop ecx` if 4 bytes right before `ret` | `pop ecx` ×1-2 or `add esp, N` |
| release with ebp | `mov esp, ebp; pop ebp` | `leave` |
| return | `ret`, `ret N` for stdcall/thiscall/fastcall with stack arguments | same |

Callee-saved registers are popped in reverse push order before the frame release (`pop edi; pop esi; pop ebx;
add esp, 8`). `_alloca` forces an ebp frame and `lea esp, [ebp-8]` before the pops (p11). The scheduler may move
an independent `lea` above the `sub esp` (p13: `lea eax, _a$[esp]; sub esp, 8`).

## 9. Switch statements

The method is chosen when the IL is read (SwGenSwitch 10bed250, called from RdrGetTuples at 10bcea67), so it
sees the source's case list before any optimisation: two cases with identical bodies written separately are
two targets (v_sw.cpp `same`, t3n9 against v_sw2.cpp g3n9); only `case a: case b:` on one body share a target. Compare chains and range checks are ordinary
IL from then on. A jump table stays an OPSWITCH tuple until FgLowerSwitches (phase 5i) emits the tables
(SwMdLowerJumpTable 10c63cf0). Probes: `sw.c`, and the boundary probes `sw_b.c`, `sw_c.c`, `sw_d.c`
(`uv run python sw_show.py out/<file>.fmt [func..]` prints them with table runs collapsed).
`verify/v_sw.cpp` and `verify/v_sw2.cpp` (62 functions: free, member, enum operand, EH frame) (re-verified, C++ game flags): every
/O2 rule of 9.1-9.7 held; the /O1 rules (9.2 step 4, the /O1 pivot, the /O1 column) are (not re-verified).

**9.1 Preparation (SwTidyCases 10bedb20, SwNumCases 10bedf20). [C]** Cases are sorted ascending by value;
source order does not matter. Cases that jump to the default label, or whose body is `__assume(0)`, are
dropped. Adjacent values with the same target merge into one range node [lo,hi]. Then:
N = nodes; ncmp = 1 per single node, 2 per range node; R = last hi − first lo; T = distinct case targets
(default not counted). `_NoDefault` is set when the default starts with `__assume(0)` (SwNoDefault 10beeee0).

**9.2 Method (SwSelectType 10beda70; `_Switch_Parameters` 10cd97c0, speed row {4,4,3,255}, size row {8,4,3,0}). [C]**

1. `ncmp < 4` at /O2, `ncmp < 8` at /O1 (compare at 10beda80): **linear chain** (9.5). `/Od` uses the speed row.
2. Operand wider than 4 bytes: split (9.4) **[R]**.
3. /O2: **table** iff `R < 255` or `R <= 4*ncmp`; otherwise **split**.
4. /O1: table iff LinearSize > JumpTableSize, otherwise split, with
   LinearSize (SwMdLinearSearchSize 10c63bc0) = sum over compared bounds of 6 (value fits a signed byte) or 9,
   and JumpTableSize (SwMdJumpTableSize 10c63c30) = min(4R, R + 4T + 11) + 11 (the second term only if T < 256).

| probe | cases | /O2 | /O1 |
|---|---|---|---|
| sw_b d3 / d4 | 0..2 / 0..3 | chain / table | chain / chain |
| sw_b d7 / d8 | 0..6 / 0..7 | table | chain / table |
| sw_b r254 / r255 | 0,1,2,254 / 0,1,2,255 | table / split | |
| sw_c w64a / w64b | 64 nodes, R = 256 / 257 | table / split | |
| sw_d p9 / p10 | 8 small cases, R = 9 / 10 | | table (47 < 48) / split |
| sw sp4 | 10,20,30,40 | two-level table | |
| sw sp4w | 100, 2000, 30000, 400000 | split | |

**9.3 Direct or two-level table (SwMdTwoLevelJumpTable 10c63c70, compare at 10c63ce4). [C]** With n = R + 1:
two-level iff `T < 256` and `3n > 4T + 12` at /O2 (`4T + 11` at /O1). Two-level form:
`movzx eax, BYTE PTR idx[eax]; jmp DWORD PTR tbl[eax*4]`; the DD table has T entries plus one for the default
when there are holes; the DB index table follows it.
Checks: sw `s4g` (1,3,5,7: n=7, T=4, 21 ≤ 28) direct; `sp4` (n=31, T=4) two-level; `sd10` (n=15, T=10, 45 ≤ 52)
direct; `t2` (n=9, T=3, 27 > 24) two-level; sw_c `u9t4` direct, `u10t4` two-level; `u8t3` direct at /O2 and
two-level at /O1.

**9.4 Split = binary search step (SwChooseMethod 10bed470, SwBinarySearch 10bee590). [C]** Pivot = sorted node
k. Code: `cmp x, pivot.hi; jg RIGHT` (`ja` if unsigned), then `je target` on the same flags (`cmp x, pivot.lo;
jge target` for a range pivot). The nodes left and right of the pivot each go through 9.2 again, so leaves are
chains of at most 3 compares at /O2 (7 at /O1) or tables.
- /O2 pivot (SwJumpTableSplit 10beea00): cluster the sorted nodes greedily from the left; a cluster with first
  value c0 and count c ends before value v (previous value p) when `v − p > 3` and v is not the last node and
  `v − p <= next − v`, or when `v − c0 + 1 > 3c`. Then a cluster absorbs following clusters lying within 255 of
  its start if the combined count is ≥ 10. Then: one cluster, or largest cluster < 4 nodes → k = N/2; else if
  the first cluster has ≥ 4 nodes → k = its count (the pivot is the node right after the dense run); else
  k = sum of leading clusters while the sum stays ≤ N/2.
  Checks: sw `s4w` (1,2,3,1000): largest cluster 3 → k = 2, pivot 3 (`cmp eax,3; jg; je`); `s5w`
  (1,2,3,4,1000): k = 4, pivot 1000, then `add eax,-1; cmp eax,3; ja; jmp tbl`; sw_b c16, c44, cgap2.
- /O1 pivot (SwSplit 10beed10): r = length of the initial run under the same break tests; pivot = node r if
  `8 < r < N`, else N/2.

**9.5 Linear chain (SwLinearSearch 10bee000). [C]** Always in ascending value order (which, after the DFS
reorder, is why layout.md finds compare-chain case bodies laid out by descending value).
- **`sub` form** (SwMdDoCmpAsSub 10c64a30): `sub reg, v − prev; je` per case, including `sub eax, 0` for a first
  case 0. Used when optimising, operand ≤ 4 bytes, no range nodes, first value ≥ 0, and score > 0, where each
  case adds 1 if its delta (prev starts at 0) is 1 or 2, and 1 if its value does not fit a signed byte but its
  delta does. Checks: `s2` (0,1), `s3` (0,1,2), `s3w` (1,2,1000: `sub 1; sub 1; sub 998`), sw_b q100
  (100,200,300), q130.
- **`cmp` form** otherwise: `cmp x, v; je` (`test x,x; je` for 0). Checks: `sp3` (10,20,30), `s2z` (0,7),
  sw_b qneg (−1,0,1).
- Range node: lower bound first, `cmp x, lo; jl default` (`test x, x; jl` for lo = 0), except lo = 1, which is
  `test x, x; jle default`; then `cmp x, hi; jle target`; unsigned operands use `jb`/`jbe`. A switch that is one
  range only ends `cmp x, hi; jg default`. (v_sw2.cpp rng `cmp eax, 5; jl`, rng0, rng1, rngu, r1; wording
  corrected in §14. Other lo values and a range that is not the first node are (not re-verified).)
- With `_NoDefault` the last node is not compared.
- Byte compares (SmdByteSwitch 10c63600): only in the `cmp` form, when the operand is an int extension of a
  1-byte value and all case values fit: `cmp al, imm` / `cmp BYTE PTR m, imm`. Never for 16-bit operands.

**9.6 Table prologue (SwJumpTable 10bee750). [C]** `add eax, -lo` when the first value is not 0 (`add eax, 2`
for lo = −2; never `sub`), `cmp eax, R; ja default`, `jmp DWORD PTR tbl[eax*4]`. The check is always unsigned
and on the 32-bit register; a `char` operand is extended first (`movsx eax, BYTE PTR _a$`; sw `sc`, `suc`).
The range check is omitted only under `_NoDefault` (10bee7fa); holes are then `DD 0`.

**9.7 Table placement. [C]** After the function's last instruction, per switch in source order: `npad` to a
4-byte boundary, the DD table, the DB index table right after it without padding. Also at /O1. In a function
with an EH frame the tables still follow the body in `_TEXT`, before the unwind funclets, which are in their own
`text$x` section (v_sw.cpp ehsw, ehtl; K::two has two switches, tables in source order).

## 10. Struct copies, memcpy, memset

Probes: `mb_cp.c` (sizes), `mb_big.c`, `mb_kind.c` (types, kinds of operand), `mb_misc.c` (arguments, loops,
`= {0}`), `mb_set.c`, `mb_mc.c`, `mb_oi.c` (/O1 with `#pragma intrinsic`), `mb_str.c`, `mb_sse.c`;
`verify/v_cp.cpp`, `v_cp2.cpp`, `v_cp3.cpp`, `v_set.cpp`, `v_fill.cpp` (re-verified, C++ game flags). This replaces
the "≤ 24 unrolled, ≥ 28 rep" numbers of frontend.md, which hold only for multiples of 4.

Let `moves(n) = n/4 + ((n>>1)&1) + (n&1)`: the dwords, plus one word, plus one byte.

**10.1 What arrives. [C]** A struct assignment, and `memcpy(p, q, constant ≤ 4095)` under `/Oi`, reach c2 as
one OPMBASSIGN tuple of type `0x6000 | size` (`il --at @Lower@4`: `OPMBASSIGN [_p]:601c <- [_q]:601c`); c1xx does
not emit per-field moves. Lower expands it (LoSetOpcode → CgiStructOp 10c14920 → struct_mov 10c14950 →
do_blkmov 10c14330 → blkmovbody 10c121b0), so at Peeps the IL already holds the final form. A copy of 4096 bytes
or more arrives as an intrinsic and is a `call _memcpy` at both levels (mb_big.c cp4095 / cp4096). memset is
never a block tuple; it stays an intrinsic until Lower.

**10.1a Which C++ copies are block moves. [C]** (v_cp.cpp, v_cp2.cpp, v_cp3.cpp.) Only a copy that c1xx treats as
trivial is one OPMBASSIGN: a C struct, a class with user constructors but no user copy operations (C6, C7), a
derived class without virtual functions (Der: base and derived members in one 28-byte move). When the implicit
copy constructor or `operator=` is not trivial (the class has a vtable, or a member or base with a user copy
operation), c1xx copies **member by member**, and 10.2-10.3 apply to each member separately:
- every scalar member is its own load/store pair, with no limit: ten `int` members are ten pairs and never
  `rep movsd` (VS10); in `operator=`, `float` members go through `fld`/`fstp` (VFs);
- a POD struct member is one block move with its own threshold (a 28-byte member: `mov ecx, 7; rep movsd`; a
  12-byte member: three pairs; VP28b, VF);
- an array member is a block move in the **copy constructor** (`int a[7]`: `mov ecx, 7; rep movsd`; VA7, VA20,
  also for `float m[16]`), but an element loop in **`operator=`**: up to 10 elements the loop is unrolled into
  pairs (`int a[7]`, `a[10]`: 7 and 10 pairs, where a block move would be `rep movsd`), from 11 elements it is a
  real loop `mov esi, [ecx+eax]; mov [eax], esi; add eax, 4; sub edx, 1; jne` (VA11, VA12, VA20; `char a[40]`
  is a byte loop; `float m[16]` is an `fld`/`fstp` loop);
- the vptr is not copied by `operator=`; the copy constructor stores it (`mov [eax], OFFSET vftable`).
So more than six consecutive dword pairs, or pairs next to a `rep movsd`, mean a member-wise copy of a
non-trivially-copyable class (Fallout 3 0x0083b376..0x0083b3b9: scalar pairs, then `lea esi, [ebx+0DCh];
lea edi, [ebp+0DCh]; mov ecx, 7; rep movsd`, then scalar pairs again).

**10.2 Sizes 1, 2, 4, 8 are scalar moves. [C]** LoSetOpcode 10c46ce8..10c46d02 turns types 0x6001, 0x6002,
0x6004, 0x6008 into an ordinary assignment. Size 8 is a 64-bit integer assignment, i.e. two load/store pairs,
at /O1 too (cp8).

**10.3 /O2 copy: unrolled iff `moves(n) <= 6`. [C]** (blkmovbody 10c123ca..10c123d5.)
- Unrolled: n = 3, 5..7, 9..22, 24. One load/store pair per unit, ascending offsets, dwords then the word then
  the byte: `mov edx,[eax+k]; mov [ecx+k],edx`. Through pointers the pairs stay paired and the last
  pair goes through the source pointer's register (cp24: `mov eax,[eax+20]; mov [ecx+20],eax`); with direct
  addresses (globals, locals) the scheduler runs up to three loads ahead through eax/ecx/edx (mb_kind.c gg24).
  Two conditions found on re-test (v_cp.cpp, v_cp2.cpp) **[C]**: (a) the temporary is whichever of eax/ecx/edx
  is free, so with both pointers in scratch registers every pair uses the same one (edx above), but with a
  pointer in a callee-saved register the pairs rotate (`this` in esi: ecx, edx, ecx, ...; both in esi/edi: eax,
  ecx, edx, ...); (b) "paired" holds only for pointer to pointer: when the destination is the hidden return
  pointer or `esp` (struct return, by-value argument) the scheduler pulls the last load ahead
  (K::get24: `mov edx,[ecx+20]; mov ecx,[ecx+24]; mov [eax+16],edx; mov [eax+20],ecx`; arg12, arg24), and a
  following `push` can land between a load and its store, also in EH functions (K::eh24).
- Otherwise (n = 23 and every n ≥ 25): `mov ecx, n/4; rep movsd`, then `movsw` if n&2, then `movsb` if n&1.

| n | 22 | 23 | 24 | 25 | 28 |
|---|---|---|---|---|---|
| /O2 | 5 dword pairs + word pair | `mov ecx,5; rep movsd; movsw; movsb` | 6 dword pairs | `mov ecx,6; rep movsd; movsb` | `mov ecx,7; rep movsd` |

**10.4 /O1 copy: string instructions; unrolled iff `n/4 <= 4`. [C]** (not re-verified) (10c123e8..10c123f5; tails not counted.)
n = 3, 5..7, 9..19: `movsd` × n/4, `movsw`, `movsb` with esi/edi loaded. n ≥ 20: `push N; pop ecx; rep movsd`
plus tails (`mov ecx, N` once N > 127). cp19 = `movsd ×4; movsw; movsb`; cp20 = `push 5; pop ecx; rep movsd`.

**10.5 What does not matter. [C]** Field types, `#pragma pack`, the kind of source and destination, loops and
other live values do not move any threshold (the tests read n, a memset flag and `_Speed` only). Only the
address setup differs: globals `mov esi, OFFSET x`, locals `lea`; a by-value argument is `sub esp, align4(n)`
then the same copy into `[esp]` (`mov eax, esp` + pairs when unrolled, `mov edi, esp` otherwise; LoMbArg
10c4a520), an 8-byte struct argument is two pushes; a struct return copies through the hidden pointer.
Re-tested in C++ for n = 1..33, 36, 40, 48, 64 and for `float`/`double`/mixed/packed members, base classes,
member functions (`this` as source or destination), globals, locals under a `/GS` cookie, loops around the copy
and EH frames (v_cp.cpp, v_cp2.cpp K::eh22..eh28): the thresholds did not move. In all of Fallout 3's `.text`
an adjacent `mov ecx, N; rep movsd` has N ≥ 7 (130 sites: N = 7, 8, 9, 12, ...; `verify/f3scan.py stats`).
The one thing that does matter is whether the copy is a block move at all (10.1a).

**10.6 esi, edi, ecx. [C]** The expander does not save registers. It creates temporaries bound to the physical
registers (at `@Peeps@4`: `esi=t131 <- _q; edi=t132 <- _p; ecx=t130 <- 7; rep.movs`), and the `push esi; push edi`
are the ordinary prologue saves. So a function needs esi and edi iff it contains a copy with `moves(n) > 6` at
/O2, or any copy of a size other than 1, 2, 4, 8 at /O1; /O1 inline memset needs edi only; /O2 unrolled copies
and /O2 memset need only scratch registers. Variables live across the copy are coloured around esi/edi or
spilled (mb_misc.c lv28).

**10.7 memcpy. [C]** At /O2 (`/Oi`), `memcpy(p, q, constant)` is exactly the struct copy of that size. With a
variable length it is always a call (`jmp _memcpy` in tail position); there is no inline `rep movsd` +
`rep movsb` from memcpy (that pair comes from inline `strcat`, 10.9). memmove is always a call. At /O1 without `#pragma intrinsic(memcpy)` every memcpy is a call, even
for n = 1; with the pragma, 10.2 and 10.4 apply.

**10.8 memset and zero initialisation. [C]** `memset(p, c, constant n)` in intrinsic form is a call iff
`moves(n) > 10` (generateCall 10c0bb00, compare at 10c0bc0b, at both levels); variable n is always a call.
- /O2 inline: the fill value in one register, then `mov [p+k], reg` ascending, dwords/word/byte. A `memset`
  never becomes `rep stosd` at /O2. Largest inline sizes: 40, 38, 37; 39 and ≥ 41 call (mb_set.c z39, z40, z41;
  v_set.cpp z36..z64, also in a member function and an EH frame: K::m40, K::m41, K::e40, K::e41).
  **`rep stosd` does appear in /O2 code, but from fill loops, not from memset** (corrected in §14; opt.md rule
  11): `for (i = 0; i < n; i++) p[i] = 0;` on ints is `xor eax, eax; rep stosd` with the count in ecx, on shorts
  `or eax, -1; shr ecx, 1; rep stosd; adc ecx, ecx; rep stosw`, on chars `call _memset`; a copy loop stays a loop
  (v_fill.cpp f1, f2, f4, f3). Fallout 3 has both forms (0x0050c33d, 0x0084d91c). `__stosd`/`__stosw`/`__movsb`
  from `<intrin.h>` give a bare `rep stosd`/`rep stosw`/`rep movsb` (f7, f8, f11). **[C]**
- /O1 inline (needs the pragma, or the c1-generated initialiser below): `n/4 <= 5` → `stosd` × k, `stosw`,
  `stosb`; otherwise `push N; pop ecx; xor eax, eax; rep stosd`; still a call above 10 moves.
- Fill value: 0 → `xor eax, eax` (a lone 1/2/4-byte store uses an immediate); constant c →
  `mov eax, c*01010101h`; variable c → `mov ah, al` for n ≤ 3, else
  `mov cl,al; mov ch,cl; mov eax,ecx; shl eax,16; mov ax,cx`.
- `T s = {0};` and `char s[N] = "";`: c1xx emits "first element = 0" plus a block set over the remaining
  `n − sizeof(element)` bytes, which is inline-capable even at /O1 without `/Oi`. So `int s[11] = {0}` is 11
  stores (remainder 40) and `int s[12] = {0}` is `mov [s], 0` + `call _memset(s+4, 0, 44)` (mb_misc.c zi44, zi48;
  v_set.cpp zi10..zi13, zs40..zs48). For `char s[N] = ""` the remainder is N − 1: `char s[40] = ""` is
  `mov BYTE PTR [s], 0` + `call _memset(s+1, 0, 39)`, `char s[41] = ""` is eleven inline stores (remainder 40),
  `char s[42] = ""` calls again (v_set.cpp zc40, zc41, zc42).

**10.9 Others. [C probes only]** `/arch:SSE2` at /O2 changes the unrolled copy to 8-byte `movq xmm0` units
(16-byte `movdqa` when both sides are alignable locals; CgiBlkMovUseXmm 10c11ed0); the default arch never uses
XMM. String intrinsics exist only at /O2: strlen and strcpy are byte loops, `strcpy(d, "lit")` is a block copy of
len+1 bytes, `strcmp(a, "lit")` is `mov ecx, len+1; repe cmpsb`, memcmp is a generic dword loop
(the string forms re-verified in C++: v_set.cpp sl, sc, scl, scm, scm2, mcm; the `/arch:SSE2` part is
(not re-verified)). Inline `strcat(d, s)` is a strlen loop on s, a scan loop on d, then
`mov ecx, eax; shr ecx, 2; mov esi, edx; rep movsd; mov ecx, eax; and ecx, 3; rep movsb` (v_set.cpp sca): this is
the only source found for the `shr ecx, 2; rep movsd; and ecx, 3; rep movsb` pair in /O2 code **[C]**.

## 11. Peepholes after allocation

Three passes rewrite the allocated code. Their inputs are physical registers, so their effects depend on
allocation and, for 11.3, on the instruction order before scheduling.

### 11.1 LoFinalLower 10c28970 (phase 5e)

Probes: `fl_a.c`, `fl_b.c`, `fl_c.c` (function names below), plus `mem.c`, `pro.c`. Re-verified, C++ game
flags, in `verify/v_int.cpp`, `v_int2.cpp`, `v_f15.cpp`: F1, F2, F9-F15, F19-F22, F24, the LoFinalStackOpt merges
(last call of a run, stop at a stdcall call, the 64 cap, merge with the frame release) and "no cmov" of F27.
(not re-verified): every /O1-only rule (F3, F4, F6, F16, F23, F25, F26, the `mov [esp], imm` reuse), F5, F7, F8,
F17, F18 and the `/arch:SSE` half of F27. `_Speed` is read at
10c28ba4, 10c28dcd, 10c28ee6, 10c290fb, 10c29194, 10c294ca, 10c29534, 10c29695, 10c29b49. "G" = only with
global optimisation on.

**Order.** First, over the whole function: LoFinalStackOpt (G), LoShortenLogicalInstrSize (G),
SmdFixPartialStalls (G, §4.7). Then one forward walk; per instruction: address-mode fixes, then one case of a
switch on the opcode, then LoFinalNoopInst. The walk tracks **ccPending**: nonzero when the instruction's own
flags are consumed later. Most rewrites that change flags are skipped when ccPending is set.

*Constants and moves (opcode 1)*

| # | rule | condition | address | probe |
|---|---|---|---|---|
| F1 | `mov r, 0` → `xor r, r` | register dst, ccPending = 0, both levels | 10c28e81 | m59, c_m1 |
| F2 | `mov r, -1` → `or r, -1` | same, both levels | 10c28ed3 | m61 |
| F3 | `mov r32, 1` → `xor r, r; inc r` | /O1 only | 10c28ee6 | m60 |
| F4 | `mov r32, imm8` → `push imm8; pop r` | /O1 only, signed imm8 other than 0, −1, 1; 32-bit only (16-bit stays `mov ax, 5`); no ccPending test | 10c290fb | m62, m63; 128 stays `mov` (m64) |
| F5 | `mov r, r` deleted | same register | 10c29048 | trace |
| F6 | `mov [m], 0` → `and [m], 0`; `mov [m], -1` → `or [m], -1` | /O1 only, not volatile, ccPending = 0, operand size > 1 (bytes stay `mov BYTE PTR [m], 0`) | 10c29194 | m6, m7, m77, m79 vs m76, m78 |
| F7 | `op X, Y; mov Y, X` → `op Y, X` | previous instruction is a commutative reg-reg op and X a single-def temp **[R]** | 10c28f7c | |

At /O2 a 32-bit constant is always `mov r, imm32` except 0 and −1. **[C]**

*lea (opcode 0x12, no symbol)*

| # | rule | condition | address | probe |
|---|---|---|---|---|
| F8 | `lea r, [r2]` → `mov r, r2`, or deleted | one register, no displacement **[R]** | LoFinalLEAtoMOV 10c2a6e0 | |
| F9 | `lea r, [r+d]` → `add r, d` | base = dst, ccPending = 0. The signed displacement is kept: `a − 5` is `add eax, -5`, never `sub`. /O1: d = 1 → `inc`, d = −1 → `dec` | 10c28b90 | a7, a15, m68-m72 |
| F10 | `lea r, [a+b]` → `add r, other` | dst is a or b, scale 1, no displacement | 10c28cb3 | a1, m18 |
| F11 | `lea r, [r*4]` / `[r*8]` → `shl r, 2/3` (then F13) | no base, index = dst. Index ≠ dst: /O2 keeps the lea (`lea eax, [ecx*8]`, m7), /O1 gives `mov r, i; shl r, n` | 10c28dc8 | fl_a l_4 |
| F12 | `[r*2]` → `[r+r]` | scale 2, no symbol (LoRewriteOpscale 10c2af30) | | a6: `lea eax, [eax+eax+7]` |
| F12a | `[ebp+r*1+d]` → `[r+ebp+d]`: base and index exchanged | an indexed operand (OPINDEXED 0x27d) whose base is the physical register ebp (`&RegSym[6]`, 0x10d0a1b0) and whose scale code (+0x14 & 0xf) is 0 (×1); any displacement, any operand (dst, both srcs). Called from LoFinalLower for the dst and both srcs of each instruction (LoRewriteEBPOpindexed 10c2afb0) | | tests/data/rules/R460_ebpindex.cpp: `[esi+ebp+12]`, `[esi+ebp]` (SIB base esi, index ebp); scale 4 keeps `[ebp+esi*4+12]`; all four builds |

A lea with three components is never split here (a4: `lea eax, [ecx+eax*4+12]` at both levels). **[C]**

Why F12a: with ebp in the SIB base field the encoding has no `mod = 00` form (base 101 with mod 00 means "disp32, no
base"), so `[ebp+esi]` needs a zero disp8 and is a byte longer than `[esi+ebp]`; ebp as the index has no such
restriction. The code does not test the displacement, so the exchange also happens when it saves nothing (`+12`). The
segment (ebp as base selects SS) plays no part: the test is only base == ebp and scale 1. For a decompiler: a final
`[r+ebp]` / `[r+ebp+d]` says nothing about which register was the IL base; an IL `[x+ebp*1]` stays as it is, an IL
`[ebp+x*1]` is turned into it (`c2trace.py il --at @LoFinalLower@4,@FgDoLateFlowOpts@8` shows the change). **[C code
and trace; M on 13.10.3077, 13.10.3052, 14.00, 15.00]**

*Shifts, inc/dec, add/sub*

| # | rule | condition | address | probe |
|---|---|---|---|---|
| F13 | `shl r, 1` → `add r, r` | both levels (G) | | a5, a33 |
| F14 | `shl r, n` → n × `add r, r` | /O2 only, n ≤ 3 (LoFinalLeftShiftToAdd 10c286c0, compare 10c286dd) | | a11, a34 vs a35 (`shl eax, 4`) |
| F15 | `inc x` → `add x, 1`, `dec x` → `sub x, 1` | /O2, 32-bit, register or memory. Lowering emits inc/dec and /O2 undoes it. The ccPending condition read in the code was not reproduced: with the flags consumed by `je`/`jne`/`js`/`jns` the result is still add/sub (`sub eax, 1; jns`, `add eax, 1; jns`, `sub edx, 1; jne` in a loop, `add [eax], -1; jne`), and no probe produced an inc/dec at /O2 (corrected in §14). On 15.00, LateGlobalOptimize turns ±1 with dead flags into inc/dec (§11.4) | LoFinalIncDecOpt 10c2ac56 | m1, m16; c67 (`sub eax, 1; jne`); verify/v_f15.cpp d1-d6 |
| F16 | `add r, ±1` → `inc/dec`; `add r, ±2` → two `inc/dec` | /O1, register, 32-bit; a value that arrives as `lea [r+2]` takes F9 instead and stays `add r, 2` | LoFinalAddToIncOpt 10c2a9d0, 10c294ca | fl_b b_add2r vs fl_a a_add2 |
| F17 | two consecutive add/sub/inc/dec of constants on one register fold into one | 32-bit, ccPending = 0 **[R]** | LoFinalIncDecOpt 10c2aa60 | |
| F18 | `add/or/sub x, 0`, `and x, -1` deleted; `and r, 0` → `xor r, r` | ccPending = 0 **[R]** | LoFinalNoopInst 10c2b110, 10c2b190 | |

Note the asymmetry at /O2: `a + 1` is `add eax, 1`; `a − 1` is `add eax, -1` when it came from an lea (a value
computed into a register, m71) and `sub eax, 1` when it came from a decrement (`a--`, c67; `*p -= 1` is
`add [eax], -1`, m2, because that one is an OPADD of −1 in memory).

*Compares and tests*

| # | rule | condition | address | probe |
|---|---|---|---|---|
| F19 | `cmp r, 0` → `test r, r` | first operand is a register. Memory keeps `cmp [m], 0` | 10c292e8 | c28 vs c47 |
| F20 | `test x, signbit; je/jne` → `test x, x; jns/js` | mask is the sign bit of the operand size, the consumer is je/jne (TrySignBitTestPeep 10c2a750). Applies after F21 has narrowed the operand; a dword in memory is left as `test DWORD PTR [m], 80000000h` | | h42 (`test al, al; jns`), c76 |
| F21 | and/or/test with an immediate narrowed | LoShortenLogicalInstrSize 10c2ad80 → SmdShortenLogicalCandidate 10c63760 (G): `test` only when the consumer is je/jne; memory operands: `test` only. Mask inside bits 0-7 → byte form at both levels. Mask inside bits 0-15 → 16-bit form at /O1 only. A mask reaching the high word is never narrowed and the address is never offset | | c58, c60, h45; c59, c61, h44, h47 (/O1 `test ax, -256`); c62 |

*Stack pointer*

| # | rule | condition | address | probe |
|---|---|---|---|---|
| F22 | `sub esp, 4` → `push ecx` | both levels, always ecx, no liveness test | 10c29593 | p1 |
| F23 | `sub esp, 8` → `push ecx; push ecx` | /O1 only | 10c295bd | p2 |
| F24 | `add esp, 4` → `pop ecx` | both levels, only when the next tuple is the return | 10c2964a | m41, q8 vs k2, p15 |
| F25 | `add esp, 8` → `pop ecx; pop ecx` | /O1, next tuple is the return | 10c2965a | |
| F26 | after a call: `add esp, 4/8` → one / two `pop ecx` | /O1, the call clobbers ecx; 12 or more stays `add esp, N` | 10c29695 | k4, m52 |

So the frame is allocated as `sub esp, N` (MdmInsertEntryExit) and F22/F23 turn the 4- and 8-byte cases into
pushes. F24 looks at the tuple order before scheduling: `call; add esp,4; mov eax,[a]; ret` keeps the add.

**LoFinalStackOpt 10c2b1d0** (G, both levels) runs before all of the above and merges stack adjustments. It
keeps one pending `add/sub esp` tuple P:
- P is forgotten at a label, branch, switch, at any instruction other than push that changes esp (pop, a
  callee-pop call), at `push esp` and at any use of esp as a value. So nothing merges across blocks, across a
  stdcall call, or across epilogue pops (p16: `add esp, 4; add esp, 16` in a duplicated epilogue; p10:
  `add esp, 12; ...; pop edi; pop esi; pop ebx; add esp, 8`). **[C]**
- Pushes after P are counted; a cdecl call must be followed by `add esp, pushed` or P is forgotten. **[C]**
- At the next `add/sub esp` with nothing pushed in between (10c2b2a2) the earlier adjustment is deleted and
  its amount added to the later one. Cleanups therefore collect at the **last** call of a straight-line run
  (k20: three calls, one `add esp, 12`), and merge with the frame release when no pop intervenes (p1:
  `add esp, 8` = argument 4 + local 4). A chain stops once the sum reaches 64 (10c2b34e; fl_b k_many: ten
  8-byte calls give `add esp, 64` after the eighth, then `add esp, 16`). **[C]**
- /O1 only (10c2b448): when P is exactly `add esp, 4` and the next push is of an address constant or an integer
  ≥ 256, P is deleted and the push becomes `mov DWORD PTR [esp], imm` (call2.c q16: `push 97; call _extc;
  mov [esp], 1000; call _exts; pop ecx`). **[C]**
- At /O1 the merge runs first, then F24-F26: 4 → `pop ecx`, 8 → `pop ecx; pop ecx`, 12 → `add esp, 12`. **[C]**

With an ebp frame the cleanup before `mov esp, ebp` is not removed (`add esp, 4; mov esp, ebp; pop ebp`,
pro.c with `/Oy-`). **[C]**

*cmov*

**F27. cmov needs `/arch:SSE` or `/arch:SSE2`. [C]** Gate at 10c29c13: MODULE+0x450 ≥ 2; the default arch never
emits cmov, for any source shape (cmp.c c25-c30, idi.c i2-i10). With `/arch:SSE`, LoTryCMOVBlock 10c2b980
converts `jcc L; mov..; L:` when every mov is legal (LoLegalCMOV 10c2b770: not a byte, register destination,
source a register or a direct variable, not `[reg]`): at /O2 only when exactly one mov is skipped and there is
no else arm; at /O1 also the if/else shape with at most two movs in total. fl_c.c: /O2 m_b
`cmp ecx, edx; cmovl esi, _g2`, m_c `cmovl edi, esi`, m_d (two movs) keeps the branch; plain
`if (a < b) a = b; return a;` gets no cmov at /O2 because the return was tail-duplicated into the arm first.

*Other cases* **[R]**: LDCARRY → `sbb r, r` (seen in the trace of ext2.c x21), LDZERO → `xor r, r`,
`sahf` + jcc → `test ah, mask` (LoFinalSahfOpt 10c2a850, x87.md).

### 11.2 LateGlobalOptimize 10cc9e20 (phase 5e, on SSA built over the machine code)

(Not re-verified, except the zero-register compare `xor eax, eax; cmp [m], eax; sete al`, which v_int.cpp q_eq0,
q_bne, q_sgn and K::eq0 show under the game flags.)

Sub-steps (il_pipeline.md §5.4): LgoTrackHiZero, SsaPeepsMd 10ccf590, the CleanSsa* sequence, PpSsaDeadStores,
LgoDeadCode. Seen in `passdiff.py src/c2/bitvect.c Sbv @LateGlobalOptimize@16,@FgDoLateFlowOpts@8` **[C trace]**:

- a copy whose source and destination already hold the same value is deleted (`mov esi, ecx` ... `mov ecx, esi`
  before a call: the second is removed);
- a load of a location stored earlier from a register uses the register: `mov [eax+8], ebp` ...
  `or ecx, [eax+8]` → `or ecx, ebp`; `mov ecx, [eax+8]` → `mov ecx, ebp` (CleanSsaMdIsRedundantLoad 10ccf9a0);
- an immediate 0 becomes a register known to be zero: `xor eax, eax; cmp [ebx], 0; setne al` →
  `cmp [ebx], eax`. This is where `xor eax,eax; cmp DWORD PTR _a$, eax; sete al` comes from (§5);
- dead definitions are removed.

The opposite substitution, an immediate for a register that holds it, is refused when it would lengthen the
code (PpSsaMdConstSubstWorthIt 10ccf290): not into `push` when the constant is not imm8 and the register has
other uses; not into the second operand of adc/add/and/or/sbb/sub/test/xor whose first operand is eax under the
same condition **[R]**.

### 11.3 MscClean 10b9f040 (phase 5h, before Schedule)

A forward walk that forgets everything at each label. It keeps, per register, the set of things known equal to
it: a constant, a symbol address, a memory operand. **[R]** for the mechanism, **[C]** for the effects:

1. `mov r1, r2` when both are already known equal: deleted.
2. A memory source operand whose value is in a register is replaced by the register (MdmCanReplaceMemWithReg
   10c571b0), `cmp x, 0` then becoming `test`.
3. `OFFSET sym` in a register: the register is used, `lea` becoming `mov`.
4. An immediate operand whose value is in a register is replaced by the register (MdmCanReplaceImmedWithReg
   10c57470), for every instruction except shifts and rotates, `imul`, `bt*`, `shld/shrd`, `ret`, `in/out`,
   `enter`, and `add`/`sub` on esp or ebp; a byte operand needs eax, ecx, edx or ebx.
   Seen: `mov [ecx], 0` → `mov [ecx], edx`; `cmp [ecx], 0` → `cmp [ecx], edx` (bitvect.c);
   `xor eax,eax; cmp _a$,eax; jne; mov _a$,eax; jmp _ext` (cl.c z7).
5. `mov r32, imm32` when some register holds a constant c with `imm − c` in [−128, 127] becomes
   `lea r, [r2 + (imm − c)]` (MdmIsLongLoadImmed 10c57770, MdmShortenLoadImmedWithReg). At /O2 only if r is not
   read by the next 4 instructions (stopping at a call or branch).
   Seen: `mov ecx, 1; lea edx, [ecx+1]; lea esi, [ecx+2]` (call.cpp k14: a struct {1,2,3} built for a call);
   `xor eax, eax; ...; lea edx, [eax+20]` (ext.c e45, a loop count of 20); `mov edi, 32` → `lea edi, [edx+32]`.

The register must hold the value **before** the use in pre-scheduling order: `*p = 5; return 5;` is
`mov [eax], 5; mov eax, 5` and `*p = 0; return 0;` is `mov [eax], 0; xor eax, eax` (cl.c z2, z3), because the
return value is loaded last (re-verified, C++ game flags: v_int.cpp s_ret5, s_ret0, and s_123 for item 5; items
1-3 are (not re-verified)). So an odd `lea r, [r2+k]` with r2 a constant means "r2 was loaded with a constant
earlier in this straight-line run", and the scheduler may have moved the instructions apart since.

MdmSuperHack 10c58c40 (after Schedule) removes store/reload pairs through spill temporaries (§13); it changes
nothing unless `RegSpill` ran.

### 11.4 Measured at scale: the IL from Color to FgCodeMotion (`tools/peepsim.py`, 15.00, 2026-12-13)

Data: `work/c2model/layall40` (40 Spore functions, used for fitting) and `layallh40` (40 more, unseen), compiled by
c2 15.00.30729.1 with `/O2 /MD /Gy /EHsc /TP /GR-`. The sections above are 14.00 probes; where the two disagree
below, the 15.00 measurement is marked. `peepsim.py` takes the IL at one pass's entry and predicts the IL at the
next dumped pass: each earlier instruction's fate (deleted, or its opcode) and each inserted instruction (opcode,
order, after which survivor). An instruction survives when the later IL has the same tuple address **and** the same
source line, in order (c2 reuses freed addresses). "Exact" = every fate and every insertion of the function right.
`--identity` predicts no change; that is the baseline in brackets.

| interval (passes inside) | fitted: functions exact; instructions; insertions | unseen | identity, fitted / unseen |
|---|---|---|---|
| finish: dop2_CodegenFinish → LateGlobalOptimize (LoFinalLower, §11.1) | 40 of 40; 14,720 of 14,720; 30 of 30 | 38 of 40; 8,800 of 8,803; 33 of 33 | 0 / 0 functions; 12,646 / 7,694 instructions |
| lgo, round 16 (CleanSsa's redundant copies and loads, PpSsaDeadStores and the tail-call exit goto, from the IL with `--symtab`; `sym40` / `symh40`; `sym40b` 40 of 40, 7,924 of 7,924, 2 of 2, was 25 of 40, 7,908, 0 of 2) | 39 of 40; 13,729 of 13,730; 0 of 0 | 36 of 40; 8,302 of 8,307; 1 of 1 | |
| lgo, round 16, `layall40` / `layallh40` (no S lines) | 36 of 40; 13,725 of 13,730 | 36 of 40; 8,302 of 8,307; 1 of 1 | |
| lgo: LateGlobalOptimize → dop2_FinalFlowOpts (§11.2) | 33 of 40; 13,720 of 13,730; 0 of 0 | 34 of 40; 8,301 of 8,307; 0 of 1 | 3 / 1; 13,497 / 8,127 |
| flow: dop2_PostCodegenFlowOpts → dop2_CodegenFinish | 39 of 40; 15,135 of 15,135; 0 of 1 | 37 of 40; 8,955 of 8,960; 0 of 17 | 3 / 7; 14,719 / 8,786 |
| final: dop2_FinalFlowOpts → FgCodeMotion (FgDoLateFlowOpts mode 2, il_fg.md 7; round 11: the FgDoLateFlowOptsOnce passes of il_fg.md 7.3a; round 18: FgTryCommonHeadMerge read and modelled, FgDoHeadMerge moves the compare and jcc; `sym40b` 29 of 40, 7,760 of 7,812, 12 of 19) | 29 of 40; 13,523 of 13,559; 22 of 47 | 34 of 40; 8,124 of 8,186; 9 of 22 | 6 / 20; 13,344 / 8,057 |
| final, round 17 (the fitted move; = round 18 with `PEEP_FINAL_HM_JCC=0`) | 29 of 40; 13,521 of 13,559; 20 of 47 | 34 of 40; 8,124 of 8,186; 9 of 22 | |
| final, round 16 (`PEEP_FINAL_CHM=0 PEEP_FINAL_HM_JCC=0`; `sym40b` 29 of 40, 7,757 of 7,812, 12 of 19) | 28 of 40; 13,511 of 13,559; 18 of 47 | 33 of 40; 8,122 of 8,186; 8 of 22 | |
| final, moved instructions scored as moved (`PEEP_SCORE_MOVED=1`) | 28 of 40; 13,509 of 13,559; 8 of 16 | 33 of 40; 8,122 of 8,186; 2 of 5 | |
| final, round 10 (the round-11 toggles off, see below) | 18 of 40; 13,449 of 13,559; 7 of 47 | 29 of 40; 8,118 of 8,186; 3 of 22 | |
| final, round 9 (`PEEP_FINAL_CTM=0 PEEP_FINAL_DAG_EBB=0`) | 18 of 40; 13,427 of 13,559; 4 of 47 | 28 of 40; 8,114 of 8,186; 2 of 22 | |
| final, round 3 (linear FgTryTailMerge, `PEEP_FINAL_DAG=0`) | 17 of 40; 13,422 of 13,559; 5 of 47 | 27 of 40; 8,110 of 8,186; 2 of 22 | |
| color: Color → dop2_CodegenUpdate (replay, see below; round 7: reloads, stores, airlocks from the later IL's registers) | 6 of 40; 17,392 of 17,461; 87 of 414 | 10 of 40; 10,059 of 10,187; 74 of 359 | 0 / 0; 16,013 / 9,203 |
| color with the traced split IL (round 8, `PEEP_COLOR_TRACE=auto`: `sp40lay` / `sph40lay`; `sym40b` → `sp40b` 29 of 40, 10,487 of 10,497, 385 of 392) | 32 of 40; 17,438 of 17,461; 410 of 414 | 30 of 40; 10,174 of 10,187; 321 of 359 | |
| color with colorsim `--chain`'s split IL and colours (round 17, `PEEP_COLOR_TRACE=auto PEEP_COLOR_CHAIN=1`: only Color's input from the trace; `layall40` / `layallh40`; `sym40b` 21 of 40, 10,468 of 10,497, 360 of 392) | 21 of 40; 17,427 of 17,461; 368 of 414 | 20 of 40; 10,164 of 10,187; 269 of 359 | |
| the same with every tuple rasim writes taken as new (`PEEP_COLOR_CHAIN_KEEP=0`; `sym40b` 19 of 40, 10,470, 362) | 20 of 40; 17,435 of 17,461; 382 of 414 | 19 of 40; 10,164 of 10,187; 270 of 359 | |
| color chained, round 18 (seed-independent; colorsim 5302847 with its owner's uncommitted edits, chain pop-exact 28 / 23 / 23; `sym40b` 21 of 40, 10,469, 371) | 21 of 40; 17,426 of 17,461; 377 of 414 | 22 of 40; 10,164 of 10,187; 285 of 359 | |
| the same, `PEEP_COLOR_CHAIN_KEEP=0` (`sym40b` 19 of 40, 10,470, 373) | 23 of 40; 17,435 of 17,461; 392 of 414 | 21 of 40; 10,164 of 10,187; 286 of 359 | |
| color chained, round 19 (TupAlloc's per-size free lists, kept across rounds, freed in FlagSplitAppears' order; colorsim e8ad24f; `sym40b` 20 of 40, 10,470, 372; `KEEP=0` at the same commit 23 / 21, `sym40b` 19) | 25 of 40; 17,435 of 17,461; 390 of 414 | 21 of 40; 10,166 of 10,187; 283 of 359 | |
| color, round 6 | 4 of 40; 17,383 of 17,461; 0 of 414 | 10 of 40; 10,055 of 10,187; 0 of 359 | |
| color, enter-load / exit-save fates only, round 7 (round 6) | 805 of 849 (796) | 475 of 507 (471) | |
| update on `sym40` / `symh40` (round 16: RegAssign's spill when the x87 stack is full, RegSimpleAssignBody's callee-saved picks) | 31 of 40; 16,844 of 16,856; 1,182 of 1,205 | 24 of 40; 9,770 of 9,789; 692 of 750 | |
| update on `sym40b`, round 16 | 31 of 40; 10,256 of 10,295; 776 of 844 | | |
| update on `sym40` / `symh40` (round 15: fitted on `sym40` + `sym40b` together; the frame-slot order, a shared save for nested regions with the same restores, exit-block order and the exit jmp's new tuple) | 31 of 40; 16,844 of 16,856; 1,179 of 1,205 | 22 of 40; 9,743 of 9,789; 671 of 750 | |
| update on `sym40b` (the second fitted set), round 15 | 30 of 40; 10,152 of 10,295; 771 of 844 | | |
| update on `sym40b` before any round-15 change (the round-14 model, scored blind) | | 25 of 40; 10,150 of 10,295; 732 of 844 | |
| update on `sym40` / `symh40` (round 14: MdmFlexParams' arriving registers, restores in front of the compare, the merge-chain groups, frame slots from `--symtab`) | 31 of 40; 16,844 of 16,856; 1,179 of 1,205 | 20 of 40; 9,744 of 9,789; 663 of 750 | |
| update on `layall40` / `layallh40` with the S-line fields predicted from the IL (round 20, `PEEP_SYMTAB=model`; lgo unchanged at 36 / 36) | 29 of 40; 16,844 of 16,856; 1,175 of 1,205 | 24 of 40; 9,770 of 9,789; 692 of 750 | |
| update on `layall40` / `layallh40` with each pass's S lines taken from `sym40` / `symh40` (round 19, `PEEP_SYMTAB=auto`; = the `sym40` / `symh40` rows; lgo 39 / 36) | 31 of 40; 16,844 of 16,856; 1,182 of 1,205 | 24 of 40; 9,770 of 9,789; 692 of 750 | |
| update, chained (round 14, `layall40` / `layallh40`) | 26 of 40; 16,843 of 16,856; 1,155 of 1,205 | 19 of 40; 9,744 of 9,789; 655 of 750 | |
| update on `sym40` / `symh40`, round 13 ( no wrapping after a copy of esp, CmdPostspill, x87 temporaries across a call in memory, the mapper on MscShrinkWrap's flow graph, block-start saves after the x87 airlocks, MdmFlexParams' new OPSIDEEFFECT) | 22 of 40; 16,843 of 16,856; 1,143 of 1,205 | 17 of 40; 9,744 of 9,789; 631 of 750 | |
| update: dop2_CodegenUpdate → dop2_PostCodegenFlowOpts, chained (round 13, `layall40` / `layallh40`) | 21 of 40; 16,843 of 16,856; 1,137 of 1,205 | 16 of 40; 9,744 of 9,789; 624 of 750 | |
| update on `sym40` / `symh40`, round 12 (restore airlocks at merge points and their chains, the exit jmp only with an exit label) | 16 of 40; 16,826 of 16,856; 1,045 of 1,205 | 16 of 40; 9,734 of 9,789; 618 of 750 | |
| update, chained, round 12 (`layall40` / `layallh40`) | 15 of 40; 16,826 of 16,856; 1,039 of 1,205 | 15 of 40; 9,734 of 9,789; 611 of 750 | 0 / 0; 10,231 / 6,423 |
| update on `sym40` / `symh40`, round 9 (the round-12 toggles off) | 7 of 40; 16,826 of 16,856; 980 of 1,205 | 10 of 40; 9,734 of 9,789; 572 of 750 | |
| update, round 6 to 11 (`layall40` / `layallh40`) | 6 of 40; 16,826 of 16,856; 974 of 1,205 | 10 of 40; 9,734 of 9,789; 565 of 750 | |
| update, round 5 (round-2 shrink-wrap rules, `PEEP_SW=old`) | 4 of 40; 16,826 of 16,856; 935 of 1,205 | 7 of 40; 9,734 of 9,789; 505 of 750 | |
| update, round 4 (chained, before the round-5 rules) | 4 of 40; 16,774 of 16,856; 931 of 1,205 | 7 of 40; 9,723 of 9,789; 505 of 750 | |
| update with the round-2 x87 opcode rules instead (`PEEP_UPDATE_X87=rules`) | 3 of 40; 16,676 of 16,856; 652 of 1,205 | 6 of 40; 9,714 of 9,789; 374 of 750 | |
| assign, round 16 (`PEEP_GF_SPILL`: RegAssign's spill when every GF register is taken; `sym40` / `symh40`; `sym40b` 22 of 23, 7,853 of 7,900) | 20 of 22; 10,320 of 10,326 | 13 of 15; 5,498 of 5,589 | |
| assign on `sym40b` (round 14 = round 15; no GF rule changed) | 22 of 23; 7,709 of 7,900 | | |
| assign, round 14 (`PEEP_GF_TIELOAD`: no tie after a load; `sym40` / `symh40`) | 20 of 22; 10,320 of 10,326 | 13 of 15; 5,230 of 5,589 | |
| assign: GF numbers of the x87 temporaries at dop2_CodegenUpdate's entry against the first FgCoalesceLabels (RegSimpleAssignBody, round 13: a temporary live across a call is in memory; functions all right; operands right; `sym40` / `symh40`) | 17 of 22; 10,306 of 10,326 | 11 of 15; 5,222 of 5,589 | |
| assign, round 5 | 16 of 22; 10,220 of 10,326 | 10 of 15; 5,205 of 5,589 | |
| assign, round 4 | 9 of 22; 9,997 of 10,326 | 7 of 15; 5,144 of 5,589 | |
| update, prologue / epilogue only, round 16, `sym40` / `symh40` (`sym40b`: 35 of 40, 137 of 151) | 38 of 40; 145 of 151 | 36 of 40; 140 of 150 | |
| update, prologue / epilogue only, round 15, `sym40` / `symh40` (`sym40b`: 34 of 40, 135 of 151; before round 15 31 of 40, 130 of 157) | 38 of 40; 145 of 151 | 34 of 40; 136 of 150 | |
| update, prologue / epilogue only (`_epush`, `_epop`, `_eret`; functions all placed; places) round 14, `sym40` / `symh40` | 38 of 40; 145 of 151 | 34 of 40; 136 of 150 | |
| the same, round 13 | 34 of 40; 141 of 152 | 30 of 40; 126 of 152 | |
| the same, round 6 to 12 | 31 of 40; 135 of 159 | 29 of 40; 124 of 152 | |
| the same, round 2 rules | 21 of 40; 118 of 169 | 19 of 40; 102 of 161 | |
| x87: the two FgCoalesceLabels dumps inside dop2_CodegenUpdate, GF form → ST form (X87MapGFxToSTx alone; functions with x87 code, round 3) | 21 of 22; 13,348 of 13,348; 706 of 708 | 12 of 15; 5,940 of 5,941; 260 of 267 | 0 / 0; 6,904 / 2,665 |

**Unseen use, stated:** for the finish interval I printed the unseen misses once (`-v`) and then wrote or narrowed
rules after it: `movaps/movss/movsd/movapd r, r` deleted (F5 for xmm), LDZEROPS → `xorps`, `lea r, [r*2^n]` with no
base → adds, and the `fmul 2.0` → `fadd` rule restricted to a memory constant. The finish unseen score is therefore
partly fitted. Every other rule was written from fitted misses only; the other unseen scores were only counted.
Round 2 (the update rules below, the Flow switch fix), round 3 (the x87 interval, the final-interval rules) and
rounds 4 to 14 (the GF assignment, the chained update, the EH rule, the shrink-wrap model, the Color reloads, the traced split IL, the symbol-table frame rule, the DAG tail merge, FgDoCommonTailMerge as read, the FgDoLateFlowOptsOnce passes, the restore airlocks, the round-13 to round-16 update rules, round 16's lgo rules, round 17's chained colour mode and final-interval rule, round 18's head-merge rules, round 19's free-list replay) kept `layallh40` / `symh40` blind: scored, its misses never printed, no rule
written after seeing it. In round 15, `sym40b` (40 more functions from `lay150.txt`, disjoint from every other set) was
scored blind once with the round-14 model; it then became a second fitted set.

**Where the passes are.** LoFinalLower runs between dop2_CodegenFinish and LateGlobalOptimize, not inside the Color
interval. The Color interval is register allocation itself (SubsumeGlobregs, live-range splits, FoldTooCheapDefs,
RewriteAsReal: regalloc.md). Between the two FgCoalesceLabels of dop2_CodegenUpdate come the x87 mapping
(x87.md 3-4), the scratch registers and the prologue / epilogue (MdmInsertEntryExit).

**finish (LoFinalLower and LoFinalStackOpt), the rules that score 40 of 40 fitted** [M unless marked]:
- §11.1 as written for /O2: F1, F2, F5, F9, F10, F13/F14 (`shl r, 1..3` → that many `add r, r`; `lea r, [r*2^n]`
  with no base the same), F19, F22 (`sub esp, 4` → `push ecx`, the final amount after the stack merge), F24
  (`add esp, 4` directly before the return → `pop ecx`), LDCARRY → `sbb`, LDZERO → `xor`, `sahf` → `test ah`.
- After F9 (`lea r, [r+d]` → `add r, d`) a following `cmp r, 0` is deleted (the add sets the flags), scanning over
  movs that do not write r.
- `mov r, k` where k is a constant web (the `k0` names) holding 0 → `xor r, r`, like F1. The web's value is
  tracked in layout order; the name alone is ambiguous because every constant web is called `k0`.
- **LoFinalStackOpt, two details §11.1 lacks:** an `add esp` followed by a `sub esp` (or the reverse) with nothing
  pushed between merges into the **earlier** tuple, which keeps its place (sum 0 deletes both), while call
  cleanups merge into the **later** one (§11.1). At a call followed by `add esp`, a pending `sub esp` allocation
  counts as pushed bytes.
- x87 folds (x87.md §6 has the 14.00 probes): `fld X; fOPp ST(1), ST(0)` → `fOP X` (`fiOP` for an integer X);
  `fld ST(i); fOPp ST(1)` → `fOP ST(i)`; `fld X; fcompp` → `fcomp X` only when X has the type of ST(0) (no
  widening load is folded); `fld ST(0); fcomp X` → `fcom X`; `fxch ST(i); fstp ST(0)` → `fstp ST(i)`;
  `fld A; fld B; fxch ST(1)` → `fld B; fld A`; `fmul` by the memory constant 2.0 → `fadd ST(0), ST(0)`.

**lgo (LateGlobalOptimize)** [M]:
- **15.00 differs from F15 and §12:** `add r, 1` / `add r, -1` / `sub r, 1` whose flags are dead become `inc` /
  `dec` here, at /O2: 62 of 62 fitted (38 `add` → `inc`, 20 lea-derived `add` → `inc`, 1 `add -1` → `dec`,
  3 `sub` → `dec`), and the 36 whose flags are consumed stay add/sub. They reach EncEmitFunc as `inc`/`dec`. The
  14.00 probes of F15 saw no inc/dec at /O2; this is 15.00 only (not probed on 14.00).
- OPSIDEEFFECT markers are all deleted.
- Left: 7 to 10 CleanSsa deletions per set (a copy whose value the target already holds, `mov ecx, ebp` before a
  call; dead stores to a temp; `mov ebx, 3` when ebx holds 3). A block-local redundant-move rule was tried and
  scored worse; the real test is value numbers over SSA (§11.2), not modelled.

**flow (dop2_PostCodegenFlowOpts)** [M], until no change: a `jmp` to the next block with instructions is deleted
(labels of empty blocks between count as next); jumps (and switch cases) through a block that is only `jmp L` go
to L; such a block, no longer referenced and not fallen into, is deleted. Left: OPUSERLABEL insertions (17 unseen,
1 fitted) and 5 unseen fates.

**final (FgDoLateFlowOpts mode 2)** [M on top of il_fg.md 7]: `jmp` to the next instruction deleted; FgTryTailMerge
(a `jmp L` against the code falling into L: matching instructions from the end, the jump side deleted, no size
limit); FgDoCommonTailMerge (two `jmp L`: the later copy deleted when the matched size with the jump exceeds 20
bytes, or the copy is a whole block after an unconditional transfer). Operands compare as FgMdInstrsMatch does
(register by physical register). Round 3 [M on il_fg.md 7.1]: FgTryTailMerge also matches when the code falling
into L ends with a `_jcc` (the jump side's `cmp; jcc` against the fall side's, `PEEP_FINAL_JCC=0` turns it off: 17
against 17 functions, 13,422 against 13,417 instructions); the jump goes to a label in front of the kept copy and
the removed copy's OPUSERLABEL moves there (FgRelocateLabelsForMerge); then FgFixInvertedBranches (`jcc L; jmp M;
L:` → `j!cc M`, the `jmp` removed) gives the inverted `_jcc` **the jmp's line**, so its tuple scores as deleted and
a `_jcc` inserted. That explains 5 of the 13 `_jcc` misses (15 → 17 functions fitted, 23 → 27 unseen). Left: 8
`_jcc` (a FgDoCommonTailMerge that merges one 2-byte instruction under a conditional branch, 00b783b0, which the
size rule as written refuses; retargeting the removed copy's jump as il_fg.md 7.2 says scored 3 instructions
worse, so it is not on), over-merging in FgDoCommonTailMerge (16 `mov` kept that it deletes, 48 deleted that it
keeps: the size rule and which copy survives), head merges, byte sizes (`isize` is an estimate).

**final, round 9: FgTryTailMerge as il_fg.md 7.1 has it** [C: il_fg.md 7.1; the dependence sets M]. The jump's
block and the block falling into L (back to a label or a branch, FgDagFindStartTuple) each become a dependence
DAG (`dag_res`: registers by family, memory and stack slots as one `mem`, esp, cc, fcc, the x87 stack; a call writes
eax/ecx/edx, cc, memory). Nodes with no unconsumed dependent are ready, in lexical order; each ready fall-side
node takes the first ready jump-side node FgMdInstrsMatch accepts, both consumed, until nothing matches. The
fall side's matched nodes move to just before L, each before the previous one; the jump side's are deleted and
the jmp goes to a label in front of the moved copy (`PEEP_FINAL_DAG=0`: the round-3 linear walk). It finds the
merges where the common instruction is not last (005bc0f0: `add esp, 4` sinks below `mov [esi+138], 0/1` on
both arms). 18 / 28 functions (was 17 / 27). Still open after round 9 (the first two are resolved in round 10 below):
- **A switch-case block that disappears** (00d1f650, 24 misses): the case block at `Le89f50` is gone in the later
  IL and no case targets it, but it is not a FgTryTailMerge or FgDoCommonTailMerge shape the model has. A
  cross-jump or head merge into a copy elsewhere, not identified.
- **`_jcc`** (10 deleted, 6 inserted; 00b783b0): a one-instruction block `xor al, al; jmp M` under a `je`
  is replaced by a jump to an identical earlier `xor; jmp M`, and FgFixInvertedBranches then inverts the `je`
  with the jmp's line. That is FgDoCommonTailMerge with 1 match after a conditional branch, which step 3 of
  il_fg.md 7.2 refuses under `_Speed`, and with 7 bytes against the limit of 20. The jumps' accumulated credit
  (+0x16 / +0x1c) is the input not modelled. A tested and rejected rule: deleting code after a transfer up to a
  label nothing names changed nothing, because the label above is a switch case.
- **FgDoCommonTailMerge**: 39 `mov` the model keeps that c2 deletes, 15 it deletes that c2 keeps: which copy
  survives and the size rule.

**final, round 10: FgDoCommonTailMerge as read** [C: il_fg.md 7.2, re-read in 14.00 10b306c0 / 10b307e0 /
10b30d90 and 10b31b30]. `ctm_code` (`PEEP_FINAL_CTM=1`, default) replaces the round-3 pair rule. It works
on each label's jumps in lexical order, J2 = the earlier jump A, J1 = the later jump B.
1. It walks back from both over labels. It stops at the other jump, at a mismatch, or after one match at J1's
   jmp / return / switch.
2. It refuses when the single match is a `_jcc`.
3. FgTailMergeWithoutCheck runs on the tuple where each walk stopped: a transfer or return; or a `_jcc` to the
   label after that jump whose code reaches OPEPILOGSTART through at most 7 jmps with no branch.
4. Otherwise the size check: the size is 5 for the jmp plus the matched lengths, counted up to 20. The credit
   is the larger of the two, zeroed per label. If size + credit <= 20, the merge happens only when J1's walk
   ended at a transfer (the whole-block point). After a merge the credit becomes min(size + credit + A's
   credit, 20) on A.
5. Survivor: A's copy stays and B's goes, unless B's walk passed B's own target label.
6. `PEEP_FINAL_CTM_RETARGET=1`: B's labels (OPUSERLABEL included) move in front of A's copy, and B's jmp is
   retargeted there. So FgFixInvertedBranches and FgRemoveJumpToNextInstr see the new shape.

This explains 00b783b0's `_jcc`. The `xor al, al; jmp` under `je` stops J1's walk at the `je`;
FgTailMergeWithoutCheck accepts, because the `je` goes to the label after the jmp and the code there reaches the
epilog. There is no size check and the credit plays no part (il_fg.md 7.2 corrected: the 1-match refusal
concerns the matched tuple itself, not the one before it). Fitted 13,427 → 13,437.

**DAG ranges** (`PEEP_FINAL_DAG_EBB=1`, default). Ranges run back over OPUSERLABEL, and a `_jcc` inside the
range is a DAG node. It is ordered against everything (a "ctl" resource) and is matched like any instruction.
This removes 00d1f650's switch-case block. `push x4; call; add; test; jne Le95f64; OPUSERLABEL; jmp Le96108`
matches the identical block that falls into Le96108, so FgTryTailMerge (not a cross-jump or head merge)
deletes it, and the cases go to the kept copy. Fitted 13,437 → 13,449.

The literal FgDagFindStartTuple walk, which crosses plain labels too (`PEEP_FINAL_DAG_START=1`, off), scored
17 fitted. Unseen, it scored 29 of 40 and 8,121 instructions, seen only as a summary.

Final: 18 / 29 functions (was 18 / 28), 13,449 / 8,118 instructions.

Still open (fitted only):
- **00981220 (29 misses)** and **006ed440 (41 `mov` deleted, kept by us)**: c2 keeps a copy at a different
  place than ours. In 006ed440, `mov eax, edi` before several jmps to the exit ends up once after the target
  label (`Le83330`), and the jumps are retargeted to it. That is a common tail moved into the join, the
  survivor rule in reverse. Our model keeps a copy in place, and survival counts a moved copy as deleted.
- **0090e6a0**: 10 `mov` we delete, c2 keeps: a pair merged by our size rule that c2 refuses. The input that
  decides it is not identified.
- **007ff290 / 0064b6b0**: 17 jmp and 9 cmp that c2 deletes (jump threading or a compare merge).

**update, round 12: what is left, and the restore airlocks** [C: MscSWPrepRestoreAirlocks 10ba10b0, MscShrinkWrap
10b9fdc0, read 2026-12-13; F: the exit-jmp label condition]. The update misses at round 11 on `sym40` came to
225 insertions lost in 30 functions. An anchor's group counts only if the whole group is right. By cause:
- 95 in groups that differ only in jmps: the airlock chains;
- 65 in shrink-wrap pops and pushes: 005b4340, 005bc0f0 and 00da1fc0, where c2 wraps nothing;
- 28 in groups with the right operations in the wrong order;
- 14 OPSIDEEFFECT;
- 13 in 00c70e20's EH / aligned frame;
- 4 x87;
- 30 instruction fates, mostly x87 opcode choices from predicted GF numbers.

Three rules came out of it:
- `PEEP_UPDATE_MERGEBLK` (on). A register restored at a merge point (MscShrinkWrap's `merge` kind) gets a
  restore block of its own. It is laid out just before the merge block, ends in a jmp to it, and the block
  that fell into the merge block now jumps (TupMakeBranch(0x10, ..., TupInsertBefore) in
  MscSWPrepRestoreAirlocks). Before, a merge at the exit was folded into the exit pops. 980 → 1,003.
- `PEEP_UPDATE_AIRCHAIN` (on). MscSWPrepRestoreAirlocks makes one airlock (MscCreateAirlock) per restored
  register and chains them. The pops all land in one block, and the other airlocks keep only their jmp. So a
  restore of k registers there is k − 1 empty `jmp` blocks, then the pops and a jmp. The same holds for
  restores at the start of an empty block. 1,003 → 1,031.
- `PEEP_UPDATE_EXITJMP_LABEL` (on) [F]. The block before the exit jumps to the exit only when a label stands
  between them. With none, the pops simply follow. 1,031 → 1,045.

update `sym40` 16 / 16 functions (was 7 / 10), insertions 1,045 / 618 (was 980 / 572). The prologue /
epilogue placement score (31 / 29 functions) is unchanged: the rules add jmps, not saves or restores.

Still open: 160 insertions on `sym40`.
- **The unwrapped functions, 67.** MscShrinkWrap skips the whole function when `bVar14` (personality not
  DAT_10d0a150) holds and the block that the exit gotos (0x2c7) reach has no predecessor left once those edges
  are taken out (10ba0166 → 10ba0646). That is, every way into the exit is an exit goto. The dump prints exit
  gotos as `jmp` after MscFixOpexitGoto, so this cannot be read off the IL yet. It is the best candidate for
  005b4340 / 005bc0f0 / 00da1fc0.
- **x87 airlock jmps from the predicted GF form, 21.** These are two airlocks where c2 has one, or an airlock
  after the wrong block (00b78880). The x87 interval on the true GF form has none of them.
- **Order inside a group, 36.**
- **Two-level restore chains, 4.** In 00d1f650, three registers are split two and one, not three in one
  airlock. The sort in MscSWPrepRestoreAirlocks (by whether one register's restore block reaches the other's)
  decides it.
- **OPSIDEEFFECT, 14.**

**update, round 13: the unwrapped functions, CmdPostspill, the GF numbers** [C: MscShrinkWrap 10b9fdc0,
MscFixOpexitGoto 10b9fd50, MscSWGatherLiveness 10ba0850, RegSimpleAssignBody 10bda210, RegAssignSrcs /
RegAssignDsts / RegAssign 10bda4a0..10bda7c0, CmdPostspill 10c25a90 (opt.md 7 item 5), read 2026-12-13].
Each rule has a toggle, on by default. The numbers are fitted insertions (of 1,205, `sym40`) with that toggle
alone off; with all on the score is 1,143.

The exit-goto skip (10ba0166 → 10ba0646) is not what leaves 005b4340 and 005bc0f0 unwrapped. MscShrinkWrap
calls MscFixOpexitGoto first, which only retargets each 0x2c7 branch to the exit label and keeps its opcode. The
dumper names 0x2c7 `OPEXITGOTO` (it shows up in symh40's FinalFlowOpts section, made by FgAdjustJumpToExitGoto).
No section of any `sym40` or `layall40` file, including the 49 sections in `sym40/raw`, has one. So `local_80`
stays 0 and the skip never fires in a fitted function. No dump change is needed. The real cause is earlier:
- `PEEP_SW_ESPCOPY`. MscSWGatherLiveness returns 0, and MscShrinkWrap then wraps nothing, when a copy (opcodes 1,
  0x11f, 0x1fd, 0x17f, 0x181, 0x125, 0x189) reads esp into anything but the parameter frame register
  (FUNC+0x60). That is `mov ecx, esp`, building an argument in place. 005b4340 and 005bc0f0 are the only
  fitted functions with one. Every register is then saved in the prologue, and its restores go after
  OPEPILOGSTART, not before the exit label. 005bc0f0 is now exact. 1,100 off.
- `PEEP_UPDATE_POSTSPILL`. CmdPostspill, at the end of RegSimpleAssignBody, gives back a callee-saved register
  that holds only an immediate candidate (`ebx=k0`) when the candidate's benefit is <= 2. The constant goes
  back into each use, the load goes, and the register is no longer saved. Benefit is the uses whose other
  operand counts in CmdSubCost, minus 1. The fitted cases with a register that holds only the constant are
  005b4340 (ebx = 1, benefit 2, given back) and 00981220 (2, given back); 00587270, 00670370, 00c85540,
  00d3a5a0 and 00d3ca90 have 6 to 29 and keep it. The threshold is immcand.md's, from probes. 1,123 off.
- `PEEP_GF_CALL` (predict_gf). An x87 temporary live across a call goes to memory. The call kills every GF
  register, so RegAssign finds none. Wrong GF operands fall from 94 to 18 on `sym40` (10,306 of 10,326 right);
  on `symh40` 5,222 of 5,589 (was 5,205). Most of them followed from 00c70e20's t545 kept across `__CIsqrt`,
  which shifted every later GF number by one; 00b783b0 and 00c85540 had the same case. Instruction fates go from 16,831 to 16,843; insertions are unchanged.
- `PEEP_UPDATE_NOBLK`. The mapper runs on the flow graph MscShrinkWrap rebuilt (FgBuildFlowGraphMinimal,
  FgFlowOpts). In it, Color's fall-through blocks and the blocks the clean-up left empty are gone. sim_update
  therefore hands sim_x87map the predicted GF IL without its `B` lines, as the x87 interval's dumps already
  are. `PEEP_UPDATE_EMPTYBLK` (used only with NOBLK off) drops just the empty blocks. Both off: 1,113.
  NOBLK alone adds no insertion over EMPTYBLK, but it removes 00b78880's four extra airlock jmps.
- `PEEP_UPDATE_SAVEORDER`. A shrink-wrap save at the start of the next block (`start` / `edge` kinds) comes
  after the x87 code at the end of this block and after the airlock blocks laid out between them. This fixes
  00b119f0, 00d05d90 and 00d1f650. 1,127 off.
- `PEEP_FLEX_NEW`. MdmFlexParams makes a new OPSIDEEFFECT tuple for an arriving register parameter and frees
  the load; it does not change the load in place. 1,139 off. (`PEEP_FLEX_ANYREG=1`, the same for scratch
  registers, changes nothing.)

update `sym40` 22 / 17 functions (was 16 / 16), insertions 1,143 / 631 (was 1,045 / 618). Chained `layall40` /
`layallh40`: 21 / 16, 1,137 / 624. Prologue / epilogue placement: 34 / 30 functions.

Still open: 62 insertions on `sym40`.
- **Shrink-wrap, 24.** The frames: 00da1fc0 lacks its `sub` / `add` and 006ed440 has one too many (frame.md 4.9).
  Then 0087deb0's four pops, which c2 puts at a later block, and single restores at merge points (00b78880,
  008c44d0).
- **OPSIDEEFFECT, 10.** A register parameter that arrives in a different register than the one it is loaded
  into (008b10a0's `_self` in ecx copied to edi, 0090e6a0's `_t1003` in eax). The IL at this point does not
  show the arriving register. TupAlloc's reuse of the freed loads by the prologue was tried (the last prologue
  tuple takes the last freed load). It lost 3 and was removed.
- **Order, 8.** 00d1f650's two-level restore chain (MscSWPrepRestoreAirlocks' sort).
- **00c70e20, 13.** The EH / aligned frame.
- **GF numbers, 18 operands.** A two-address x87 operation whose second source dies there in a lower GF
  register (a coloured variable, or a temporary loaded from memory) takes that register; PEEP_GF_TIE gives it
  the first source's. RegAssign's preference field (sym +0x30) is set only for copies, so the tie must come
  from LoLinkRegs' link (RegAssignDsts reuses the register of a linked symbol it finds in RegMap). Which source
  LoLinkRegs links: LoOkInstr's action word (c2force.md "The two-address destination").

**update, round 14: flex parameters, restores at a compare, chain groups, frame slots** [C: MdmFlexParams
10c59460, MscSWRestoreAtEndOfBlock 10ba1ef0, MscSWPrepRestoreAirlocks 10ba10b0, LoLinkRegs / LoSrcToLink
10c43840 / 10c43a70, read 2026-12-13; F: marked]. Each rule has a toggle, on by default. The numbers are fitted
insertions (of 1,205) with that toggle alone off; with all on the score is 1,179 (round 13: 1,143).
- `PEEP_FLEX_CODE` (with `--symtab`). MdmFlexParams as read. A parameter (k=5) is a candidate when it is named
  once in the function (+0x35 clear; a second memory reference or its address sets it) and a copy loads it at
  the entry. The walk takes the loads in order, at most four.
  - A load into a register already in the walk's set is left alone. The set starts with ebp, plus eax for a
    __chkstk frame, and gains every register a walked instruction writes. 0090e6a0's `_a4` into ebp is such a
    load.
  - Otherwise the parameter arrives in the load's own register. Two conditions apply: the register must not
    be a callee-saved register written more than once, and eax..ebx take one from a budget of 3. The load
    goes, and a new OPSIDEEFFECT stands in its place.
  - Otherwise the parameter waits. After the walk each waiting one gets the first of eax, ecx and edx that is
    not in the set it saw and that no parameter took (MdmAllocateFlexParam variant 1). The arrival gets an
    OPSIDEEFFECT, and the copy stays and reads that register.
  - This gives 008b10a0's `_self` in ecx (edi is written twice; eax went to `_t1004`) and 0090e6a0's `_t1003`
    in eax.
  - 1,172 off (round-13 rule); `PEEP_FLEX_WAIT=0` 1,173.
  - Not modelled: MdmWillUseEbxConservative (an aligned frame takes ebx and one of the budget).
- `PEEP_SW_ENDCMP`. MscSWRestoreAtEndOfBlock puts a restore at the end of a block that ends in a conditional
  branch in front of the compare feeding it. Only when the compare .. branch reads a shrink-wrapped register
  does it go right before the branch.
  - The round-6 rule `PEEP_SW_ENDJCC` refused such ends when the compare reads no callee-saved register. That
    rule is now off by default; with it back on the score is 1,169.
  - This fixes 0087deb0's four pops and three other functions. 1,172 off.
- `PEEP_UPDATE_CHAINGROUP` [F, 00d1f650]. In a merge-point restore chain, registers whose saves are at
  different blocks restore in separate airlocks. The empty airlocks come first, then one airlock per group, and
  the group saved earliest sits nearest the merge block. (MscSWPrepRestoreAirlocks orders the registers by
  whether one's restore block is in the other's +0x15c set, and chains an airlock onto an earlier register's
  when it is; the save-block grouping stands in for that set.) 1,171 off.
- `PEEP_FRAME_K4` [F]. A local (k=4) left in memory needs a frame slot, unless some parameter is named only
  once, which StackPacking can reuse. 00da1fc0 gets its `sub` / `add`; 008b10a0, 008c44d0, 00981220 and
  00d1f650 stay frameless. 1,172 off.
- `PEEP_FRAME_REGLOCAL`. With `--symtab`, a `_v_l` local named only in a register needs no slot (006ed440).
  1,175 off. Frames (`sub` / `add` predicted) 40 of 40 / 37 of 40; with both frame rules off, 38 / 37.
- `PEEP_GF_TIELOAD` [F] (predict_gf). The result of a two-address x87 operation keeps the first source's
  register only when that source came from LoLinkRegs' copy. This is not the case when it came from a load: a
  widened float variable (the `_fmov` writes `fcc`), or a temporary that lives in memory. In that case the
  result takes the first free register. LoLinkRegs itself does nothing for a non-register destination when
  X87MapGFxToSTx is on (`_Module+0x44c & 0x8000000`), so the tie is RegAssignDsts finding the source's
  symbol still in RegMap.
  - Wrong GF operands on `sym40` go from 18 to 6 (10,320 of 10,326); `symh40` 5,230 (was 5,222).
  - Insertions are unchanged.

update `sym40` 31 / 20 functions, insertions 1,179 / 663. Chained `layall40` / `layallh40`: 26 / 19,
1,155 / 655. Prologue / epilogue placement: 38 / 34 functions.

Still open: 26 insertions on `sym40`.
- **00c70e20, 13.** The EH / aligned frame.
- **Callee-saved registers that RegSimpleAssignBody gives to temporaries, 3.** In 008c44d0, ebp holds two
  short temporaries (`lea ebp, ...`). They are not coloured in the IL at the entry, so the model does not save
  ebp.
- **TupAlloc reuse, 3.** In 008c44d0 a freed flex load becomes a prologue push.
- **x87, 4; airlock jmps, 3.**
- **GF numbers, 6 operands.** 00c85540's `_fcvt` result, which the dump reads under another name. 00d0abd0's
  temporary across a call, which c2 keeps in GF0 and reloads.

**update, round 15: a second fitted set** [C: StkSetStackAlignment 10bed0a0, MdmChangeTupSymAlign 10c58700,
RdrReadProc's `_MaxMustAlignSize`, MdmDeterminePromoteAlign 10c58810, read 2026-12-13; F: marked]. Several
round-14 rules were fitted on 1 to 4 functions, so this round adds a second fitted set, `sym40b`, instead of
fitting `sym40` harder.
- **The set.** 40 functions drawn from `work/c2model/lay150.txt`, the same branch-heavy Spore answer-key pool
  that `laymove40` came from. Every function in `sym40`, `symh40`, `sp45`, `sp40lay`, `sph40lay`, `layall40` and
  `layallh40` was excluded, leaving 110; 40 of those were chosen at random (seed 15). They were traced with
  `work/c2model/symrun.sh` (`--symtab --symraw`, every pass) into `work/c2model/sym40b`; all 40 compiled.
- **Before any change** (a second unseen measurement of the round-14 model):
  - update: 25 of 40 functions; 10,150 of 10,295 instructions; 732 of 844 insertions (86.7%, against 88.4%
    on `symh40`).
  - GF operands: 7,709 of 7,900, 22 of 23 functions.
  - Prologue / epilogue placement: 31 of 40, 130 of 157 places. Frames: 38 of 40.
  - x87: 19 of 23; 356 of 366. flow: 36 of 40. finish: 38 of 40; 25 of 25. lgo: 25 of 40. final: 29 of 40;
    12 of 19. color: 10 of 40; 135 of 392. (Color with the traced split IL needs the `regs --pieces` exports,
    which `sym40b` does not have.)
- **The round-14 [F] rules hold on `sym40b`.** With any one rule's toggle off, `sym40b` scores at or below
  732; none scores higher.
  - `PEEP_FRAME_K4`: 718 off (+14). `PEEP_UPDATE_EXITJMP_LABEL`: 720 (+12). `PEEP_SW_ENDCMP`: 728.
    `PEEP_UPDATE_POSTSPILL`: 726. `PEEP_UPDATE_AIRCHAIN`: 724.
  - `PEEP_UPDATE_CHAINGROUP`, `PEEP_FLEX_CODE` / `_WAIT`, `PEEP_UPDATE_SAVEORDER`, `PEEP_SW_ESPCOPY` and
    `PEEP_FRAME_REGLOCAL` make no difference on `sym40b`: they are not tested there, but not contradicted
    either.
  - `PEEP_GF_TIELOAD` off: 86 wrong GF operands instead of 72 (+14 on `sym40b`).
- **New rules** (on by default; fitted insertions on `sym40` / `sym40b` with that toggle alone off; with all on,
  1,179 / 771):
  - `PEEP_FRAME_K4ORDER` [F, 00f9bd00 / 00922570]. The once-named parameter whose slot StackPacking can give
    to the local must be read before the local's first reference, so the two live ranges do not overlap. In
    both functions the parameter is read after the local is stored, and both get a `sub esp`. 1,179 / 760 off.
    Frames: 40 of 40 on both sets.
  - `PEEP_SW_EQREST` [F, 00d5c720 / 010fd4c0] (MscSWEqualize, extended). When A's region holds B's, and both
    have the same restores (not a merge-point restore block), B takes A's save. 00d5c720 saves ebp, esi and edi
    together at block 2, not ebp / edi at block 4. The merge-restore case is excluded because 00d1f650 and
    0090e6a0 keep their own saves. 1,179 / 766 off.
  - `PEEP_UPDATE_EXITORDER` (00c893f0). The restores after the exit label belong to the exit block, so an x87
    airlock laid out in front of the exit block comes before them. The same applies to round 13's block-start
    saves. 1,179 / 765 off.
  - `PEEP_UPDATE_EMPTYEXIT` (010635d0). A register saved in the prologue whose restore lands at the start of an
    empty block that falls into the exit block gets no empty restore airlocks. The wrapped registers of
    00c31d50 / 00d2f630 keep their chain. 1,179 / 767 off.
  - `PEEP_UPDATE_EXITKEEP` (00b22bc0, 01156800). A jmp into the exit label that the clean-up deletes stays
    deleted. MdmInsertEntryExit then makes a new jmp after the block's last live instruction, and the new jmp
    reuses the freed tuple at line 0. The round-12 rule kept that jmp; that is only right when the jmp was
    already at line 0, where a deleted-and-remade jmp looks kept. 1,179 / 763 off.
  - Tried and dropped:
    - A save at the end of a jmp-only block after the prologue going to the prologue (no effect once the
      others were in).
    - Saves at a multi-predecessor region entry going to the predecessors (1,119 / 736).
    - A wider tie rule for the GF assignment (no change).
- **Aligned frames: read, not modelled.** StkSetStackAlignment (10bed0a0) runs only when `FUNC+0xac &
  0x20000000`. It then walks the canonical kind 3-6 symbols with `SYM+7 & 0x10` (must align) for the largest
  `1 << (SYM+0x2c - 1)`. There is a second path: a function-attribute flag (`(*FUNC+0x88)+0xb3 & 0x80000`) gives
  at least 8.
  - The flag `FUNC+0xac & 0x20000000` comes from MdmChangeTupSymAlign (XMM block moves), RdrReadProc (the
    reader's `_MaxMustAlignSize` > 4), PtInlProcessInstr / OtlScanFuncLeaves (a tuple naming such a symbol) or
    PropagateFlags (an inlinee).
  - On `sym40b` the `and esp, -16` of 00785500 is visible in the S lines: its `_t` locals have the bit, at
    alignment 16.
  - The `and esp, -8` of 00bb1200 and of `sym40`'s 00c70e20 is not visible. No symbol in any dumped pass has
    the bit. The lifted source of 00bb1200 has no double or 8-byte local, so the flag comes from the reader or
    the function attributes, which the trace does not show. (Corrected in round 23: it is double alignment,
    decided inside Color, and FPColor's spill temps are the 8-byte locals.)
  - The aligned prologue (`push ebp; mov ebp, esp; and esp, -N; sub`, every save in the prologue) is not
    predicted. That costs 13 insertions in 00bb1200, and part of 00785500.

update `sym40` 31 / `sym40b` 30 / `symh40` 22 functions (was 20), insertions 1,179 / 771 / 671 (was 663).
Chained `layall40` / `layallh40`: 26 / 19, 1,155 / 655. Placement: 38 / 34 / 34 functions. Frames: 40 / 40 / 39
(was 37 unseen). GF operands are unchanged.

Still open on `sym40b`: 73 insertions.
- **00785500, 39.** The x87 stack under pressure: six long-lived variables hold GF0-5. When the stack is full,
  c2 moves the older temporary to memory and the model moves the newer. This is 72 of `sym40b`'s 191 wrong GF
  operands, and the aligned /GS prologue.
- **00bb1200, 13.** The aligned frame (above).
- **RegSimpleAssignBody's own allocator.** It gives eax, ecx and edx, and ebp, to integer temporaries that
  Color left without a register. 0113d5d0's ebp, saved with edi, costs 4; `sym40`'s 008c44d0 costs 3.
- **Airlock jmps:** 00ac1dc0, 4.
- **x87:** 00bb3c70, 3; 00c893f0, 2.
- **Restores:** a merge restore in 00d5c720, 5; an end-of-loop restore in 010fd4c0, 2; 00ed9040, 1.

**round 16: LateGlobalOptimize, the full x87 stack, scratch picks** [C: RegAssign 10bda7c0, RegFindPhysRegUse
10bdacc0, RegSpill 10bdad70, RdrFinalCleanup 10bccd00, ExpandOpndEx 10c3cfc0, read 2026-12-13; regalloc.md 6 for
the scratch picks; F: marked]. Fitted on `sym40` + `sym40b`; `symh40` stays blind. Each rule has a toggle, on
by default.
- **lgo** (`lgo_cleanssa`). Every lgo miss on both fitted sets was a deleted `mov` (10 on `sym40`, 16 on
  `sym40b`). §11.2's effects are now modelled on a global value numbering over the flow graph:
  - A copy gives its destination the source's value. Any other definition, and a call for eax / ecx / edx,
    makes a new one.
  - A store to a symbol kills the symbols that share its base: s193 is a byte of `_a8` (007ff290). A memory
    store or a call kills the address-taken symbols.
  - At a join, a location keeps its value only when every predecessor agrees. Fields (`s*`) are not
    tracked.
  - On that numbering, these are deleted:
    - (a) A `mov` whose destination already holds the value: `mov ecx, esi` before a `this` call. A copy into
      a different user variable (k=4) is kept (00d4e350).
    - (b) A load from a stack symbol whose value a register holds stops reading it (CleanSsaMdIsRedundantLoad;
      the opcode stays).
    - (c) PpSsaDeadStores: a store to a temporary or local that no path reads before the next store. Not
      address-taken, and no symbol based on it: SYM word 3 is zero. 00b29820's `_t1000` has a based symbol
      and is kept; 00922570's `_t1002` has none and goes.
    - (d) A store into a local aggregate nothing else names, and the loads that feed only it (00977830).
  - `PEEP_LGO_TAILEXIT`: a tail call (a `jmp` to a function) gets an OPEXITGOTO after it (00665d30,
    011f5270; the only two tail calls in the fitted sets).
  - Agreement with the traced deletions: 25 of 26 found on the fitted sets, no false deletion. The one missed,
    in 00b78880, is a store killed on one path.
  - lgo functions exact, `sym40` / `sym40b`:
    - with all rules on: 39 / 40
    - `PEEP_LGO_CLEANSSA=0` (all of it off): 33 / 27
    - `PEEP_LGO_DSE=0`: 37 / 36
    - `PEEP_LGO_AGGR=0`: 39 / 39
    - `PEEP_LGO_TAILEXIT=0`: 39 / 38
  - Blind: `symh40` 34 to 36 of 40; `layallh40` 34 to 36.
- **`PEEP_GF_SPILL`** (predict_gf). When no GF register is free, RegAssign looks for a register to spill.
  RegFindPhysRegUse counts the tuples to each occupant's next read in the block. An occupant that is not read
  again in the block is taken at once; otherwise the one read farthest away is taken. RegSpill puts that
  temporary in memory, and the new temporary takes its register. The old model put the new temporary in
  memory instead.
  - 00785500 (six long-lived variables in GF0-5): wrong GF operands on `sym40b` go from 191 to 47.
  - `sym40` is unchanged.
  - Blind: `symh40` 5,230 to 5,498 of 5,589.
  - update: `sym40b` instructions 10,152 to 10,256 and insertions +1; `symh40` (blind) 9,743 to 9,770.
- **`PEEP_UPDATE_SCRATCH`** (`scratch_picks`). RegSimpleAssignBody's integer picks from the IL alone, as
  regalloc.md 6 describes them:
  - Ranges are per block. The busy set is the registers the range names, the physical registers live inside
    it (a backward liveness), and the overlapping temps already placed. This stands in for
    RegBuildGlobalConflict.
  - Pick order: the preference, then the rotation over eax / ecx / edx, then first fit through esi, edi,
    ebx, ebp.
  - It agrees with about 70% of all traced integer picks; regalloc.md 6.5's `rasim scratch` replays them
    exactly from a trace. It is used only for the callee-saved registers the update interval must save.
  - This gives 008c44d0's and 0113d5d0's ebp, the only functions where a scratch pick brings in a
    callee-saved register the function does not otherwise use. update 1,179 to 1,182 / 772 to 776; no other
    function changes.
- **The `and esp, -8` flag: not visible.**
  - `--symraw` at the IL c1 hands over (`?MscRVOProcessFunc@@YIXPAUtagFUNC@@@Z`, 00bb1200) shows no symbol with
    `SYM+7 & 0x10`. So RdrFinalCleanup / ExpandOpndEx never raise `_MaxMustAlignSize`, and
    PtInlProcessInstr / OtlScanFuncLeaves have nothing to see.
  - What is left is StkSetStackAlignment's second path. It needs `FUNC+0xac & 0x20000000` together with the
    function-attribute bit `(*FUNC+0x88)+0xb3 & 0x80000`, and RdrReadProc copies both from c1's function
    record.
  - The trace dumps tuples and SYMs, not FUNC words, so seeing them needs a FUNC dump in the traced hook
    (a DLL change, not made). (Corrected in round 23: no DLL change is needed, and this is not the cause.)

update `sym40` 31 / `sym40b` 31 / `symh40` 24 functions, insertions 1,182 / 776 / 692. Placement: 38 / 35 / 36.
Frames: 40 / 40 / 39.

**round 17: Color from the model alone, a moved tail copy** [M: the colour mode's tuple matching; F: the final
rule]. Fitted on `sym40` / `layall40` + `sym40b`; `symh40` / `layallh40` / `sph40lay` stay blind (scored only).
- **`PEEP_COLOR_CHAIN=1`** (with `PEEP_COLOR_TRACE=auto`; `color_chain`). The colour interval takes Color's input
  from the export (the IL at the first int Spillcosts pass and Color's entry IL), runs colorsim `--chain`
  (regalloc.md 3.6.12; colorsim and `rasim pieces --step` used as they are, read-only), and feeds the chain's
  last round and its int pops to `color_trace` in place of the traced last Spillcosts dump and pops. Nothing
  after Color's entry comes from the trace. `sym40b` maps to `work/c2model/sp40b`.
  - rasim gives every instruction a split round writes a fresh tuple; c2's TupAlloc hands freed tuples back, so
    a remade enter-load / exit-save / jump usually lands on a tuple that was there before, often one of another
    instruction (00c31d50: g1c's enter-load at the old tuple of `_a8`'s). `PEEP_COLOR_CHAIN_KEEP=lifo`
    (default) replays a free list over the chain's rounds: each round's vanished tuples are pushed in IL order
    and the fresh tuples, in creation order, take them from the bottom (`PEEP_COLOR_CHAIN_LIFO_ORDER=rev`;
    `fwd` scored 21 / 18). `=1` instead pairs a fresh tuple with an unused entry tuple of the same opcode
    between its kept neighbours (19 / 21); `=0` keeps them fresh (20 / 19).
  - Scores, `layall40` / `sym40b` / `layallh40` (blind): 21 / 21 / 20 of 40, against 32 / 29 / 30 with the
    traced split IL and 6 / 10 / 10 for the replay. colorsim `--chain` alone has every int pop exact in 26 / 21
    / 22 (`sp40lay` / `sp40b` / `sph40lay`). Of the 26 on `sp40lay`, 21 colour exactly. In the other 5 the
    chain's IL differs: an airlock `jmp` where c2 falls through (00d2f630, 007a3260), a piece typed 2004 where
    c2 has 1004 (007a3260), or remade tuples the free-list replay places elsewhere (00c31d50, 00d65c40).
  - Measured at colorsim / rasim 2b58f6a (their round 5), which another agent is still changing. At the start of the round the same mode, without tuple matching, gave 13 / 11 / 12, when the
    chain had 24 of 40 exact pops. The scores move with that work. Results vary slightly with Python's hash
    seed (insertions 363 or 368 on `layall40`); the numbers here are `PYTHONHASHSEED=0`.
- **`PEEP_FINAL_CTM_FALLMOVE`** (round 17; replaced in round 18 by `PEEP_FINAL_CHM`, below) [F]. 006ed440, 0090e6a0 and 00981220 merge a one-instruction
  common tail (`mov eax, edi`, `xor eax, eax`; 7 bytes with the jump) that FgDoCommonTailMerge's size rule as
  read refuses (§7.2 of il_fg.md: 7 <= 20, no whole-block stop). In each, the label is one nothing falls into
  (a `jmp` before it). c2 keeps the lexically first copy, moves it to just in front of the label, and sends both
  jumps to it. Modelled only when no merge of the usual kind is left anywhere (0090e6a0 first merges a whole
  third block into X3, then the xors). No code was read for it: neither FgTryTailMerge's loop nor
  FgDoCommonTailMerge as read explains the move.
  - final `sym40` 28 to 29 of 40, 13,511 to 13,521, insertions 18 to 20; `sym40b` 7,757 to 7,760. Blind:
    `symh40` 33 to 34, 8,122 to 8,124, 8 to 9 of 22.
  - Still open in the final interval (`sym40`, misses listed per function):
    - 00b783b0, 9: the head merge.
    - 00981220, 7: a 13-instruction chain that c2 builds from several copies and moves in front of the exit-pop
      label. The model merges other pairs.
    - 00d1f650, 3; 00af5b40, 3; 00b78880, 2; 008b10a0, 2.
    - 00da1fc0, 00d65c40 and 0090e6a0, 1 each (0090e6a0's is a user label put in front of X3).

**round 18: seed-independent colour chain; the head merges from the code** [C: FgTryCommonHeadMerge 10b30f00,
FgDoCommonHeadMerge 10b31050, FgTryHeadMerge 10b2eb00, FgDoHeadMerge 10b2ef20, FgDoCommonTailMerge 10b307e0,
FgTryTailMerge 10b2e1b0, FgDagFindStartTuple 10b31b30, DagBuildGraph 10b1be00, FgDoLateFlowOptsOnce 10b2ccf0;
14.00 decompile, read 2026-12-13].
- **PYTHONHASHSEED.** The default peepsim output was already the same under every seed (sym40, sym40b, symh40,
  seeds 0 to 2). colorsim `--chain` is too, at a fixed commit. The variation was in `color_chain`'s free-list
  replay. rasim numbers an airlock block's `jmp` from the block (`blk.tup + 0x08000000`), so it ties with the
  instruction of the same number, and the tie fell to set iteration order. The sort now has a full key: the jmp
  after the instruction (`PEEP_COLOR_CHAIN_JMPFIRST=0`; `=1` gives `layall40` insertions 369 against 374,
  `sym40b` the same). This choice is fitted; c2's TupAlloc order for an airlock is not read. Seeds 0 and 1 now
  give the same scores on all three sets (both tie orders). Measured against colorsim 5302847 plus its owner's uncommitted edits (chain pop-exact
  28 / 23 / 23): `layall40` 21, `sym40b` 21, `layallh40` (blind) 22 of 40. The free-list replay against
  `KEEP=0`: 21 / 21 / 22 against 23 / 19 / 21, so it no longer wins on every set.
- **The round-17 move is FgTryCommonHeadMerge** (`PEEP_FINAL_CHM`, replacing `PEEP_FINAL_CTM_FALLMOVE`).
  FgDoLateFlowOptsOnce calls it at a label right after FgTryCommonTailMerge does nothing (il_fg.md 7.3a); §7.4
  had listed it without reading it. Despite the name, it matches tails:
  - It runs only when nothing falls into the label: the first real tuple before it is an unconditional branch
    or a return.
  - For each pair of unconditional jumps to the label, in reference order (A, then a later B), FgDoCommonHeadMerge
    walks back from both together, past labels, while FgMdInstrsMatch holds. There is no size test and no stop
    at a call or branch.
  - The first pair with a match merges. B's copy is unlinked and put in front of the label, behind a new label;
    A's copy goes (TupRemoveRange); both jumps go to the new label.
  - Why FgDoCommonTailMerge does not merge these tails: the size rule refuses them (7 <= 20), and J1's walk
    never stops at a whole-block point, in either reference order (re-read).
  - Why FgTryTailMerge does not either: its fall range does run back past the jmp in front of the label, but
    DagBuildGraph makes every branch and label a control point. The only ready tail node is then that jmp,
    which matches nothing.
  - Same scores as the fitted rule on both fitted sets and on the blind set (sym40 13,521, sym40b 7,760, symh40
    8,124). The modelled walk order differs from the fitted rule only in which pair merges first.
- **FgDoHeadMerge moves the compare and the jcc** (`PEEP_FINAL_HM_JCC`; round 12 hoisted the fall copies).
  FgTryHeadMerge moves the fall side's matched nodes to the head of the fall path. FgDoHeadMerge then moves the
  compare and the jcc down below them: both after phase 1, the jcc alone after phase 2. The fall copies stay
  where they are and the target's copies go.
  - The instruction order is the same either way, but the dump is matched in order, so whichever side has fewer
    tuples is what shows as moved. The model moves the compare and the jcc when there are more copies than
    those two tuples, and hoists the copies on a tie (`PEEP_FINAL_HM_TIE=jcc`: sym40 13,519, sym40b 28 of 40).
  - 00b783b0 is now exact: `push; push` above the `cmp`, `mov ecx, esi` between the `cmp` and the `jne`.
  - 00d65c40 goes from 1 miss to 2: its copies were hoisted again by an earlier head merge in a chain, which
    neither form models.
  - final sym40: 13,521 to 13,523, insertions 20 to 22. sym40b unchanged. symh40 (blind) unchanged at 34 of 40,
    8,124.
- **00981220 stays open.** Five jumps reach the exit-pop label, from copies whose registers differ (eax and edx
  swapped). c2's result is a cascade:
  - first the `mov al, 1` copies merge, keeping 111's copy;
  - then the 13-instruction chain of the 88 copy is kept, takes the 101 and 128 copies, and moves in front of the
    label with their labels (L880dc, L8451c).
  - The model takes another first pair, a common tail of 128 with 101. The reference-list order (rlex, lex,
    addr) does not change that. The order of the first merges, which needs the list as TupAddToBranchList builds
    it over the earlier passes, is what is missing.

**round 19: what the chained scores lack; TupAlloc's lists in the colour chain** [C: TupAlloc 10bf0a00 (il_tuple.md 1),
FgInsertAirlockBlock 10b28ed0, GrgAirlockEnterloads 10b59320, CmdInsertEnter 10c235c0, TupMakeBranch 10bf4850,
ColProcessSplitGlobregs 10b11b20, FlagSplitAppears 10b129a0, RewriteSplitGlobregs 10b12d20; 14.00 decompile, read
2026-12-13; T: the `sp40lay` / `sp40b` Spillcosts dumps].
- **The update gap (`layall40` 26 against `sym40` 31) is the S lines, not an earlier model stage.** `layall40` and
  `sym40` are the same 40 compiles; the IL text differs only in addresses (checked on all 80 files, the same
  section list in each), and `layall40` was exported without `--symtab`. The five functions exact on `sym40` and
  not on `layall40`:
  - three frames (00587270, 006ed440, 00da1fc0): the frame rules need `k`, `base` (`_frN` fields) from the S lines;
  - two MdmFlexParams cases (008b10a0, 0090e6a0): `flex_params_code` runs only with S lines;
  - and 008c44d0 has one more miss.
  `PEEP_SYMTAB=auto` (off by default) gives a directory without S lines each pass's S lines from the same function's
  `sym40` / `symh40` file. Then `layall40` scores what `sym40` does in every interval (update 31, 1,182; lgo 39), and
  `layallh40` (blind) what `symh40` does (update 24, 692; lgo 36). Nothing else in the model differs between the two.
  To close the gap without the export, the frame and flex rules would need `k` / `base` predicted from the IL;
  that was not tried.
- **Airlock tuple order, from the code.** FgInsertAirlockBlock allocates the block tuple (TupAlloc, OPBLOCK) and, on
  the fall path, its label (from the 56-byte list directly), then the `jmp` (TupMakeBranch). GrgAirlockEnterloads
  calls CmdInsertEnter for each load after that returns (two leaves, then the instruction). So c2 makes the jmp
  before the loads: `PEEP_COLOR_CHAIN_JMPFIRST` now defaults to 1. With the per-size lists below a jmp (BRANCH,
  60 bytes) never takes a load's tuple (INSTR, 48), so the tie no longer changes any score (0 and 1 the same on all
  three sets).
- **Which tuples c2 reuses in Color's rewrite.**
  - RewriteSplitGlobregs renames each reference in place (the leaf's `+0x1c` = the piece). An instruction that stays
    keeps its tuple; only CmdInsertEnter's reloads and the airlock blocks are allocated.
  - TupAlloc pops `TupSizeFreeList[size]`, then `[size + 4]`. Every reuse in the traced Spillcosts dumps is
    between tuples of the same size (`layall40`: 236 of 236 reuses in the colour passes).
  - The freed tuples that come back are mostly those of the pass just before (152 of 236 on `layall40`), the rest
    from 2 to 15 passes back. (A tuple freed and reused within one pass looks kept in the dumps, so that case
    can't be counted.)
  - Most new tuples in c2's own dumps (407 of 643 on `layall40`) are addresses never shown before:
    tuples allocated and freed between two dumps sit on top of the list. So even replayed over c2's own IL, a
    per-size LIFO places 293 of 643 tuples.
  - FlagSplitAppears frees the dead enter-loads: the split blocks in list order, each from its last tuple back.
    That is the push order now (`PEEP_COLOR_CHAIN_LIFO_ORDER=blkrev`). The lists outlive a round
    (`PEEP_COLOR_CHAIN_PERSIST=1`) and a round frees before it allocates (FlagSplitAppears runs before
    RewriteSplitGlobregs; `PEEP_COLOR_CHAIN_FREE=after` is the other order).
  - Tried and dropped: matching a fresh instruction to the vanished one of the same opcode between the same kept
    neighbours (as an in-place rename): `layall40` 19, `sym40b` 21.
- **Scores** (colorsim e8ad24f, chain pop-exact 28 / 23 / 23), `layall40` / `sym40b` / `layallh40` (blind):
  - the replay now: 25 / 20 / 21 of 40 (insertions 390 / 372 / 283);
  - `KEEP=0`: 23 / 19 / 21 (392 / 373 / 284);
  - the round-18 replay (one list, IL order reversed, `SIZE=0 LIFO_ORDER=rev JMPFIRST=0`): 21 / 21 / 22 (379 / 371 / 278).
  - Other push orders: IL order (`fwd`) 25 / 19; reversed (`rev`) 21 / 21.
  - The replay is now at least as good as `KEEP=0` on all three sets in functions. It is not better than the
    round-18 order on `sym40b` or `layallh40`. `PYTHONHASHSEED` 0 and 1 give the same scores.

**round 20: the S-line fields predicted from the IL** (`PEEP_SYMTAB=model`, `symtab_model`; off by default).
- **Fields the rules read.** The frame rule (`frame_kind`) reads `k` (4 and 5) and `base` (a `_frN` field; the
  base's name for reference counts; `base = -` for a parameter's own slot), and uses "S lines present" as the gate
  for FRAME_REGLOCAL. MdmFlexParams (`flex_params_code`) reads `k = 5`, gated on S lines present. The scratch rule
  (`_scr_is_tmp`) reads `k = 3` and `home`. lgo reads `k`, `base` and `raw` word 3. No rule reads `homed`, `size`,
  `w10` / `w14` or `b36`.
- **The prediction.**
  - `k` from the name: `_aN` 5, `tN` 3, `_g_` / `__real@` / externals 7, `kN` d, else 4.
  - A `_tN` or `_self` whose first reference reads it before anything writes it is 5: a parameter the front end
    renamed, as in 008b10a0.
  - `home` is set for k 5 and for a name that some instruction uses without a register (`tN` never).
  - `base` is `-`. raw word 3 is not predicted, which keeps lgo's dead-store test off, as without S lines.
  - Skipped: `s0` (a branch's target), `pasN`, `regset`, `cc`.
- **Fields right**, against the dumped S lines at dop2_CodegenUpdate's entry, `sym40` / `sym40b`:
  - `k` 12,305 of 12,402 / 7,972 of 8,030. The misses are mostly `sN` fields of globals (7) or parameters (5),
    predicted 4, and 17 `_tN` predicted 5.
  - `home` 12,043 of 12,402 / 7,805 of 8,030. The misses are mostly 348 / 224 `tN` that do have a home.
  - `base` 11,454 of 12,402 / 7,450 of 8,030 (`tN` and `sN` fields, not predicted; with `PEEP_SYMTAB_SN_BASE=_fr`,
    update fell to 24 on `layall40`, measured before the `s0` / `pasN` exclusions).
- **update with the predicted fields:** `layall40` 29 of 40, 1,175 (26 without S lines, 31 with the dumped ones);
  `layallh40` (blind) 24 of 40, 692 (19 / 24). lgo stays at 36 / 36.
- **Still missing on `layall40`:** 007ff290 and 00d3ca90 get a frame they do not have. Each has an `sN` field of a
  parameter (`s13`, base `_a4`, k 5) left in memory, which the model takes for a local. Predicting `base` for `sN`
  needs the field's parent, which the IL at this pass does not name.

**round 21: the fields from the earlier passes** (`symtab_history`; `PEEP_SYMTAB=model`, still off by default).
Each export holds every pass from the first FgCoalesceLabels on, so the model now reads the passes up to the one it
predicts (`pair` hands each IL its file's sections). `PEEP_SYMTAB=modelonly` ignores dumped S lines, so `sym40` /
`sym40b` can be scored on the model alone.
- **What the S lines say about fields.** Almost every `sN` is a field (515 of 523 at dop2_CodegenUpdate on `sym40` +
  `sym40b`). The parents are `_v_lN` aggregates (176), globals (102), `_frN` (99), `_tN` scalars (81), parameters (29)
  and a few others.
  - Raw word 3 is the head of the list of symbols based on this one. It stays set after the field leaves the IL
    (00b29820's `s9` is gone by LateGlobalOptimize; `_t1000` still has it).
  - A `_tN` parent with a narrower or retyped field is mostly a view: `_t1043:1004` written, then read as
    `s139:2002`. The field's key is often the parent's plus one (15 of 102), but not reliably.
  - The parent is not named next to its field in the IL: 479 of 523 fields are already there in the first dumped
    pass. So the brief's "`[_a4+off]` in an earlier pass" does not occur.
- **Rules** (all [F], fitted on the dumped S lines of `sym40` / `sym40b`):
  - H1 `PEEP_SYMTAB_REPL`: a field that first appears in the same operand of the same instruction (same tuple, same
    line; or, for a reused tuple, the dropped instruction of that line) where the pass before named a local or
    parameter has that parent. Example: 008c44d0's `s568` for `_t1196`; 00b78880's `s1693` for `_t1264`. Right in
    12 of 12.
  - H2 `PEEP_SYMTAB_VIEW=1`: a field first read (not written, not address-taken) right after an instruction in the
    same block, with no call between, that writes a local or parameter of another size or the other float / integer
    class, is a view of it. Right in 120 of 136. A window of 3 gets 144 of 180.
    - Tried and dropped: `PEEP_SYMTAB_VIEW_ALL` (any read, not only the first): 136 of 189, no score change.
  - H4 `PEEP_SYMTAB_UNPLACED`: when some written field has no parent found, any `_v_l` / `_fr` / ... local may
    be its parent, so their raw word 3 stays unknown (lgo's dead-store test off for them).
    - `_tN` locals are included only when such a field is read before it is written (`PEEP_SYMTAB_UNPLACED_T=read`;
      `=1` always, `=0` never). That is 00670370's `s134`, a view of `_t1011` one block back.
    - Of the 369 unplaced written fields (at LateGlobalOptimize, counting every pass so far), 177 belong to `_v_l`
      and 74 to `_fr`; only 19 to `_tN`.
  - Raw word 3 is 1 for a parent found by H1 / H2, unknown under H4, and 0 otherwise for k 3 / 4.
  - H5 `PEEP_SYMTAB_FIRST`: the renamed-parameter test (round 20) uses a `_tN`'s first reference in the first
    dumped pass. A later pass's IL order can put a read first: 006433a0's `_t1006` was taken for a parameter at
    LateGlobalOptimize, which kept its dead store.
  - H6 `PEEP_SYMTAB_ANYBASE`: a written field with no parent found gets base `*`. Then:
    - in lgo, a store to it ends what CleanSsa knows of every parameter and non-`_t` slot. 007ff290's `s193` is a
      byte of `_a8`, so the later load of `_a8` is not redundant. Kept off `_tN`: 006433a0's `s17` (a byte of `_a12`)
      must not kill `_t1006`.
    - in `frame_kind` (`PEEP_FRAME_ANYBASE`), it is no frame local: it lives in its parent's slot, and the
      parent's own references decide. This covers 007ff290's `s13` (a byte of `_a4`), 00667c80's `s22` (a byte of
      `_a8`) and 011f5270's `s33` (a global's field that is written).
  - H3 `PEEP_SYMTAB_GLOBAL` (off): a field that no pass writes is a global's (k 7). There is no score change, and
    k gets 13 worse on `sym40` and 15 better on `sym40b`.
  - Globregs' `s33 <- s33` enter loads do not count as writes.
- **Fields right** at dop2_CodegenUpdate's entry, `sym40` / `sym40b` (round 20 in brackets):
  - `k` 12,320 of 12,402 / 7,972 of 8,030 (12,305 / 7,972);
  - `home` 12,043 / 7,805 (unchanged);
  - `base` 11,468 / 7,460 (11,454 / 7,450). Fields alone: 20 of 300 / 12 of 223 exact (6 / 2). A `*` counts as
    wrong.
  - raw word 3 10,617 of 12,402 / 7,129 of 8,030 right, 1,101 / 535 unknown, 684 / 366 wrong (round 20: all
    unknown). The wrong ones are mostly `tN` temporaries with a `tN` field (652 / 355), a byte view of a register
    temporary, which lgo never treats as a slot.
  - At LateGlobalOptimize's entry, `k` is 9,370 of 9,465 / 5,539 of 5,604 (round 20: 9,094 / 5,392; H5).
  - On the slots lgo's dead-store test looks at (k 3 / 4 locals stored by a `mov`, not address-taken), raw word 3
    is right for 52 of 88 / 41 of 55, unknown for 33 / 13, and wrong for 3 / 1.
- **Scores**, with the model against the dumped fields:
  - update: `layall40` 31 of 40, 1,182 of 1,205, the same as `PEEP_SYMTAB=auto`; `sym40b` without its S lines 31,
    776 of 844, as with them; `layallh40` (blind) 23 of 40, 685 of 750, against 24 of 40, 692 of 750 dumped.
    Round 20's model had 24 there.
  - lgo: `layall40` 38 of 40, against 39 dumped; `sym40b` 40 of 40, as dumped; `layallh40` (blind) 35 of 40,
    against 36 of 40 dumped. Round 20's model had 36 there.
  - Every other interval scores the same with the model as with the dumped fields on `layall40`.
  - The model matches the dumped fields on update but not on lgo, so `PEEP_SYMTAB` stays off by default. Defaults
    are unchanged: `layall40` update 26, lgo 36; `sym40` 31 / 39. `PYTHONHASHSEED` 0 and 1 give the same scores.
- **Still missing with the model.** On the fitted sets, 0064b6b0's `s8`: a byte of `_t1010`, written before
  `_t1010` is first set and read right after it. Its first reference is a write, so H2 and H4 leave `_t1010`'s
  raw word 3 at 0, and lgo deletes a store c2 keeps.
  - Turning off one rule at a time (`sym40` / `sym40b` modelonly): H1 off drops lgo to 37 / 40; H2 off 37 / 40;
    H4 off 36 / 38; H5 off 38 / 39; H6 off update 30 / 30 and lgo 37 / 40.

**round 22: c1's symbol table as input** (`PEEP_SYMTAB=first`, `symtab_first`; off by default).
Round 21's held-out drop (update 23, lgo 36 to 35) showed that the fitted parent rules don't generalize. They
should not be needed: c1 makes the symbols, their kinds, the fields' parents and the based-on lists, so these are
c2's input, not its decisions. `first` takes the S lines of the first dumped pass as given. Every export starts at
FgCoalesceLabels; none of the 80 has a MscRVOProcessFunc section. `layall40` / `layallh40` take that one section's S
lines from `sym40` / `symh40`. The model then predicts only what c2 makes or changes later.
- **What c2 changes** between the first pass and dop2_CodegenUpdate's entry (`sym40` / `sym40b`; 12,479 / 8,093
  symbols there):
  - New symbols: 5,770 / 3,458 `tN` (c2's temporaries; it also reuses their numbers, so a `tN`'s first-pass line is
    often another symbol: size 4 becomes 8 for 621 / 311), 97 / 92 others and 37 / 7 `sN`.
  - Named symbols:
    - `k` 23 / 27, all `_self` 5 becoming 4;
    - `base` none;
    - raw word 3 set by a view c2 makes: 26 / 2;
    - `home` cleared for 892 / 483 `_t` locals;
    - `b36` and the `f` flags change widely.
  - The rules don't read `homed`, `b36` or `f`. So what c2 decides that the rules do read is small: its own
    temporaries, the fields it makes, and `_self`'s kind.
- **The prediction.**
  - A named symbol (not `tN`) in the first pass takes `k`, `base` and the raw words from there
    (`PEEP_SYMTAB_FIRST_FIELDS=k,base,raw`). `home` stays the model's, since c2 clears most first-pass homes. With
    `home` taken too, it is right for 11,096 instead of 12,043, and the scores are the same.
  - `_self`'s `k` stays the model's (`PEEP_SYMTAB_FIRST_SELF=model`; `first` loses one update function on `sym40b`).
  - `tN` and symbols first named later come from round 20's model plus H1, which places the fields c2 makes in
    place of a name (008c44d0's `s568`, 00b78880's `s1693`). H1 is the only round-21 rule still needed: with it off,
    lgo drops to 37 / 40. H2-H6 change no score here, so they default off under `first` (still on for `model`).
  - `PEEP_SYMTAB_FIRST_VIEWS` (raw word 3 also set when H1 finds a later field) changes no score.
- **Fields right** at dop2_CodegenUpdate's entry, `sym40` / `sym40b` (round 21 `model` in brackets):
  - `k` 12,393 of 12,402 / 8,030 of 8,030 (12,320 / 7,972);
  - `home` 12,043 / 7,805 (unchanged);
  - `base` 11,729 / 7,664 (11,468 / 7,460); fields alone 281 of 300 / 216 of 223 (20 / 12);
  - raw word 3 11,387 / 7,402 right, 133 / 99 unknown, 882 / 529 wrong. The wrong ones are mostly the
    `tN` views of `tN` that c2 makes (652 / 355 at round 21's count).
  - At LateGlobalOptimize: `k` 9,443 of 9,465 / 5,597 of 5,604, `base` 8,678 / 5,178, raw word 3 8,568 / 5,037 right.
  - On the slots lgo's dead-store test reads, raw word 3 is right for 74 of 88 / 45 of 55, unknown for 7 / 4, and
    wrong for 7 / 6 (all dumped 1, predicted 0; they don't change a score).
- **Scores, `first` against the dumped fields:**
  - update: `layall40` 31 of 40, 1,182 of 1,205; `sym40` 31; `sym40b` 31, 776 of 844; `layallh40` (blind, scored
    once) 24 of 40, 692 of 750. All the same as with the dumped fields.
  - lgo: `layall40` 39 of 40; `sym40` 39; `sym40b` 40; `layallh40` 36 of 40 (instructions 8,301 of 8,307, against
    8,302 dumped). The function counts are the same as with the dumped fields.
  - `PYTHONHASHSEED` 0 and 1 give the same output. Defaults are unchanged: `PEEP_SYMTAB` unset gives `layall40`
    update 26 and lgo 36.

Still open on `sym40b`: 68 insertions.
- 00785500's x87 code after the GF fix, and its aligned /GS prologue.
- 00bb1200's aligned frame, 13.
- Airlock jmps: 00ac1dc0, 4.
- Restores: 00d5c720 and 010fd4c0.
- GF: 47 operands in 00785500, mostly the tie of a `fsub` result.

**update, round 23: aligned frames** (`frame_aligned`, `PEEP_UPDATE_DALIGN`, on) [C: regalloc.md 3.6.12 round 13;
the frame layout read from the traced dumps]. Fitted on `sym40` / `sym40b`; `symh40` scored once.
- **Not attribute bits.** `c2trace.py il --funcraw` (tracer.md) reads the FUNC flags with no DLL change. In
  00bb1200 and 00c70e20 the must-align flag and the attribute bit 0x80000 are both clear. Their
  `and esp, -8` is CmdSetDoubleAlignFlags' double alignment (flags2 0x180, frame alignment 8, set inside Color),
  not StkSetStackAlignment's second path, as rounds 15 and 16 supposed. 00785500's `and esp, -16`
  is the must-align flag, as read there.
- **The rule.** A function is aligned when `tools/dalign.py` predicts double alignment or the must-align flag
  for the export of the same compile (`COLOR_TRACE_DIRS`). Its update interval then:
  - prologue `push ebp; mov ebp, esp; and esp, -N`, then `sub` (or the __chkstk pair), the /GS cookie, and the
    saves;
  - epilogue: the restores, the /GS check, then `mov esp, ebp; pop ebp` instead of `add esp`;
  - nothing shrink-wrapped (every save in the prologue, every restore after OPEPILOGSTART), and no flow clean-up
    (MscShrinkWrap does not run; the jumps to the next block stay, and no jmp to the exit label is made).
- **Scores** (update, functions; insertions): `sym40` 31 to 32 (1,182 to 1,195 of 1,205), `sym40b` 31 to 32
  (776 to 806 of 844), `layall40` 31 to 32. 00c70e20 and 00bb1200 are now exact. `symh40` (blind, once) 24 to
  25 (692 to 705 of 750; 01200ab0 must-aligned). Earlier instructions: `sym40b` 10,256 to 10,260, `symh40` 9,770
  to 9,780.
- **Still open:** 00785500's /GS cookie (`mov xor mov` / `mov xor call`): frame_kind sees no `$GSCopy`, and its
  x87 code.

**update, round 24: /O1 ebp frames** (`frame_ebp`, `PEEP_UPDATE_EBPFRAME`, on). At /O1 InitialSplitPoints takes ebp
away on its cost / benefit test (regalloc.md 3.6.12 round 14), and the function gets an ebp frame:
`push ebp; mov ebp, esp; sub`, the saves, ..., the restores, `leave` (`pop ebp` without locals). Shrink-wrapping
still runs (`PEEP_EBPFRAME_NOSW=1`, no wrapping, is worse: 293 against 455). On `sym40b_o1` (the 40 `sym40b`
functions at /O1) update goes from 0 to 5 of 40, insertions 248 to 455 of 620. /O2 sets are unchanged (`sym40` 32,
`sym40b` 32). `PEEP_EBPFRAME_NOJMP=1` (no jmp to the exit label in an ebp frame; off, not yet understood) gives
18 of 40, 492.

**final, round 11: the rest of FgDoLateFlowOptsOnce** [C: il_fg.md 7.2, 7.3, 7.3a; the rule choices
marked F were fitted]. Each rule has a toggle that is on by default. The numbers are fitted instructions out
of 13,559 with that toggle alone off; with all of them on the score is 13,511.

FgDoCommonTailMerge corrections:
- `PEEP_FINAL_CTM_SWAP2`: when only J2's FgTailMergeWithoutCheck accepts, the roles swap and J2's copy goes
  (13,484 off).
- `PEEP_FINAL_CTM_REFORDER=rlex` [F]: the label's references in reverse lexical order, retargeted jumps last
  (13,505 with `lex`). This matches il_fg.md 7.5's 14.00 test.
- `PEEP_FINAL_CTM_EXIT`: jumps to the label in front of OPEPILOGSTART are exit gotos (opcode > 0x272) and are
  not merged (13,499 off). This fixes 00c70e20's 12 over-merged x87/call instructions.

New passes:
- `PEEP_FINAL_HEADMERGE`: FgTryHeadMerge as a two-phase DAG head match, as in il_fg.md 7.3a: above the
  compare, then above the jcc. The fall side's copy moves and the target's copy is deleted (13,496 off). This
  fixes 00d65c40.
- `PEEP_FINAL_CROSSJUMP`: FgCrossJumpRemove's two rewrites (13,507 off). The destination is compared by
  register number.
- `PEEP_FINAL_CMPMERGE`: FgCompareMerge forward. The same compare after the jcc, past non-interfering
  instructions and unnamed labels, is deleted; the second jcc goes too if its condition is the same
  (13,506 off). This fixes 007ff290, 00b783b0, 00b29820 and 00d05d90.
- `PEEP_FINAL_CMPTARGET`: FgCompareMerge's target half. The jcc is retargeted past the same compare at its
  target (13,509 off).
- `PEEP_FINAL_DEADAFTER`: FgRemoveDeadCodeAfterBranchOrReturn up to a label something still names: a jump
  target, a switch case, a `$` label or a user label (13,498 off).
- `PEEP_FINAL_THREAD`: a label followed by a jmp passes its references on (13,508 off).
- `PEEP_FINAL_DAG_USERLABELS`: FgDagMoveUserLabels. A user label in front of a matched jump-side node of
  FgTryTailMerge goes in front of the kept copy (13,508 off).
- The iteration cap went from 17 to 80 (`PEEP_FINAL_ROUNDS`); 17 gives the same scores.

Scorer: `PEEP_SCORE_MOVED=1` (off by default, so default output is unchanged) scores an earlier instruction
found out of order as `moved:<op>` instead of a deletion plus an insertion. The insertion denominators drop
from 47 / 22 to 16 / 5, and the fates hardly change (13,509).

Final: 28 / 33 functions (was 18 / 29), 13,511 / 8,122 instructions. With all the round-11 toggles off
(`PEEP_FINAL_CTM_REFORDER=lex`, `_CTM_EXIT=0`, `_CTM_SWAP2=0`, `_CMPMERGE=0`, `_CMPTARGET=0`, `_DEADAFTER=0`,
`_HEADMERGE=0`, `_CROSSJUMP=0`, `_DAG_USERLABELS=0`, `_THREAD=0`, `_ROUNDS=17`), the model gives round 10's
18 / 29 again.

Still open, from fitted misses only (48 instructions):
- **A merged tail's kept copy moved to fall into the jumps' target** (00981220: 28; 00d1f650: 4; 006ed440: 2;
  0090e6a0: 2). The survivors are the right tuples, but c2 places them just before the target label (for
  example `L new: xor eax, eax; L exit: _epop`), and the jumps go there. That is not in FgDoCommonTailMerge,
  FgRelocateLabelsForMerge or TupRemoveRange as read. FgTryTailMerge's label handling (10b2e1b0, its node
  loop moves label nodes to the target label) is the next place to read.
- 00b783b0 (6): a head merge across a user label, where c2 also drops the `cmp; jne` above it.
- 00b78880 (3): a `mov ebx, [v]` at a loop exit and at the loop head, merged out with a jmp.
- 00af5b40 (2): FgCrossJumpRemove's memory variant with an x87 `fstp` (the model excludes x87).
- 008b10a0 (1): a `test` at a label after FgCompareMerge's target half.
- 00da1fc0 (1): FgCompareMerge deletes a compare that c2 keeps.

**Symbol lines (round 9; `c2trace.py il --symtab`, tracer.md; `sym40` / `symh40`).** The `S` lines are read by
`symtab()`; `frame_kind` now also gives a frame when an operand left in memory (or a memory operand's base) is a
field of a frame aggregate (`base=_frN`, `PEEP_SYM_FRAME`). That finds 00587270 (`s11`, `s12`, `s161` are fields
of `_fr0`). Frame (a slot at a negative home in the `S` lines of `dop2_PostCodegenFlowOpts`, which are only valid
there, after StkStackAlloc) predicted from the IL at `dop2_CodegenUpdate`: 38 of 40 fitted, 38 of 40 unseen (37 /
37 from names alone). Left:
- 006ed440: an EH function with no slot.
- 00da1fc0: its named local `_t1008` (k=4, `f=8.2.0`, in memory) gets slot -4. Four frameless functions have
  locals with the same flags in memory (008b10a0, 00981220, 00d1f650, 008c44d0). Those locals get positive
  homes after the pass (008b10a0's `_t1008` at +8, `_a4`'s slot), or none. StackPacking puts them in a dead
  parameter's slot, so the rule needs the parameters' and locals' lifetimes (frame.md 4.9 / c2slots, not mine).

The frame size is in the same later `S` lines (the lowest home), not in the earlier ones. The `sub esp, N` operand
is not scored. No other update or color rule needed the storage class: the round-5 GF memory rule and the
round-7 reload rules key on names that the dumps already carry.

**color (allocation; replayed)**: the simulator reads which names share a register from the later IL (Color's
choice) and predicts what follows: OPENTERLOAD of a constant k is deleted when a later mention of k shows the
immediate, else it becomes `mov`; OPENTERLOAD / OPEXITSAVE of a variable becomes `mov` (`_fmov` for floats) when
the variable has a register at its next mention in the block, else it is deleted; a `lea` folded into its use
(FoldTooCheapDefs) is deleted; a copy between two webs that got one register is deleted. Left: all 414 / 359
insertions (Color's split moves and edge blocks: about 147 `mov`, 37 `_fmov`, 58 `jmp; jmp` pairs fitted), and 78
fates (enterloads kept or dropped against the prediction). This is a replay of the allocator, not a model of it
(regalloc.md is the allocator).

**color, round 7: the split code from Color's result** [rules: regalloc.md 3.6.10 items 6-8 (RewriteSplitGlobregs,
GrgAirlockEnterloads, C); their use on the later IL's registers: M]. `color_reloads` walks the flow graph to a
fixpoint with, per IL name, the register holding it: a def sets it to the register the later IL gives the
destination (none = memory), a use in register r sets it to r, another name defined into r (unless the instruction
is a copy whose source is also in r: both names are there) or a fixed register written (`rep.movs`), and `call`
for eax/ecx/edx, clear it; names are the later IL's (SubsumeGlobregs' merges show there), registers by family
(`al`/`ax`/`eax`). At the block entry the predecessors' states meet (differing = unknown). Then:
- **Reload before a use** (item 7: a use no piece reaches gets a new piece and an OPENTERLOAD, RewriteAsReal makes it
  a move): a use the later IL shows in register r while the name is not in r gets a `mov` (`_fmov` for a float)
  just before the instruction; also a use of a name the earlier IL does not have (a new piece), even with no
  register (`PEEP_COLOR_RELOAD`).
- **Reload on an edge** (item 8): when the predecessors disagree at the block's first mention of the name, each
  predecessor with one successor that does not hold it in r gets the reload before its branch; each with several
  gets an **airlock** block linked just before the block: the layout predecessor that fell into the block gets a
  `jmp`, then per airlock the reloads and a `jmp` (`PEEP_COLOR_AIRLOCK`; +2 / +12 insertions).
- **Exit-save**: a def into a register whose value some reachable use reads from memory (a use left in memory or a
  reload) before the next def gets a store right after it; not for enter-loads (`PEEP_COLOR_STORE`; +7 / +9).
- **Fates**: a dead OPENTERLOAD (the name not read before its next write) is deleted (item 6, `PEEP_COLOR_DEAD`);
  an OPENTERLOAD whose next mention in the block the later IL shows under another name (a split piece left in
  memory) stays as a move (`PEEP_COLOR_PIECE`; enter-load fates 805 of 849 fitted, 475 of 507 unseen, was 796 /
  471).
- Left out: `k` names (every constant web is `k0`; the value comes from the last OPENTERLOAD on the path), s-names
  never written (a word or byte view of a dword web: `ax=s128` is the low half of `_t1029`, and the IL does not say
  of which), `__real` constants in GF registers (their OPENTERLOADs are in the earlier IL already).

Insertions 87 of 414 fitted, 74 of 359 unseen (round 6: 0 / 0); functions 6 / 10 of 40. **What is left, and what
the IL lacks.** `tools/splitsim.py` (856 of 873 split points on `work/c2model/sp45`), `colorsim.py` and the
regalloc.md 3.6.5 rules decide **which webs are split and where** from inputs the `layall40` dumps do not carry:
per-block live-in / live-out / present sets of each web (splitsim's `B` lines), the web records (number, colour,
first and last range block: `R` lines; the record numbers also fix the reload order, 3.6.9), the reason for each
split (force1 / forceair / isp / nbr: `decisions`), and colorsim's priority inputs (nrefs, benefit, PREFs, nEnter,
defOrd, neighbours, from `colorin.py` on a `--spilldumps` export). None of the 40 `layall40` functions is in a
traced export here (sp45, ms*, h2s hold other functions), so splitsim / colorsim cannot be run on them: what
round 7 does is their output rules (RewriteSplitGlobregs, GrgAirlockEnterloads) applied to the registers the later
IL shows. The misses this leaves: (1) **empty airlocks** (`jmp; jmp` with no reload, 57 fitted): the airlock's
reloads were of pieces RewriteAsReal later deleted (constant webs left as immediates, pieces in memory), so which
edges get one depends on piece liveness, not on registers; a `k`-live-into-the-target test separates nothing
(97 of 513 critical edges with an airlock had k live in, against 416 without). (2) Reloads at a reused tuple
address: c2 deletes the old OPENTERLOAD and its new reload takes the freed address with another line, which scores
as a deletion plus an insertion (6 fitted). (3) Constant reloads `mov r, imm` (23) and memory-to-memory moves into
a new piece whose name the earlier IL also uses elsewhere (30). (4) Stores and reloads whose place differs (block
top vs before the use: the split point's place, splitsim's "top" vs after a tuple).

**color, round 8: the split rounds traced** [T: the split IL and the int colours from the trace; C: what
RewriteAsReal does with them]. The inputs splitsim / colorsim need were exported for the 80 functions with the same
recipe as `sp45`: `C2_BUILD=15.00.30729.1 uv run python tools/c2trace.py regs SRC --func F --pieces --spilldumps
--export work/c2model/sp40lay/F.json -- /O2 /MD /Gy /EHsc /TP /GR-` for every row of `laymove40.txt` (into
`sp40lay`) and `layallh40.txt` (`sph40lay`), two compiles at a time (`work/c2model/spexport.sh LIST DIR 2`, about
40 s a function; all 80 have `il`, `sdumps`, `gdumps`, `pops`, `decisions`). On them the existing models score
(their default output, unchanged): splitsim's split points force1 20 of 20, forceair 247 of 247, isp 4,344 of
5,145, nbr 1,206 of 1,458, nbr8 183 of 184 fitted (unseen 2 / 2, 135 / 135, 3,019 / 3,323, 501 / 518, 4 / 5);
colorsim 27 of 40 functions exact, 1,452 of 1,887 pops in order before the first miss (unseen 22 of 40, 670 of
1,137), each stopping at the first split round (cut or a neighbour left with no register).

`color_trace` (on with `PEEP_COLOR_TRACE=auto`, which maps `layall40` → `sp40lay` and `layallh40` → `sph40lay`, or
`=DIR`; off by default) chains them into the interval. The export compiles again, so tuple addresses differ from
`layall40`'s; its `il` (Color's entry IL, the same text form) is laid against ours by opcode, line and operands
(difflib, 677 of 677 in 00587270), and the last Spillcosts dump (`sdumps[-1]`: the IL after every split round,
RewriteSplitGlobregs and GrgAirlockEnterloads, before the last colouring) against that `il` by tuple and opcode
(opcode numbers named from the first dump; 0x10 = `jmp`). Then:
- an entry instruction missing from the last dump is deleted (folded `lea`s, dead or remade enter-loads, merged
  copies);
- an instruction in the dump only is inserted after the last matched one (the entry's OPPROLOGEND when none is
  before it; P lines are carried over, the trace's IL has none): an enter-load / exit-save whose piece (the
  `gN` operand: dst of a load, src of a save) the int pops colour becomes `mov`, an x87 piece `_fmov` (its class is
  not in the pops; RewriteAsReal keeps them in GF registers), a piece never popped or spilled nothing; other new
  lines keep their opcode: the airlock blocks' `jmp`s and the `jmp` added to the block before them, copies, `lea`;
- a surviving enter-load / exit-save of a coloured piece becomes a move; for an uncoloured one the round-7 rules
  decide (deleted, or kept for a renamed piece).

So the **empty airlocks are in the trace**: GrgAirlockEnterloads made them and their reloads were already gone by
the last dump (immediate pieces, GrgChangeRegToImmed), which is why the register state could not see them. Left
(fitted): 16 OPENTERLOADs the trace compile deleted and remade at another tuple while our compile kept the old one
as a memory move (`t623 <- _a8`): which tuple a remade load gets differs between the two compiles, and pairing a
remade load with the deleted one (`PEEP_COLOR_TRACE_PAIR=1`) loses more (constant webs) than it wins; 4 `lea`s
FoldTooCheapDefs keeps; 2 constant reloads deleted and remade, 1 `mov` deleted against the trace; 17 predicted
moves too many and 3 missing (the 17 sit where the 16 remade loads are inserted in the trace; not checked one by
one).

What this is and is not: the colours and split IL are **traced** (T), not predicted. Chaining the models instead
needs what neither has: colorsim stops at the first split round (it does not run the pieces), and splitsim places
the split points of the webs the trace says were split, for the reason the trace gives; neither writes the pieces'
IL. The rasim crate's piece replay (`rasim check --predict`, regalloc.md 3.6.11) is where that would come from.

**update (dop2_CodegenUpdate: MdmFlexParams, MdmSaveAndRestoreCallees with MscShrinkWrap, MdmInsertEntryExit,
X87MapGFxToSTx, then the flow rules above)**, round 2. Was 0 of 40, 10,419 instructions, 0 insertions fitted.
- **Flex params** [M]: an entry `mov R, _tN` on line 0 whose R is callee-saved and written once becomes
  OPSIDEEFFECT and R is neither loaded nor saved. Left: 0090e6a0 (the parameter moves to eax).
- **Prologue order** [M, fitted 40]: after OPENTRY: [EH: `push`, `push`, `mov`, `push`] [`sub esp, N`, or `mov eax, N;
  call __chkstk` when N ≥ 4096] [/GS without EH: `mov`, `xor`, `mov`] the pushes in the order ebx, ebp, esi, edi
  [EH: `mov`, `xor`, `push`, `lea`, `mov`]. EH = OPPUSHSTATE present, /GS = a `$GSCopy` name, a frame = any
  `_v_l<off>` / `_v_u` / `_fr` name (its largest offset decides chkstk). Frames without such names are missed
  (00587270, 00c85540, 00d05d90, 00da1fc0).
- **Epilogue** [M]: one exit (MdmInsertEntryExit). A `jmp` is inserted at the end of the block that falls into the
  exit label (and a `jmp` into it that flow would delete is kept). Without shrink-wrap the pops (reverse order) come
  after OPEPILOGSTART on the return's line; EH: `mov`, `mov`, `pop`, pops; /GS: pops, `mov`, `xor`, `call`; then
  `add esp` when there is a frame, `_eret`. With shrink-wrap the pops sit at the exit label before OPEPILOGSTART.
- **Shrink-wrap** [C, MscShrinkWrap in the 14.00 decompile `work/decomp/c2.dll/c/10b90000.c` and its helpers in
  `10ba0000.c`; fitted as M]: per callee register, the blocks after OPPROLOGEND that use it; the region is the
  intersection of reach-in and reach-out; save at the region's entry blocks, and while there is more than one,
  at the deepest common dominator outside the region (ExpandSaveLoc); the region then is what the save block
  dominates, grown by blocks whose predecessors all lie in it. Restores: per exit edge, before the block's last
  jump; edges into the exit label join the exit pops; a jcc edge or several edges to one target get an airlock
  (pops, `jmp`). Wrapping is given up when the region leaves to more than one target (`PEEP_MAXEXITS`, 1 fitted
  best: 21 of 40 against 14 for 2 or 3), under EH, and when the save point is the entry. MdmCanShrinkWrap
  (`10c50000.c`) also refuses with stack alignment; 005b4340, 005bc0f0, 00c70e20 are not wrapped for reasons not
  found.
- **x87 mapping** (x87.md 3-4 as opcode rules) [M]: a load into a temporary or globreg → `fld` (`fldz` / `fld1` for
  the 0.0 / 1.0 constants); `_fcvt` → `fild`; a store to memory → `fstp`, `fst` when the source lives on (GF
  liveness over blocks, a temporary by its last use); a temporary of the other precision (5008 → 5004) → `fstp`
  through memory; a copy whose source dies and OPPAREN → deleted (a rename), a copy whose source lives → `fld
  ST(i)`; a globreg copied into a temporary read only by stores or compares is propagated (deleted,
  PerformPreMappingPeepholes); `fOP` on two stack operands one of which dies → `fOPp`, `fsubrp` / `fdivrp` when the
  first operand was pushed later; `fcom` / `fucom` → `p` / `pp` by the stack operands that die. A stack model per
  block (cleared at block starts) inserts `fxch` before an operation whose operand is not on top. Airlocks: a block
  ending with x87 values live gets on its fall-through edge `jmp`, one `fstp` per value dead in the successor,
  `jmp`; an `fstp` follows a call whose x87 result nobody reads.
- **Left**: `fxch` placement (80 OPPAREN tuples become the `fxch`, 59 missed and 78 extra `fxch`, 20 `fxch; fstp`
  pairs), the taken-edge airlocks (placed elsewhere in the layout), the 13 `jmp` kept, 3 unexplained no-wrap
  functions and the wrap-at-entry cases, frames without `_v_` names, scratch registers (RegSimpleAssignBody).
  Round 3 replaces the x87 part with the mapper itself on its own sub-interval (next paragraph); the end-to-end
  update score above still uses these round-2 rules (see "why not chained").

**x87 (X87MapGFxToSTx 10c2eb00, round 3)** [C: the 14.00 decompile `work/decomp/c2.dll/c/10c20000.c` and
`10c30000.c`, the same model as `tools/c2rs/crates/rasim/src/x87stack.rs`; fitted only in the two choices marked M].
In a function with x87 code the dumps show two FgCoalesceLabels inside dop2_CodegenUpdate: the first is the GF
form after RegSimpleAssignBody and the prologue / epilogue (X87MapGFxToSTx's FgBuildFlowGraph), the second the ST
form after the worklist and before PerformPostMappingPeepholes / FPPeeps (its rebuild). `--interval x87` simulates
between them (22 fitted functions, 15 unseen):
- **PerformPreMappingPeepholes** (10c2fb40, first rule): `_fmov GFd=tN <- GFs` whose temporary's next use is a store
  (`_fmov` to memory) or `fcom` (opcode 0x5c; not `fucom` 0xd1), with GFs not written in between, is removed and
  the use reads GFs. The removed tuples go on the free list first.
- **Worklist** (InitializeFunctionBlockList, FinalizeBlock, PropagateBlocksLiveOnExit): blocks with no predecessor
  or no GF live in start with an empty stack, the first in layout order popped first; after a block, a successor
  with a fixed layout that differs gets an airlock (BalanceBlockWithConstraint: X87StkEQ, then
  InsertExitToEntryAdjustments), and every successor without one gets an airlock always, its layout from the
  airlock's exit, and is pushed (depth first). Successor-list order [M]: the branch target before the fall-through
  (21 of 22 fitted; fall-through first 19 of 22).
- **ProcessBlock** as x87.md 4 and 12.2 rule 4 (processFMOV renames, `fld ST(i)`, `fst ST(j)`, PrependKillGFx;
  X87StkRaiseAndMapSrcsToST0X and the pop / reverse forms; processEgFCOM with the `fxch; fstp` of a second dying
  operand after the `fnstsw`; processFCVT; processCALL pushes a GF result and pops one nobody reads: a call with no
  GF destination whose decorated name returns M / N / O also gets `fstp` [M on the name]). OPPAREN is a GF copy
  like `_fmov`; OPSIDEEFFECT with a GF destination and no source is removed, with a GF source it stays and pops.
- **Airlocks** (InsertConstraintAirLockBlockBetween, FgCanonicalizeBlock): the predecessor's fall-through becomes a
  `jmp`, the airlock block (its `fstp ST(i)` per value dead on the edge in GF order, `fldz` per value missing, the
  fxch sort, then its `jmp`) sits just before the successor, and the block laid out before the successor gets a
  `jmp` if it fell through.
- **Tuple addresses** (TupAlloc / TupFree, isel.md 15 item 14): every tuple the mapper frees (renames, OPPAREN,
  dead defs, the peephole's copies) goes on one LIFO list in the order freed, in worklist order, and every
  instruction it makes (`fxch`, `fstp ST(0)`, `fldz`, airlock pops and swaps) takes the top one, with the line of
  the instruction being mapped. The 80 "OPPAREN becomes fxch" fates of round 2 are this reuse: 79 of them are now
  predicted.
- Progress while porting, fitted functions: 3 of 22 (rasim's ProcessBlock only), 15 (OPPAREN as a copy, the
  peephole, the free list), 18 (unused float results), 19 (the peephole's operand update), 21 (target first).
- **Left**: two indirect calls returning a float nobody reads (00d65c40: the IL does not say the type), and in the
  unseen set 7 insertions and one fate (not looked at).
- **Chained into update (round 4).** The entry of dop2_CodegenUpdate has x87 temporaries without GF numbers.
  `predict_gf` gives them RegSimpleAssignBody's numbers, the result goes through `sim_x87map`, and its fates and
  insertions (airlocks, fld / fstp / fxch) replace the round-2 opcode rules in `sim_update` (`PEEP_UPDATE_X87=rules`
  for the old ones). Rows "assign" and "update, chained" above.

**GF assignment (RegSimpleAssignBody 10bda210, round 4)** [C for the walk: the 14.00 decompile
`work/decomp/c2.dll/c/10bd0000.c` 6516-7010, RegAssignSrcs / RegAssignDsts / RegAssign 10bda7c0; M for the
temporary links and the choice of register]:
- **Walk**: per block (RegMap reset at each label), per instruction the sources first (a source finds its
  register through RegMap; its last use in the block frees it), then the destinations (a new value takes a free GF
  register). A coloured GF operand (a global register variable) holds its register while live after the
  instruction (`gf_liveness`).
- **Links, not names** [M]: RegMap is keyed by the temporary's SYM, but the dump prints a use under another `tN`
  than its def. A named use binds to the latest def of that name in the block; a use printed `tK` where an earlier
  instruction read `t(K+1)` binds to that instruction's destination (517 of 521 such uses on the fitted set); else
  the latest def not yet used. OPPAREN's destination is its source's value (same register).
- **Register choice** [M]: the first GF register (GF0 up) not in RegMap and not written by a coloured GF operand
  between the def and the last use, exclusive (BvConflicts against the coloured webs). The code reads as a
  round-robin under `_Speed` (CmdGetNextPos); as a round-robin it gets 1,975 operands right against 9,349 for
  first-free, so the GF list does not use it here. Tied two-address destinations (the result in the first source's
  register when it dies) made it worse (495 wrong against 283) and were dropped.
- **No register** [M]: a `_fmov` from double into a float temporary (the x87 rounding store) stays a memory
  temporary.
- **Round 5** [C for the conflict reading, M for the rest]. RegBuildConflict / RegBuildGlobalConflict (10bdb270,
  10bdba20) make `_BvConflicts[R]` the temporaries live while physical register R is live (a backward walk;
  a temporary's last use sets its death bit), and RegAssign tests it only on its first-free paths; a call's
  float result (opcode 0xe under the x87 flag) takes the first free GF register with no conflict test. The model's
  "written by a coloured operand between def and last use" already is that set here; what was wrong was the
  links and the two-address choice:
  - links: the named and `t(K+1)` links of an instruction are resolved before its unnamed sources, which take the
    latest unused def not already named in the same instruction (`PEEP_GF_BIND2=0`: old order);
  - two-address: when the first source of `fadd` / `fsub` / `fmul` / `fdiv` is the result of the `_fmov` just
    before it (the copy LoLinkRegs puts there), the result takes that copy's register (`PEEP_GF_TIE=0`: off);
    with any preceding def it is worse (469 wrong);
  - memory: a double-to-float rounding whose value only goes to memory stays in a register (`fst m32` rounds);
    a temporary whose name is also a register variable (Color spilled it) is memory (`PEEP_GF_STORE=0`: off);
    a temporary read in a block before any def there is memory.
  RegMap reset at labels only (`PEEP_GF_RESET=label`) is worse (391 wrong against 283 in round 4); the
  CmdGetNextPos round robin stays off. Wrong after round 5 (fitted): 94 operands with another number (a load
  from memory as the first source with a dying coloured second source: the result goes to the lower register),
  12 predicted in a register that stay in memory.
- **Flow clean-up only with a flow graph** [C + M]: the jumps to the next block go between dop2_CodegenUpdate's
  entry and the first FgCoalesceLabels, where MscShrinkWrap builds its flow graph. In the two fitted functions
  with C++ EH (`eh{...}` states) every such jump stays: MdmCanShrinkWrap refuses EH (`+0xac & 0x100000`), so no
  graph is built and none goes (`PEEP_UPDATE_EH=0`: the clean-up everywhere). That took 12 fitted fates (7
  unseen). It also says 005b4340 did run the analysis (its jumps go) and kept its saves at the entry by the
  per-register rule, so it is not one of the refusals.
- **`+0xac & 0x40000`** [C]: RdrReadProc (10bcb360) copies it from the front end's function flags (`+0x50` bit 8;
  bit 9 gives `0x100000`), OtlScanTuplist adds it when it inlines a callee that has it, PropagateFlags carries it,
  and dop2_InitialOptsAndSetup runs EhSyncWalk only when it is set: it marks a function with EH state (unwind)
  information. MdmCanShrinkWrap refuses on it with the new handlers (/GS-era `_UseOldHandlers == 0`), so it is
  the same EH refusal, not a /GS one.
- **PerformPostMappingPeepholes / FPPeeps**: after the GF fixes the `_fmov` fates left in update (11 fitted) all
  come from functions with a wrong GF number or memory decision (00b783b0, 00c70e20, 00c85540); none was traced
  to the post-mapping peepholes, so they were not modelled.
- **Frames without `_v_` names** (not solved): 00587270 and 00da1fc0 have `sub esp` with no `_v_` local; unnamed
  `sN` symbols in memory do not separate them (five functions without a frame have them too). StkStackAlloc's
  slot list is needed.

**Shrink-wrap from the code (round 6)** [C: MscShrinkWrap 10b9fdc0, MscSWGatherLiveness, MscSWSaveRestoreLoc
10ba19e0, MscExpandSaveLoc, MscExpandRestoreLoc 10ba0c90, MscSWEqualize 10ba1490, MscSWRestoreAtEndOfBlock;
M where marked]. `shrink_wrap_code` replaces the round-2 region rules (`PEEP_SW=old` for those):
- **Region**: per callee-saved register, the blocks with a use at or before and at or after them
  (MscSWReachIn & MscSWReachOut). MscSWGatherLiveness counts the entry block from its first tuple, so the
  `this` copy before OPPROLOGEND is a use; a register parameter's line-0 load (MdmFlexParams) is not
  (`PEEP_SW_PRE=0`: from OPPROLOGEND, as in round 2).
- **Saves** (MscSWSaveRestoreLoc): at the start of a region block none of whose predecessors is in the region;
  else, for each predecessor outside it, at its end when it has one successor, on the edge otherwise.
  **Restores**: at the end of a region block none of whose successors is in it (and of the exit block); else
  for each successor outside it, at its start when it has one predecessor, on the edge otherwise.
  MscSWRestoreAtEndOfBlock refuses the end of a block that ends in a conditional branch unless the compare
  feeding it reads a callee-saved register [M, fitted on 00b29820 against 0074b760 / 007ff290;
  `PEEP_SW_ENDJCC=0`].
- **Expansion**, repeated until nothing changes: several saves, or one save on an edge that is not a
  fall-through, add their nearest common dominator outside the region (MscExpandSaveLoc). Several restores:
  when they all lead into one block T and some other predecessor of T does not restore, they merge into one
  airlock before T that the others jump to [`PEEP_SW_MERGE=0`]; otherwise the blocks they would go in, and the
  other successors of the blocks they leave (not the common post-dominator), join the region; if none does,
  the nearest common post-dominator joins (MscExpandRestoreLoc). A register with saves and no restores, or whose
  saves miss the exit, is saved in the prologue.
- **MscSWEqualize**: two wrapped registers whose ranges overlap without nesting share a save (restore) point:
  when A's save is outside B's region and A's restore inside it, B takes A's save, and the other way round for
  restores (`PEEP_SW_EQUALIZE=0`). This is why a register used only late is still pushed at the entry when an
  entry-saved register is restored at the same exit: alone it took the placements from 23 to 30 functions.
- Scores: placements 31 of 40 functions / 135 of 159 places fitted, 29 of 40 / 124 of 152 unseen (round 2: 21 /
  118 of 169 and 19 / 102 of 161); update 6 / 10 functions exact, insertions 974 of 1,205 / 565 of 750.
- **Left (fitted)**: 005b4340, 005bc0f0, 00c70e20 put every save in the prologue and every restore after
  OPEPILOGSTART (MdmInsertEntryExit's own epilogue, not MscShrinkWrap's restore at the end of the exit block),
  so MscShrinkWrap placed nothing in them; the reason (an early return or MscSWGatherLiveness giving up) was not
  found: no `mov` into esp, no OPEXITGOTO. 00981220 never saves ebx although it holds a constant (`k0`) in it.
  A few restore positions inside a block (005ed750, 00b783b0, 00b78880) and the airlock chains before the exit
  (`jmp _epop _epop jmp _epop ...`, one airlock block per register set) are not modelled.
- **Frames without `_v_` names** (00587270, 00da1fc0: `sub esp` with no `_v_` local): the unnamed `sN` symbols
  are the only candidates, and frameless functions have them too (007ff290 stores `s13:2001`, `s193:2001`); the
  dumps carry no storage class or frame offset for them up to EncEmitFunc, so StkStackAlloc's slot list cannot
  be read off the IL. The dump would need the symbol's class / frame offset (a c2trace change).

**Shrink-wrap and frames, read in round 3** [C, 14.00]: MdmCanShrinkWrap (10c54fe0) refuses under SEH, EH
(`+0xac & 0x100000`), alloca / forced cookie (`0x100`, `0x200`), `+0xb0 & 0x30000 / 0x1000000`, and /GS with
`+0xac & 0x40000` (meaning not found; 005b4340 and 0098b940 both have a cookie and GS copies, only 0098b940 is
wrapped). MscSWGatherLiveness gives up on the whole function at a `mov` / `movss` / `movsd` / `movaps` / `movapd`
/ `movdqa` / `movq` into esp whose source is not the frame register (none in the 80 functions). Per register,
MscShrinkWrap saves at the entry when it has a save list but no restore list, or when no save location reaches
the exit (MscSaveLocationsDontReachExit). 00c70e20 has an 8-aligned EBP frame (`and esp, -8`), which may be why
it is not wrapped, but StkSetStackAlignment (10bed0a0) sets FUNC+0x48 to 4 by default, so MdmCanShrinkWrap's
`0 < FUNC[0x12]` test cannot be the alignment field as read. 005b4340, 005bc0f0 and 00c70e20 stay unexplained (round 5: 005b4340 is no refusal, see the flow clean-up rule above), and
the frames without `_v_` names (StkStackAlloc's slots for temporaries, slots.md) were not reached.
---

## 12. /O1 against /O2 at a glance

| item | /O2 | /O1 |
|---|---|---|
| ±1 | `add r, 1`, `sub r, 1`, `add [m], 1` | `inc`, `dec` |
| constant 1; small constant | `mov eax, 1`; `mov eax, 5` | `xor eax, eax; inc eax`; `push 5; pop eax` |
| store 0 / −1 | `mov [m], 0` / `mov [m], -1` | `and [m], 0` / `or [m], -1` |
| `x << 2`, `x << 3` in a register | `add r, r` chains | `shl` |
| ×3, ×5, ×9, ×7, ×15 ... | lea / shift sequences (budget 9) | `imul` |
| / constant | magic number | `idiv` / `div` |
| memory argument | `mov r, [m]; push r` | `push [m]` |
| virtual call | `mov edx, [eax]; call edx` | `call [eax]` |
| cleanup 4 / 8 bytes | `add esp, 4/8` (`pop ecx` only before `ret`) | `pop ecx` / `pop ecx; pop ecx` |
| 8 bytes of locals | `sub esp, 8` | `push ecx; push ecx` |
| frame release with ebp | `mov esp, ebp; pop ebp` | `leave` |
| struct copy | ≤ 6 moves: mov pairs; else `rep movsd` | `movsd` × ≤ 4, else `rep movsd` |
| switch table from | 4 compares | 8 compares, and only if smaller |
| narrow load repeated in a block | `movzx r32` (Sizeext) | `mov r8` |
| 16-bit `test` | no | yes |
| tail call with rewritten arguments | yes | no |
| `x ? c : 0` | branchless | branch |

## 13. Open questions

- **MdmSuperHack** 10c58c40 (after Schedule, before encoding): **settled. It removes the store/reload pair of
  a stack temporary that is written once and read once**, in practice the spill temporaries that `RegSpill`
  10bdad70 creates after Color (regalloc.md §6.3 step 4). It only looks at symbols of kind 3 with no single
  defining tuple (`sym+0x14 == 0`), non-float, not volatile. **[C code + trace]**
  - Pass 1 (10c58c40..): one walk over the function; three bit sets (stored, read, candidate) are reset at
    every label and branch. A candidate is a temp whose first reference is a read by an instruction with a
    register destination; the walk records (temp, that register, the reading instruction).
  - Pass 2: for an instruction whose destination is a candidate temp: if the recorded reader is a plain
    `mov reg, [tmp]`, and `reg` is neither used nor defined and the temp not killed between the two, the
    store's destination is replaced by `reg` (`TupReplaceDst`) and the `mov` is deleted. Otherwise, if the
    store is `mov [tmp], reg1` with nothing touching `reg1` in between, the reader's operand becomes `reg1`
    and the store is deleted.
  - Pass 3: `mov [tmp], rA` directly followed by `mov rB, [tmp]` becomes nothing (rA == rB) or `mov rB, rA`.
  - Trace: 0 changes in `src/c2/bitvect.c` and in every earlier probe (no spill temps); 7 `TupReplaceDst`
    calls in `work/scratch/big/b250.c` `_big`, each `mov t35797 <- ecx; ...; mov edx <- t35797` → `mov edx <-
    ecx` (`il --diff @MdmSuperHack@4,@dop2_EncodeAndRelated@4`: 12079 → 12072 lines).
  - For matching: it only matters in functions large enough to exhaust the scratch registers; there a
    register-to-register `mov` between two scratch registers can be the remains of a spill.
- **Rotate recognition: settled. `OptRotatePeep` 10bb7730** (optimize.obj), called twice (once for each
  direction, intrinsic ids 0x9f `_rotl` and 0xa0 `_rotr`) from the `OPOR` case of `OptPeeps` 10bb29f0, i.e.
  in `OptFuncExpr`, before GlobalOptimize. The IL already holds `OPINTRINSIC intrin=159` at `@GlobalOptimize@4`
  (0 at the first `@OptFuncExpr@8`). `GoptFoldRotate` 10b4c770 is only the constant folder for a rotate with
  constant operands. **[C code + trace]** Conditions read in the code: an `|` node of at most 4 bytes, native
  code; its operands are a left shift and a right shift of equal trees; the counts are two constants that add
  up to the operand width, or `n` and `width − n`; the value is unsigned (or is widened from a narrower
  unsigned type of that width, which selects the 8- and 16-bit forms). Probes (`work/scratch/openq/rot2.c`)
  **[C]**: `(a<<5)|(a>>27)` → `rol eax,5`; `(a>>5)|(a<<27)` → `ror eax,5`; variable count → `rol eax,cl`;
  through two named temporaries, on `*p`, and on `(unsigned)a` for an `int a` → `rol`; on `a + b` → `add; rol
  eax,7`. **Not** recognised: `+` or `^` instead of `|`; `int` with a signed `>>` (`sar; shl; or`); counts
  that do not add up (5 and 26); `unsigned short` written `(unsigned short)((a << 3) | (a >> 13))` (the
  shifts are done at int width: `shr eax,13` and three `add ecx,ecx`).
- **Signed `% 2^k`: settled.** The intrinsic tuple (0x298, id 0x6e2; printed `OPHARDINTRIN .. <- 1762 x 8`)
  survives register allocation as one instruction and is expanded by **`CgiFinalLowerHardIntrin` 10c16b00**
  (cgintrin.obj, `case 0x6e2`), called from `LoFinalLower` 10c28970 in `dop2_CodegenFinish`. It builds the
  mask constant `(2^k − 1) | 0x80000000`, the `and`, a new label and the `jns`, then `dec; or −2^k; inc`.
  **[C code + trace: `il --count 'cc=ns|dec'` is 0 at `@dop2_CodegenFinish@4` and 2 at the next pass;
  `-H @CgiFinalLowerHardIntrin@4` fires once inside `LoFinalLower` for `rem8`]** Consequences: the value
  occupies one register across the whole sequence (it is one instruction for Color and for the scratch
  rotation), and the branch does not exist for any flow optimisation before `dop2_FinalFlowOpts`.
- **LateGlobalOptimize**: rules in 11.2 are from traces of bitvect.c and two predicates; the CleanSsa* set logic
  (which loads count as redundant across blocks, when a constant goes back into an instruction) is not read.
- **MscClean**: the group bookkeeping (when a register's knowledge is dropped on a partial write, the branch
  inversion at 10b9f79e) is read only in outline.
- **AddrModes**: BuildAddr's three-term re-association (10c0a6b7..10c0a8e0, scale 1 only, uses
  AdrKilledBetween) is not decoded; whether AdrFoldLea fires in ordinary code was not seen. The "sum ≥ 2" rule
  for constants in registers (7.4) is fitted to probes, not read in Color.
- **Load folding at /O1**: `a + *p` after a call keeps `add eax, _a$` (ad_2.c f19); the allocation side of 7.1
  was not examined at /O1.
- **Switch**: the `_NoDefault` collapse path (SwNoDefPossibleCollapseCount 10bed2e0, SwUseIgnore 10bed980),
  `__int64` switches (SzoInt64Switch) and PGO's pivot adjustment are not decoded. `_Switch_Parameters` row
  entries [1] and [3] have no reader in the functions examined.
- **Block copies**: where memcpy(constant) becomes OPMBASSIGN and where the 4096 cut is made (c1xx or the
  reader); blkmovbody's "large type coverage" branch (10c121ee) never fired at the default arch.
- **Tail calls**: `a ? e1(a) : e1(b)` merges into one call and gets no tail call at /O2 (q_tail.c k36), reason
  not traced. FUNC+0xac bits 0x40/0x100/0x400 tested in PpCallRetToJmp are unidentified.
- **Question costs**: the rejection of SDSU-temp arms at /O2 in the cost check has no probe.
- **F7, F8, F17, F18** and the esp-relative path of LoFinalStackOpt (LoFixStackIndir 10c2b720) are read from
  code only.
- **64-bit integers** are outside this page except where a probe happened to show them (idi.c i16-i24:
  `add/adc`, `shld`, `__allmul`, compare as high-then-low with `jg/jl/jae`).
- **C++ game flags** (`/TP /MT /GS /EHsc /Gy`): the original probes are C at plain /O2 or /O1 (call.cpp
  excepted); §14 re-tests the /O2 rules under these flags. Functions with EH state lose tail calls (8.4). They
  do **not** lose scheduling under `/EHsc`: il_pipeline.md 5h skips Schedule for EH functions "unless -EHs", and
  the probes with an EH frame show scheduled code (v_cp2.cpp K::eh24: `mov edx, [eax+20]; push 2;
  mov [esi+24], edx`; v_sw.cpp ehsw: `cmp eax, 4; mov __$EHRec$[esp+32], 0; ja`) **[C]**. An earlier version of
  this bullet said they lose both.
- `/GL` (LTCG) and PGO were not probed.

## 14. Verification (second pass, C++ game flags)

Method: fresh probes in `work/scratch/isel/verify/` (`v_cp*.cpp`, `v_set.cpp`, `v_fill.cpp`, `v_sw.cpp`,
`v_sw2.cpp`, `v_int.cpp`, `v_int2.cpp`, `v_t.cpp`, `v_f15.cpp`; about 550 functions, compiler-generated
ones included), compiled as C++ with
`/O2 /TP /MT /GS /EHsc /Gy` by `verify/run.sh`, in free functions, member functions (`this` in ecx), functions
with an EH frame and a `/GS` cookie, and next to loops and calls. Listings are in `verify/out/*.fmt`. Only /O2
was re-tested.

**Tally. [C]** 92 rules re-tested (§2: 5, §3: 9, §4: 7, §5: 5, §6: 6, §7: 7, §8: 10, §9: 13, §10: 11, §11: 19).
84 held as written. 8 were corrected or given a condition:

| # | where | was | now | probe |
|---|---|---|---|---|
| 1 | 10.1 / 10.3 | every struct copy is one block move, unrolled iff `moves(n) <= 6` | true only for trivially copyable types; a class with a vtable or a non-trivial member is copied member by member (scalars as pairs without limit, array members as an element loop in `operator=`, unrolled up to 10 elements) (10.1a) | v_cp2.cpp, v_cp3.cpp |
| 2 | 10.8 | "`rep stosd` never appears at /O2" | never from memset; fill loops give `rep stosd` / `rep stosd` + `rep stosw` | v_fill.cpp; Fallout 3 0x0050c33d, 0x0084d91c |
| 3 | 10.3 | pairs "strictly paired", always through edx | holds for pointer-to-pointer copies; the temporary rotates when a pointer is in a callee-saved register; the last load runs ahead for struct returns and by-value arguments | v_cp.cpp K::get24, arg24; v_cp2.cpp K::eh24 |
| 4 | 8.4 | no tail call with a `double`/`__int64` parameter | only when the callee takes stack arguments; a callee without them is still `jmp`. Added: no tail call under a `/GS` cookie; thiscall forwarders | v_int2.cpp td, tll, tf, K::gsbuf; v_t.cpp |
| 5 | F15 | inc/dec survives at /O2 when the flags are consumed | not reproduced: add/sub in all six flag-consuming shapes | v_f15.cpp |
| 6 | D5 | remainder: sign fix is `add edx, eax` **[I]** | only when the multiply back is `imul`; with an lea/shift sequence it is `add eax, edx` **[C]** | v_int2.cpp r25, r7 |
| 7 | 9.5 | range node lower bound `cmp x, lo−1; jle` or `cmp x, lo; jl` (unclear condition) | `cmp x, lo; jl`; `test x, x; jle` only for lo = 1 | v_sw2.cpp rng, rng0, rng1 |
| 8 | §13 | EH functions lose scheduling | not under `/EHsc`; they are scheduled | v_cp2.cpp K::eh24, v_sw.cpp ehsw |

Additions found on the way: the redundant `and eax, 255` for byte 2 of a signed `*p` (4.3); `xor cl, cl` for
byte-only constant stores and the two-member case through `this` (7.4); `char s[N] = ""` sizes (10.8); inline
`strcat` as the source of `rep movsd` + `rep movsb` (10.9); switch tables before the EH funclets (9.7).
Upgraded from [I] to [C]: the outcomes of the "sum ≥ 2" rule of 7.4 (mechanism still [I]; outcomes [M] on all four
builds, RX_constreg.cpp); D5's sign fix.

**Cross-check against Fallout 3** (`Fallout3_1703.exe`, read-only; `verify/f3scan.py`, `f3find.py`,
`f3imul.py`). Five sites, each predicted by the rules **[C]**:

| VA | construct | rule | result |
|---|---|---|---|
| 0x0083b376 | member-wise copy: dword pairs rotating eax/ecx/edx (pointers in ebx/ebp), a 28-byte member as `lea esi; lea edi; mov ecx, 7; rep movsd` | 10.1a, 10.3 | as predicted |
| 0x00405597 | `movzx ecx, BYTE PTR [eax+4]; add ecx, -24; cmp ecx, 57; ja; movzx ecx, BYTE PTR idx[ecx]; jmp tbl[ecx*4]`; DD table of 7 entries at 0x00405684, DB table right after at 0x004056a0 | 9.3 (n = 58, T = 6: 174 > 36), 9.6 (`add`, never `sub`; byte operand extended first), 9.7 | as predicted |
| 0x004076b5 | switch on five FOURCC values: `cmp ebx, 'EFID'; jg; je`, then `cmp; je; cmp; jne` chains on each side | 9.2 (R ≥ 255 → split), 9.4 (no cluster of 4: pivot = sorted node N/2 = 2), 9.5 (`cmp` form, ascending) | as predicted |
| 0x0058556a | `add ecx, -50; mov eax, 66666667h; imul ecx; sar edx, 2; mov eax, edx; shr eax, 31; add eax, edx` | D3 (dividend copied to ecx), F9 (`add r, -50`) | as predicted |
| 0x00426cbf | `mov eax, [esi+34h]; sub eax, 0; je; sub eax, 1; je; sub eax, 1; je` | 9.2 step 1 (3 cases: chain), 9.5 (`sub` form, `sub eax, 0` for case 0) | as predicted |

Whole-`.text` counts **[C]**: adjacent `mov ecx, N; rep movsd`: 130, none with N < 7; direct tables behind
`cmp r, imm8`: 342, smallest bound 3 (four cases), none smaller; two-level tables: 299 behind an imm8 bound,
smallest bound 6; table prologues `add eax, -lo; cmp; ja`: 208, with `sub eax, lo`: 0; `imul r, r, imm8` in the
game's own code (below 0x00bf0000): 44, 52, 76, 84, 100, 104, 108, 112 (33-47 each), all constants M5 says are
`imul`, and none of 6, 10, 12, 20, 24, 40, 48, 56, 60, 72, 80, 96. The statically linked CRT (from about
0x00bff000) is built with other options: it has `imul r, r, 56`, `imul r, r, 12` and `push DWORD PTR [esp+n]`,
so do not apply the /O2 rules there.

**Not re-verified** (rules kept as written): every /O1 rule and column (M6, D1's /O1 half, 5.4's /O1 costs,
7.2-7.4 /O1, 8.x /O1, 9.2 step 4, the /O1 pivot, 10.4, F3, F4, F6, F16, F23, F25, F26, §12's right column);
the cost numbers of M2-M4 and 5.4 as such (only their outcomes were re-tested: 37 multipliers, 22 question
shapes); A0 and A7's volatile exception; D2 beyond 3, 7, 10, 25, 641 and −3; the internals of 4.7; 7.2's list of
operators that do not merge; 9.1's `__assume(0)` case bodies and 9.2 step 2; the absorb step of 9.4's clustering;
10.9 `/arch:SSE2`; F5, F7, F8, F17, F18; F27 with `/arch:SSE`; 11.2 except the zero-register compare; 11.3
items 1-3; everything marked [R].

## 15. Lower's opcode from the IL, measured at scale (`tools/iselsim.py`, 15.00, 2026-12-13)

Sections 2-10 say what code a source construct gets, from probes. This section predicts, for real game functions,
the x86 opcode Lower (phase 4, 10c3e5e0) gives each IL instruction, from the IL at `dop2_Codegen`'s entry alone,
and checks it against the IL at `dop2_PostLowerPreRegAllocGlobalOpts`'s entry.

**Data.** `work/c2model/layall40/*.txt` (40 functions; the rules were fitted here) and `work/c2model/layallh40/*.txt`
(40 other functions, unseen: reported, not tuned on). An instruction counts when its tuple address is present at
both passes **with the same source line**: Lower frees tuples and hands their addresses to the tuples it creates
next, so an address alone also pairs unrelated instructions (510 fitted and 375 unseen pairs differ in line; in
the fitted set 415 of the 510 are conversions (nearly all float) whose address went to an `_fmov`, `fnstsw`, `mov` or `lea`
elsewhere, 62 are OPRET → OPSIDEEFFECT, 18 OPINTRINSIC → `call` or `_jcc`). That leaves 12,486 fitted and 7,232 unseen instructions.

**Score.**

| | fitted | unseen |
|---|---|---|
| opcodes right | **12,465 of 12,486** (99.8%) | **7,228 of 7,232** (99.9%) |
| IL ops with a choice (arg, assign, cmp, convert, add/sub/mul/div/neg, mulhi, rem, shr, mbarg) | 8,040 of 8,061 | 4,688 of 4,692 |
| same, most common opcode per IL op (baseline from the fitted set) | 6,134 of 8,061 | 3,695 of 4,692 |
| argument operand shape (of arguments whose opcode is right) | 1,863 of 1,863 | 1,100 of 1,100 |
| `--any-line` (address alone, reused tuples included) | 12,853 of 12,996 | 7,516 of 7,607 |

For comparison, a lookup table keyed on (IL op, operand kinds and types, address-of flag) got 12,671 of 12,996 and
7,307 of 7,607 on the `--any-line` pairing. The 122 unseen `__m128` instructions (`d010`, rules 2 and 7 below:
type absent from the fitted set) were written from the SSE semantics and the miss report that showed them, not
fitted; without them the unseen score is 7,106 of 7,232.

**The rules** (`predict()` in the tool; each prediction names its rule, `-v --rule NAME` lists its misses). Types:
the first digit is the class (1 signed, 2 unsigned, 5 float, 6 block, 9 flags, d SSE), the rest the size.

1. **Already machine code, or kept. [M]** Tuples that earlier phases already lowered (`lea`, `mov`, `add`, `sub`,
   `shl`, `jmp`, from AddrModes and Mul2Shift, §2-3) keep their opcode, and OPPAREN, OPSWITCH (expanded later
   by FgLowerSwitches), OPPUSHSTATE, OPASM, OPSIDEEFFECT stay. OPBRANCH → `_jcc`, OPGOTO → `jmp`, OPCALL →
   `call`. A surviving OPQUESTION tuple becomes the OPSIDEEFFECT that keeps its `al` result live (4 + 2).
2. **Copies by type. [M]** OPASSIGN: `__m128` → `movaps`; float or double → `_fmov` (x87.md); the address of a
   frame variable or `s` symbol → `lea`, but `mov` when the destination is memory (the `lea` goes to a new temp
   and the store keeps the tuple, 2 of 2); everything else, including the address of a global (`mov r, OFFSET`),
   → `mov`. 1934 + 711 + 40 + 2 fitted, 0 wrong.
3. **Arithmetic by type. [M, matches §3, §4, x87.md]** A float result: OPADD/SUB/MUL/DIV/NEG → `fadd`, `fsub`,
   `fmul`, `fdiv`, `fchs`. Integer: `add`, `sub`, `and`, `or`, `xor`, `neg`, `not`, `shl`, OPMUL → `_imul2`.
   The signedness of the **result** type picks OPSHR → `shr` (2xxx) / `sar`, OPMULHI → `mul` / `imul`, OPDIV
   and OPREM → `div` / `idiv` (`t:2004 <- t:1004 31` is `shr`).
4. **Conversions. [M]** By source and result type: 2001 → `movzx`, 1001 → `movsx`, 2002 → `_movzxw`, 1002 →
   `_movsxw` (§4.1); int → float `_fcvt`; float ↔ float `_fmov`; **float → int → `_fmov`** into ST0
   (`GF0f=t <- t'`; the value goes to ST0 for `call __ftol2_sse`, frontend.md, 26 + 16 of 26 + 16).
   **float → double of a temp is freed** (a no-op on the x87 stack): its address goes to the next tuple Lower
   allocates, which in 111 of 112 fitted and 28 of 28 unseen is predicted by: `fabs` when the value feeds
   intrinsic 17; `fnstsw` when it is the last such operand of an ordered compare; otherwise the `_fmov` copy
   of the next x87 result. This is the only tuple-reuse rule modelled. **[I for the mechanism: last-freed,
   first-reused; M for the outcome]**
5. **Float compares. [M; x87.md §2's table]** `==`/`!=` (the branch's `cc` is `e`/`ne`) → `fucom`, ordered → `fcom`
   (20 + 94 fitted, 8 + 30 unseen, 0 wrong).
6. **Integer compares. [M; §5.4]** `cmp`, except a compare with 0 that feeds a `?:` with `cc` `e`/`ne` and arms
   {0, K}, K ≠ 1 (constant or variable): that is the sbb form (`neg; sbb; and r, K`, §5.4: sbb `F = 0` costs 4
   against setcc's 6), and the compare's tuple becomes the `neg` (32-bit value) or, for a narrow value, the
   widening `movzx` / `_movzxw` that puts it in a register first (10 of 10, 2 of 2). Arms {1, 0} keep `cmp` +
   setcc (cost 2).
7. **Arguments (OPARG). [M; §8.1, 8.2]** By the type, then by the consumer and the argument's place in the
   OPCALL's source list (the first OPARG result listed is `this`):
   - `__m128` → `movaps`; float or double → `_fmov` (`sub esp, 4/8` then a store to `[esp]`; to ST0 for an
     intrinsic such as 93 `__CIsqrt`).
   - consumed by an OPINTRINSIC: `mov` into a temp, except intrinsic 172 (`memcpy` with a variable length), which
     becomes `call _memcpy` and pushes its arguments, and 222/223 (a by-value struct temporary built in place):
     those OPARGs and every OPMBARG are freed (rule 8).
   - the callee's convention, from the target: a named function's decorated name (the class letter after the
     first `@@`: Q/A/I/U/E/M... member with `E` = thiscall, `Y`/`S` + `A` cdecl, `G` stdcall, `I` fastcall;
     `??0`/`??1` constructors and destructors parse the same way; plain `_name` is cdecl). A call through a
     pointer is **virtual** when the target is a load `[B+off]` and B is not the first argument's own value
     (a vtable slot); a target held in a variable, or `[a+off]` with a the first argument (a function-pointer
     member, C style), is an ordinary cdecl pointer call.
   - first argument of a thiscall or virtual call → `mov ecx, x` (`mov ecx, [m]` for a memory source,
     `mov ecx, OFFSET g` for `&global`), or `lea ecx, v` for the address of a frame variable; fastcall's first
     two → ecx, edx. Fitted: thiscall 361 + 48 lea, virtual 244 of 248; unseen 187 + 30, 143 of 143.
   - every other argument → `push` (thiscall 424, cdecl 359, virtual 225, pointer 58 fitted; 0 wrong). Its
     shape: a constant `push imm`; `&global` `push OFFSET g`; `&` of a frame variable or symbol `lea t; push t`;
     a memory operand `mov t, [m]; push t` (the /O2 split of §7.3); a variable, symbol or temp `push x` (a
     variable without a register is loaded later, between Globregs and Color, §7.3). 1,863 of 1,863 and
     1,100 of 1,100 shapes.
8. **Freed. [M]** OPMBARG (a struct passed by value) and the OPARGs of intrinsics 222/223: Lower rewrites the
   sequence as `sub esp, N; mov t, esp` + an in-place copy construction, and their addresses go to the new
   `sub esp, 4` and `_fmov` tuples of the following float arguments. The tool predicts "(freed)", which counts
   as a miss (16 fitted).

**What is left.**
- Fitted (21 misses): the 16 freed struct-argument tuples (rule 8; predicting which new tuple takes each address
  needs a model of the order in which Lower allocates, last freed first reused); 4 virtual calls in one function
  (FUN_008535d0) that push `this`: a COM-style `__stdcall` interface, whose convention is not in the IL at this
  pass; 1 float → double convert of a temp that was kept (a compare with the constant 0.5).
- Unseen (4): 2 calls through a function pointer in an `s` symbol whose first argument goes to ecx (a pointer
  to member function: not decidable from the IL's operand alone); `__int64` from an int (`cdq`, §4.1 says so but
  the fitted set has no case, so it is not a rule here); a 64-bit `>>` by a constant (`shrd`).
- /O1 is not modelled (this data is /O2). Operands and the instructions Lower creates: §15.1.

### 15.1 The whole Lower output: operands, created instructions, reused addresses (`iselsim.py --lower`)

`--lower` rewrites each function's IL at `dop2_Codegen` into the instruction list Lower produces and compares it,
operands included, with the IL at `dop2_PostLowerPreRegAllocGlobalOpts`. The two lists are aligned in order
(difflib on keys: the tuple address for an instruction whose address is an input tuple's, else opcode + source
line). Temps Lower creates have numbers the IL cannot predict, so a predicted new temp (`nK`) matches any actual
temp not present in the input, consistently within a function (one-to-one renaming); every other operand,
register binding (`eax=`, `GF0=`, `esp=`), type, `cc:9000`/`fcc:9000` destination and trailer must be equal.
Rules fitted on layall40 only; layallh40 was run for the score, and none of its misses were looked at for these
rules (the `__m128` exception of §15 is the opcode part only).

| | fitted | unseen |
|---|---|---|
| instructions after Lower | 16,398 | 9,418 |
| kept tuples (input address, same line), opcode **and operands** right | **12,267 of 12,360** | **7,124 of 7,199** |
| new tuples (address not in the input) matched in place, opcode and operands right | **3,778 of 3,912** (3,927 predicted) | **2,033 of 2,186** (2,255 predicted) |
| dropped input tuples whose address Lower reuses: right instruction at the right address, same line | 109 of 126 | 32 of 33 |
| same, any line (every reused address) | **591 of 628** | **359 of 383** |
| functions whose whole Lower output is exact | **11 of 40** | **15 of 40** |
| (36e963d: kept / new / reused any line / exact) | 12,265 / 3,767 / 511 / 10 | 7,123 / 2,032 / 305 / 15 |
| (first version, 75d699e: kept / new / exact) | 12,234 of 12,346 / 3,591 / 9 | 7,111 of 7,191 / 2,022 / 15 |

Kept and reused rows split the 12,486/7,232 of §15 by whether the model drops the input tuple (`(freed)`, rule 8,
a deleted convert, a folded copy), so the two denominators move a little as rules change. Block labels and
symbols Lower creates (the inline string compare's blocks, an `__int64` variable's two halves) are matched like
new temps: a predicted `LnK` / `SnK` matches any label / `s` symbol absent from the input, one-to-one.

**Rules** (handlers keyed by IL op in the tool; [M] measured on layall40):
1. **Integer operands. [M; §2, §7.1]** Memory operands stay folded (`[base+index*scale+disp]:T` with the base and
   index temps appended to the sources); a memory-to-memory compare or arithmetic loads one side into a new temp.
   `&` of a frame variable becomes `lea`. Two-address arithmetic: when the first source is not a temp, or is a
   temp still used later, `mov n, s1` precedes the op, which then computes in place; the commutative ops put the
   temp computed last first (it is the one overwritten). Integer arithmetic gains `cc:9000`. A single-use
   `mov t <- X; mov D <- t` collapses to `mov D <- X` unless both are memory.
2. **Compares and branches. [M; §5]** `cmp` writes `cc=t`; `_jcc` reads the flag named for its condition
   (e/ne `cc_zf`, a/be `cc_zc`, ae/b `cc_cf`, g/le `cc_soz`, l/ge `cc_so`, p/np `cc_pf`, s/ns `cc_sf`); unsigned
   and float compares map g→a, l→b, ge→ae, le→be.
3. **setcc and sbb. [M; §5.4]** OPQUESTION with arms {1,0}/{0,1}: a byte result is `set<cc> t:1001 <- flag`;
   a wider result gets `mov n, 0` before the compare and `set<cc> n2 <- flag n`. A returned setcc is copied to
   al and the OPQUESTION's tuple becomes the `OPSIDEEFFECT <- al`. Arms {-1,0}-style: `[movzx;] neg; LDCARRY;
   and` (§15 rule 6).
4. **Calls. [M; §8]** push `esp <- src esp`; `ecx=`/`edx=` register arguments; call destinations `eax=t` /
   `GF0=t` (al/ax for narrow results), the alias set, `esp` when the callee pops, `regset:0 cc:9000`; cdecl
   cleanup `add esp, N` after the call. A call whose result only feeds a dropped argument writes plain `eax`.
   Thiscall prologue `OPSIDEEFFECT ecx=n` + `mov _self <- ecx=n`. OPRET → `mov eax|al|ax=n <- v` +
   `OPSIDEEFFECT <- reg=n` (float: `_fmov GF0=n`).
5. **Struct by value. [M]** The size argument of intrinsic 223 becomes `sub esp, N`, intrinsic 222's result
   `mov t, esp`; the OPMBARG/OPARG tuples themselves produce nothing.
6. **Division by a constant. [M; §3.2]** OPMULHI: `mov eax=n, K; mul|imul edx=n2 eax cc <- x eax=n;
   mov dst <- edx=n2`. OPDIV of a temp keeps its operands with `cc:9000`.
7. **Small switches. [M; §9.2]** At most three single-value cases: `mov n, v` (via a load for memory), then per
   case `sub n, delta; cmp n, 0; je L`, then `jmp default`. Larger switches keep OPSWITCH (the range check
   `cmp v, max; ja default` and the byte-table `movzx` are already in the input IL).
8. **x87. [M; §6]** Float constants become `__real@<IEEE hex>`; fcom may take its constant from memory (see
   below; fucom always loads it); fcom → `fnstsw ax` → `sahf`. Deleted converts (see below for which) give the consumer one fresh temp per deleted value. A temp used
   again later, or defined in another block, is copied (`_fmov n <- t`), and cross-block definitions are
   computed into a fresh temp and copied twice; OPPAREN copies then parens. Float arguments `sub esp, 4|8`,
   `_fmov n2 <- src`, `_fmov [esp=n+0] fcc <- n2`; float call results `_fmov n1 <- GF0=t` before the cleanup and
   `_fmov n2 <- n1` after. Narrowing a double variable loads it at full width first. `__ftol2_sse`: a variable
   goes through `_fmov GF0=n`, then `OPSIDEEFFECT GF1`, `_fmov GF0f`, the call. Helpers 93/97 → `call` with
   `GF0` arguments; intrinsic 17 → `fabs` + a copy out of `GF0`. Which converts disappear [M] (measured on all
   of them): a narrowing double → float of a temp is deleted only when its one use is a store and its source is
   an OPPAREN (247 of 249; a narrowing of an arithmetic or intrinsic result stays); a widening float → double of
   a temp is deleted unless the float temp has another use or is itself a narrowing (the rounding is kept). An
   integer temp converted to float is copied first (`fild` reads memory), and `fild [sym+k]` takes the symbol
   through a temp. **[C]** fcom takes its constant from memory when the other operand is in a register; when both
   would be memory (a variable against a constant) the constant is loaded: LoLegalTupleDstSrcs (10c423a0; fcom
   0x5c and fucom 0xd1 share the case at 10c424ad) asks for "src2 into a register" (flag 8) exactly when neither
   source is a REG leaf (kind 1), unless the target has fcomi (`_Module+0x450 >= 2`, then both must be
   registers). fucom always loading its constant is [M] (the same legality case allows memory, so the load comes
   from the opcode mapping before it). **[C]** A narrowing `_fcvt` (0x247, case 10c42dc0) forces a float source
   that is not a REG into a register, and a float destination that is not a REG through a temp: the "narrowing a
   double variable loads it at full width first" rule. fadd/fsub/fmul/fdiv/fchs (0x45-0x49, 0x77, case
   10c4244a) need a REG destination and a REG first source, the second may be memory; `_fmov` (0x246, case
   10c42d92) first tries LoAttemptToChangeOpcodeFromFMOVToMOV and loads the source only for memory to memory.
9. **Inline string compare (intrinsic 845). [M]** Pointer copies of both arguments (a loaded pointer is
   loaded, then copied; the second argument's OPARG tuple holds the first copy), then two unrolled steps of
   `mov a <- pA; mov c <- [a+k]:1002; mov b <- pB; cmp c, [b+k]; jne Lneq`, `cmp c, 0` (`je Lzero` after the
   first, `add pA, 4; add pB, 4` and `jne Lloop` after the second), `mov r, 0; jmp Ldone`, then
   `LDCARRY; sbb r2, -1; mov r, r2` and the result `mov dst <- r`. 4 of 4 fitted (none unseen).
10. **Interlocked intrinsics 283/284/285. [M]** `mov n, 1|-1` (not for 285, whose addend is an argument), then
   `OPHARDINTRIN res pas [cc] <- 283|284|285 ptr n pas`; an unused result gets a new temp and an
   `OPSIDEEFFECT`.
11. **Struct assignment (OPMBASSIGN). [M]** `mov ecx, size/4`; source then destination address into esi / edi
   (`lea` of a frame variable with `s0=&`, `mov` of an `s` symbol with `s0=&`, `mov` of a pointer temp);
   `rep.movs`. Its alias sets are new numbers the model does not predict, so `rep.movs` itself misses (4).
12. **Unsigned integer divide / remainder. [M; §3.2]** `mov eax=n1 <- a; LDZERO edx=n2 cc; mov n3 <- K;
   div q|r, (edx|eax) cc <- n3 edx=n2 eax=n1`; the result is tied to eax (quotient) or edx (remainder). 2 fitted;
   the signed `cdq`/`idiv` form has no fitted case (the 25 "OPDIV" misses of the first version were float
   divides, now handled by the convert rules above) and is not written.
13. **`__int64` call results. [M]** The call writes `eax=lo` and, after the alias set, `edx=hi`; assigning it
   to a variable makes two new 32-bit symbols (`mov Slo <- eax; mov Shi <- edx`), later 32-bit reads of the
   variable read `Slo`, and `(int)(v >> 32)` copies `Shi` and computes a dead `sar 31` for an `OPSIDEEFFECT`.
   3 cases fitted. A temp copy feeding one argument is pushed directly.
14. **Address reuse. [C: TupAlloc 10bf0a00, TupFree 10bf0a60, Lower 10c3e5e0, il_tuple.md 1-2]** There is one
   free list per tuple **byte size**, global (not per pass, block or statement) and LIFO; TupFree frees an
   instruction's operand leaves first and pushes the instruction last. Lower walks the stream forwards
   (`next` at +0) and a handler builds the new tuples before it frees the old one. The sizes that matter: INSTR
   and MBINSTR 48 (`mov`, `_fmov`, arithmetic, OPARG, OPCONVERT...), QUESTION, RETURN and OPSIDEEFFECT 52, BRANCH
   60 (`_jcc`, `jmp`, OPBRANCH, OPGOTO), CALL, INTRINSIC and SWITCH 64. So a new `_jcc` never takes a freed
   convert's address, an `OPSIDEEFFECT` takes the last freed OPRET or OPQUESTION, and a `call` the last freed
   OPCALL or OPINTRINSIC. TupAlloc falls back to the list 4 bytes bigger when its own is empty, but the lists
   are not empty at Lower's entry (earlier passes freed tuples we cannot see), so the model leaves that out
   (turning it on for every size costs 45 fitted / 32 unseen addresses). The thiscall prologue
   (`OPSIDEEFFECT ecx`, `mov _self <- ecx`) is made after Lower, by MscProcessParams (dop2_Codegen 10c06fa0
   calls Lower, MscVolatileCleanup, MscProcessParams), so it takes the last tuples Lower freed, often the final
   OPRET's. `ISEL_REUSE=size|lifo|fifo|off`, `ISEL_FREE=after|before`:

   | reuse model | reused addresses right (any line), fitted / unseen | exact functions |
   |---|---|---|
   | off (every new instruction gets a new address) | 8 of 628 / 2 of 383 | 7 / 13 |
   | one LIFO, old tuple freed before the new ones (36e963d's model, [M]) | 511 of 628 / 305 of 383 | 10 / 15 |
   | one LIFO, freed after | 517 of 628 / 306 of 383 | 11 / 15 |
   | per size, freed before | 514 of 628 / 306 of 383 | 11 / 15 |
   | **per size, freed after, prologue last (default, [C])** | **591 of 628 / 359 of 383** | **11 / 15** |

15. **Two-level jump tables. [C: SwMdTwoLevelJumpTable 10c63c70]** The range check (`cmp v, max; ja default`)
   is in the input already. Lower puts a byte index table in front of the label table when D, the number of
   distinct case labels, is below 256 and `7 + N + 4 * (D + 1) < 4 * N` for N = highest - lowest case + 1 (one
   more byte when the flag at 0x10d0d71c is set; taken as clear). Then `movzx n:1004 <- [Sk + v + 0]:2001` and
   the OPSWITCH switches on n. 6 of 6 fitted.

The [C] tags in this subsection are from the 14.00 c2.dll (addresses above, `tools/disasm.py c2.dll`); the data
is 15.00, which the scores check, not a 15.00 code read.

**What is left (fitted: 134 new and 93 kept misses).** Nearly all of it is the x87 copy chains around
OPCONVERT and OPPAREN: how many `_fmov` copies a float value gets. The code says where they do **not** come from:
- `LowerFloat` (10c4bda0, the `_Fpstack` code with force_src1_to_st0 and spill_fp_stack) is not on the default
  path. LoLowerTuple (10c3ebb0) calls it only when the `-QImapX87` bit (`_Module+0x44c & 0x8000000`) is clear;
  by default float tuples go through LoMapToMachine and LoLegalizeTuple like integer ones. [C]
- In LoLegalTupleDstSrcs a binary x87 op needs only a REG destination and a REG first source, not dst = src1,
  so the legality table makes no copy for a live first operand of a REG temp. LoLinkRegs only ties registers. [C]
- **Temp kinds. [C, 14.00]** SymMakeTmpReg and SymMakeTmpVar are one function (10bef6c0, SYM kind 3 either
  way); a tmp **reg** and a tmp **var** differ only in the leaf tuple's kind byte (+8): 1 OPREG from
  TupMakeTmpReg (10bf4db0), 2 OPLOCAL from TupMakeTmpVar (10bf4de0). The kind is fixed by whichever
  constructor made the temp; no later pass flips it (OptRenameTmpRegs / OptRenameLeafTmpRegs, 10bb6d50 /
  10bb6df0, rename within a kind). TupMakeTmpVar's 41 callers are the reader (RdrGetTuples' top-of-stack
  destination, RdrReturn, RdrFunction, RdrArgument, RdrQuestionOp, RdrCmpToSub), SduRemoveNoEffect(Def),
  SduHoistArgs, FgReturnValueMerge, MscProcessIntrinsic, LurBlockCandidateValid, the intrinsic and block-move
  expanders, and in Lower LoLoadRegArg, LoSetFCVTOpcode (6 calls), LoXmmdConvert, LoAvoidExtraSdsuOp and
  LowerFloat; everything else makes kind 1.
- **Measured. [M]** The dump prints both kinds as `tN`; `c2trace.py il --leafkind` (tools/c2il.py) adds a
  `K <tuple> <dst kinds> | <src kinds>` line after each I line (a second compile with `C2TRACE_ILRAW=3`, matched
  by position; no hook DLL change; default output unchanged). work/c2model/layall40k and layallh40k are the
  same 40 + 40 functions re-traced under 15.00 with K lines (tuple addresses differ from layall40/layallh40, so
  they are scored on their own). In layall40k 84 float temps are kind 2 and 3,638 kind 1; **all 18 float temps
  live across blocks are kind 2** (so rule 8's block test was approximating "is a tmp var"), plus 66 block-local
  ones, 64 of them OPCONVERT results. With kinds, iselsim takes the kind-2 float temps as rule 8's set, except a
  converted value used only in its own block, and forces a widened load into a kind-2 temp through a temp (the
  `_fcvt` dst legality above) in place of the "used twice by an arithmetic op" test. The plain kind-2 set
  (`ISEL_FGLOB=kind`) over-copies the 64 local converts: their later uses read the stored value without a copy.

  | layall40k (fitted) / layallh40k (unseen) | kept | new | reused, any line | exact |
  |---|---|---|---|---|
  | block rule (`ISEL_FGLOB=block`) | 12,267 / 7,124 | 3,778 / 2,033 | 591 / 359 | 11 / 15 |
  | every kind-2 temp (`ISEL_FGLOB=kind`) | 12,147 / not run | 3,752 / not run | 584 / not run | 9 / not run |
  | **kind 2, minus local converts (default with K lines)** | **12,267 / 7,125** | **3,780 / 2,036** | **590 / 359** | **11 / 15** |

  So the kind confirms the cross-block rule but does **not** explain the remaining copy chains: of the 242
  fitted misses left (new and kept), 186 have only kind-1 temps on their IL tuple. The extra `_fmov` copies
  around OPCONVERT and OPPAREN of tmp regs come from somewhere else (a candidate: LoSetFCVTOpcode, which makes
  6 kind-2 temps of its own during Lower, and OPPAREN's rounding stores). **[I]**

The other leftovers: float arguments after a by-value struct's copy constructor (their addresses), the 4
`rep.movs` alias sets, 1 convert of `&v` whose source temp is not in the IL, the signed `cdq`/`idiv` (no fitted
case) and the COM `__stdcall` calls (§15). Cross-block float copies (rule 8) help fitted and cost unseen 7 kept /
3 new (`ISEL_FGLOB=0`); kept on, as fitted. (The unseen numbers in this section were read as totals only; no
layallh40k miss was looked at.)
