# lift2il64: unsupported instructions (inventory, 2026-12-07)

An exhaustive inventory of what `tools/lift2il64.py` does not lift, measured on a retail x64 game built with cl 17.00.
The game's function index has 262,273 functions, and capstone decodes 327 distinct mnemonics in them (prefixed forms
like `lock xadd` and `rep stosq` count as their own mnemonic). Each mnemonic was probed by lifting real functions
that contain it, smallest first, up to 400 per mnemonic (all of them when fewer), without compiling the result.

Each mnemonic lands in one of three classes:

- **Lifted (218):** at least one function containing it lifted end to end, with the instruction on a decoded path.
  This does not cover every operand form: see "Refusals by operand form" below.
- **Refused (23):** the lifter reached the instruction and refused it by name.
- **Never on a lifted path (86):** every function containing it either lifted without decoding it (the bytes sit in
  the function's range but no path reaches them: data, padding, or bytes after a jump table) or refused something
  else first.

"count" is the number of times the mnemonic appears in the index (decoded linearly, so it includes data decoded as
code), and "functions" is the number of functions that contain it.

## Refused by name (23)

Not cl output for C++: `in`, `out`, `int`, `cli`, `hlt`, `retf` (these reach the lifter only where the index's size
for a function is wrong, or in protection code). Refusing them is correct.

Real gaps (cl emits them, or they come from intrinsics):

- General-purpose: `adc` (64-bit add-with-carry pairs), `bsf` / `bsr` (`_BitScanForward` / `_BitScanReverse`), `cpuid`
  (`__cpuid`), `pushfq`, `ldmxcsr` (`_mm_setcsr`), `repne scasb` / `repne scasw` (inline strlen / wcslen).
- Vector forms: `pmuludq`, `haddps`, `cvttpd2dq`, `pmovmskb`, `sqrtpd`, `pminsw`, `paddusw`, `movntdq`, `pmulld`
  (each "on a vector": no entry in the intrinsic table yet).

| instruction | count | functions | refusal |
|---|---:|---:|---|
| `adc` | 313 | 102 | instruction adc |
| `in` | 121 | 55 | instruction in |
| `out` | 94 | 48 | instruction out |
| `retf` | 85 | 35 | instruction retf |
| `pushfq` | 57 | 18 | instruction pushfq |
| `pmuludq` | 42 | 9 | pmuludq on a vector |
| `int` | 38 | 23 | instruction int |
| `cli` | 25 | 13 | instruction cli |
| `hlt` | 24 | 14 | instruction hlt |
| `haddps` | 24 | 1 | haddps on a vector |
| `cvttpd2dq` | 19 | 11 | cvttpd2dq on a vector |
| `bsf` | 17 | 8 | instruction bsf |
| `pmovmskb` | 16 | 6 | pmovmskb on a vector |
| `bsr` | 13 | 12 | instruction bsr |
| `cpuid` | 12 | 4 | instruction cpuid |
| `ldmxcsr` | 8 | 6 | instruction ldmxcsr |
| `repne scasw` | 8 | 6 | instruction repne scasw |
| `sqrtpd` | 7 | 7 | sqrtpd on a vector |
| `pminsw` | 4 | 4 | pminsw on a vector |
| `paddusw` | 3 | 2 | paddusw on a vector |
| `repne scasb` | 3 | 2 | instruction repne scasb |
| `movntdq` | 1 | 1 | movntdq on a vector |
| `pmulld` | 1 | 1 | pmulld on a vector |

## Never on a lifted path (86)

"lifted without reaching it" counts the probed functions that lifted with the instruction unreached. The column for
other refusals names what stopped the rest. "lifter code" says whether lift2il64.py names the mnemonic at all.

Most of these are not cl x64 output: x87 (`fld`, `fadd`, `fisttp`, ...; x64 cl uses SSE for floats), string forms
without `rep` (`stosd`, `lodsb`, `scasd`, `cmpsb`, ...), `loop*`, `jrcxz`, `rcr` / `rcl`, `outs*` / `ins*`, `int1`,
`sysenter`, `sldt`, `lar`, `enter`, `xlatb`, `sahf` / `lahf`, flag operations (`clc`, `stc`, `cmc`, `cld`, `std`),
`bnd` forms. Every function that contains them lifted without decoding them, so they are data in a function's range.

Real but untested (cl can emit them; no probed function reached them on a path that lifted):

- With lifter code: `sal` (as `shl`), `psubb` and `pcmpeqb` (intrinsic table), `stmxcsr` (memory form, as
  `_mm_getcsr`; its functions all refused `ldmxcsr` first), `jnp` (only after a float compare; other parity branches
  are refused).
- Without lifter code: `ptest`, `pmaxsw` (functions refused `haddps` / `pminsw` first), `movhpd` (refused `sse movq`
  first), `movlps`, `movntq`, `vpackuswb`, `bswap`, `cwd`, `movsq` / `lodsq`, `lock xor`, `popf`.

|---|---:|---:|---:|---|---|
| `cmpsb` | 97 | 25 | 21 of 25 | parity branch (a float compare); branch into an instruction | no |
| `rcr` | 84 | 11 | 11 of 11 |  | no |
| `jno` | 83 | 28 | 26 of 28 | funclet (rbp = the parent frame); branch into an instruction | no |
| `outsb` | 58 | 24 | 24 of 24 |  | no |
| `outsd` | 57 | 21 | 21 of 21 |  | no |
| `sahf` | 57 | 22 | 20 of 22 | funclet (rbp = the parent frame); parity branch (a float compare) | no |
| `loop` | 50 | 20 | 20 of 20 |  | no |
| `insd` | 47 | 19 | 18 of 19 | parity branch (a float compare) | no |
| `popfq` | 46 | 20 | 17 of 20 | instruction pushfq; branch into an instruction | no |
| `loope` | 46 | 18 | 18 of 18 |  | no |
| `stosd` | 40 | 18 | 18 of 18 |  | no |
| `xlatb` | 39 | 10 | 8 of 10 | 1-byte one-operand imul; TLS index load | no |
| `jnp` | 39 | 22 | 20 of 22 | parity branch (a float compare) | yes |
| `lahf` | 38 | 12 | 12 of 12 |  | no |
| `cmc` | 36 | 22 | 20 of 22 | instruction push; branch into an instruction | no |
| `enter` | 36 | 9 | 8 of 9 | branch into an instruction | no |
| `fild` | 30 | 9 | 7 of 9 | pop of a scratch register; parity branch (a float compare) | no |
| `clc` | 29 | 19 | 17 of 19 | 1-byte one-operand imul; instruction retf | no |
| `jrcxz` | 29 | 15 | 13 of 15 | branch into an instruction | no |
| `stosb` | 29 | 18 | 16 of 18 | instruction out; instruction rol | no |
| `lodsb` | 28 | 12 | 11 of 12 | instruction rol | no |
| `jo` | 27 | 19 | 18 of 19 | parity branch (a float compare) | no |
| `leave` | 27 | 14 | 13 of 14 | branch into an instruction | no |
| `wait` | 27 | 19 | 18 of 19 | instruction pushfq | no |
| `std` | 26 | 18 | 17 of 18 | funclet (rbp = the parent frame) | no |
| `iretd` | 26 | 15 | 13 of 15 | pop of a scratch register; instruction adc | no |
| `int1` | 24 | 11 | 11 of 11 |  | no |
| `cld` | 20 | 11 | 11 of 11 |  | no |
| `insb` | 20 | 10 | 9 of 10 | parity branch (a float compare) | no |
| `lodsd` | 19 | 11 | 11 of 11 |  | no |
| `cmpsd` | 16 | 13 | 11 of 13 | instruction out; instruction rol | no |
| `stc` | 16 | 12 | 11 of 12 | branch into an instruction | no |
| `scasd` | 15 | 9 | 9 of 9 |  | no |
| `fld` | 15 | 7 | 6 of 7 | 1-byte one-operand imul | no |
| `scasb` | 14 | 13 | 12 of 13 | instruction rol | no |
| `fiadd` | 13 | 4 | 4 of 4 |  | no |
| `loopne` | 13 | 9 | 8 of 9 | instruction sbb | no |
| `fadd` | 13 | 3 | 3 of 3 |  | no |
| `movsb` | 12 | 9 | 9 of 9 |  | no |
| `fdiv` | 12 | 6 | 6 of 6 |  | no |
| `sal` | 11 | 8 | 8 of 8 |  | yes |
| `stmxcsr` | 11 | 6 | 0 of 6 | instruction ldmxcsr | yes |
| `fisttp` | 11 | 6 | 6 of 6 |  | no |
| `fsubr` | 9 | 7 | 7 of 7 |  | no |
| `sti` | 9 | 9 | 8 of 9 | instruction in | no |
| `fimul` | 8 | 4 | 4 of 4 |  | no |
| `rcl` | 8 | 6 | 6 of 6 |  | no |
| `fcom` | 7 | 6 | 5 of 6 | instruction adc | no |
| `fist` | 6 | 4 | 4 of 4 |  | no |
| `fcmovbe` | 6 | 1 | 1 of 1 |  | no |
| `ptest` | 6 | 1 | 0 of 1 | haddps on a vector | no |
| `pcmpeqb` | 6 | 1 | 0 of 1 | haddps on a vector | yes |
| `fsubrp` | 4 | 2 | 2 of 2 |  | no |
| `fidiv` | 4 | 1 | 1 of 1 |  | no |
| `pmaxsw` | 4 | 4 | 0 of 4 | pminsw on a vector; paddusw on a vector | no |
| `fidivr` | 3 | 3 | 3 of 3 |  | no |
| `fisubr` | 3 | 3 | 3 of 3 |  | no |
| `fldenv` | 3 | 3 | 3 of 3 |  | no |
| `fmul` | 3 | 2 | 1 of 2 | parity branch (a float compare) | no |
| `lar` | 3 | 1 | 1 of 1 |  | no |
| `ficomp` | 3 | 3 | 3 of 3 |  | no |
| `fsub` | 3 | 1 | 1 of 1 |  | no |
| `ficom` | 2 | 2 | 2 of 2 |  | no |
| `fnclex` | 2 | 1 | 1 of 1 |  | no |
| `fstp` | 2 | 2 | 2 of 2 |  | no |
| `fisub` | 2 | 2 | 2 of 2 |  | no |
| `fst` | 2 | 2 | 2 of 2 |  | no |
| `bnd jle` | 2 | 1 | 1 of 1 |  | no |
| `retfq` | 2 | 2 | 2 of 2 |  | no |
| `movsq` | 1 | 1 | 1 of 1 |  | no |
| `sldt` | 1 | 1 | 1 of 1 |  | no |
| `vpackuswb` | 1 | 1 | 1 of 1 |  | no |
| `bnd ret` | 1 | 1 | 1 of 1 |  | no |
| `bswap` | 1 | 1 | 1 of 1 |  | no |
| `cwd` | 1 | 1 | 1 of 1 |  | no |
| `fldcw` | 1 | 1 | 1 of 1 |  | no |
| `lock xor` | 1 | 1 | 1 of 1 |  | no |
| `lodsq` | 1 | 1 | 1 of 1 |  | no |
| `movlps` | 1 | 1 | 1 of 1 |  | no |
| `popf` | 1 | 1 | 1 of 1 |  | no |
| `sysenter` | 1 | 1 | 1 of 1 |  | no |
| `fldz` | 1 | 1 | 1 of 1 |  | no |
| `fnstsw` | 1 | 1 | 1 of 1 |  | no |
| `movhpd` | 1 | 1 | 0 of 1 | sse movq | no |
| `movntq` | 1 | 1 | 1 of 1 |  | no |
| `psubb` | 1 | 1 | 1 of 1 |  | yes |

## Refusals by operand form

A lifted mnemonic can still be refused for a particular form or context. These are every `raise Unsupported` in
lift2il64.py (2026-12-07), grouped:

- Function shape: no code; funclets (rbp = the parent frame); adjustor thunks; a branch into the middle of an
  instruction; an indirect `jmp` (tail jumps through a register or memory; switch tables are lifted).
- Stack and frame: `push` of a non-register; `pop` of a scratch register; rsp adjusted by a register (alloca); an
  unaligned argument slot; reading the return address; indexed frame access (a local array indexed by a register);
  an outgoing argument slot that is never written.
- Thread-local storage: any segment operand except the `mov e, [rip+_tls_index]; mov b, gs:[0x58];
  mov c, [b+e*8]` sequence, and that sequence when its address, index load or offset has another shape.
- Division by a constant (the multiply-high sequence): unexpected width, multiplier, register, the low half used, a
  memory operand in the sequence, an input from outside it, two results, no quotient, an intermediate used outside,
  the result used before its multiply.
- One-operand `mul` / `imul` (1-, 2- and 4-byte forms that are not the division sequence).
- Vectors: a vector in a scalar argument's web or written to a scalar web; a scalar op read from a vector; a vector
  shift by a register; any vector op without an intrinsic table entry ("%s on a vector"); `sse %s` with a register
  or unhandled SSE forms (e.g. `movq` between xmm registers).
- Flags and branches: parity branches other than a float compare; a branch after `bt` or a float compare that is not a
  recognised pair; `sbb` without a preceding compare; unsupported conditions.
- Other: `rdtsc` without its combine; a rotate by a register count; `rep stos` / `rep movs` when rdi, rcx or rsi
  is read afterwards; `xchg` of two registers; atomics on a register or of an unhandled kind; `new T[n]` with an
  array cookie; `xorps` / `andps` on a scalar float with a non-constant operand or a constant other than the
  sign / abs mask.

## Regenerating

The probe scripts are not in the repository. The method: decode every indexed function with capstone; for each
mnemonic, lift (`Lifter(img, va, size, {}).run()`) the functions containing it, smallest first, and classify each
mnemonic by the first function that lifts with it on a decoded path, or by refusals that name it.
